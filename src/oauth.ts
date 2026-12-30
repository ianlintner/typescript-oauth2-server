import { createHash, timingSafeEqual } from 'node:crypto';
import { refreshTokenId } from './token-digest.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { hashClientSecret, unsealClientHmacSecret, verifyClientSecret } from './client-auth.js';
import { verifyOwnJwt as verifyOwnJwtWithKeyring } from './own-jwt.js';
import { DPOP_SIGNING_ALGS, issueDpopNonce, validateDpopProof, type DpopNonceConfig } from './dpop.js';
import { OAuthError } from './errors.js';
import { buildFrontchannelLogoutPage } from './frontchannel-logout.js';
import { ASSERTION_ALGS, candidateKeys, fetchJwks } from './jwks.js';
import { parseAuthorizationDetails, mergeJarParams, REQUEST_OBJECT_SIGNING_ALGS, verifyJar } from './jar-rar.js';
import { MTLS_AUTH_METHODS, certThumbprint, certificateAuthenticates, isMtlsAuthMethod, presentedCertificate, type MtlsConfig } from './mtls.js';
import { logoutUriError, redirectUriMatches } from './redirect-uri.js';
import { deliverAuthorizationResponse, resolveResponseMode, RESPONSE_MODES, type ResponseMode } from './response-mode.js';
import type { LogoutContext, SessionParticipation } from './session.js';
import { TOKEN_EXCHANGE_GRANT_TYPE, tokenExchangeGrant } from './token-exchange.js';
import type { AccessTokenRecord, ClientRecord, Clock, Jwks, Random, Signer, Store, TrustedIssuerRecord } from './ports.js';
import { failureKey, resolveThrottle, tooManyRequests, type ThrottleConfig } from './throttle.js';
import { formatWwwAuthenticate, parseAcrValuesSupported, protectedResourceMetadata, protectedResourceMetadataFor, protectedResourcePathKey, type ProtectedResourceConfig } from './protected-resource.js';
import { audienceFor, checkResources, extractResources, isSubset, normalizeStoredResources } from './resource-indicator.js';

export const CODE_TTL_SECONDS = 60;
export const ACCESS_TOKEN_TTL_SECONDS = 3600;
/** Unset unless the caller passes a value. */
const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 86_400; // 24h default
/** Literal route bounds: CodeQL recognizes only literal `config.rateLimit` objects. */
const AUTHORIZE_RATE_LIMIT = { max: 120, timeWindow: 60_000 };
/**
 * Conformance/test-only marker on a post-login replay: the original authorize
 * request carried max_age. The numeric value is stripped from the replay so a
 * freshly established session is not re-checked for staleness, but auth_time
 * stays REQUIRED on the ID token (OIDC Core 2 / 3.1.2.1).
 */
export const MAX_AGE_REPLAY_MARKER = 'oauth2_test_max_age_requested';

/**
 * The resource-owner authorization decision for an authorization request.
 * Return `true` only when the resource owner has approved this client and the
 * *entire* requested scope set. `request.scope` contains the validated scopes
 * (after client registration checks), `request.prompt` contains the parsed OIDC
 * prompt values, and `request.fresh` is true when `prompt=consent` requires a
 * new decision rather than a cached one.
 *
 * A wider scope set must be treated as a new decision; embedders may use
 * {@link createConsentDecider} to keep an approved scope set per (subject,
 * client). Consent is required for authorization_code in every deployment: when
 * no hook is supplied the authorize endpoint fails closed with `access_denied`.
 * The embedder owns any consent UI.
 */
export interface ConsentRequest {
  scope: string[];
  prompt: string[];
  fresh: boolean;
  /** RFC 9396 §5-§6: parsed authorization_details; a recognised type is not approval. */
  authorizationDetails?: unknown[] | undefined;
}
export type ConsentHook = (subject: string, clientId: string, request: ConsentRequest) => boolean;

/** RFC 9396 §6: an allowlisted authorization_details type is not approval of its values. */
export interface AuthorizationDetailsPolicy {
  authorize?: ((subject: string, clientId: string, details: readonly unknown[]) => boolean) | undefined;
  clientCredentials?: ((clientId: string, details: readonly unknown[]) => boolean) | undefined;
}

/** Canonical key for authorization_details (independent of JSON spelling). */
export function authorizationDetailsKey(details: readonly unknown[] | undefined): string | undefined {
  if (details === undefined) return undefined;
  const canonical = (value: unknown): unknown => {
    if (Array.isArray(value)) return value.map(canonical);
    if (value !== null && typeof value === 'object') {
      return Object.fromEntries(Object.keys(value as Record<string, unknown>).sort()
        .map((k) => [k, canonical((value as Record<string, unknown>)[k])]));
    }
    return value;
  };
  return JSON.stringify(canonical(details));
}

/** Embedder/test helper: records approved scope sets per (subject, client) and answers authorization
 * requests from them (authorization_details needs a matching approved details key). */
export function createConsentDecider(initial: Record<string, string[]> = {}) {
  const decisions = new Map<string, Set<string>>();
  const approvedDetails = new Map<string, string>();
  for (const [key, scopes] of Object.entries(initial)) decisions.set(key, new Set(scopes));
  const keyFor = (subject: string, clientId: string) => JSON.stringify([subject, clientId]);
  const decide = (subject: string, clientId: string, request: ConsentRequest): boolean => {
    if (request.fresh) return false;
    const approved = decisions.get(keyFor(subject, clientId));
    if (approved === undefined || !request.scope.every((s) => approved.has(s))) return false;
    const wanted = authorizationDetailsKey(request.authorizationDetails);
    return wanted === undefined || approvedDetails.get(keyFor(subject, clientId)) === wanted;
  };
  return {
    approve(subject: string, clientId: string, scope: string[]): void {
      decisions.set(keyFor(subject, clientId), new Set(scope));
    },
    /** Record the authorization_details set approved for this (subject, client). */
    approveAuthorizationDetails(subject: string, clientId: string, details: readonly unknown[]): void {
      const key = authorizationDetailsKey(details);
      if (key !== undefined) approvedDetails.set(keyFor(subject, clientId), key);
    },
    decisionsFor(subject: string, clientId: string): string[] {
      return [...(decisions.get(keyFor(subject, clientId)) ?? [])];
    },
    approvedAuthorizationDetails: (subject: string, clientId: string): unknown[] | undefined => {
      const key = approvedDetails.get(keyFor(subject, clientId));
      return key === undefined ? undefined : JSON.parse(key) as unknown[];
    },
    consent: decide,
  };
}

/** Test helper that approves every requested scope for a fixed subject (never for production). */
export function consentAll(subject: string | null): ConsentHook {
  return (s) => subject !== null && s === subject;
}

export interface OAuthDeps {
  store: Store;
  signer: Signer;
  clock: Clock;
  random: Random;
  issuer: string;
  refreshTokenTtl?: number | undefined;
  /** RFC 8705 trusted-proxy mTLS ingress; absent disables mTLS client auth and bound tokens. */
  mtls?: MtlsConfig | undefined;
  /** RFC 9728 §3.1 path-insertion registry; absent outside conformance mode. */
  protectedResources?: readonly ProtectedResourceConfig[] | undefined;
  /** Invalid-client rate limit; defaults to DEFAULT_CLIENT_AUTH_LIMIT. */
  clientAuthLimit?: { maxFailures: number; windowSeconds: number } | undefined;
  /**
   * Per-source bound (requests per 60s) declared on the bounded routes for static analysis.
   * The hook enforces the operator's configured value; this only needs to be the effective max.
   */
  rateLimitMax?: number | undefined;
  /** Bounds on failed client authentication and anonymous record creation. Defaults apply; `false` disables. */
  throttle?: Partial<ThrottleConfig> | false | undefined;
  /** RFC 8693 act-chain depth limit (levels); defaults to 4. */
  maxDelegationDepth?: number | undefined;
  /** RFC 9449 §8 server-provided DPoP nonces. Absent disables them. */
  dpopNonce?: DpopNonceConfig | undefined;
  /**
   * Server key-encryption key used to unseal client HMAC secrets for
   * `client_secret_jwt`. Derive from OAUTH2_SESSION_SECRET with
   * `deriveClientHmacKey`. Absent disables that auth method.
   */
  hmacKey?: Buffer | undefined;
  /** RFC 9396 authorization_details types accepted globally; a client-level list overrides this. */
  authorizationDetailsTypesSupported?: string[] | undefined;
  /** RFC 9396 §6: explicit per-site approval of parsed authorization_details values. Fails closed when absent. */
  authorizationDetailsPolicy?: AuthorizationDetailsPolicy | undefined;
  /** RFC 9101: require a signed request object on every authorize request. */
  requireSignedRequestObject?: boolean | undefined;
  /**
   * Resolves the authenticated resource owner for an authorization request.
   * Login/consent UI is out of scope for this slice; when absent or when it
   * returns null the request fails closed with access_denied.
   */
  authenticate?: ((req: FastifyRequest) => Promise<string | null>) | undefined;
  /**
   * Conformance/test mode only. When set, an unauthenticated authorize request
   * is redirected (302) to this same-origin path instead of failing with
   * access_denied. Never set in normal operation.
   */
  loginPath?: string | undefined;
  /**
   * Conformance/test mode only. Invoked just before redirecting to `loginPath`
   * so the test login can remember the original authorize request and replay it
   * after credentials are posted. Never set in normal operation.
   */
  rememberLoginRequest?: ((req: FastifyRequest, reply: FastifyReply) => void) | undefined;
  consent?: ConsentHook | undefined;
  /**
   * Conformance/test mode only: approve a self-registered (RFC 7591) client for
   * the scopes it registered, which the authorize endpoint has already validated
   * against the client record. Only consulted after `consent` declines, never for
   * a seeded client (no `registration`), never for `prompt=consent`, and capped by
   * the client's own registered scopes. Without it a registered client can never
   * obtain a code, so registration would be management-only. Default off.
   */
  autoApproveRegisteredClients?: boolean | undefined;
  /** Epoch seconds at which the request's session authenticated; null when unknown. Feeds auth_time / max_age. */
  authTime?: ((req: FastifyRequest) => number | null) | undefined;
  acr?: ((req: FastifyRequest) => string | null) | undefined;
  /** End-user claims for a subject (OIDC Core 5.1). Absent or null means only `sub` is disclosed. */
  userClaims?: ((subject: string) => UserClaims | null) | undefined;
  /** Terminates the request's session (RP-initiated logout). */
  endSession?: ((req: FastifyRequest, reply: FastifyReply) => void) | undefined;
  /** Opaque OP session identifier for the `sid` claim; never the cookie secret. */
  sessionId?: ((req: FastifyRequest) => string | null) | undefined;
  /** Relying parties that received ID tokens for each session (D2). */
  sessionParticipation?: SessionParticipation | undefined;
  /** Single internal hook for back-/front-channel notification (tickets 4/5 consume it). */
  onLogout?: ((ctx: LogoutContext) => void | Promise<void>) | undefined;
  /** ACR values advertised in discovery; invalid values fail closed at startup. */
  acrValuesSupported?: readonly string[] | undefined;
}

export interface UserClaims {
  email?: string | undefined;
  preferred_username?: string | undefined;
}

/** OIDC Core 5.4 scope-to-claim mapping: only claims authorized by the granted scopes are released. */
export function claimsForScope(scope: string, user: UserClaims | null): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (!user) return out;
  const scopes = scope.split(' ');
  if (scopes.includes('email') && user.email !== undefined) out.email = user.email;
  if (scopes.includes('profile') && user.preferred_username !== undefined) out.preferred_username = user.preferred_username;
  return out;
}

// RFC 7636 §4.1/§4.2: verifier 43-128 unreserved chars; S256 challenge is 43 base64url chars.
const VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
export const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export const sha256Hex = (value: string): string => createHash('sha256').update(value).digest('hex');

/** Read a single-valued parameter. Repeated parameters are rejected (RFC 6749 §3.1); empty means absent. */
export function single(params: URLSearchParams, name: string): string | undefined {
  const all = params.getAll(name);
  if (all.length > 1) throw new OAuthError('invalid_request', `duplicate parameter: ${name}`);
  return all[0] === undefined || all[0] === '' ? undefined : all[0];
}

export function rejectDuplicates(params: URLSearchParams, allowMultiple: ReadonlySet<string> = new Set()): void {
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (seen.has(key)) {
      if (allowMultiple.has(key)) continue;
      throw new OAuthError('invalid_request', `duplicate parameter: ${key}`);
    }
    seen.add(key);
  }
}

/** Deliver an authorization response in the resolved mode; RFC 9207 §2 adds iss everywhere. */
function deliverAuth(reply: FastifyReply, redirectUri: string, params: Record<string, string | undefined>, mode: ResponseMode, issuer: string) {
  return deliverAuthorizationResponse(reply, redirectUri, params, mode, issuer);
}

/**
 * Subject minted for a verified external assertion. Derived only from the
 * trusted-issuer record and the verified claim, and namespaced as
 * `<issuer>:<claim value>` so it cannot coincide with locally authenticated
 * subjects, client ids, or subjects from another trusted issuer. The `email`
 * mapping additionally requires `email_verified === true`. Returns undefined
 * when no usable subject can be derived.
 */
export function assertionSubject(trusted: Pick<TrustedIssuerRecord, 'issuer' | 'subjectMapping'>, verifiedPayload: Record<string, unknown>): string | undefined {
  let value: unknown;
  if (trusted.subjectMapping === 'email') {
    if (verifiedPayload.email_verified !== true) return undefined;
    value = verifiedPayload.email;
  } else {
    value = verifiedPayload.sub;
  }
  if (typeof value !== 'string' || value === '') return undefined;
  return `${trusted.issuer}:${value}`;
}

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a), bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

export function formDecode(value: string): string {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    throw new OAuthError('invalid_client', 'malformed client credentials');
  }
}

export const CLIENT_ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
/** Algorithms accepted for private_key_jwt client assertions (RFC 7523 §2.2). */
export const CLIENT_ASSERTION_ALGS = ['RS256', 'ES256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;
/** HMAC algorithms accepted for client_secret_jwt assertions (RFC 7523 §2.2 / RFC 7518 §3.2). */
export const CLIENT_SECRET_JWT_ALGS = ['HS256', 'HS384', 'HS512'] as const;
/** RFC 7523 §2.1 JWT-bearer authorization grant type. */
export const JWT_BEARER_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
/** jti replay namespace for JWT-bearer assertions, prefixed per the parity card (`jwtb:`) and scoped by issuer. */
const JWT_BEARER_JTI_PREFIX = 'jwtb:';

/** A client with neither a secret nor a registered key/certificate cannot authenticate: it is public. */
export const isPublicClient = (c: ClientRecord): boolean =>
  c.clientSecretHash === null && c.tokenEndpointAuthMethod !== 'private_key_jwt'
  && c.tokenEndpointAuthMethod !== 'client_secret_jwt' && !isMtlsAuthMethod(c.tokenEndpointAuthMethod);

/** private_key_jwt (RFC 7523 §2.2 / OIDC Core 9): every failure is the same opaque invalid_client. */
async function authenticateByAssertion(deps: OAuthDeps, assertion: string, claimedId: string | undefined,
  lookup: ClientLookup = { registered: false }, extraAudiences: readonly string[] = []): Promise<ClientRecord> {
  const invalid = new OAuthError('invalid_client', 'client authentication failed');
  let iss: unknown, alg: string, kid: string | undefined;
  try {
    const header = decodeProtectedHeader(assertion);
    alg = String(header.alg); kid = header.kid;
    const payload = JSON.parse(Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<string, unknown>;
    iss = payload.iss;
  } catch { throw invalid; }
  if (typeof iss !== 'string' || iss === '' || (claimedId !== undefined && claimedId !== iss)) throw invalid;
  if (!(CLIENT_ASSERTION_ALGS as readonly string[]).includes(alg)) throw invalid;
  const client = await deps.store.getClient(iss);
  lookup.registered = client !== null;
  if (!client || !client.enabled || client.tokenEndpointAuthMethod !== 'private_key_jwt') throw invalid;
  const now = deps.clock.now();
  let exp: number | undefined, jti: string | undefined;
  for (const jwk of candidateKeys(client.jwks ?? undefined, alg, kid)) {
    try {
      const { payload } = await jwtVerify(assertion, await importJWK(jwk, alg), {
        algorithms: [alg], issuer: client.clientId, subject: client.clientId,
        audience: [`${deps.issuer}/oauth/token`, deps.issuer, ...extraAudiences], currentDate: new Date(now * 1000), requiredClaims: ['exp', 'jti'],
      });
      if (typeof payload.jti !== 'string' || payload.jti === '') continue;
      exp = payload.exp; jti = payload.jti;
      break;
    } catch { /* try next candidate key */ }
  }
  if (exp === undefined || jti === undefined) throw invalid;
  // RFC 7523 §3 / RFC 9700: a (client, jti) pair is accepted once within the assertion's lifetime.
  if (!await deps.store.consumeDpopJti(`cja:${createHash('sha256').update(JSON.stringify([client.clientId, jti])).digest('base64url')}`, exp, now)) throw invalid;
  return client;
}

/** Invalid-client rate limit defaults (RFC 9700 §4.2): 10 failures per client per 5-minute fixed window. */
export const DEFAULT_CLIENT_AUTH_LIMIT = { maxFailures: 10, windowSeconds: 300 } as const;

/**
 * client_secret_jwt (RFC 7523 §2.2): HS{256,384,512} assertion keyed by the
 * client's symmetric secret. Only clients registered with that method and with
 * sealed key material are accepted; every failure is the same opaque invalid_client.
 */
async function authenticateByClientSecretJwt(deps: OAuthDeps, assertion: string, claimedId: string | undefined,
  lookup: ClientLookup, extraAudiences: readonly string[] = []): Promise<ClientRecord> {
  const invalid = new OAuthError('invalid_client', 'client authentication failed');
  let iss: unknown, alg: string;
  try {
    alg = String(decodeProtectedHeader(assertion).alg);
    const payload = JSON.parse(Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<string, unknown>;
    iss = payload.iss;
  } catch { throw invalid; }
  if (typeof iss !== 'string' || iss === '' || (claimedId !== undefined && claimedId !== iss)) throw invalid;
  if (!(CLIENT_SECRET_JWT_ALGS as readonly string[]).includes(alg)) throw invalid;
  const client = await deps.store.getClient(iss);
  lookup.registered = client !== null;
  if (!client || !client.enabled || client.tokenEndpointAuthMethod !== 'client_secret_jwt') throw invalid;
  if (!deps.hmacKey || !client.clientSecretKey) throw invalid;
  const secret = await unsealClientHmacSecret(client.clientSecretKey, client.clientId, deps.hmacKey);
  if (secret === null) throw invalid;
  const now = deps.clock.now();
  let exp: number | undefined, jti: string | undefined;
  try {
    const { payload } = await jwtVerify(assertion, new TextEncoder().encode(secret), {
      algorithms: [alg], issuer: client.clientId, subject: client.clientId,
      audience: [`${deps.issuer}/oauth/token`, deps.issuer, ...extraAudiences], currentDate: new Date(now * 1000),
      requiredClaims: ['exp', 'iss', 'sub', 'aud', 'jti'],
    });
    if (typeof payload.jti !== 'string' || payload.jti === '' || typeof payload.exp !== 'number') throw invalid;
    exp = payload.exp; jti = payload.jti;
  } catch { throw invalid; }
  // RFC 7523 §3 / RFC 9700: same (client, jti) namespace as private_key_jwt.
  if (!await deps.store.consumeDpopJti(`cja:${createHash('sha256').update(JSON.stringify([client.clientId, jti])).digest('base64url')}`, exp, now)) throw invalid;
  return client;
}

/** Client id the request presents (form or Basic header), without validating anything. */
function presentedClientId(req: FastifyRequest, form: URLSearchParams): string | undefined {
  const fromForm = form.getAll('client_id')[0];
  const m = /^Basic ([A-Za-z0-9+/=]+)$/i.exec(req.headers.authorization ?? '');
  if (!m) return fromForm;
  const decoded = Buffer.from(m[1]!, 'base64').toString('utf8');
  const sep = decoded.indexOf(':');
  return sep < 0 ? fromForm : formDecode(decoded.slice(0, sep));
}

/**
 * RFC 9700 §4.2 invalid-client lockout key: the client id the request *claims*
 * (form `client_id`, Basic user, or JWT assertion `iss`). It is never trusted
 * for authentication; it only chooses a failure counter. Hashed so arbitrary
 * attacker-supplied ids cannot grow the store with readable keys.
 */
function clientAuthFailureKey(req: FastifyRequest, form: URLSearchParams): string | undefined {
  let id = presentedClientId(req, form);
  if (id === undefined || id === '') {
    const assertion = single(form, 'client_assertion');
    if (assertion !== undefined) {
      try {
        const iss = (JSON.parse(Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8')) as Record<string, unknown>).iss;
        if (typeof iss === 'string' && iss !== '') id = iss;
      } catch { /* malformed assertions are refused by the verifier below */ }
    }
  }
  return id === undefined || id === '' ? undefined : `cauth:${createHash('sha256').update(id).digest('base64url')}`;
}

/**
 * Client authentication with bounded failures. Two independent store-backed
 * defenses apply before any credential work runs: the general source/client
 * throttle (`throttle.ts`) and the RFC 9700 per-claimed-client invalid-client
 * lockout (`clientAuthLimit`). An invalid_client failure increments both.
 * Assertion replay protection remains in the underlying credential checks.
 */
export async function authenticateClient(deps: OAuthDeps, req: FastifyRequest, form: URLSearchParams, extraAudiences: readonly string[] = []): Promise<ClientRecord> {
  const limits = resolveThrottle(deps);
  // `throttle: false` disables every failure bound, including RFC 9700's
  // invalid-client lockout (conformance mode relies on unbounded retries).
  const authLimit = limits === null ? null : deps.clientAuthLimit ?? DEFAULT_CLIENT_AUTH_LIMIT;
  const now = deps.clock.now();
  const id = presentedClientId(req, form);
  const authKey = limits === null ? undefined : clientAuthFailureKey(req, form);
  const authWindow = authKey === undefined || authLimit === null ? null : await deps.store.peekWindow(authKey, now);
  if (authWindow && authLimit && authWindow.count >= authLimit.maxFailures) {
    throw new OAuthError('temporarily_unavailable', 'too many failed client authentication attempts',
      { retryAfter: Math.max(1, authWindow.resetAt - now) });
  }
  const sourceKey = limits ? failureKey.source(req) : undefined;
  const sourceWindow = sourceKey === undefined ? null : await deps.store.peekWindow(sourceKey, now);
  if (sourceWindow && limits && sourceWindow.count >= limits.maxFailuresPerSource) throw tooManyRequests(sourceWindow.resetAt, now);
  const clientKey = limits && id ? failureKey.client(id) : undefined;
  const clientWindow = clientKey === undefined ? null : await deps.store.peekWindow(clientKey, now);
  if (clientWindow && limits && clientWindow.count >= limits.maxFailuresPerClient) throw tooManyRequests(clientWindow.resetAt, now);
  const lookup: ClientLookup = { registered: false };
  try {
    return await authenticateClientUnthrottled(deps, req, form, lookup, extraAudiences);
  } catch (err) {
    if (err instanceof OAuthError && err.code === 'invalid_client') {
      if (authKey !== undefined && authLimit) await deps.store.recordWindowHit(authKey, authLimit.windowSeconds, now);
      if (sourceKey !== undefined && limits) await deps.store.recordWindowHit(sourceKey, limits.windowSeconds, now);
      // Only registered ids get their own counter, so rotating random ids cannot grow storage.
      if (clientKey !== undefined && lookup.registered && limits) await deps.store.recordWindowHit(clientKey, limits.windowSeconds, now);
    }
    throw err;
  }
}

// Precomputed once so every client-id shape performs exactly one derivation; hashing a
// dummy secret per request would leak existence/type through response time.
const DUMMY_SECRET_HASH = hashClientSecret('dummy-secret');

/** Filled in by the credential check: whether the presented id resolved to a stored client. */
interface ClientLookup { registered: boolean }

async function authenticateClientUnthrottled(deps: OAuthDeps, req: FastifyRequest, form: URLSearchParams, lookup: ClientLookup = { registered: false }, extraAudiences: readonly string[] = []): Promise<ClientRecord> {
  let id = single(form, 'client_id');
  let secret = single(form, 'client_secret');
  const assertionType = single(form, 'client_assertion_type');
  const assertion = single(form, 'client_assertion');
  if (assertionType !== undefined || assertion !== undefined) {
    // RFC 6749 §2.3: one authentication method per request.
    if (req.headers.authorization !== undefined || secret !== undefined) throw new OAuthError('invalid_request', 'multiple client authentication methods');
    if (assertionType !== CLIENT_ASSERTION_TYPE || assertion === undefined) throw new OAuthError('invalid_client', 'client authentication failed');
    let alg: string | undefined;
    try { alg = String(decodeProtectedHeader(assertion).alg); } catch { /* handled by verifier */ }
    if (alg !== undefined && (CLIENT_SECRET_JWT_ALGS as readonly string[]).includes(alg)) {
      return authenticateByClientSecretJwt(deps, assertion, id, lookup, extraAudiences);
    }
    return authenticateByAssertion(deps, assertion, id, lookup, extraAudiences);
  }
  const header = req.headers.authorization;
  let mechanism: 'basic' | 'post' | 'none' = secret === undefined ? 'none' : 'post';
  if (header !== undefined) {
    const match = /^Basic ([A-Za-z0-9+/=]+)$/i.exec(header);
    if (!match) throw new OAuthError('invalid_client', 'unsupported client authentication');
    const decoded = Buffer.from(match[1]!, 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep < 0) throw new OAuthError('invalid_client', 'malformed client credentials');
    const headerId = formDecode(decoded.slice(0, sep));
    if (id !== undefined && id !== headerId) throw new OAuthError('invalid_request', 'client_id does not match credentials');
    if (secret !== undefined) throw new OAuthError('invalid_request', 'multiple client authentication methods');
    id = headerId;
    secret = formDecode(decoded.slice(sep + 1));
    mechanism = 'basic';
  }
  const invalid = new OAuthError('invalid_client', 'client authentication failed');
  if (!id) throw invalid;
  const client = await deps.store.getClient(id);
  lookup.registered = client !== null;
  // RFC 8705 §2: for `tls_client_auth` the certificate is the credential, so no secret may
  // accompany it; the registered method (RFC 7591 §2) decides before the secret-method table.
  if (client !== null && isMtlsAuthMethod(client.tokenEndpointAuthMethod)) {
    // A certificate method never consults a secret, so the verification below is the single
    // derivation this path performs, exactly like every secret shape.
    const cert = secret !== undefined || header !== undefined ? null : presentedCertificate(deps.mtls, req.headers, req.raw.rawHeaders);
    if (!client.enabled || !deps.mtls || !cert || !certificateAuthenticates(deps.mtls, client, cert, deps.clock.now())) {
      await verifyClientSecret('dummy-secret', await DUMMY_SECRET_HASH);
      throw invalid;
    }
    return client;
  }
  // RFC 7591 §2: honour the registered method. Clients written directly to the store have
  // no method, so they keep accepting either secret transport for compatibility.
  const registered = client?.tokenEndpointAuthMethod ?? undefined;
  // Clients written directly to the store have no registered method: secrets may travel by
  // Basic or body when a hash exists; a client with no hash is an implicitly public client.
  const effectiveMethod = registered ?? (client?.clientSecretHash === null ? 'none' : undefined);
  const methodOk = effectiveMethod === undefined
    ? mechanism === 'basic' || mechanism === 'post'
    : effectiveMethod === 'client_secret_basic' ? mechanism === 'basic'
      : effectiveMethod === 'client_secret_post' ? mechanism === 'post'
        : effectiveMethod === 'none' ? mechanism === 'none'
          : false; // private_key_jwt authenticates by assertion, handled above
  // RFC 7591 §2 / RFC 9700 §2.3: `none` is only coherent for a public client. A record
  // with method `none` but a stored secret hash is inconsistent (embedders can write
  // ClientRecords straight to the store); never let it authenticate on client_id alone.
  const noneMethodValid = client?.clientSecretHash === null;
  const usable = client !== null && client.enabled && methodOk
    && (effectiveMethod === 'none' ? noneMethodValid : (client.clientSecretHash !== null
      && client.tokenEndpointAuthMethod !== 'private_key_jwt' && client.tokenEndpointAuthMethod !== 'client_secret_jwt'));
  // Public clients registered as `none` authenticate by client_id alone; they still pay the
  // same single derivation against the dummy hash as every other request shape.
  const targetHash = usable && effectiveMethod !== 'none' ? client!.clientSecretHash! : await DUMMY_SECRET_HASH;
  // Exactly one derivation for every client-id shape: unknown ids, public clients and
  // assertion-based clients all verify against the same precomputed synthetic hash.
  const verified = await verifyClientSecret(secret ?? 'dummy-secret', targetHash);
  if (!usable || !verified) throw invalid;
  return client!;
}

export function bearerToken(req: FastifyRequest): string | undefined {
  const h = req.headers.authorization;
  if (!h) return undefined;
  const m = /^Bearer (.+)$/i.exec(h);
  return m ? m[1] : undefined;
}

/** Access token and scheme from the Authorization header (RFC 6750 Bearer or RFC 9449 DPoP). */
function presentedToken(req: FastifyRequest): { token: string; scheme: 'Bearer' | 'DPoP' } | undefined {
  const m = /^(Bearer|DPoP) (\S+)$/i.exec(req.headers.authorization ?? '');
  if (!m) return undefined;
  return { token: m[2]!, scheme: m[1]!.toLowerCase() === 'dpop' ? 'DPoP' : 'Bearer' };
}

/** cnf.jkt of a verified access-token payload, or null when the token is not sender-constrained. */
function boundJkt(payload: Record<string, unknown>): string | null {
  const cnf = payload.cnf;
  if (typeof cnf !== 'object' || cnf === null) return null;
  const jkt = (cnf as Record<string, unknown>).jkt;
  return typeof jkt === 'string' && jkt !== '' ? jkt : null;
}

/** JOSE `typ` of JWT access tokens (RFC 9068 §2.1). ID tokens keep the default `JWT`. */
export const ACCESS_TOKEN_TYP = 'at+jwt';

/** Never substitute another algorithm for a stored choice, even if its key was removed. */
export function clientFallbackAlg(client: ClientRecord, signer: Signer): string {
  return client.defaultSigningAlg ?? signer.legacyDefaultAlg;
}

/**
 * The single place access-token claims and header are decided. `aud` is the single resource when
 * exactly one was accepted, an array for several (RFC 8707 §3), else the client id.
 */
async function signAccessToken(deps: OAuthDeps, client: ClientRecord, t: Pick<AccessTokenRecord, 'acr' | 'authTime'> & {
  subject: string; iat: number; jti: string; scope: string; jkt?: string | null | undefined;
  resources?: readonly string[] | null | undefined;
  /** RFC 8705 §3 `x5t#S256` certificate binding; merged with the DPoP `jkt` into `cnf`. */
  x5t?: string | null | undefined;
  authorizationDetails?: unknown[] | null | undefined;
}): Promise<string> {
  const claims: Record<string, unknown> = {
    iss: deps.issuer, sub: t.subject, aud: audienceFor(t.resources, client.clientId), client_id: client.clientId,
    iat: t.iat, exp: t.iat + ACCESS_TOKEN_TTL_SECONDS, jti: t.jti,
    ...authenticationClaims(t),
  };
  if (t.scope !== '') claims.scope = t.scope;
  { const cnf = cnfClaim(t.jkt ?? null, t.x5t ?? null); if (cnf) claims.cnf = cnf; }
  if (t.authorizationDetails) claims.authorization_details = t.authorizationDetails;
  return deps.signer.sign(claims, { typ: ACCESS_TOKEN_TYP, alg: clientFallbackAlg(client, deps.signer) });
}

/**
 * RFC 8705 §3 certificate binding. Returns the `x5t#S256` thumbprint to bind issued
 * tokens to, or null when this client does not use bound tokens. Fails closed: a client
 * that authenticates by mTLS or registered boundTokens must present a certificate the
 * trusted proxy vouches for, otherwise no token is issued.
 */
function certBinding(deps: OAuthDeps, req: FastifyRequest, client: ClientRecord): string | null {
  if (!isMtlsAuthMethod(client.tokenEndpointAuthMethod) && client.mtls?.boundTokens !== true) return null;
  const cert = presentedCertificate(deps.mtls, req.headers, req.raw.rawHeaders);
  if (!cert) throw new OAuthError('invalid_client', 'client certificate required');
  return certThumbprint(cert);
}

/** RFC 7800 confirmation claim combining the DPoP key (`jkt`) and certificate (`x5t#S256`) bindings. */
function cnfClaim(jkt: string | null, x5t: string | null): Record<string, string> | null {
  if (!jkt && !x5t) return null;
  return { ...(jkt ? { jkt } : {}), ...(x5t ? { 'x5t#S256': x5t } : {}) };
}

function authenticationClaims(t: Pick<AccessTokenRecord, 'acr' | 'authTime'>) {
  return {
    ...(t.acr ? { acr: t.acr } : {}),
    ...(t.authTime != null ? { auth_time: t.authTime } : {}),
  };
}

function boundX5t(payload: Record<string, unknown>): string | null {
  const cnf = payload.cnf;
  if (typeof cnf !== 'object' || cnf === null) return null;
  const v = (cnf as Record<string, unknown>)['x5t#S256'];
  return typeof v === 'string' && v !== '' ? v : null;
}

/**
 * RFC 8628 §3.4 device token grant. Returns the token reply. On a pending
 * authorization the reply carries the authorization_pending error and a
 * Cache-Control: no-store (RFC 8628 §3.5). A poll faster than the device's
 * interval gets slow_down (+5s).
 */
async function deviceCodeGrant(deps: OAuthDeps, client: ClientRecord, hash: string, resources: readonly string[], x5t: string | null): Promise<Record<string, unknown>> {
  const now = deps.clock.now();
  const record = await deps.store.getDeviceCode(hash);
  if (!record || record.clientId !== client.clientId) throw new OAuthError('invalid_grant', 'device_code is invalid');
  if (record.expiresAt <= now) throw new OAuthError('expired_token', 'device_code expired');
  if (record.status === 'denied') throw new OAuthError('access_denied', 'end-user denied device authorization', { status: 400 });
  if (record.status === 'consumed') throw new OAuthError('invalid_grant', 'device_code already used');

  if (record.status === 'pending') {
    // slow_down when polling before the minimum interval (RFC 8628 §3.5).
    const last = record.lastPolledAt;
    if (last !== null && now - last < record.interval) {
      await deps.store.recordDevicePoll(hash, now, record.interval + 5);
      throw new OAuthError('slow_down', 'client is polling too quickly');
    }
    await deps.store.recordDevicePoll(hash, now, record.interval);
    throw new OAuthError('authorization_pending', 'authorization is pending');
  }

  // Pending poll updates must survive their OAuth errors. Only an approved
  // code is consumed in the issuance transaction, after which either signing
  // failure rolls back the claim and all token records together.
  return deps.store.transaction(async (tx) => {
    const iat = deps.clock.now();
    const consumed = await tx.consumeDeviceCode(hash, iat);
    if (!consumed || consumed.clientId !== client.clientId) throw new OAuthError('invalid_grant', 'device_code already used');

    const subject = consumed.subject ?? consumed.clientId;
    const scopes = consumed.scope;
    const scopesList = scopes ? scopes.split(' ') : [];
    const atJti = deps.random.token(16);
    const accessToken = await signAccessToken(deps, client, { subject, iat, jti: atJti, scope: scopes, resources, x5t });
    const body: Record<string, unknown> = {
      access_token: accessToken, token_type: 'Bearer', expires_in: ACCESS_TOKEN_TTL_SECONDS,
      ...(scopes !== '' ? { scope: scopes } : {}),
    };
    if (scopesList.includes('openid')) {
      const idClaims: Record<string, unknown> = {
        iss: deps.issuer, sub: subject, aud: client.clientId,
        iat, exp: iat + ACCESS_TOKEN_TTL_SECONDS, jti: deps.random.token(16),
      };
      body.id_token = await deps.signer.sign(idClaims, { alg: client.idTokenSignedResponseAlg ?? clientFallbackAlg(client, deps.signer) });
    }

    const grant = deps.random.token(24);
    await tx.saveAccessToken({
      jti: atJti, clientId: client.clientId, subject, scope: scopes,
      expiresAt: iat + ACCESS_TOKEN_TTL_SECONDS, revokedAt: null, tokenHash: null, grant,
    });
    if (client.grantTypes.includes('refresh_token') && scopesList.length > 0) {
      const rtValue = deps.random.token(24);
      await tx.saveRefreshToken({
        jti: refreshTokenId(rtValue), clientId: client.clientId, subject, scope: scopes, expiresAt: iat + (deps.refreshTokenTtl ?? 86_400),
        family: grant, parentJti: null, revokedByReplayAt: null, revokedAt: null,
        resources: resources.length > 0 ? [...resources] : null, resource: resources[0] ?? null,
      });
      body.refresh_token = rtValue;
    }
    return body;
  });
}

export function registerOAuthRoutes(
  app: FastifyInstance,
  deps: OAuthDeps,
  routeLimits: {
    token: { rateLimit: { max: number; timeWindow: number } };
    /** false disables the bound on /oauth/userinfo and /oauth/logout. */
    bounded: { rateLimit: { max: number; timeWindow: number } } | false;
  },
): void {
  const supportedAcrValues = parseAcrValuesSupported(deps.acrValuesSupported);
  const refreshTtl = deps.refreshTokenTtl ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  // RFC 9728 §3.1: exact literal path-insertion keys only; never fuzzy-match.
  // This slice serves metadata only (sut-interface §7.11:210-211): it does NOT
  // apply the §7.11:212 invalid_target registry (neither `allowed_clients`
  // gating nor unregistered-resource rejection), because B2 forbids advertising
  // the `protected-resource-registry` capability this slice, and §2b:32 makes a
  // SUT that does not implement the capability "leave it absent and be
  // unaffected" (RFC 8707 §2.2 open-URI default). The seed still validates
  // `allowed_clients` fail-closed (§5) and retains it for the serialized T-11.6
  // capability; only its runtime enforcement is deferred, not the data.
  const protectedByPath = new Map<string, ProtectedResourceConfig>();
  for (const pr of deps.protectedResources ?? []) {
    const key = protectedResourcePathKey(pr.resource);
    if (key !== null && !protectedByPath.has(key)) protectedByPath.set(key, pr);
  }
  // Per-source bounds are declared inline on the routed endpoints so static analysis can see them;
  // the @fastify/rate-limit plugin enforces them. `bounded: false` maps to an effectively unlimited max.
  const bounded = routeLimits.bounded === false
    ? { rateLimit: { max: Number.MAX_SAFE_INTEGER, timeWindow: 60_000 } }
    : routeLimits.bounded;

  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) => {
    done(null, new URLSearchParams(body as string));
  });

  /**
   * Validate the request's DPoP proof, if any (RFC 9449 §5). Returns the proof
   * key thumbprint to bind the issued tokens to, or null when no proof was sent
   * (plain Bearer issuance). A present-but-invalid proof always fails closed.
   */
  const tokenEndpointProof = async (req: FastifyRequest): Promise<string | null> => {
    const header = req.headers.dpop;
    if (header === undefined) return null;
    return (await validateDpopProof(deps, header, { method: 'POST', url: `${deps.issuer}/oauth/token` })).jkt;
  };

  /**
   * RFC 7523 §2.1: exchange an external issuer's signed JWT assertion for a local
   * access token. The asserting client authenticates normally (confidential) and
   * must be allowed the jwt-bearer grant; the assertion identifies a trusted
   * issuer whose keys (inline jwks or fetched jwksUri) verify the signature.
   * Every verification failure collapses to a single opaque invalid_grant.
   *
   * The reference resolves the assertion subject to a *local* user id (with JIT
   * provisioning against a user table). This port has no user store: the token
   * subject is derived from the assertion's mapped claim value (`sub` or `email`)
   * namespaced by the trusted issuer (see `assertionSubject`).
   */
  const jwtBearerGrant = async (client: ClientRecord, form: URLSearchParams, req: FastifyRequest, x5t: string | null): Promise<Record<string, unknown>> => {
    const invalid = new OAuthError('invalid_grant', 'assertion is invalid');
    const assertion = single(form, 'assertion');
    if (!assertion) throw new OAuthError('invalid_request', 'assertion is required');

    let header: { alg?: unknown; kid?: unknown };
    let payload: Record<string, unknown>;
    try {
      header = decodeProtectedHeader(assertion);
      const claims = JSON.parse(Buffer.from(assertion.split('.')[1] ?? '', 'base64url').toString('utf8'));
      if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) throw invalid;
      payload = claims as Record<string, unknown>;
    } catch { throw invalid; }

    const alg = typeof header.alg === 'string' ? header.alg : '';
    const kid = typeof header.kid === 'string' && header.kid !== '' ? header.kid : undefined;
    if (!(ASSERTION_ALGS as readonly string[]).includes(alg)) throw invalid;

    // Validate the requested scope against the authenticated client *before*
    // resolving the trusted issuer (and any JWKS fetch). RFC 7523 keeps the
    // assertion opaque: an unsupported scope must fail the same way whether or
    // not the named issuer is trusted, so a caller cannot use the error
    // difference to probe which issuers exist. Empty tokens (from doubled
    // separators) are dropped, never matched against a registered scope.
    const scope = (single(form, 'scope') ?? '').trim();
    const scopesList = scope ? scope.split(' ').filter((s) => s !== '') : [];
    if (scopesList.some((s) => !client.scopes.includes(s))) throw new OAuthError('invalid_scope');

    const iss = typeof payload.iss === 'string' ? payload.iss : undefined;
    if (!iss) throw invalid;
    const trusted = await deps.store.getTrustedIssuer(iss);
    if (!trusted || !trusted.enabled) throw invalid;

    // allowedClientIds: when nonempty, only those client ids may use this issuer.
    if (trusted.allowedClientIds.length > 0 && !trusted.allowedClientIds.includes(client.clientId)) {
      throw new OAuthError('unauthorized_client', 'client is not allowed to use this issuer');
    }

    // Resolve the verification keys: inline jwks, else a guarded fetch of jwksUri
    // (bounded-TTL cached with shared in-flight fetches; refresh on key rotation).
    let jwks = trusted.jwks ?? undefined;
    let fetched = false;
    if (!jwks && trusted.jwksUri) {
      try {
        jwks = await fetchJwks(trusted.jwksUri);
        fetched = true;
      } catch { throw invalid; }
    }

    // Read the clock after the (potentially slow) JWKS fetch, so an assertion
    // that expires while keys are being retrieved is rejected rather than
    // verified against a stale timestamp and then exchanged for a token.
    let now = deps.clock.now();

    const allowedAud = [deps.issuer, `${deps.issuer}/oauth/token`, ...trusted.allowedAudiences];

    // Verify the assertion signature against each candidate key, returning the
    // verified payload (or undefined). Every key that fails (wrong key, wrong
    // kid, or an assertion whose `sub`/`jti` is missing or empty) is skipped,
    // so a mismatch collapses to the shared opaque invalid_grant.
    const verifyAssertion = async (keys: Jwks | undefined): Promise<Record<string, unknown> | undefined> => {
      for (const jwk of candidateKeys(keys, alg, kid)) {
        try {
          const { payload: p } = await jwtVerify(assertion, await importJWK(jwk, alg), {
            algorithms: [alg],
            issuer: trusted.issuer,
            audience: allowedAud,
            currentDate: new Date(now * 1000),
            requiredClaims: ['exp', 'iat', 'jti'],
          });
          if (typeof p.sub !== 'string' || p.sub === '' || typeof p.jti !== 'string' || p.jti === '') continue;
          return p;
        } catch { /* try next candidate key */ }
      }
      return undefined;
    };

    let verifiedPayload = await verifyAssertion(jwks);
    // A URI-backed document that yielded no matching key may simply be stale
    // (the issuer rotated keys); force one fresh fetch and retry before failing.
    if (verifiedPayload === undefined && fetched && trusted.jwksUri) {
      const uri = trusted.jwksUri;
      try {
        jwks = await fetchJwks(uri, true);
      } catch { throw invalid; }
      // The forced fetch may itself be slow: re-read the clock so an assertion
      // that expired during rotation is rejected, not verified at a stale instant.
      now = deps.clock.now();
      verifiedPayload = await verifyAssertion(jwks);
    }
    if (verifiedPayload === undefined) throw invalid;

    // Validate the DPoP proof (if any) before consuming the assertion, mirroring
    // the authorization-code branch: a malformed/expired/replayed proof must not
    // burn the assertion jti, or a retry with a corrected proof would fail with
    // invalid_grant despite no token having been issued.
    const jkt = await tokenEndpointProof(req);

    // Subject mapping: sub (default) or email, namespaced by the trusted issuer.
    const subject = assertionSubject(trusted, verifiedPayload);
    if (subject === undefined) throw invalid;

    // Validate the requested scope (and the mapped subject above) *before*
    // committing the assertion's replay entry: an unsupported scope must return
    // invalid_scope without burning the (issuer, jti) pair, so a retry with an
    // allowed scope still succeeds instead of failing as a replay.
    const resources = extractResources(form);
    checkResources(client, resources);

    const jti = verifiedPayload.jti as string;
    const exp = verifiedPayload.exp as number;

    // jti replay: (issuer, jti) accepted once within the assertion's lifetime.
    const replayKey = `${JWT_BEARER_JTI_PREFIX}${createHash('sha256').update(JSON.stringify([trusted.issuer, jti])).digest('base64url')}`;
    // Reject replays before signing, but only commit the replay marker if
    // signing and storing the access token both succeed.
    return deps.store.transaction(async (tx) => {
      const iat = deps.clock.now();
      if (exp <= iat || !await tx.consumeDpopJti(replayKey, exp, iat)) throw invalid;
      const atJti = deps.random.token(16);
      const accessToken = await signAccessToken(deps, client, { subject, iat, jti: atJti, scope, jkt, resources, x5t });
      await tx.saveAccessToken({
        jti: atJti, clientId: client.clientId, subject, scope,
        expiresAt: iat + ACCESS_TOKEN_TTL_SECONDS, revokedAt: null, tokenHash: null, grant: atJti,
      });
      return {
        access_token: accessToken,
        token_type: jkt ? 'DPoP' : 'Bearer',
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        ...(scope ? { scope } : {}),
      };
    });
  };

  app.get('/oauth/authorize', { config: { rateLimit: AUTHORIZE_RATE_LIMIT } }, async (req, reply) => {
    let params = new URL(req.url, 'http://localhost').searchParams;
    // Until client and redirect_uri are trusted, errors are shown to the user agent and never redirected.
    // RFC 9126: a request_uri references a previously pushed request. Its stored
    // parameters supply client_id and redirect_uri; fields present on the GET are
    // ignored (RFC 9126 §2/§3). Only request_uri and client_id are read from the GET,
    // so only those are checked for repetition when a request_uri is present.
    // `single` treats an empty value as absent, so an empty request_uri is an ordinary
    // authorization request; decide from that one value so the duplicate policy cannot
    // diverge from the branch that actually processes the request.
    const requestUri = single(params, 'request_uri');
    if (requestUri !== undefined) {
      single(params, 'client_id');
    } else {
      // RFC 8707 §2: `resource` is repeatable at the authorization endpoint only.
      rejectDuplicates(params, new Set(['resource']));
    }
    let parClientId: string | undefined;
    let parRedirectUri: string | undefined;
    if (requestUri !== undefined) {
      const pushed = await deps.store.getPar(sha256Hex(requestUri), deps.clock.now());
      if (!pushed) {
        throw new OAuthError('invalid_request_uri', 'request_uri is unknown or expired');
      }
      parClientId = pushed.clientId;
      // RFC 9126 §4: the request_uri is bound to the client that pushed it.
      const presented = single(params, 'client_id');
      if (presented !== undefined && presented !== pushed.clientId) {
        throw new OAuthError('invalid_request', 'request_uri was issued to a different client');
      }
      parRedirectUri = pushed.params.redirect_uri;
      if (parRedirectUri === undefined || parRedirectUri === '') {
        throw new OAuthError('invalid_request', 'pushed request is missing redirect_uri');
      }
      // RFC 9126 §4: the pushed request is processed as if it had arrived in the query
      // component, and every other front-channel parameter is ignored. Only client_id and
      // request_uri are read from the GET; nothing from it may add to or override the push.
      const pushedParams = new URLSearchParams();
      for (const [k, v] of Object.entries(pushed.params)) if (k !== 'request_uri') pushedParams.set(k, v);
      params = pushedParams;
    }

    // RFC 9101 §5: when a JAR is supplied, the outer redirect_uri may be omitted;
    // the signed claim is the authoritative source. Resolve requestObject first.
    const requestObject = single(params, 'request');
    const clientId = single(params, 'client_id') ?? parClientId;
    const redirectUri = single(params, 'redirect_uri') ?? parRedirectUri;
    if (!clientId || (requestObject === undefined && !redirectUri)) throw new OAuthError('invalid_request', 'client_id and redirect_uri are required');
    const client = await deps.store.getClient(clientId);
    if (!client || !client.enabled) {
      // RFC 6749 §4.1.1 / contract: an unknown client is invalid_client (401). It is shown to
      // the user agent and never redirected, because redirect_uri is not yet trusted.
      throw new OAuthError('invalid_client', 'unknown client');
    }
    // RFC 9101: resolve the request object before trusting any authorization parameter.
    const requiredSigned = deps.requireSignedRequestObject === true || client.requireSignedRequestObject === true;
    let effectiveRedirectUri: string | undefined = redirectUri;
    if (requestObject !== undefined) {
      // Verify the request object before judging any outer parameter: an
      // unsigned (alg=none) or otherwise malformed JAR must always yield
      // invalid_request_object, never be preempted by an outer redirect_uri check.
      const claims = await verifyJar(requestObject, client, `${deps.issuer}/oauth/authorize`, deps.clock.now());
      // mergeJarParams owns every JAR redirect_uri check (missing/duplicate/mismatched
      // outer values, registration match) and reports them as invalid_request_object.
      params = mergeJarParams(params, claims, client);
      effectiveRedirectUri = single(params, 'redirect_uri');
      if (!effectiveRedirectUri) throw new OAuthError('invalid_request', 'redirect_uri is required');
    } else if (requiredSigned) {
      throw new OAuthError('invalid_request', 'request object is required for this client');
    } else if (redirectUri !== undefined && !redirectUriMatches(client.redirectUris, redirectUri)) {
      if (requestUri !== undefined) {
        throw new OAuthError('invalid_request', 'redirect_uri not registered for this client');
      }
      throw new OAuthError('invalid_request', 'unknown client or unregistered redirect_uri');
    }
    if (effectiveRedirectUri === undefined) throw new OAuthError('invalid_request', 'redirect_uri is required');

    // Resolve response_mode from the effective parameters: JAR/PAR values have
    // already replaced the query at this point, so their claim wins. An invalid
    // mode throws a direct invalid_request (no redirect: we cannot know how to
    // redirect until the mode is resolved).
    const responseMode = resolveResponseMode(params);
    const state = single(params, 'state');
    const fail = (error: string) => deliverAuth(reply, effectiveRedirectUri, { error, state }, responseMode, deps.issuer);

    // RFC 8707: validate bound resources only after redirect_uri and response_mode
    // are trusted, but before authentication or consent. The error is delivered
    // through the trusted redirect with `state` and `iss`.
    let requestedResources: string[] = [];
    try {
      requestedResources = extractResources(params);
      checkResources(client, requestedResources);
    } catch (err) {
      if (err instanceof OAuthError && err.code === 'invalid_target') return fail('invalid_target');
      throw err;
    }

    // RFC 9396 §5: the client's redirect_uri is already validated above, so
    // report invalid authorization_details through the redirect rather than a
    // bare JSON error.
    let authorizationDetails: ReturnType<typeof parseAuthorizationDetails>;
    try {
      authorizationDetails = parseAuthorizationDetails(
        single(params, 'authorization_details'),
        client.authorizationDetailsTypesSupported ?? deps.authorizationDetailsTypesSupported ?? [],
      );
    } catch (err) {
      if (err instanceof OAuthError && err.code === 'invalid_authorization_details') return fail('invalid_authorization_details');
      throw err;
    }

    // RFC 6749 §4.1.2.1: a missing response_type is invalid_request; a present but unsupported
    // value (e.g. the implicit `token`) is unsupported_response_type.
    const responseType = single(params, 'response_type');
    if (responseType === undefined || responseType === '') return fail('invalid_request');
    if (responseType !== 'code') return fail('unsupported_response_type');
    if (!client.grantTypes.includes('authorization_code')) return fail('unauthorized_client');
    const challenge = single(params, 'code_challenge');
    if (!challenge || single(params, 'code_challenge_method') !== 'S256' || !CHALLENGE_RE.test(challenge)) {
      return fail('invalid_request');
    }
    const requested = (single(params, 'scope') ?? '').split(' ').filter((s) => s !== '');
    if (requested.some((s) => !client.scopes.includes(s))) return fail('invalid_scope');

    const prompt = (single(params, 'prompt') ?? '').split(' ').filter((p) => p !== '');
    const acrValues = (single(params, 'acr_values') ?? '').split(/\s+/).filter(Boolean);
    if (prompt.includes('none') && prompt.length > 1) return fail('invalid_request');
    const maxAgeRaw = single(params, 'max_age');
    // RFC 9101 §4 / OIDC Core 3.1.2.1: max_age is a non-negative integer number
    // of seconds; a value beyond the safe-integer range would lose precision.
    if (maxAgeRaw !== undefined && (!/^\d+$/.test(maxAgeRaw) || !Number.isSafeInteger(Number(maxAgeRaw)))) return fail('invalid_request');
    const maxAge = maxAgeRaw === undefined ? null : Number(maxAgeRaw);
    // A post-login replay carries a marker (not the numeric max_age) when the
    // original request asked for max_age. OIDC Core 2 still requires auth_time
    // on the ID token, but the fresh session must not be re-checked for age.
    const maxAgeReplay = deps.loginPath !== undefined && single(params, MAX_AGE_REPLAY_MARKER) === '1';

    let subject = deps.authenticate ? await deps.authenticate(req) : null;
    const authTime = subject && deps.authTime ? deps.authTime(req) : null;
    // OIDC Core 3.1.2.1: prompt=login always forces a new authentication; a
    // session older than max_age (or of unknown age) is stale. One-shot params
    // are stripped from the post-login replay URL by the test login, so no
    // grace window is needed here — a fresh session is not evidence that the
    // user just re-authenticated for *this* request.
    const age = authTime === null ? null : deps.clock.now() - authTime;
    if (subject && prompt.includes('login')) subject = null;
    if (subject && maxAge !== null && (age === null || age > maxAge)) subject = null;
    if (!subject) {
      // prompt=none forbids any interactive login (OIDC Core 3.1.2.1).
      if (prompt.includes('none')) return fail('login_required');
      if (deps.loginPath !== undefined) {
        deps.rememberLoginRequest?.(req, reply);
        return reply.status(302).header('location', deps.loginPath).send();
      }
      return fail('access_denied');
    }
    const sessionAcr = deps.acr?.(req) ?? null;
    if (acrValues.length > 0 && (sessionAcr === null || !acrValues.includes(sessionAcr))) {
      return fail('unmet_authentication_requirements');
    }
    // Consent is mandatory for every authorization_code request. The embedder
    // owns the decision (and any UI); without a hook the request fails closed.
    // prompt=consent requires a fresh decision, never a cached approval.
    if (!deps.consent) {
      if (prompt.includes('none')) return fail('consent_required');
      return fail('access_denied');
    }
    const consentRequest: ConsentRequest = {
      scope: requested, prompt, fresh: prompt.includes('consent'),
      ...(authorizationDetails !== undefined ? { authorizationDetails } : {}),
    };
    // RFC 9396 §6: an allowlisted details type is not approval of its values; the policy hook
    // must approve them explicitly, and a missing or false hook fails closed.
    if (authorizationDetails !== undefined && !deps.authorizationDetailsPolicy?.authorize?.(subject, client.clientId, authorizationDetails)) {
      return fail(prompt.includes('none') ? 'consent_required' : 'access_denied');
    }
    // Conformance mode only, and only for a client that registered itself through
    // RFC 7591: approved for the scopes it registered (the authorize endpoint has
    // already validated `requested` against `client.scopes`). Without this a
    // dynamically registered client could never obtain a code, so registration
    // would be management-only. `prompt=consent` still demands a fresh decision,
    // seeded clients are never covered (they carry no `registration`), requests
    // carrying approval-gated authorization_details are excluded (RFC 9396 §6),
    // and the operator/subject hook is always consulted first.
    const registeredApproved = deps.autoApproveRegisteredClients === true && !consentRequest.fresh
      && authorizationDetails === undefined
      && client.registration !== undefined && client.registration !== null;
    if (!deps.consent(subject, client.clientId, consentRequest) && !registeredApproved) {
      if (prompt.includes('none')) return fail('consent_required');
      return fail('access_denied');
    }

    // RFC 9126 §4: a request_uri is single-use; consume it only once the request is about to succeed.
    if (requestUri !== undefined) {
      const used = await deps.store.consumePar(sha256Hex(requestUri), client.clientId, deps.clock.now());
      if (!used) throw new OAuthError('invalid_request_uri', 'request_uri is unknown, expired or already used');
    }

    const nonce = single(params, 'nonce') ?? null;
    const code = deps.random.token(32);
    await deps.store.saveAuthorizationCode({
      codeHash: sha256Hex(code),
      clientId: client.clientId,
      redirectUri: effectiveRedirectUri,
      subject,
      scope: requested.join(' '),
      codeChallenge: challenge,
      expiresAt: deps.clock.now() + CODE_TTL_SECONDS,
      consumedAt: null,
      nonce,
      // auth_time is REQUIRED when max_age was requested, including on the
      // post-login replay where the numeric max_age has been stripped.
      authTime, acr: sessionAcr, authTimeRequired: maxAge !== null || maxAgeReplay,
      authorizationDetails,
      resources: requestedResources.length > 0 ? requestedResources : null,
      sid: deps.sessionId?.(req) ?? null,
    });
    return deliverAuth(reply, effectiveRedirectUri, { code, state }, responseMode, deps.issuer);
  });

  // RFC 9449 §8.2: hand the client the current nonce on every successful DPoP response so it can stay ahead of rotation.
  if (deps.dpopNonce) {
    const nonceCfg = deps.dpopNonce;
    app.addHook('onSend', async (req, reply, payload) => {
      const path = req.routeOptions.url;
      if ((path === '/oauth/token' || path === '/oauth/userinfo') && req.headers.dpop !== undefined && reply.statusCode < 400 && !reply.hasHeader('dpop-nonce')) {
        reply.header('dpop-nonce', issueDpopNonce(nonceCfg, deps.clock.now()));
      }
      return payload;
    });
  }

  type GrantOutcome = { error: OAuthError } | { body: Record<string, unknown>; sid: string | null | undefined };
  const sendCommittedGrant = async (reply: FastifyReply, client: ClientRecord, outcome: GrantOutcome) => {
    if ('error' in outcome) throw outcome.error;
    // Participation is external to the store: never notify a client whose
    // ID token failed to sign or whose issuance transaction rolled back.
    if (outcome.sid) {
      try {
        await deps.sessionParticipation?.record(outcome.sid, client.clientId);
      } catch {
        // The grant already committed. A 500 would strand live tokens.
        reply.log.warn('failed to record logout participation after token issuance');
      }
    }
    return reply.header('pragma', 'no-cache').send(outcome.body);
  };

  app.post('/oauth/token', { config: { rateLimit: routeLimits.token.rateLimit } }, async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      throw new OAuthError('invalid_request', 'content-type must be application/x-www-form-urlencoded');
    }
    rejectDuplicates(form, new Set(['resource']));
    const grantType = single(form, 'grant_type');
    if (!grantType) throw new OAuthError('invalid_request', 'grant_type is required');

    // -- authorization_code --
    if (grantType === 'authorization_code') {
      const client = await authenticateClient(deps, req, form);
      const x5t = certBinding(deps, req, client);
      if (!client.grantTypes.includes('authorization_code')) throw new OAuthError('unauthorized_client');
      // Validate the proof before consuming the code so a bad proof cannot burn it.
      const jkt = await tokenEndpointProof(req);
      const requested = extractResources(form);
      checkResources(client, requested);

      const code = single(form, 'code');
      const redirectUri = single(form, 'redirect_uri');
      const verifier = single(form, 'code_verifier');
      if (!code) throw new OAuthError('invalid_request', 'code is required');
      if (!redirectUri) throw new OAuthError('invalid_request', 'redirect_uri is required');

      // Consumption, validation and issuance share one transaction so a concurrent replay
      // (which revokes the grant) is ordered either before the code is spent or after every
      // descendant token exists. Validation failures after consumption still burn the code.
      const outcome = await deps.store.transaction(async (tx): Promise<GrantOutcome> => {
        const record = await tx.consumeAuthorizationCode(sha256Hex(code), deps.clock.now());
        if (!record) {
          // A code that cannot be redeemed again also withdraws whatever its earlier redemption issued.
          await tx.revokeGrant(sha256Hex(code), deps.clock.now(), client.clientId);
          return { error: new OAuthError('invalid_grant', 'authorization code is invalid, expired or already used') };
        }
        // A code presented by the wrong client is rolled back so it cannot be burned by others.
        if (record.clientId !== client.clientId) throw new OAuthError('invalid_grant');
        if (record.redirectUri !== redirectUri) return { error: new OAuthError('invalid_grant', 'redirect_uri mismatch') };
        // RFC 7636 §4.3: a challenge was bound at authorization, so an exchange without a
        // verifier fails verification (invalid_grant); the code is already consumed above.
        if (
          !verifier || !VERIFIER_RE.test(verifier)
          || !safeEqual(createHash('sha256').update(verifier).digest('base64url'), record.codeChallenge)
        ) {
          return { error: new OAuthError('invalid_grant', 'PKCE verification failed') };
        }

        // RFC 8707 §2.2: the token request may narrow, never widen, the resources
        // authorized at /oauth/authorize. Throwing (not returning an error outcome)
        // rolls back the code consumption so a rejected target does not burn it.
        const authzResources = normalizeStoredResources(record);
        // A code that did not bind resources at authorize is treated as a
        // client with no bound set: token-only resource naming is permitted
        // (subject to the allow-list) per D-T11-1 Option A.
        if (authzResources.length > 0 && requested.length > 0 && !isSubset(requested, authzResources)) {
          throw new OAuthError('invalid_target', 'resource is not a subset of authorized resources');
        }
        const resources = requested.length > 0 ? requested : authzResources;
        // The client's allow-list may have shrank since authorization.
        checkResources(client, resources);

        const iat = deps.clock.now();
        const atJti = deps.random.token(16);
        const scopes = record.scope;
        const scopesList = scopes ? scopes.split(' ') : [];
        const includesOpenid = scopesList.includes('openid');

        const context = { acr: record.acr, authTime: record.authTime };
        const accessToken = await signAccessToken(deps, client, {
          ...context, subject: record.subject, iat, jti: atJti, scope: scopes, jkt, resources, x5t,
          authorizationDetails: record.authorizationDetails,
        });

        await tx.saveAccessToken({
          jti: atJti, clientId: client.clientId, subject: record.subject,
          scope: scopes, expiresAt: iat + ACCESS_TOKEN_TTL_SECONDS, revokedAt: null, tokenHash: null,
          ...context, grant: record.codeHash,
        });

        const body: Record<string, unknown> = {
          access_token: accessToken,
          token_type: jkt ? 'DPoP' : 'Bearer',
          expires_in: ACCESS_TOKEN_TTL_SECONDS,
          ...(scopes !== '' ? { scope: scopes } : {}),
          ...(record.authorizationDetails ? { authorization_details: record.authorizationDetails } : {}),
        };

        // ID token for openid
        if (includesOpenid) {
          const idClaims: Record<string, unknown> = {
            iss: deps.issuer,
            sub: record.subject,
            aud: client.clientId,
            iat,
            exp: iat + ACCESS_TOKEN_TTL_SECONDS,
            jti: deps.random.token(16),
          };
          if (record.nonce) idClaims.nonce = record.nonce;
          if (record.authTime !== null && record.authTimeRequired === true) idClaims.auth_time = record.authTime;
          if (record.acr != null) idClaims.acr = record.acr;
          if (record.sid) idClaims.sid = record.sid;
          body.id_token = await deps.signer.sign(idClaims, { alg: client.idTokenSignedResponseAlg ?? clientFallbackAlg(client, deps.signer) });
        }

        // Refresh token
        if (client.grantTypes.includes('refresh_token') && scopesList.length > 0) {
          const rtValue = deps.random.token(24);
          const rtId = refreshTokenId(rtValue);
          await tx.saveRefreshToken({
            jti: rtId, clientId: client.clientId, subject: record.subject,
            scope: scopes, expiresAt: iat + refreshTtl,
            family: record.codeHash, // each auth code starts a new family, which doubles as the grant id
            parentJti: null, revokedByReplayAt: null, revokedAt: null, dpopJkt: jkt,
            resources: resources.length > 0 ? [...resources] : null, resource: resources[0] ?? null,
            authorizationDetails: record.authorizationDetails,
            ...context, sid: record.sid,
          });
          body.refresh_token = rtValue;
        }
        return { body, sid: includesOpenid ? record.sid : null };
      });
      return sendCommittedGrant(reply, client, outcome);
    }

    // -- client_credentials --
    if (grantType === 'client_credentials') {
      const client = await authenticateClient(deps, req, form);
      const x5t = certBinding(deps, req, client);
      // public clients may not use client_credentials
      if (isPublicClient(client)) throw new OAuthError('invalid_client', 'public clients cannot use client_credentials');
      if (!client.grantTypes.includes('client_credentials')) throw new OAuthError('unauthorized_client');
      const jkt = await tokenEndpointProof(req);

      const rawScope = (single(form, 'scope') ?? '').trim();
      const scope = rawScope === '' ? client.scopes.filter(Boolean).join(' ') : rawScope;
      const scopesList = scope === '' ? [] : scope.split(' ');
      if (scopesList.some((s) => !client.scopes.includes(s))) throw new OAuthError('invalid_scope');
      const resources = extractResources(form);
      checkResources(client, resources);

      const authorizationDetails = parseAuthorizationDetails(single(form, 'authorization_details'),
        client.authorizationDetailsTypesSupported ?? deps.authorizationDetailsTypesSupported ?? []);
      // RFC 9396 §6: client authentication does not grant the requested details; a
      // policy decision is required and absent/false fails closed.
      if (authorizationDetails !== undefined && !deps.authorizationDetailsPolicy?.clientCredentials?.(client.clientId, authorizationDetails)) {
        throw new OAuthError('invalid_authorization_details', 'authorization_details are not authorized for this client');
      }
      const iat = deps.clock.now();
      const atJti = deps.random.token(16);
      const accessToken = await signAccessToken(deps, client, { subject: client.clientId, iat, jti: atJti, scope, jkt, resources, x5t, authorizationDetails });

      await deps.store.saveAccessToken({
        jti: atJti, clientId: client.clientId, subject: client.clientId,
        scope, expiresAt: iat + ACCESS_TOKEN_TTL_SECONDS, revokedAt: null, tokenHash: null, grant: atJti,
      });

      return reply.header('pragma', 'no-cache').send({
        access_token: accessToken,
        token_type: jkt ? 'DPoP' : 'Bearer',
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        ...(scope ? { scope } : {}),
        ...(authorizationDetails ? { authorization_details: authorizationDetails } : {}),
      });
    }

    // -- refresh_token --
    if (grantType === 'refresh_token') {
      const client = await authenticateClient(deps, req, form);
      const x5t = certBinding(deps, req, client);
      if (!client.grantTypes.includes('refresh_token')) throw new OAuthError('unauthorized_client');
      const proofJkt = await tokenEndpointProof(req);

      const rtValue = single(form, 'refresh_token');
      if (!rtValue) throw new OAuthError('invalid_request', 'refresh_token is required');

      // Check client binding BEFORE consuming (don't burn someone else's token).
      const presentedId = refreshTokenId(rtValue);
      const lookedUp = await deps.store.getRefreshToken(presentedId, deps.clock.now());
      if (!lookedUp || lookedUp.clientId !== client.clientId) {
        throw new OAuthError('invalid_grant', 'refresh token is invalid, expired or already used');
      }
      // RFC 9449 §5: a DPoP-bound refresh token is only usable with a proof from the same key.
      if (lookedUp.dpopJkt && proofJkt !== lookedUp.dpopJkt) {
        throw new OAuthError('invalid_dpop_proof', 'refresh token is bound to a different DPoP key');
      }
      const jkt = proofJkt;
      // RFC 8707 §2.2: a refresh may narrow the grant's resources (or repeat them),
      // never widen. All checks happen before the token is consumed.
      const grantResources = normalizeStoredResources(lookedUp);
      const requested = extractResources(form);
      let resources: string[];
      if (requested.length === 0) {
        resources = grantResources;
      } else {
        if (grantResources.length === 0 || !isSubset(requested, grantResources)) {
          throw new OAuthError('invalid_target', 'resource is not a subset of the original grant');
        }
        resources = requested;
      }
      // The client's current allow-list still applies: a resource removed from it stops being issuable.
      checkResources(client, resources);

      // Rotation (consume + new tokens) is one transaction, so a concurrent replay's grant
      // revocation is ordered before the token is spent or after its successors exist.
      const outcome = await deps.store.transaction(async (tx): Promise<GrantOutcome> => {
        const consumed = await tx.consumeRefreshToken(presentedId, deps.clock.now());
        if (!consumed) {
          // The token passed the lookup but could not be consumed: another request already used it.
          await tx.revokeGrant(lookedUp.family, deps.clock.now(), client.clientId);
          return { error: new OAuthError('invalid_grant', 'refresh token is invalid, expired or already used') };
        }

        // Check replay: if the family was revoked by replay, fail.
        if (consumed.revokedByReplayAt !== null) return { error: new OAuthError('invalid_grant') };

        let allowedScope = consumed.scope;
        const requestedScope = single(form, 'scope');
        if (requestedScope !== undefined) {
          const requested = requestedScope.split(' ').filter((s) => s !== '');
          // Cannot escalate
          const originalScopes = new Set(consumed.scope.split(' '));
          if (requested.some((s) => !originalScopes.has(s))) return { error: new OAuthError('invalid_scope') };
          allowedScope = requested.join(' ');
        }

        const iat = deps.clock.now();
        const scopesList = allowedScope ? allowedScope.split(' ') : [];
        const includesOpenid = scopesList.includes('openid');

        const newRtValue = deps.random.token(24);
        const newRtId = refreshTokenId(newRtValue);
        const context = { acr: consumed.acr, authTime: consumed.authTime };
        await tx.saveRefreshToken({
          jti: newRtId, clientId: client.clientId, subject: consumed.subject,
          scope: allowedScope, expiresAt: iat + refreshTtl,
          family: consumed.family,
          parentJti: consumed.jti,
          revokedByReplayAt: null, revokedAt: null, dpopJkt: jkt,
          // Keep the whole authorized set so a later refresh can pick another subset.
          resources: grantResources.length > 0 ? [...grantResources] : null, resource: grantResources[0] ?? null,
          authorizationDetails: consumed.authorizationDetails,
          ...context, sid: consumed.sid,
        });

        // Rotation vs. replay race: a concurrent replay may revoke the family after the parent
        // was consumed but before its replacement existed, missing it in the cascade. Revocation
        // always marks the consumed parent, so a revoked parent here means we lost the race:
        // kill the replacement and fail closed without issuing any token.
        if (!(await tx.getRefreshToken(consumed.jti, deps.clock.now()))) {
          await tx.revokeRefreshToken(newRtId, deps.clock.now());
          return { error: new OAuthError('invalid_grant', 'refresh token is invalid, expired or already used') };
        }

        const atJti = deps.random.token(16);
        const accessToken = await signAccessToken(deps, client, {
          ...context, subject: consumed.subject, iat, jti: atJti, scope: allowedScope, jkt, resources, x5t,
          authorizationDetails: consumed.authorizationDetails,
        });

        await tx.saveAccessToken({
          jti: atJti, clientId: client.clientId, subject: consumed.subject,
          scope: allowedScope, expiresAt: iat + ACCESS_TOKEN_TTL_SECONDS, revokedAt: null, tokenHash: null,
          ...context, grant: consumed.family,
        });

        const body: Record<string, unknown> = {
          access_token: accessToken,
          token_type: jkt ? 'DPoP' : 'Bearer',
          expires_in: ACCESS_TOKEN_TTL_SECONDS,
          refresh_token: newRtValue,
          ...(allowedScope ? { scope: allowedScope } : {}),
          ...(consumed.authorizationDetails ? { authorization_details: consumed.authorizationDetails } : {}),
        };

        if (includesOpenid) {
          const idClaims: Record<string, unknown> = {
            iss: deps.issuer, sub: consumed.subject, aud: client.clientId,
            ...authenticationClaims(consumed),
            iat, exp: iat + ACCESS_TOKEN_TTL_SECONDS, jti: deps.random.token(16),
          };
          if (consumed.sid) idClaims.sid = consumed.sid;
          body.id_token = await deps.signer.sign(idClaims, { alg: client.idTokenSignedResponseAlg ?? clientFallbackAlg(client, deps.signer) });
        }
        return { body, sid: includesOpenid ? consumed.sid : null };
      });
      return sendCommittedGrant(reply, client, outcome);
    }

    // -- device_code (RFC 8628 §3.4) --
    if (grantType === 'urn:ietf:params:oauth:grant-type:device_code' || grantType === 'device_code') {
      const client = await authenticateClient(deps, req, form);
      const x5t = certBinding(deps, req, client);
      if (isPublicClient(client)) throw new OAuthError('invalid_client', 'public clients cannot use device_code');
      if (!client.grantTypes.includes('urn:ietf:params:oauth:grant-type:device_code') &&
          !client.grantTypes.includes('device_code')) {
        throw new OAuthError('unauthorized_client', 'client is not allowed to use device_code grant');
      }
      const resources = extractResources(form);
      checkResources(client, resources);
      const deviceCode = single(form, 'device_code');
      if (!deviceCode) throw new OAuthError('invalid_request', 'device_code is required');
      const hash = sha256Hex(deviceCode);
      return deviceCodeGrant(deps, client, hash, resources, x5t);
    }

    // -- jwt-bearer (RFC 7523 §2.1) --
    if (grantType === JWT_BEARER_GRANT_TYPE) {
      const client = await authenticateClient(deps, req, form);
      const x5t = certBinding(deps, req, client);
      if (isPublicClient(client)) throw new OAuthError('invalid_client', 'public clients cannot use jwt-bearer');
      if (!client.grantTypes.includes(JWT_BEARER_GRANT_TYPE)) throw new OAuthError('unauthorized_client');
      const body = await jwtBearerGrant(client, form, req, x5t);
      return reply.header('pragma', 'no-cache').send(body);
    }

    // -- token-exchange (RFC 8693) --
    if (grantType === TOKEN_EXCHANGE_GRANT_TYPE) {
      const client = await authenticateClient(deps, req, form);
      // RFC 8705: mTLS-authenticated and boundTokens clients get certificate-bound
      // access tokens on every grant, including token exchange.
      const x5t = certBinding(deps, req, client);
      if (isPublicClient(client)) throw new OAuthError('invalid_client', 'public clients cannot use token-exchange');
      if (!client.grantTypes.includes(TOKEN_EXCHANGE_GRANT_TYPE)) throw new OAuthError('unauthorized_client');
      const jkt = await tokenEndpointProof(req);
      const body = await tokenExchangeGrant(deps, client, form, jkt, ACCESS_TOKEN_TTL_SECONDS, x5t);
      return reply.header('pragma', 'no-cache').send(body);
    }

    throw new OAuthError('unsupported_grant_type');
  });

  // -- Revocation --
  app.post('/oauth/revoke', { config: { rateLimit: { max: bounded.rateLimit.max, timeWindow: bounded.rateLimit.timeWindow } } }, async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      throw new OAuthError('invalid_request', 'content-type must be application/x-www-form-urlencoded');
    }
    const token = single(form, 'token');
    if (!token) {
      return reply.status(200).send(); // RFC 7009 §2.2: 200 even for missing token
    }

    // Require client authentication (RFC 7009 §2.1).
    const client = await authenticateClient(deps, req, form).catch(() => null);
    if (!client) {
      throw new OAuthError('invalid_client', 'revocation requires client authentication');
    }

    const hint = single(form, 'token_type_hint');
    const now = deps.clock.now();

    const canRevoke = async (owner: string, active: boolean): Promise<boolean> => {
      if (owner === client.clientId) return true;
      // Only signal a cross-client ownership mismatch when the caller proved a
      // credential AND the token is currently active (unexpired, unrevoked,
      // explicitly unconsumed, and owned by an enabled client — matching
      // /oauth/userinfo and verifyConformanceAccessToken). A disabled owner
      // cannot authenticate to /oauth/revoke and its tokens are not usable while
      // disabled, so foreign revocation treats them as inactive (empty 200)
      // without mutating the owner's grant.
      if (!active || isPublicClient(client) || !(await clientEnabled(deps, owner))) return false;
      throw new OAuthError('invalid_request');
    };

    // RFC 7009 §2.1: the hint is only an optimisation; if the token is not of
    // the hinted type the server MUST extend its search across all types.
    const revokeAccess = async (): Promise<boolean> => {
      const decoded = await verifyAccessJwt(deps, token);
      if (!decoded?.jti) return false;
      const stored = await deps.store.getAccessToken(String(decoded.jti), now);
      if (!stored || !(await canRevoke(stored.clientId, true))) return false;
      await deps.store.revokeAccessToken(String(decoded.jti), now);
      return true;
    };
    const revokeRefresh = async (): Promise<boolean> => {
      const id = refreshTokenId(token);
      const rt = await deps.store.getRefreshToken(id, now);
      // Require an explicit `consumedAt === null` to treat a refresh token as
      // active: rotated-out tokens carry a numeric timestamp, and a legacy or
      // custom store that omits `consumedAt` at runtime is guarded conservatively
      // as indeterminate (empty 200, no mutation) rather than treated as active.
      if (!rt || !(await canRevoke(rt.clientId, rt.consumedAt === null))) return false;
      await deps.store.transaction(async (tx) => {
        await tx.revokeRefreshToken(id, now);
        await tx.revokeGrant(rt.family, now, client.clientId);
      });
      return true;
    };
    if (hint === 'refresh_token') {
      if (!(await revokeRefresh())) await revokeAccess();
    } else if (!(await revokeAccess())) {
      await revokeRefresh();
    }

    return reply.status(200).send();
  });

  // -- Introspection --
  /**
   * RFC 9701 §4/§5: when the caller's Accept header offers
   * `application/token-introspection+jwt`, wrap the RFC 7662 result in a JWS
   * with header typ `token-introspection+jwt`, the issuer/caller/iat claims,
   * and the RFC 7662 object nested under `token_introspection`. Without that
   * Accept the response stays the byte-identical RFC 7662 JSON.
   * Client authentication is enforced by the caller before this helper runs.
   */
  const wantsIntrospectionJwt = (req: FastifyRequest): boolean => {
    const accept = req.headers.accept;
    return typeof accept === 'string'
      && accept.split(',').some((v) => v.trim().split(';')[0]?.toLowerCase() === 'application/token-introspection+jwt');
  };
  const sendIntrospection = async (
    req: FastifyRequest, reply: FastifyReply, caller: ClientRecord, result: Record<string, unknown>,
  ) => {
    if (!wantsIntrospectionJwt(req)) return result;
    // D-TALG-5: use the caller's fallback rather than assuming RS256 (RFC 9701 §6).
    const alg = caller.introspectionSignedResponseAlg ?? clientFallbackAlg(caller, deps.signer);
    const jws = await deps.signer.sign({
      iss: deps.issuer,
      aud: caller.clientId,
      iat: deps.clock.now(),
      token_introspection: result,
    }, { typ: 'token-introspection+jwt', alg });
    return reply.header('content-type', 'application/token-introspection+jwt').send(jws);
  };

  app.post('/oauth/introspect', { config: { rateLimit: { max: bounded.rateLimit.max, timeWindow: bounded.rateLimit.timeWindow } } }, async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      throw new OAuthError('invalid_request', 'content-type must be application/x-www-form-urlencoded');
    }
    // Require caller authentication (RFC 7662 §2.1). RFC 9701 §5 overrides the
    // legacy status for JWT introspection: unauthorized requests answer 400.
    const jwtResponse = wantsIntrospectionJwt(req);
    let client: ClientRecord;
    try {
      client = await authenticateClient(deps, req, form);
      // RFC 7662 §2.1: introspection discloses token metadata, so a caller that proved
      // no credential must not be able to use it. Revocation (RFC 7009) is unaffected.
      if (isPublicClient(client)) throw new OAuthError('invalid_client', 'introspection requires client authentication');
    } catch {
      if (jwtResponse) {
        return reply.status(400).header('cache-control', 'no-store').send({
          error: 'invalid_client', error_description: 'introspection requires client authentication',
        });
      }
      throw new OAuthError('invalid_client', 'introspection requires client authentication');
    }

    const token = single(form, 'token');
    if (!token) {
      return sendIntrospection(req, reply, client, { active: false });
    }
    const hint = single(form, 'token_type_hint');
    const now = deps.clock.now();

    const inactive = { active: false };

    // Try access token (JWT) when hint is not explicitly refresh_token.
    if (hint !== 'refresh_token') {
      const decoded = await verifyAccessJwt(deps, token);
      if (decoded && decoded.jti) {
        const stored = await deps.store.getAccessToken(String(decoded.jti), now);
        if (stored) {
          // Cross-client protection: only return details to the owning client.
          if (stored.clientId !== client.clientId) return sendIntrospection(req, reply, client, inactive);

          // RFC 9701 §5: an active response may name only a token intended for
          // the caller. The JWT's verified `aud` is the resource the token was
          // issued for (RFC 8707); ownership alone does not make it intended for
          // this caller. Fail closed on the JWT path when the caller cannot be
          // matched to that audience. Legacy JSON behavior is unchanged.
          const audiences = Array.isArray(decoded.aud) ? decoded.aud : [decoded.aud];
          if (jwtResponse && !(audiences.length === 1 && audiences[0] === client.clientId)) {
            return sendIntrospection(req, reply, client, inactive);
          }

          return sendIntrospection(req, reply, client, {
            active: true,
            scope: stored.scope || undefined,
            client_id: stored.clientId,
            token_type: boundJkt(decoded) ? 'DPoP' : 'Bearer',
            ...(cnfClaim(boundJkt(decoded), boundX5t(decoded)) ? { cnf: cnfClaim(boundJkt(decoded), boundX5t(decoded)) } : {}),
            exp: stored.expiresAt,
            iat: typeof decoded.iat === 'number' ? decoded.iat : undefined,
            jti: stored.jti,
            sub: stored.subject,
            ...authenticationClaims(stored),
            ...(decoded.authorization_details !== undefined ? { authorization_details: decoded.authorization_details } : {}),
          });
        }
      }
    }

    // Refresh tokens: not introspectable per RFC 7662 §2.2.
    return sendIntrospection(req, reply, client, inactive);
  });

  // -- JWKS --
  app.get('/.well-known/jwks.json', async (_req, reply) => {
    const jwks = await deps.signer.publicJwks();
    // Keys switch immediately on rotation (no pre-publication window; see
    // docs/signing-algorithms.md), so a cache can otherwise serve a key set
    // that is missing the new kid for as long as its age allows. Keep the TTL
    // short, force revalidation once stale, and mark `private` so a shared
    // cache (CDN/proxy) never stores it even while HTTP-fresh; a stale copy can
    // only live in a single relying party's own cache for at most 60 seconds,
    // after which an unknown-kid refetch closes the gap.
    return reply
      .header('content-type', 'application/json')
      .header('cache-control', 'private, max-age=60, must-revalidate')
      .send(jwks);
  });

  // -- Discovery --
  // Early Node 24 releases support classical keys but lack WebCrypto ML-DSA
  // and the supports() API. External verification is independent of our keyring.
  const canVerify = (alg: string) => !alg.startsWith('ML-DSA-') ||
    (SubtleCrypto.supports?.('verify', alg) && SubtleCrypto.supports('importKey', alg, 'jwk'));
  const serverMetadata: Record<string, unknown> = {
    issuer: deps.issuer,
    authorization_endpoint: `${deps.issuer}/oauth/authorize`,
    token_endpoint: `${deps.issuer}/oauth/token`,
    end_session_endpoint: `${deps.issuer}/oauth/logout`,
    // OIDC Back-Channel Logout 1.0 (T-LOGOUT D1/D6). Advertise only what the
    // host actually wired: an unwired onLogout would promise delivery that never
    // happens, and without a sid source ID tokens carry no `sid`, so the
    // session_supported claim would be false. Omit the keys rather than emit false.
    ...(deps.onLogout !== undefined ? { backchannel_logout_supported: true } : {}),
    ...(deps.onLogout !== undefined && deps.sessionId !== undefined ? { backchannel_logout_session_supported: true } : {}),
    // OIDC Front-Channel Logout 1.0 (ticket 5): rendering needs the session
    // participation set; sending `sid` additionally needs a session id source.
    ...(deps.sessionParticipation !== undefined ? { frontchannel_logout_supported: true } : {}),
    ...(deps.sessionParticipation !== undefined && deps.sessionId !== undefined ? { frontchannel_logout_session_supported: true } : {}),
    jwks_uri: `${deps.issuer}/.well-known/jwks.json`,
    userinfo_endpoint: `${deps.issuer}/oauth/userinfo`,
    revocation_endpoint: `${deps.issuer}/oauth/revoke`,
    introspection_endpoint: `${deps.issuer}/oauth/introspect`,
    device_authorization_endpoint: `${deps.issuer}/oauth/device_authorization`,
    pushed_authorization_request_endpoint: `${deps.issuer}/oauth/par`,
    require_pushed_authorization_requests: false,
    registration_endpoint: `${deps.issuer}/connect/register`,
    scopes_supported: ['openid', 'profile', 'email'],
    response_types_supported: ['code'],
    response_modes_supported: [...RESPONSE_MODES],
    // RFC 9207 §2.3/§3: advertise that every authorization response carries `iss`.
    authorization_response_iss_parameter_supported: true,
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code', 'urn:ietf:params:oauth:grant-type:jwt-bearer', TOKEN_EXCHANGE_GRANT_TYPE],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt', ...(deps.mtls ? MTLS_AUTH_METHODS : []), 'none'],
    ...(deps.mtls ? { tls_client_certificate_bound_access_tokens: true } : {}),
    token_endpoint_auth_signing_alg_values_supported: [...CLIENT_ASSERTION_ALGS.filter(canVerify), ...CLIENT_SECRET_JWT_ALGS],
    request_parameter_supported: true,
    request_object_signing_alg_values_supported: REQUEST_OBJECT_SIGNING_ALGS.filter(canVerify),
    request_uri_parameter_supported: true,
    require_signed_request_object: deps.requireSignedRequestObject === true,
    authorization_details_types_supported: [...(deps.authorizationDetailsTypesSupported ?? [])],
    code_challenge_methods_supported: ['S256'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [...deps.signer.algs()],
    access_token_signing_alg_values_supported: [...deps.signer.algs()],
    // RFC 9701 §7: advertise the algorithms used for JWT introspection responses.
    introspection_signing_alg_values_supported: [...deps.signer.algs()],
    dpop_signing_alg_values_supported: [...DPOP_SIGNING_ALGS],
    acr_values_supported: [...supportedAcrValues],
  };

  app.get('/.well-known/oauth-protected-resource', async (_req, reply) => {
    return reply
      .header('content-type', 'application/json; charset=utf-8')
      .header('cache-control', 'public, max-age=3600')
      .send(protectedResourceMetadata(deps.issuer, deps.mtls));
  });

  app.get('/.well-known/oauth-protected-resource/*', async (req, reply) => {
    const notFound = () => reply
      .status(404)
      .header('content-type', 'application/json; charset=utf-8')
      .header('cache-control', 'no-store')
      .send({ error: 'not_found' });
    // Inspect the raw path: Fastify decodes params, which would let an encoded
    // dot/slash alias a registered path. The route itself stays registered even
    // with an empty registry so discovery never falls through to a HTML 404.
    const rawPath = req.raw.url?.split('?')[0] ?? '';
    const prefix = '/.well-known/oauth-protected-resource/';
    const suffix = rawPath.startsWith(prefix) ? rawPath.slice(prefix.length) : '';
    if (suffix === '' || /%2e|%2f|%5c/i.test(suffix) || suffix.split('/').some((s) => s === '..' || s === '.')) return notFound();
    const config = protectedByPath.get(suffix);
    if (!config) return notFound();
    return reply
      .header('content-type', 'application/json; charset=utf-8')
      .header('cache-control', 'public, max-age=3600')
      .send(protectedResourceMetadataFor(config, deps.issuer, deps.mtls));
  });

  app.get('/.well-known/oauth-authorization-server', async (_req, reply) => {
    return reply.header('content-type', 'application/json').send(serverMetadata);
  });

  app.get('/.well-known/openid-configuration', async (_req, reply) => {
    return reply.header('content-type', 'application/json').send(serverMetadata);
  });

  // -- UserInfo --
  // Rate limit bounds are declared inline on the bound endpoints (an object literal with
  // `config.rateLimit.max`) for static analysis; @fastify/rate-limit enforces them at runtime.
  app.get('/oauth/userinfo', { config: { rateLimit: { max: bounded.rateLimit.max, timeWindow: bounded.rateLimit.timeWindow } } }, async (req, reply) => {
    const presented = presentedToken(req);
    if (!presented) {
      return reply.status(401).header('www-authenticate', formatWwwAuthenticate('Bearer', deps.issuer)).send({ error: 'invalid_token' });
    }
    const { token, scheme } = presented;

    // Verify the JWT
    const payload = await verifyAccessJwt(deps, token);
    if (!payload) {
      return reply.status(401).header('www-authenticate', formatWwwAuthenticate(scheme, deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
    }

    // RFC 9449 §7: a sender-constrained token needs the DPoP scheme plus a fresh proof (ath) from the bound key,
    // and the DPoP scheme is not valid for an unbound token. Never downgrade to Bearer.
    const bound = boundJkt(payload);
    if ((bound !== null) !== (scheme === 'DPoP')) {
      return reply.status(401).header('www-authenticate', formatWwwAuthenticate(bound !== null ? 'DPoP' : 'Bearer', deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
    }
    if (bound !== null) {
      try {
        const { jkt } = await validateDpopProof(deps, req.headers.dpop, { method: 'GET', url: `${deps.issuer}/oauth/userinfo`, accessToken: token });
        if (jkt !== bound) {
          return reply.status(401).header('www-authenticate', formatWwwAuthenticate('DPoP', deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
        }
      } catch (err) {
        if (!(err instanceof OAuthError) || (err.code !== 'invalid_dpop_proof' && err.code !== 'use_dpop_nonce')) throw err;
        if (err.dpopNonce !== undefined) reply.header('dpop-nonce', err.dpopNonce);
        return reply.status(401).header('www-authenticate', formatWwwAuthenticate('DPoP', deps.issuer, err.code, DPOP_SIGNING_ALGS))
          .send({ error: err.code, ...(err.description ? { error_description: err.description } : {}) });
      }
    }

    // RFC 8705 §3: a certificate-bound token is only usable over a connection presenting that certificate.
    const boundCert = boundX5t(payload);
    if (boundCert !== null) {
      const cert = presentedCertificate(deps.mtls, req.headers, req.raw.rawHeaders);
      if (!cert || !safeEqual(certThumbprint(cert), boundCert)) {
        return reply.status(401).header('www-authenticate', formatWwwAuthenticate(scheme, deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
      }
    }

    // The token must be addressed to the client it was issued to (no `resource`): a token whose audience
    // is another API is not usable here.
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (typeof payload.client_id !== 'string' || audiences.length !== 1 || audiences[0] !== payload.client_id) {
      return reply.status(401).header('www-authenticate', formatWwwAuthenticate(scheme, deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
    }

    // Verify token is still alive in store (not revoked)
    const jti = payload.jti as string | undefined;
    const stored = jti ? await deps.store.getAccessToken(jti, deps.clock.now()) : null;
    // A client_credentials token represents an application, not an end-user (sub === client_id).
    if (!stored || payload.sub === payload.client_id || !(await clientEnabled(deps, stored.clientId))) {
      return reply.status(401).header('www-authenticate', formatWwwAuthenticate(scheme, deps.issuer, 'invalid_token')).send({ error: 'invalid_token' });
    }
    const claims = claimsForScope(stored.scope, deps.userClaims?.(stored.subject) ?? null);
    return reply.header('content-type', 'application/json').send({ ...claims, sub: payload.sub });
  });

  // -- RP-initiated logout (OIDC RP-Initiated Logout 1.0 §2) --
  app.get('/oauth/logout', { config: { rateLimit: { max: bounded.rateLimit.max, timeWindow: bounded.rateLimit.timeWindow } } }, async (req, reply) => {
    const params = new URL(req.url, 'http://localhost').searchParams;
    rejectDuplicates(params);
    const hint = single(params, 'id_token_hint');
    // A bare GET must never end a session: the request has to carry a hint identifying the session's RP.
    if (hint === undefined) throw new OAuthError('invalid_request', 'id_token_hint is required');
    // The hint must be an ID token this server issued (signature, issuer) addressed to enabled clients.
    // Expiry is ignored: RPs commonly present an expired hint.
    let payload: Record<string, unknown>;
    try {
      payload = await verifyOwnJwt(deps, hint, true);
    } catch {
      throw new OAuthError('invalid_request', 'id_token_hint is not a valid ID token');
    }
    // Access tokens always carry client_id/scope/cnf claims; ID tokens do not. The extra claim
    // check also rejects pre-upgrade access tokens, whose JOSE header still says typ JWT.
    if (payload.client_id !== undefined || payload.scope !== undefined || payload.cnf !== undefined
        || typeof payload.sub !== 'string') {
      throw new OAuthError('invalid_request', 'id_token_hint is not a valid ID token');
    }
    const audienceIds: string[] = [];
    for (const a of Array.isArray(payload.aud) ? payload.aud : [payload.aud]) {
      if (typeof a !== 'string' || !(await clientEnabled(deps, a))) {
        throw new OAuthError('invalid_request', 'id_token_hint audience is not a registered client');
      }
      audienceIds.push(a);
    }
    const clientId = single(params, 'client_id');
    if (clientId !== undefined && !audienceIds.includes(clientId)) {
      throw new OAuthError('invalid_request', 'client_id is not an audience of id_token_hint');
    }
    const postLogoutRedirectUri = single(params, 'post_logout_redirect_uri');
    const state = single(params, 'state');

    // D3: an exact match only against the postLogoutRedirectUris of the hint's
    // audience client(s) (or the client_id client). No redirect_uris fallback.
    // Validate shape and registration before ending the session: an error response
    // is never a redirect and must not terminate the session (RPINIT-2).
    let redirectTarget: string | undefined;
    if (postLogoutRedirectUri !== undefined) {
      const reason = logoutUriError(postLogoutRedirectUri);
      if (reason !== null) throw new OAuthError('invalid_request', `invalid post_logout_redirect_uri: ${reason}`);
      const redirectClients = clientId !== undefined ? [clientId] : audienceIds;
      let registered = false;
      for (const id of redirectClients) {
        const client = await deps.store.getClient(id);
        if (client?.postLogoutRedirectUris?.includes(postLogoutRedirectUri) === true) {
          registered = true;
          break;
        }
      }
      if (!registered) throw new OAuthError('invalid_request', 'unregistered post_logout_redirect_uri');
      const target = new URL(postLogoutRedirectUri);
      if (state !== undefined) target.searchParams.set('state', state);
      redirectTarget = target.toString();
    }

    // D5: resolve the ending session's facts BEFORE endSession terminates it —
    // conformance endSession deletes the session entry, so sessionId()/authenticate()
    // return null afterwards. The live session is authoritative over a stale
    // id_token_hint: a hint may come from an older session while the browser has
    // since re-authenticated, and tickets 4/5 must notify the session that ends.
    // Without a live session (RP logout from a different device), fall back to the hint.
    const liveSid = deps.sessionId?.(req) ?? null;
    const liveSub = deps.authenticate ? await deps.authenticate(req) : null;
    const sid = liveSid ?? (typeof payload.sid === 'string' ? payload.sid : null);
    const sub = liveSub ?? payload.sub;
    const clients = sid !== null && deps.sessionParticipation !== undefined
      ? await deps.sessionParticipation.clientsFor(sid)
      : [];

    deps.endSession?.(req, reply);
    // The notification hook is best-effort: a throwing consumer must not turn a
    // completed logout into a 500 or skip clearing the ended session's participation.
    // It is awaited so that cleanup cannot race delivery; each back-channel POST is
    // bounded (<=5s, parallel), so a slow RP delays the response by at most that
    // bound and can never change its status.
    if (deps.onLogout !== undefined) {
      try {
        await deps.onLogout({ sid, sub, clients });
      } catch {
        // Tickets 4/5 own delivery; logout itself succeeds regardless of hook failure.
      }
    }
    if (sid !== null) await deps.sessionParticipation?.end(sid);

    // Ticket 5 (D2): one front-channel iframe per client that received an ID
    // token in the ending session AND registered a frontchannel_logout_uri.
    // The redirect target was validated above, before the session ended, so an
    // unregistered or malformed URI can never reach this page.
    if (clients.length > 0) {
      const records = await Promise.all(clients.map((id) => deps.store.getClient(id)));
      const frontchannelClients = records.filter(
        (c): c is ClientRecord => c != null && c.enabled === true
          && typeof c.frontchannelLogoutUri === 'string' && c.frontchannelLogoutUri !== '',
      );
      if (frontchannelClients.length > 0) {
        const page = buildFrontchannelLogoutPage({
          issuer: deps.issuer,
          sid,
          nonce: deps.random.token(16),
          clients: frontchannelClients,
          ...(redirectTarget !== undefined ? { redirectTarget } : {}),
        });
        return reply
          .status(200)
          .header('content-type', 'text/html; charset=utf-8')
          .header('cache-control', page.cacheControl)
          .header('content-security-policy', page.contentSecurityPolicy)
          .send(page.body);
      }
    }
    if (redirectTarget !== undefined) {
      return reply.status(302).header('location', redirectTarget).send();
    }
    return reply.status(200).header('content-type', 'text/plain; charset=utf-8').send('logged out');
  });
}

/** Conformance resource accepts resource audiences, but never sender-bound tokens as Bearer. */
export async function verifyConformanceAccessToken(deps: OAuthDeps, token: string): Promise<{
  stored: AccessTokenRecord; payload: Record<string, unknown>;
} | null> {
  const payload = await verifyAccessJwt(deps, token);
  if (!payload || typeof payload.jti !== 'string' || payload.sub === payload.client_id
    || boundJkt(payload) || boundX5t(payload)) return null;
  const stored = await deps.store.getAccessToken(payload.jti, deps.clock.now());
  if (!stored || stored.clientId !== payload.client_id || stored.subject !== payload.sub
    || !(await clientEnabled(deps, stored.clientId))) return null;
  return { stored, payload };
}

/** True while the client exists and is enabled. Read per request; never cached. */
async function clientEnabled(deps: OAuthDeps, clientId: string): Promise<boolean> {
  const client = await deps.store.getClient(clientId);
  return client != null && client.enabled === true;
}

/**
 * Verify an access-token JWT's signature, issuer and expiry against the
 * server's own key. Returns null for anything unverifiable: claims from an
 * unverified payload must never drive ownership or revocation decisions.
 */
async function verifyAccessJwt(deps: OAuthDeps, token: string): Promise<Record<string, unknown> | null> {
  try {
    return await verifyOwnJwtWithKeyring(deps.signer, token, {
      issuer: deps.issuer,
      typ: ACCESS_TOKEN_TYP, // an ID token (typ JWT) is never an access token
      currentDate: new Date(deps.clock.now() * 1000),
    }) as Record<string, unknown>;
  } catch {
    return null;
  }
}
/** Verify an ID token this server signed (signature, issuer, `typ` JWT). `ignoreExpiry` is for id_token_hint only. */
async function verifyOwnJwt(deps: OAuthDeps, token: string, ignoreExpiry: boolean): Promise<Record<string, unknown>> {
  return await verifyOwnJwtWithKeyring(deps.signer, token, {
    issuer: deps.issuer,
    typ: 'JWT', // an access token (typ at+jwt) is never an ID token
    currentDate: ignoreExpiry ? new Date(0) : new Date(deps.clock.now() * 1000),
  }) as Record<string, unknown>;
}
