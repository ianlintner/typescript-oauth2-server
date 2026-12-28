import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { importJWK, type JWK } from 'jose';
import { canonicalAkpPub } from './jwks.js';
import { AKP_PUB_BYTES, ML_DSA_ALGS } from './signer.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { OAuthError } from './errors.js';
import { CHALLENGE_RE } from './oauth.js';
import { parseAuthorizationDetails } from './jar-rar.js';
import { resolveResponseMode } from './response-mode.js';
import { logoutUriError, redirectUriMatches } from './redirect-uri.js';
import { hashClientSecret, sealClientHmacSecret } from './client-auth.js';
import type { ClientRecord, Store } from './ports.js';
import { creationKey, resolveThrottle, tooManyRequests, type ThrottleConfig } from './throttle.js';
// Reuse the core module's shared helpers and client auth so slice semantics stay identical.
import {
  authenticateClient, bearerToken, rejectDuplicates, safeEqual, single,
  type ConsentHook, type OAuthDeps, JWT_BEARER_GRANT_TYPE,
} from './oauth.js';

export const DEVICE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:device_code';
/** The shorthand alias `device_code` is also accepted by the reference. */
export const DEVICE_GRANT_TYPE_ALIAS = 'device_code';
export const DEVICE_CODE_TTL_SECONDS = 600;
export const DEVICE_INTERVAL_SECONDS = 5;
export const PAR_TTL_SECONDS = 60;
/** RFC 8628 §6.1 charset; §6.2 default prefix. */
const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ'; // removed vowels and confusable glyphs
const DEVICE_CODE_BYTES = 32;
const USER_CODE_LENGTH = 8;

export type { OAuthDeps };

/**
 * Operator policy for self-service client registration (RFC 7591). Every value a registrant
 * supplies must be on the relevant allow-list; anything else is refused.
 */
export interface RegistrationPolicy {
  /** Grant types a registrant may request. Default: authorization_code, refresh_token. */
  allowedGrantTypes?: readonly string[] | undefined;
  /** Scope values a registrant may request. Default: openid, profile, email. */
  allowedScopes?: readonly string[] | undefined;
  /**
   * Redirect URI schemes accepted for registration, without the trailing colon. Default: https.
   * Plain http is accepted only for the 127.0.0.1 and [::1] loopback literals.
   */
  allowedRedirectSchemes?: readonly string[] | undefined;
  /** When set, POST /connect/register requires this value as a Bearer initial access token. */
  initialAccessToken?: string | undefined;
}

export const DEFAULT_REGISTRATION_GRANT_TYPES: readonly string[] = ['authorization_code', 'refresh_token'];
export const DEFAULT_REGISTRATION_SCOPES: readonly string[] = ['openid', 'profile', 'email'];
export const DEFAULT_REGISTRATION_REDIRECT_SCHEMES: readonly string[] = ['https'];
/** Schemes that are never acceptable redirect targets, even if an operator lists them. */
const UNSAFE_REDIRECT_SCHEMES = new Set(['javascript', 'data', 'vbscript', 'file', 'blob', 'about']);

interface ResolvedRegistrationPolicy {
  grantTypes: readonly string[];
  scopes: readonly string[];
  redirectSchemes: readonly string[];
}

function resolvePolicy(policy: RegistrationPolicy | undefined): ResolvedRegistrationPolicy {
  return {
    grantTypes: policy?.allowedGrantTypes ?? DEFAULT_REGISTRATION_GRANT_TYPES,
    scopes: policy?.allowedScopes ?? DEFAULT_REGISTRATION_SCOPES,
    redirectSchemes: (policy?.allowedRedirectSchemes ?? DEFAULT_REGISTRATION_REDIRECT_SCHEMES)
      .map((x) => x.toLowerCase().replace(/:$/, '')),
  };
}

export interface ExtDeps {
  store: OAuthDeps['store'];
  signer: OAuthDeps['signer'];
  random: OAuthDeps['random'];
  clock: OAuthDeps['clock'];
  issuer: OAuthDeps['issuer'];
  /** Server key-encryption key for newly registered client_secret_jwt clients. */
  hmacKey?: OAuthDeps['hmacKey'] | undefined;
  /** Device verification UI; when set, POST /oauth/device/verify approves/denies a code. */
  deviceLoginPath?: string | undefined;
  authenticate?: ((req: FastifyRequest) => Promise<string | null>) | undefined;
  /**
   * Decision policy for device approval, with the same shape as the authorization
   * endpoint's consent hook (extended with the pending request's scope). When it
   * returns false the device receives `access_denied`. Defaults to allowing when
   * unset, since device verification already requires an explicit user POST.
   */
  deviceConsent?: ConsentHook | undefined;
  /**
   * Key for signing the device-verification anti-forgery value. Derive from the
   * operator's session secret. The single-use record is held in process memory,
   * so GET and POST for one approval must reach the same instance; supplying a
   * shared key does not remove that requirement.
   */
  deviceApprovalKey?: Buffer | string | undefined;
  /** Whether dynamic client registration (RFC 7591) is enabled. Defaults off. */
  dynamicRegistration?: boolean | undefined;
  /** Bounds on failed client authentication and anonymous record creation. Defaults apply; `false` disables. */
  throttle?: Partial<ThrottleConfig> | false | undefined;
  /** Allow-lists and optional initial access token for dynamic registration. */
  registrationPolicy?: RegistrationPolicy | undefined;
  authorizationDetailsTypesSupported?: OAuthDeps['authorizationDetailsTypesSupported'] | undefined;
}

/**
 * Bound anonymous growth of device codes and pushed requests: a per-source creation rate, plus caps on
 * unexpired records per client and overall. The cap check and the insert share one transaction.
 */
async function admitRecord(
  deps: ExtDeps, req: FastifyRequest, kind: 'par' | 'device', clientId: string, save: (store: Store) => Promise<void>,
): Promise<void> {
  const limits = resolveThrottle(deps);
  if (!limits) return save(deps.store);
  const now = deps.clock.now();
  const hit = await deps.store.recordWindowHit(creationKey(kind, req), limits.windowSeconds, now);
  if (hit.count > limits.maxCreationsPerSource) throw tooManyRequests(hit.resetAt, now);
  await deps.store.transaction(async (tx) => {
    if (await tx.countLiveRecords(kind, now, clientId) >= limits.maxLiveRecordsPerClient
      || await tx.countLiveRecords(kind, now) >= limits.maxLiveRecords) {
      throw tooManyRequests(now + limits.windowSeconds, now);
    }
    await save(tx);
  });
}

const sha256 = (value: string): string => createHash('sha256').update(value).digest('hex');

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);

/**
 * Tagged template for HTML responses: every interpolation is escaped at the point
 * of insertion, so request-derived values cannot become markup. `SafeHtml` wraps
 * pre-escaped fragments (only `html()` unwraps them) and nested `html` results.
 */
class SafeHtml {
  constructor(readonly value: string) {}
  toString(): string { return this.value; }
}
const trustedHtml = (value: string): SafeHtml => new SafeHtml(value);
const html = (strings: TemplateStringsArray, ...values: (string | number | SafeHtml)[]): SafeHtml =>
  new SafeHtml(strings.reduce((out, part, i) => out + part +
    (i < values.length
      ? values[i] instanceof SafeHtml ? values[i].value : escapeHtml(String(values[i]))
      : ''), ''));

/** Device approval CSRF state: single-use, bound to the shown code and authenticated subject. */
const CSRF_TTL_SECONDS = 600;
/** Hard cap on in-process single-use verification states, bounded per server instance. */
const CSRF_MAX_ENTRIES = 10_000;

type CsrfState = { nonce: string; userCode: string; subject: string; expiresAt: number };
type CsrfStore = Map<string, CsrfState>;

function csrfDigest(key: Buffer | string, nonce: string, userCode: string, subject: string, expiresAt: number): string {
  return createHmac('sha256', key)
    .update(`${nonce}|${normalizeUserCode(userCode)}|${subject}|${expiresAt}`)
    .digest('hex');
}

/**
 * Mint a signed value carrying the normalised user code, subject and expiry. Only
 * a hash of the value and its nonce state are retained in-process; the signature
 * prevents forgery and the map entry enforces single use.
 */
function issueCsrf(
  key: Buffer | string, csrf: CsrfStore, now: number, userCode: string, subject: string,
): string {
  const nonce = randomBytes(24).toString('hex');
  const expiresAt = now + CSRF_TTL_SECONDS;
  const digest = csrfDigest(key, nonce, userCode, subject, expiresAt);
  csrf.set(sha256(digest), { nonce, userCode, subject, expiresAt });
  for (const [hash, state] of csrf) if (state.expiresAt <= now) csrf.delete(hash);
  // Map iteration is insertion order: evict the oldest states first when a page
  // flood outpaces expiry, so memory is bounded even without a clock advance.
  while (csrf.size > CSRF_MAX_ENTRIES) {
    const oldest = csrf.keys().next();
    if (oldest.done) break;
    csrf.delete(oldest.value);
  }
  return digest;
}

function verifyCsrf(
  key: Buffer | string, csrf: CsrfStore, now: number, value: string | undefined, userCode: string, subject: string,
): boolean {
  if (!value) return false;
  const entry = csrf.get(sha256(value));
  if (!entry || entry.expiresAt <= now) return false;
  const { nonce, expiresAt, userCode: shown, subject: bound } = entry;
  const expected = csrfDigest(key, nonce, shown, bound, expiresAt);
  const a = Buffer.from(expected);
  const b = Buffer.from(value);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  if (normalizeUserCode(shown) !== normalizeUserCode(userCode) || bound !== subject) return false;
  csrf.delete(sha256(value));
  return true;
}

/** Unbiased user code "ABCD-EFGH" (RFC 8628 §6.1); ~34 bits, short-lived and rate-limited by expiry. */
function randomUserCode(): string {
  const out: string[] = [];
  for (let i = 0; i < USER_CODE_LENGTH; i += 1) out.push(USER_CODE_ALPHABET.charAt(randomInt(USER_CODE_ALPHABET.length)));
  return `${out.slice(0, 4).join('')}-${out.slice(4).join('')}`;
}

/** Case/dash/space-insensitive form used for hashing and lookup (RFC 8628 §6.1). */
const normalizeUserCode = (code: string): string => code.toUpperCase().replace(/[\s-]/g, '');

/** RFC 8628 §5.1 brute-force guard: max failed user-code guesses per source per window. */
const USER_CODE_MAX_FAILURES = 5;
const USER_CODE_WINDOW_SECONDS = 60;

type LogoutRegistration = Pick<ClientRecord,
  'postLogoutRedirectUris' | 'backchannelLogoutUri' | 'backchannelLogoutSessionRequired' |
  'frontchannelLogoutUri' | 'frontchannelLogoutSessionRequired'>;

/** The five OIDC logout fields: wire name -> ClientRecord prop -> expected value shape. */
const LOGOUT_FIELDS: ReadonlyArray<readonly [string, keyof LogoutRegistration, 'list' | 'uri' | 'flag']> = [
  ['post_logout_redirect_uris', 'postLogoutRedirectUris', 'list'],
  ['backchannel_logout_uri', 'backchannelLogoutUri', 'uri'],
  ['backchannel_logout_session_required', 'backchannelLogoutSessionRequired', 'flag'],
  ['frontchannel_logout_uri', 'frontchannelLogoutUri', 'uri'],
  ['frontchannel_logout_session_required', 'frontchannelLogoutSessionRequired', 'flag'],
];

/** Drop every `undefined` own property (a document store would persist it as BSON null). */
function stripUndefined<T extends object>(value: T): T {
  const out: Record<string, unknown> = { ...(value as Record<string, unknown>) };
  for (const key of Object.keys(out)) if (out[key] === undefined) delete out[key];
  return out as T;
}

/**
 * OIDC Registration 1.0 §2 / RFC 9701 §6. A value must be a currently
 * configured issuer signing alg; `none`, `HS*` and unknown values are refused
 * with `invalid_client_metadata` and never replaced by a default. `null`
 * clears a previously registered pin.
 */
function normalizeSigningAlg(meta: Record<string, unknown>, wireKey: string, availableAlgs: readonly string[]): string | null | undefined {
  if (meta[wireKey] === undefined) return undefined;
  const value = meta[wireKey];
  if (value === null) return null;
  if (typeof value !== 'string' || !availableAlgs.includes(value)) {
    throw new OAuthError('invalid_client_metadata', `${wireKey} must be a configured signing algorithm`);
  }
  return value;
}

/**
 * OIDC Logout registration metadata (RP-Initiated §2, Back-/Front-Channel). `null` clears
 * a field; `allowNullFlags` (RFC 7592 full replacement) also accepts `null` boolean flags.
 */
function normalizeLogoutRegistration(meta: Record<string, unknown>, { allowNullFlags = false }: { allowNullFlags?: boolean } = {}): { wire: Record<string, unknown>; record: LogoutRegistration } {
  const record: Partial<Record<keyof LogoutRegistration, unknown>> = {};
  const wire: Record<string, unknown> = {};
  const list = (key: string): string[] | null | undefined => {
    const v = meta[key];
    if (v === undefined || v === null) return v as null | undefined;
    if (!Array.isArray(v) || !v.every((u) => typeof u === 'string')) {
      throw new OAuthError('invalid_client_metadata', `${key} must be an array of absolute URIs`);
    }
    for (const uri of v as string[]) {
      const reason = logoutUriError(uri);
      if (reason) throw new OAuthError('invalid_client_metadata', `${key}: ${reason}`);
    }
    return [...(v as string[])];
  };
  const uri = (key: string): string | null | undefined => {
    const v = meta[key];
    if (v === undefined || v === null) return v as null | undefined;
    if (typeof v !== 'string') throw new OAuthError('invalid_client_metadata', `${key} must be an absolute URI or null`);
    const reason = logoutUriError(v);
    if (reason) throw new OAuthError('invalid_client_metadata', `${key}: ${reason}`);
    return v;
  };
  const flag = (key: string): boolean | null | undefined => {
    const v = meta[key];
    if (v === undefined) return undefined;
    if (v === null && allowNullFlags) return null;
    if (typeof v !== 'boolean') throw new OAuthError('invalid_client_metadata', `${key} must be a boolean`);
    return v;
  };
  const parse = { list, uri, flag } as const;
  for (const [wireKey, prop, kind] of LOGOUT_FIELDS) {
    const value = parse[kind](wireKey);
    // Omitted and cleared (null) are both ABSENT from the result: a cleared field must not
    // become an own `undefined` property (a document store would persist it as BSON null).
    if (value !== undefined && value !== null) { wire[wireKey] = value; record[prop] = value; }
  }
  return { wire, record: record as LogoutRegistration };
}

// RFC 7591 §2 optional metadata: five absolute http(s) URIs (no fragment/credentials) + string array contacts.
type OptionalUriKey = 'client_uri' | 'logo_uri' | 'tos_uri' | 'policy_uri' | 'jwks_uri';
type OptionalMeta = Partial<Record<OptionalUriKey | 'contacts', string | string[]>>;
function normalizeOptionalMetadata(meta: Record<string, unknown>): OptionalMeta {
  const out: OptionalMeta = {};
  const check = (key: OptionalUriKey): string | undefined => {
    const value = meta[key];
    if (value === undefined || value === null) return undefined;
    if (typeof value !== 'string') throw new OAuthError('invalid_client_metadata', `${key} must be a URL string`);
    let parsed: URL;
    try { parsed = new URL(value); } catch { throw new OAuthError('invalid_client_metadata', `${key} must be an absolute URL`); }
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || !parsed.hostname || parsed.hash || parsed.username || parsed.password) {
      throw new OAuthError('invalid_client_metadata', `${key} must be an http(s) URL without fragment or credentials`);
    }
    return value;
  };
  for (const key of ['client_uri', 'logo_uri', 'tos_uri', 'policy_uri', 'jwks_uri'] as const) {
    const v = check(key);
    if (v !== undefined) out[key] = v;
  }
  const contacts = meta.contacts;
  if (contacts !== undefined && contacts !== null && (!Array.isArray(contacts) || !contacts.every((c) => typeof c === 'string'))) {
    throw new OAuthError('invalid_client_metadata', 'contacts must be an array of strings');
  }
  if (contacts !== undefined && contacts !== null) out.contacts = contacts as string[];
  return out;
}

/** Copy validated optional metadata into wire metadata / a record using literal keys. */
function assignOptionalMeta(target: Record<string, unknown>, m: OptionalMeta): void {
  if (m.client_uri !== undefined) target.client_uri = m.client_uri;
  if (m.logo_uri !== undefined) target.logo_uri = m.logo_uri;
  if (m.tos_uri !== undefined) target.tos_uri = m.tos_uri;
  if (m.policy_uri !== undefined) target.policy_uri = m.policy_uri;
  if (m.jwks_uri !== undefined) target.jwks_uri = m.jwks_uri;
  if (m.contacts !== undefined) target.contacts = m.contacts;
}

/** RFC 7592 full-replacement rebuild: omitted/null optional members dropped (never spread
 * from prev); an omitted private_key_jwt key set is the only carried-over value. */
type RegMetaInput = {
  redirectUris: string[]; authMethod: string; grantTypes: string[]; responseTypes: string[]; scope: string;
  clientName: string | undefined; optional: OptionalMeta; logout: LogoutRegistration;
  idTokenAlg: string | null | undefined; introspectionAlg: string | null | undefined;
  jwks: { keys: Array<Record<string, unknown>> } | null;
};
/** The client metadata for one request, from scratch: every cleared member is absent (so a
 *  document store never persists a null and GET never echoes one). */
function buildRegistrationMetadata(next: RegMetaInput): Record<string, unknown> {
  const m: Record<string, unknown> = {
    redirect_uris: next.redirectUris, token_endpoint_auth_method: next.authMethod, grant_types: next.grantTypes,
    response_types: next.responseTypes, scope: next.scope,
  };
  if (next.clientName !== undefined) m.client_name = next.clientName;
  assignOptionalMeta(m, next.optional);
  const l = next.logout;
  if (l.postLogoutRedirectUris !== undefined) m.post_logout_redirect_uris = l.postLogoutRedirectUris;
  if (l.backchannelLogoutUri !== undefined) m.backchannel_logout_uri = l.backchannelLogoutUri;
  if (l.backchannelLogoutSessionRequired !== undefined) m.backchannel_logout_session_required = l.backchannelLogoutSessionRequired;
  if (l.frontchannelLogoutUri !== undefined) m.frontchannel_logout_uri = l.frontchannelLogoutUri;
  if (l.frontchannelLogoutSessionRequired !== undefined) m.frontchannel_logout_session_required = l.frontchannelLogoutSessionRequired;
  if (next.idTokenAlg != null) m.id_token_signed_response_alg = next.idTokenAlg;
  if (next.introspectionAlg != null) m.introspection_signed_response_alg = next.introspectionAlg;
  if (next.jwks) m.jwks = next.jwks;
  return m;
}

// Copy logout fields, DELETING a cleared one (`undefined` would persist as BSON null in Mongo).
function applyLogoutRecord(record: ClientRecord, l: LogoutRegistration): void {
  if (l.postLogoutRedirectUris !== undefined) record.postLogoutRedirectUris = l.postLogoutRedirectUris; else delete record.postLogoutRedirectUris;
  if (l.backchannelLogoutUri !== undefined) record.backchannelLogoutUri = l.backchannelLogoutUri; else delete record.backchannelLogoutUri;
  if (l.backchannelLogoutSessionRequired !== undefined) record.backchannelLogoutSessionRequired = l.backchannelLogoutSessionRequired; else delete record.backchannelLogoutSessionRequired;
  if (l.frontchannelLogoutUri !== undefined) record.frontchannelLogoutUri = l.frontchannelLogoutUri; else delete record.frontchannelLogoutUri;
  if (l.frontchannelLogoutSessionRequired !== undefined) record.frontchannelLogoutSessionRequired = l.frontchannelLogoutSessionRequired; else delete record.frontchannelLogoutSessionRequired;
}

export function registerExtensionRoutes(app: FastifyInstance, deps: ExtDeps): void {
  const policy = resolvePolicy(deps.registrationPolicy);
  const iatDigest = deps.registrationPolicy?.initialAccessToken
    ? sha256(deps.registrationPolicy.initialAccessToken) : undefined;
  const guessState = new Map<string, { count: number; windowStart: number }>();
  // -- RFC 8628 device authorization endpoint --
  // POST /oauth/device_authorization  (also /oauth/device for the reference admin path)
  const deviceAuth = async (req: FastifyRequest, reply: FastifyReply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      throw new OAuthError('invalid_request', 'content-type must be application/x-www-form-urlencoded');
    }
    rejectDuplicates(form);
    const client = await authenticateClient(deps, req, form);
    if (!client.grantTypes.includes(DEVICE_GRANT_TYPE) && !client.grantTypes.includes(DEVICE_GRANT_TYPE_ALIAS)) {
      throw new OAuthError('unauthorized_client', 'client is not allowed to use device_code grant');
    }

    const scope = single(form, 'scope') ?? '';
    const requested = scope.split(' ').filter((s) => s !== '');
    if (requested.some((s) => !client.scopes.includes(s))) throw new OAuthError('invalid_scope');

    const now = deps.clock.now();
    const deviceCode = deps.random.token(DEVICE_CODE_BYTES);
    const userCode = randomUserCode();
    const deviceCodeHash = sha256(deviceCode);
    const userCodeHash = sha256(normalizeUserCode(userCode));

    await admitRecord(deps, req, 'device', client.clientId, (store) => store.saveDeviceCode({
      deviceCodeHash,
      userCodeHash,
      clientId: client.clientId,
      scope,
      expiresAt: now + DEVICE_CODE_TTL_SECONDS,
      interval: DEVICE_INTERVAL_SECONDS,
      lastPolledAt: null,
      status: 'pending',
      subject: null,
    }));

    const verificationUri = `${deps.issuer}/oauth/device/verify`;
    return reply.header('cache-control', 'no-store').send({
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: verificationUri,
      verification_uri_complete: `${verificationUri}?user_code=${encodeURIComponent(userCode)}`,
      expires_in: DEVICE_CODE_TTL_SECONDS,
      interval: DEVICE_INTERVAL_SECONDS,
    });
  };
  app.post('/oauth/device_authorization', deviceAuth);
  app.post('/oauth/device', deviceAuth);

  // -- RFC 8628 device verification UI (approve/deny) --
  const approvalKey: Buffer | string = deps.deviceApprovalKey ?? randomBytes(32);
  const csrf: CsrfStore = new Map();
  const deny = (reply: FastifyReply, status: number, message: string) =>
    reply.status(status).type('text/plain').send(message);
  const sameOrigin = (origin: string): boolean => {
    try {
      // Compare full origins, not just hosts: an http:// Origin must not pass for an https issuer.
      return new URL(origin).origin === new URL(deps.issuer).origin;
    } catch { return false; }
  };

  /**
   * Shared RFC 8628 §5.1 brute-force guard for user-code lookups. Returns the retry-after
   * seconds when the source has exhausted its window, otherwise null; `noteFailure` counts
   * a miss. Both the verification page and the decision POST call this so a page lookup
   * cannot be used as an unlimited user-code oracle.
   */
  const guessGuard = (req: FastifyRequest, subject: string): { limited: number | null; noteFailure: () => void } => {
    const now = deps.clock.now();
    const key = `${req.ip}|${subject}`;
    let g = guessState.get(key);
    if (!g || now - g.windowStart >= USER_CODE_WINDOW_SECONDS) {
      g = { count: 0, windowStart: now };
      guessState.set(key, g);
    }
    return {
      limited: g.count >= USER_CODE_MAX_FAILURES
        ? Math.max(1, USER_CODE_WINDOW_SECONDS - (now - g.windowStart)) : null,
      noteFailure: () => { g!.count += 1; },
    };
  };
  const tooManyGuesses = (reply: FastifyReply, retryAfter: number) =>
    reply.status(429).header('retry-after', String(retryAfter)).type('text/plain').send('too many attempts');

  app.get('/oauth/device/verify', async (req, reply) => {
    const query = req.query as { user_code?: string } | undefined;
    const rawCode = typeof query?.user_code === 'string' ? query.user_code : '';
    // The verification page is an authenticated view of a pending request: unauthenticated
    // callers get no page state and learn nothing about any user code.
    const subject = deps.authenticate ? await deps.authenticate(req) : null;
    if (!subject) return deny(reply, 403, 'authentication required');
    const guard = guessGuard(req, subject);
    if (guard.limited !== null) return tooManyGuesses(reply, guard.limited);
    const code = normalizeUserCode(rawCode);
    // Stores predating getDeviceCodeByUserCode cannot render client/scope. For a
    // syntactically valid code they still render a neutral approve/deny form; the
    // decision POST resolves atomically via resolveDeviceCode, so no page lookup
    // and no guess failure is recorded on that compatibility path.
    const canLookUp = typeof deps.store.getDeviceCodeByUserCode === 'function';
    const pending = code && canLookUp
      ? await deps.store.getDeviceCodeByUserCode!(sha256(code)) : null;
    const live = pending && pending.expiresAt > deps.clock.now() && pending.status === 'pending' ? pending : null;
    if (code && canLookUp && !live) guard.noteFailure();
    // Without a code there is nothing to bind an approval to: show the entry form
    // only, so a page flood cannot evict other users' single-use states.
    const token = code ? issueCsrf(approvalKey, csrf, deps.clock.now(), rawCode, subject) : '';
    // The template tag escapes every interpolated value; SafeHtml is used only for
    // fragments already built from escaped values inside this handler.
    const decisionForm = html`<form method="post" action="/oauth/device/verify">
  <input type="hidden" name="user_code" value="${rawCode}">
  <input type="hidden" name="csrf" value="${token}">
  <button type="submit" name="action" value="approve">Approve</button>
  <button type="submit" name="action" value="deny">Deny</button>
  </form>`;
    const unknownMessage = trustedHtml(code && canLookUp
      ? '<p>That code is unknown, expired or already used.</p>' : '');
    const body = html`<!doctype html><html><head><title>Device verification</title></head><body>
  <h1>Device verification</h1>
  ${live
      ? html`<p>Client ${live.clientId}</p><p>Scope ${live.scope}</p>
  ${decisionForm}`
      : html`${unknownMessage}
  <form method="get" action="/oauth/device/verify">
  <label>User code <input name="user_code" value="${rawCode}"></label><button type="submit">Continue</button>
  </form>
  ${code ? decisionForm : ''}`}
  </body></html>`;
    // Every interpolated request value is escaped by the html tagged template above.
    return reply.type('text/html; charset=utf-8').send(body.value);
  });

  app.post('/oauth/device/verify', async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      return deny(reply, 400, 'content-type must be application/x-www-form-urlencoded');
    }
    const userCode = single(form, 'user_code');
    const action = single(form, 'action');
    if (!userCode || (action !== 'approve' && action !== 'deny')) {
      return deny(reply, 400, 'user_code and action (approve|deny) are required');
    }
    // Origin is only a supplementary check: browsers may omit it on same-origin posts.
    const origin = req.headers.origin;
    if (typeof origin === 'string' && !sameOrigin(origin)) return deny(reply, 403, 'origin not allowed');
    // Both decisions require an authenticated end user; anonymous callers cannot approve or deny.
    const subject = deps.authenticate ? await deps.authenticate(req) : null;
    if (!subject) return deny(reply, 403, 'authentication required');
    if (!verifyCsrf(approvalKey, csrf, deps.clock.now(), single(form, 'csrf'), userCode, subject)) {
      return deny(reply, 403, 'invalid verification state');
    }
    const status = action === 'approve' ? 'approved' : 'denied';
    const now = deps.clock.now();
    const codeHash = sha256(normalizeUserCode(userCode));
    const guard = guessGuard(req, subject);
    if (guard.limited !== null) return tooManyGuesses(reply, guard.limited);
    let consentDenied = false;
    if (status === 'approved' && deps.deviceConsent) {
      // A consent policy needs the client/scope to decide; stores without a user-code
      // lookup cannot supply them, so such an embedder must provide the lookup method.
      const pending = deps.store.getDeviceCodeByUserCode
        ? await deps.store.getDeviceCodeByUserCode(codeHash) : null;
      if (!pending || pending.expiresAt <= now || pending.status !== 'pending') {
        guard.noteFailure();
        return deny(reply, 400, 'unknown, expired or already used user code');
      }
      const scope = pending.scope.split(' ').filter((s) => s !== '');
      if (!deps.deviceConsent(subject, pending.clientId, { scope, prompt: [], fresh: true })) {
        // The device still needs a terminal answer: record a denial rather than
        // leaving it to poll until expiry.
        consentDenied = true;
      }
    }
    const finalStatus = consentDenied ? 'denied' : status;
    // resolveDeviceCode is the atomic decision: it rejects unknown, expired and already
    // decided codes, so no separate pre-lookup is needed when no consent hook is set.
    const ok = await deps.store.resolveDeviceCode(codeHash, finalStatus, subject, deps.clock.now());
    if (!ok) {
      guard.noteFailure();
      return deny(reply, 400, 'unknown, expired or already used user code');
    }
    if (consentDenied) return deny(reply, 403, 'approval denied');
    // `status` is a fixed literal ('approved' | 'denied') and escaped by html``.
    return reply.type('text/html; charset=utf-8').send(html`<!doctype html><title>${status}</title>`.value);
  });

  // -- RFC 9126 Pushed Authorization Request endpoint --
  app.post('/oauth/par', async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      throw new OAuthError('invalid_request', 'content-type must be application/x-www-form-urlencoded');
    }
    rejectDuplicates(form);
    const client = await authenticateClient(deps, req, form, [`${deps.issuer}/oauth/par`]);
    if (!client.grantTypes.includes('authorization_code')) throw new OAuthError('unauthorized_client');

    if (form.has('request_uri')) throw new OAuthError('invalid_request', 'request_uri is not allowed in a pushed authorization request');

    // A Map (not bracket assignment) so a pushed form parameter can never write an arbitrary
    // property (__proto__). Client authentication credentials are never persisted with the
    // pushed request: client_id/client_secret and the RFC 7523 JWT assertion pair are consumed
    // by authentication alone -- replay protection is no reason to store a credential.
    const entries = new Map<string, string>();
    for (const key of form.keys()) {
      if (key === 'client_id' || key === 'client_secret' || key === 'client_assertion' || key === 'client_assertion_type') continue;
      entries.set(key, single(form, key) ?? '');
    }
    const params: Record<string, string> = Object.fromEntries(entries);
    // No JAR-inside-PAR: RFC 9126 §4 allows a pushed request object, but this endpoint cannot
    // verify it to extract response_type/redirect_uri/code_challenge below, so a nested
    // request is rejected explicitly rather than failing later with a misleading error.
    if (params.request !== undefined) throw new OAuthError('invalid_request', 'a request object is not supported inside a pushed request');
    // RFC 9126 §2.3: validate the request at push time as the authorization endpoint would.
    // A pushed request must be complete on its own: the authorization endpoint ignores
    // front-channel parameters when a request_uri is used (RFC 9126 §4).
    if (params.response_type === undefined) {
      throw new OAuthError('invalid_request', 'response_type is required');
    }
    if (params.response_type !== 'code') {
      throw new OAuthError('unsupported_response_type', 'only response_type=code is supported');
    }
    // RFC 9126 §2.1 step 3: validate the mode at push time when possible — it needs no
    // user interaction, so an unsupported response_mode must be rejected here rather
    // than at the later authorization call. resolveResponseMode throws a direct
    // invalid_request for an unknown mode.
    resolveResponseMode(new URLSearchParams(Object.entries(params)));
    if (params.redirect_uri === undefined || params.redirect_uri === '') {
      throw new OAuthError('invalid_request', 'redirect_uri is required');
    }
    if (!redirectUriMatches(client.redirectUris, params.redirect_uri)) {
      throw new OAuthError('invalid_request', 'redirect_uri is not registered for this client');
    }
    if (
      params.code_challenge_method !== 'S256' ||
      params.code_challenge === undefined || !CHALLENGE_RE.test(params.code_challenge)
    ) {
      throw new OAuthError('invalid_request', 'code_challenge with code_challenge_method=S256 is required');
    }
    // RFC 9396 §2: validate at push time as the authorization endpoint would.
    parseAuthorizationDetails(params.authorization_details,
      client.authorizationDetailsTypesSupported ?? deps.authorizationDetailsTypesSupported ?? []);

    const now = deps.clock.now();
    const requestUri = `urn:ietf:params:oauth:request_uri:${deps.random.token(32)}`;
    await admitRecord(deps, req, 'par', client.clientId, (store) => store.savePar({
      requestUriHash: sha256(requestUri),
      clientId: client.clientId,
      params,
      expiresAt: now + PAR_TTL_SECONDS,
      consumedAt: null,
    }));

    return reply.status(201).header('cache-control', 'no-store').send({
      request_uri: requestUri,
      expires_in: PAR_TTL_SECONDS,
    });
  });

  // -- RFC 7591 / 7592 dynamic client registration --
  app.post('/connect/register', async (req, reply) => {
    if (!deps.dynamicRegistration) {
      throw new OAuthError('access_denied', 'dynamic client registration is disabled');
    }
    if (iatDigest !== undefined) {
      const presented = bearerToken(req);
      if (!presented || !safeEqual(sha256(presented), iatDigest)) {
        throw new OAuthError('invalid_client', 'invalid initial access token');
      }
    }
    const body = req.body;
    // Accept application/json; fastify's JSON parser yields an object.
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      throw new OAuthError('invalid_client_metadata', 'request body must be a JSON object');
    }
    const meta = body as Record<string, unknown>;

    const logout = normalizeLogoutRegistration(meta);
    const idTokenAlg = normalizeSigningAlg(meta, 'id_token_signed_response_alg', deps.signer.algs());
    const introspectionAlg = normalizeSigningAlg(meta, 'introspection_signed_response_alg', deps.signer.algs());
    const redirectUris = normalizeRedirectUris(meta.redirect_uris, policy);
    if (redirectUris.length === 0) throw new OAuthError('invalid_redirect_uri', 'redirect_uris must not be empty');
    const authMethod = normalizeAuthMethod(meta.token_endpoint_auth_method);
    const grantTypes = normalizeGrantTypes(meta.grant_types, authMethod, policy);
    const responseTypes = normalizeResponseTypes(meta.response_types);
    const scope = normalizeScope(meta.scope, policy);

    const now = deps.clock.now();
    const clientId = deps.random.token(16);
    const jwks = authMethod === 'private_key_jwt' ? await normalizeJwks(meta.jwks) : null;
    const clientSecret = authMethod === 'none' || jwks ? null : deps.random.token(32);
    const regToken = deps.random.token(32);
    const clientSecretHash = clientSecret === null ? null : await hashClientSecret(clientSecret);
    const clientSecretKey = clientSecret !== null && authMethod === 'client_secret_jwt' && deps.hmacKey
      ? await sealClientHmacSecret(clientSecret, clientId, deps.hmacKey) : null;

    const metadata: Record<string, unknown> = {
      client_name: typeof meta.client_name === 'string' ? meta.client_name : clientId,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: authMethod,
      grant_types: grantTypes,
      response_types: responseTypes,
      scope,
    };
    // `null` clears a logout field (the POST body is the initial registration, not a full
    // replacement): the cleared wire key is simply omitted from the echo.
    for (const [wire, value] of Object.entries(logout.wire)) {
      if (value !== undefined && value !== null) metadata[wire] = value;
    }
    if (idTokenAlg != null) metadata.id_token_signed_response_alg = idTokenAlg;
    if (introspectionAlg != null) metadata.introspection_signed_response_alg = introspectionAlg;
    const optional = normalizeOptionalMetadata(meta);
    // RFC 7591 §2: `jwks_uri` is mutually exclusive with the inline `jwks` value.
    if (meta.jwks !== undefined && meta.jwks !== null && optional.jwks_uri !== undefined) {
      throw new OAuthError('invalid_client_metadata', 'jwks and jwks_uri must not both be registered');
    }
    if (jwks) metadata.jwks = jwks;
    assignOptionalMeta(metadata, optional);

    const logoutRecord = stripUndefined(logout.record) as LogoutRegistration;
    const client: ClientRecord = {
      clientId,
      clientSecretHash,
      redirectUris,
      grantTypes,
      scopes: scope.split(' ').filter((s) => s !== ''),
      enabled: true,
      tokenEndpointAuthMethod: authMethod,
      // D-TALG-5: snapshot once, outside wire metadata so PUT cannot change it.
      defaultSigningAlg: deps.signer.legacyDefaultAlg,
      ...logoutRecord,
      ...(idTokenAlg ? { idTokenSignedResponseAlg: idTokenAlg } : {}),
      ...(introspectionAlg ? { introspectionSignedResponseAlg: introspectionAlg } : {}),
      ...(jwks ? { tokenEndpointAuthMethod: 'private_key_jwt', jwks } : {}),
      ...(authMethod === 'client_secret_jwt' ? { tokenEndpointAuthMethod: authMethod, clientSecretKey: clientSecretKey ?? undefined } : {}),
      registration: { tokenHash: sha256(regToken), issuedAt: now, metadata },
    };
    await deps.store.saveClient(client);

    return reply.status(201).send({
      client_id: clientId,
      ...(clientSecret === null ? {} : { client_secret: clientSecret, client_secret_expires_at: 0 }),
      registration_access_token: regToken,
      registration_client_uri: `${deps.issuer}/connect/register/${encodeURIComponent(clientId)}`,
      client_id_issued_at: now,
      ...metadata,
    });
  });

  const clientConfigHandler = async (req: FastifyRequest, reply: FastifyReply) => {
    const clientId = (req.params as { client_id: string }).client_id;
    const { record } = await authenticateRegToken(deps, req, clientId);
    return reply.header('cache-control', 'no-store').send({
      client_id: record.clientId,
      client_id_issued_at: record.registration?.issuedAt,
      ...(record.registration?.metadata ?? {}),
    });
  };
  app.get('/connect/register/:client_id', clientConfigHandler);
  app.put('/connect/register/:client_id', async (req, reply) => {
    const clientId = (req.params as { client_id: string }).client_id;
    // Authenticate and validate/normalize the body BEFORE the transaction: a wrong
    // token or a bad body must never take a store write lock / serialized queue slot.
    const { token } = await authenticateRegToken(deps, req, clientId);
    const body = req.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) throw new OAuthError('invalid_client_metadata', 'request body must be a JSON object');
    const meta = body as Record<string, unknown>;
    if (meta.client_id !== undefined && meta.client_id !== clientId) throw new OAuthError('invalid_client_metadata', 'client_id does not match the registration URI');
    const logout = normalizeLogoutRegistration(meta, { allowNullFlags: true });
    const idTokenAlg = normalizeSigningAlg(meta, 'id_token_signed_response_alg', deps.signer.algs());
    const introspectionAlg = normalizeSigningAlg(meta, 'introspection_signed_response_alg', deps.signer.algs());
    const redirectUris = normalizeRedirectUris(meta.redirect_uris, policy);
    if (redirectUris.length === 0) throw new OAuthError('invalid_redirect_uri', 'redirect_uris must not be empty');
    const optional = normalizeOptionalMetadata(meta);
    const omittedMethod = !Object.hasOwn(meta, 'token_endpoint_auth_method') || meta.token_endpoint_auth_method === undefined;
    // Only a private_key_jwt update can rotate keys; jwks is not normalized when the
    // body names another method (the transition check rejects that inside the tx).
    const jwksForPrivateKey = meta.jwks !== undefined && (omittedMethod || meta.token_endpoint_auth_method === 'private_key_jwt');
    const requestedJwks = jwksForPrivateKey ? await normalizeJwks(meta.jwks) : null;
    // Pin the mutation to one transaction snapshot (token re-checked against the record
    // it reads): a concurrent DELETE cannot be resurrected nor a PUT overwritten.
    const updated = await deps.store.transaction(async (tx) => {
      const record = recheckRegToken(await tx.getClient(clientId), token);
      const storedMethod = normalizeAuthMethod(record.tokenEndpointAuthMethod ?? record.registration?.metadata.token_endpoint_auth_method);
      const authMethod = normalizeAuthMethod(omittedMethod ? storedMethod : meta.token_endpoint_auth_method);
      // Switching public<->confidential would need a new secret; not supported on update.
      const wasJwtMethod = storedMethod === 'private_key_jwt' || storedMethod === 'client_secret_jwt';
      const isJwtMethod = authMethod === 'private_key_jwt' || authMethod === 'client_secret_jwt';
      if (wasJwtMethod ? (storedMethod !== authMethod) : isJwtMethod) throw new OAuthError('invalid_client_metadata', 'token_endpoint_auth_method cannot switch to or from a JWT client authentication method on update');
      // Key-authenticated clients are confidential even though they hold no secret hash.
      const wasPublic = !wasJwtMethod && record.clientSecretHash === null;
      if ((authMethod === 'none') !== wasPublic) throw new OAuthError('invalid_client_metadata', 'token_endpoint_auth_method cannot switch between public and confidential');
      const grantTypes = normalizeGrantTypes(meta.grant_types, authMethod, policy);
      const scope = normalizeScope(meta.scope, policy);
      const responseTypes = normalizeResponseTypes(meta.response_types);
      // `null` (or omission) clears inline keys; only a private_key_jwt update keeps them.
      const suppliedJwks = meta.jwks !== undefined && meta.jwks !== null;
      const newJwks = authMethod === 'private_key_jwt' && suppliedJwks ? requestedJwks : null;
      const prev = record.registration ?? { tokenHash: '', issuedAt: 0, metadata: {} as Record<string, unknown> };
      const retainedJwks = authMethod === 'private_key_jwt' && !suppliedJwks ? (prev.metadata.jwks ?? record.jwks) : undefined;
      const committedJwks = newJwks ?? retainedJwks;
      // RFC 7591 §2: jwks_uri must not coexist with inline jwks. Any supplied inline jwks (for
      // any auth method, as on POST) or a retained private_key_jwt key set is a conflict.
      const inlineKeys = newJwks !== null || retainedJwks !== undefined || (meta.jwks !== undefined && meta.jwks !== null);
      if (inlineKeys && optional.jwks_uri !== undefined) throw new OAuthError('invalid_client_metadata', 'jwks and jwks_uri must not both be registered');
      const input: RegMetaInput = {
        redirectUris, authMethod, grantTypes, responseTypes, scope,
        clientName: typeof meta.client_name === 'string' ? meta.client_name : undefined,
        optional, logout: logout.record, idTokenAlg, introspectionAlg,
        jwks: (committedJwks ?? null) as RegMetaInput['jwks'],
      };
      const metadata = buildRegistrationMetadata(input);
      prev.metadata = metadata;
      if (committedJwks) record.jwks = committedJwks as ClientRecord['jwks']; else delete record.jwks;
      record.registration = prev;
      record.tokenEndpointAuthMethod = authMethod;
      record.redirectUris = redirectUris;
      record.grantTypes = grantTypes;
      record.scopes = scope.split(' ').filter((s) => s !== '');
      applyLogoutRecord(record, logout.record);
      delete record.idTokenSignedResponseAlg;
      delete record.introspectionSignedResponseAlg;
      if (idTokenAlg !== undefined && idTokenAlg !== null) record.idTokenSignedResponseAlg = idTokenAlg;
      if (introspectionAlg !== undefined && introspectionAlg !== null) record.introspectionSignedResponseAlg = introspectionAlg;
      // One record feeds both the store and the response: the PUT echoes exactly what it commits.
      const committed = { ...stripUndefined(record), registration: { ...prev, metadata } };
      await tx.saveClient(committed);
      return { record: committed, metadata: committed.registration.metadata };
    });
    return reply.header('cache-control', 'no-store')
      .send({ client_id: updated.record.clientId, client_id_issued_at: updated.record.registration?.issuedAt, ...updated.metadata });
  });
  app.delete('/connect/register/:client_id', async (req, reply) => {
    const clientId = (req.params as { client_id: string }).client_id;
    const { token } = await authenticateRegToken(deps, req, clientId);
    await deps.store.transaction(async (tx) => {
      recheckRegToken(await tx.getClient(clientId), token);
      await tx.deleteClient(clientId);
    });
    return reply.status(204).send();
  });
}

// Fixed dummy digest keeps every eligibility branch's work equal (no timing leak).
const DUMMY_REG_TOKEN_HASH = sha256('dummy-registration-token');

function regTokenMatches(record: ClientRecord | null, token: string): record is ClientRecord & { registration: NonNullable<ClientRecord['registration']> } {
  const eligible = record !== null && record.enabled && record.registration !== undefined && record.registration !== null;
  const target = eligible ? record.registration!.tokenHash : DUMMY_REG_TOKEN_HASH;
  const matches = safeEqual(sha256(token), target);
  return eligible && matches;
}

// Verify the bearer registration token against the stored record; returns it with the token.
async function authenticateRegToken(deps: ExtDeps, req: FastifyRequest, clientId: string): Promise<{ record: ClientRecord; token: string }> {
  const token = bearerToken(req);
  if (!token) throw new OAuthError('invalid_token', 'missing registration_access_token');
  const record = await deps.store.getClient(clientId);
  if (!regTokenMatches(record, token)) throw new OAuthError('invalid_token', 'invalid registration_access_token');
  return { record, token };
}

// Re-check the token inside a write tx (caller authenticated before opening it).
function recheckRegToken(txRecord: ClientRecord | null, token: string): ClientRecord {
  if (!regTokenMatches(txRecord, token)) throw new OAuthError('invalid_token', 'invalid registration_access_token');
  return txRecord;
}

function normalizeRedirectUris(value: unknown, policy: ResolvedRegistrationPolicy): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new OAuthError('invalid_redirect_uri', 'redirect_uris must be an array');
  const uris: string[] = [];
  for (const u of value) {
    if (typeof u !== 'string') throw new OAuthError('invalid_redirect_uri', 'redirect_uris entries must be strings');
    let parsed: URL;
    try {
      parsed = new URL(u);
    } catch {
      throw new OAuthError('invalid_redirect_uri', 'redirect_uri is not an absolute URL');
    }
    // Fragment is never permitted in a redirect URI.
    if (parsed.hash !== '') throw new OAuthError('invalid_redirect_uri', 'redirect_uri must not contain a fragment');
    if (parsed.username !== '' || parsed.password !== '') {
      throw new OAuthError('invalid_redirect_uri', 'redirect_uri must not contain credentials');
    }
    const scheme = parsed.protocol.replace(/:$/, '');
    if (scheme === 'http') {
      // RFC 8252 §7.3: plain http only for IP-literal loopback redirects.
      if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== '[::1]') {
        throw new OAuthError('invalid_redirect_uri', 'http redirect_uri only allowed for 127.0.0.1 or [::1]');
      }
    } else if (UNSAFE_REDIRECT_SCHEMES.has(scheme) || !policy.redirectSchemes.includes(scheme)) {
      throw new OAuthError('invalid_redirect_uri', 'redirect_uri scheme is not permitted');
    }
    uris.push(u);
  }
  return uris;
}

function normalizeAuthMethod(value: unknown): string {
  if (value === undefined) return 'client_secret_basic';
  if (value !== 'client_secret_basic' && value !== 'client_secret_post' && value !== 'none' && value !== 'client_secret_jwt' && value !== 'private_key_jwt') {
    throw new OAuthError('invalid_client_metadata', 'unsupported token_endpoint_auth_method');
  }
  return value;
}

/** Inline public JWKS for private_key_jwt. jwks_uri is not fetched by this server, so it cannot stand in for keys. */
async function normalizeJwks(value: unknown): Promise<{ keys: Array<Record<string, unknown>> }> {
  const bad = (why: string) => new OAuthError('invalid_client_metadata', why);
  if (typeof value !== 'object' || value === null || !Array.isArray((value as { keys?: unknown }).keys)) {
    throw bad('private_key_jwt requires an inline jwks');
  }
  const keys = (value as { keys: unknown[] }).keys;
  if (keys.length === 0) throw bad('jwks must contain at least one key');
  for (const k of keys) {
    if (typeof k !== 'object' || k === null || !('kty' in k) || (k.kty !== 'RSA' && k.kty !== 'EC' && k.kty !== 'AKP')) {
      throw bad('jwks keys must be RSA, EC, or AKP');
    }
    for (const priv of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'oth', 'priv']) if (priv in k) throw bad('jwks must contain public keys only');
  }
  // At least one key must import as a usable public verification key.
  let usable = false;
  for (const k of keys as Array<Record<string, unknown>>) {
    let alg: string | undefined;
    if (k.kty === 'AKP') {
      if (typeof k.alg !== 'string' || !ML_DSA_ALGS.has(k.alg) || !canonicalAkpPub(k.pub, AKP_PUB_BYTES[k.alg]!)) continue;
      alg = k.alg;
    } else {
      alg = k.kty === 'RSA' ? 'RS256' : k.crv === 'P-256' ? 'ES256' : undefined;
    }
    if (!alg || (k.alg !== undefined && k.alg !== alg) || (k.use !== undefined && k.use !== 'sig')) continue;
    // RFC 7517 §4.3: a supplied key_ops restricts what the key may do. importJWK honours it, so a
    // key that omits 'verify' (notably key_ops: []) imports without verify usage and can never
    // authenticate an assertion; it must not satisfy the usable-key requirement.
    if (k.key_ops !== undefined && !(Array.isArray(k.key_ops) && k.key_ops.includes('verify'))) continue;
    // RSA moduli under 2048 bits are not acceptable verification keys.
    if (alg === 'RS256' && (typeof k.n !== 'string' || Buffer.from(k.n, 'base64url').length < 256)) continue;
    try { await importJWK(k as unknown as JWK, alg); usable = true; break; } catch { /* unusable key */ }
  }
  if (!usable) throw bad('jwks must contain at least one usable RS256, ES256, or ML-DSA public key');
  return { keys: keys as Array<Record<string, unknown>> };
}

function normalizeGrantTypes(value: unknown, authMethod: string, policy: ResolvedRegistrationPolicy): string[] {
  const known = ['authorization_code', 'refresh_token', 'client_credentials', DEVICE_GRANT_TYPE, DEVICE_GRANT_TYPE_ALIAS, JWT_BEARER_GRANT_TYPE];
  if (value === undefined) {
    const out = ['authorization_code'];
    if (authMethod !== 'none') out.push('refresh_token');
    return out.filter((g) => policy.grantTypes.includes(g));
  }
  if (!Array.isArray(value)) throw new OAuthError('invalid_client_metadata', 'grant_types must be an array');
  const out: string[] = [];
  for (const g of value) {
    if (typeof g !== 'string' || !known.includes(g) || !policy.grantTypes.includes(g)) {
      throw new OAuthError('invalid_client_metadata', `unsupported grant_type: ${String(g)}`);
    }
    out.push(g);
  }
  return out;
}

function normalizeResponseTypes(value: unknown): string[] {
  if (value === undefined) return ['code'];
  if (!Array.isArray(value)) throw new OAuthError('invalid_client_metadata', 'response_types must be an array');
  const out: string[] = [];
  for (const g of value) {
    if (g !== 'code') throw new OAuthError('invalid_client_metadata', `unsupported response_type: ${String(g)}`);
    out.push(g);
  }
  return out;
}

function normalizeScope(value: unknown, policy: ResolvedRegistrationPolicy): string {
  if (value === undefined) return policy.scopes.includes('openid') ? 'openid' : '';
  if (typeof value !== 'string') throw new OAuthError('invalid_client_metadata', 'scope must be a string');
  const scope = value.trim();
  // Unknown is refused: every requested scope must be on the operator's allow-list.
  for (const s of scope.split(' ').filter((x) => x !== '')) {
    if (!policy.scopes.includes(s)) throw new OAuthError('invalid_client_metadata', `scope is not permitted: ${s}`);
  }
  return scope;
}
