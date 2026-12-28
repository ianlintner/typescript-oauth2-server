import { importJWK, jwtVerify } from 'jose';
import { candidateKeys } from './jwks.js';
import { OAuthError } from './errors.js';
import { redirectUriMatches } from './redirect-uri.js';
import type { ClientRecord } from './ports.js';

export const REQUEST_OBJECT_SIGNING_ALGS = ['RS256', 'ES256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

/** RFC 9396 §2/§5: authorization_details must be a JSON array of typed objects with well-formed common fields. */
const RAR_STRING_ARRAY_FIELDS = ['locations', 'actions', 'datatypes', 'privileges'] as const;
/** Bound serialized details: an oversized claim would mint a token over the server's 64 KiB limit. */
const RAR_MAX_BYTES = 8 * 1024;
export function parseAuthorizationDetails(raw: string | undefined, allowedTypes: readonly string[] | undefined): unknown[] | undefined {
  if (raw === undefined) return undefined;
  if (Buffer.byteLength(raw, 'utf8') > RAR_MAX_BYTES) {
    throw new OAuthError('invalid_authorization_details', 'authorization_details is too large');
  }
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { throw new OAuthError('invalid_authorization_details', 'authorization_details is not valid JSON'); }
  if (!Array.isArray(parsed) || parsed.length === 0 ||
      parsed.some((entry) => entry === null || typeof entry !== 'object' || Array.isArray(entry) ||
        typeof (entry as { type?: unknown }).type !== 'string' ||
        (entry as { type: string }).type.length === 0 ||
        !allowedTypes?.includes((entry as { type: string }).type))) {
    throw new OAuthError('invalid_authorization_details', 'authorization_details contains an unsupported type');
  }
  // RFC 9396 §2.2/§5: common fields, when present, must have the specified JSON types.
  for (const entry of parsed as Record<string, unknown>[]) {
    for (const field of RAR_STRING_ARRAY_FIELDS) {
      const value = entry[field];
      if (value !== undefined && (!Array.isArray(value) || value.some((item) => typeof item !== 'string'))) {
        throw new OAuthError('invalid_authorization_details', `authorization_details '${field}' must be an array of strings`);
      }
    }
    if (entry.identifier !== undefined && typeof entry.identifier !== 'string') {
      throw new OAuthError('invalid_authorization_details', "authorization_details 'identifier' must be a string");
    }
  }
  return parsed;
}

/** A parsed JSON object that is not null and not an array (a JOSE header or JWT claim set). */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeJar(request: string): { header: Record<string, unknown>; claims: Record<string, unknown>; signature: string } {
  const parts = request.split('.');
  const invalid = () => new OAuthError('invalid_request_object', 'JAR request is not a valid JWT (expected header.payload.signature)');
  if (parts.length !== 3 || parts[0] === '' || parts[1] === '') throw invalid();
  let header: unknown, claims: unknown;
  try {
    header = JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8'));
  } catch { throw invalid(); }
  // JSON `null`/arrays parse but are not objects: reject, never TypeError/500.
  if (!isPlainObject(header) || !isPlainObject(claims)) throw invalid();
  return { header, claims, signature: parts[2]! };
}

const JAR_CLAIM_KEYS = ['response_type', 'response_mode', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce',
  'code_challenge', 'code_challenge_method', 'authorization_details', 'claims', 'acr_values', 'resource',
  'prompt', 'max_age', 'login_hint'] as const;

/**
 * RFC 9101 §4: verify the request object and return its authorization parameters.
 * `alg=none` is rejected unconditionally for every client (public and confidential);
 * asymmetric JARs are verified against the client's registered inline JWKS.
 * HS256 cannot be mirrored: this port stores only a hash of the client secret and
 * never has the plaintext at the authorization endpoint.
 */
export async function verifyJar(request: string, client: ClientRecord, authorizationEndpoint: string, now: number): Promise<Record<string, string>> {
  const { header, claims } = decodeJar(request);
  const alg = header.alg;
  // RFC 9101 §4: unsigned request objects are never accepted. Check this before
  // any claim check so malformed/unsigned JARs always get the same non-redirectable
  // invalid_request_object, independent of the client's authentication method.
  if (typeof alg === 'string' && alg.toLowerCase() === 'none') {
    throw new OAuthError('invalid_request_object', 'unsigned (alg=none) request objects are not allowed');
  }
  // RFC 9101 §4: a request object must not itself carry a request object.
  if (claims.request !== undefined || claims.request_uri !== undefined) {
    throw new OAuthError('invalid_request_object', 'a request object must not contain nested request or request_uri claims');
  }
  // RFC 9101 §4/§6.2: exp is the replay bound. `iat` and `typ` remain optional
  // for backwards compatibility with existing request-object senders (RFC 9101
  // does not require them); the signed iss/aud/exp checks below still bind each
  // object to this client and endpoint. A captured request= URL is therefore
  // valid only until exp, and an object with nested request/request_uri is
  // never accepted (checked above).
  const iss = claims.iss;
  if (typeof iss !== 'string' || iss !== client.clientId) {
    throw new OAuthError('invalid_request_object', "JAR 'iss' claim must equal client_id");
  }
  // RFC 9101 §4: exp is a NumericDate (an integer number of seconds since the epoch).
  const exp = claims.exp;
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= now) {
    throw new OAuthError('invalid_request_object', "JAR 'exp' claim is missing or expired");
  }
  // RFC 9101 §4.2: aud must identify the authorization endpoint, for every alg.
  // Every audience entry must itself be a string: a mixed-type array is malformed.
  const aud = claims.aud;
  if (aud !== undefined && typeof aud !== 'string' &&
      (!Array.isArray(aud) || aud.some((entry) => typeof entry !== 'string'))) {
    throw new OAuthError('invalid_request_object', "JAR 'aud' claim must be a string or an array of strings");
  }
  const audiences = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : [];
  if (!audiences.includes(authorizationEndpoint)) {
    throw new OAuthError('invalid_request_object', "JAR 'aud' claim must be the authorization endpoint");
  }

  if (typeof alg === 'string' && (REQUEST_OBJECT_SIGNING_ALGS as readonly string[]).includes(alg)) {
    // A `kid` that is present but not a string is not "no kid": it cannot select
    // a key, so it is a malformed request object rather than a fallback search.
    if (header.kid !== undefined && typeof header.kid !== 'string') {
      throw new OAuthError('invalid_request_object', "JAR 'kid' header must be a string");
    }
    const keys = candidateKeys(client.jwks ?? undefined, alg, header.kid);
    if (keys.length === 0) throw new OAuthError('invalid_request_object', 'No matching kid in client JWKS for JAR');
    let verified = false;
    for (const key of keys) {
      try {
        const keyLike = await importJWK(key, alg);
        await jwtVerify(request, keyLike, { algorithms: [alg], audience: authorizationEndpoint, issuer: client.clientId, currentDate: new Date(now * 1000) });
        verified = true;
        break;
      } catch { /* try the next candidate key */ }
    }
    if (!verified) throw new OAuthError('invalid_request_object', 'JAR signature verification failed');
  } else {
    throw new OAuthError('invalid_request_object', `Unsupported alg '${String(alg)}' for JAR`);
  }

  // Authorization parameters carried in a request object have per-claim JSON
  // types (RFC 9101 §4). Most are strings. Two claims need special handling:
  //   max_age                -> JSON number  (RFC 9101 §4, e.g. 86400), normalized
  //                             to its decimal string so the session-age check in
  //                             oauth.ts applies.
  //   authorization_details  -> JSON array (RFC 9396 §2), also accepted as a
  //                             pre-serialized string (the outer query form).
  // Everything else — including `resource` (RFC 8707 §2.1) and `claims` (OIDC
  // Core §5.5) — has no consumer in this SUT's authorize pipeline, so a native
  // array/object form is rejected loudly rather than silently dropped.
  const merged: Record<string, string> = {};
  for (const key of JAR_CLAIM_KEYS) {
    const value = claims[key];
    if (value === undefined) continue;
    if (key === 'authorization_details') {
      // Never hard-reject here: native arrays/objects are serialized and handed
      // to parseAuthorizationDetails in oauth.ts, which reports the canonical
      // invalid_authorization_details through the selected response mode (with
      // state and iss) rather than a bare invalid_request.
      merged[key] = typeof value === 'string' ? value : JSON.stringify(value);
      continue;
    }
    if (key === 'max_age') {
      // RFC 9101 §4: numerical values are JSON numbers (e.g. 86400). Normalize a
      // safe JSON integer to its decimal string so oauth.ts's /^\d+$/ session-age
      // check actually applies. Number.isSafeInteger rejects 1e21 (which would
      // stringify in exponent notation) and any fractional value, keeping the
      // decimal-string guarantee. A decimal-string form (outer query parameter)
      // is also tolerated only when the value is a safe integer: an oversized
      // digit string (e.g. 400 digits) would otherwise pass the regex and become
      // Infinity or lose precision when converted to a number.
      if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) merged[key] = String(value);
      else if (typeof value === 'string' && /^\d+$/.test(value) && Number.isSafeInteger(Number(value))) merged[key] = value;
      else throw new OAuthError('invalid_request_object', `JAR 'max_age' claim must be a non-negative integer`);
      continue;
    }
    // Everything else is a plain string authorization parameter. A non-string
    // claim (e.g. response_mode=["form_post"] or =123, claims={}, resource=[..])
    // is a malformed request, not a value to silently drop — dropping it would
    // fall back to query delivery and expose codes through an unintended channel.
    if (typeof value !== 'string') {
      throw new OAuthError('invalid_request_object', `JAR '${key}' claim must be a string`);
    }
    merged[key] = value;
  }
  return merged;
}

/**
 * RFC 9101 §6.3: signed claims are the sole source of authorization parameters.
 * Outer client_id/redirect_uri locate the client and must agree with signed values.
 */
export function mergeJarParams(params: URLSearchParams, jarClaims: Record<string, string>, client: ClientRecord): URLSearchParams {
  if (jarClaims.client_id !== undefined && jarClaims.client_id !== client.clientId) {
    // Deliberately 'invalid_request': RFC 9101 §6.3 and the pinned conformance
    // scenario extended-grants.jar/client-id-match require this class; only
    // malformed/unsigned JAR claim failures use 'invalid_request_object'.
    throw new OAuthError('invalid_request', "JAR 'iss' claim must equal client_id");
  }
  const outerClientId = singleParam(params, 'client_id');
  if (outerClientId !== undefined && outerClientId !== client.clientId) {
    throw new OAuthError('invalid_request', 'JAR client_id does not match the outer request');
  }
  // RFC 9101 §4/§6.3: client_id is a required claim of the request object. The
  // outer query parameter only selects which client must have signed the object;
  // it never supplies a missing signed value.
  const signedClientId = jarClaims.client_id;
  if (signedClientId === undefined) {
    throw new OAuthError('invalid_request', "JAR 'client_id' claim is required");
  }
  const signedRedirect = jarClaims.redirect_uri;
  if (signedRedirect === undefined) {
    throw new OAuthError('invalid_request', "JAR 'redirect_uri' claim is required");
  }
  // The loopback exception belongs only to matching the signed redirect_uri
  // against the registered list. A duplicate supplied in the outer query must
  // equal the signed value exactly, or two different ports would be accepted.
  if (!redirectUriMatches(client.redirectUris, signedRedirect)) {
    throw new OAuthError('invalid_request_object', 'JAR redirect_uri is not registered for this client');
  }
  const outerRedirect = singleParam(params, 'redirect_uri');
  if (outerRedirect !== undefined && outerRedirect !== signedRedirect) {
    throw new OAuthError('invalid_request_object', 'JAR redirect_uri does not match the outer request');
  }
  const merged = new URLSearchParams();
  merged.set('client_id', signedClientId);
  merged.set('redirect_uri', signedRedirect);
  for (const [key, value] of Object.entries(jarClaims)) merged.set(key, value);
  return merged;
}

function singleParam(params: URLSearchParams, key: string): string | undefined {
  const values = params.getAll(key);
  return values.length === 1 ? values[0] : undefined;
}
