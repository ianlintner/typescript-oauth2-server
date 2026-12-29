import { createPublicKey, type webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parse as parseYaml } from 'yaml';
import { logoutUriError } from '../redirect-uri.js';
import { hashClientSecret, sealClientHmacSecret, unsealClientHmacSecret, verifyClientSecret } from '../client-auth.js';
import type { ClientRecord, Jwks, Store } from '../ports.js';

/** Validated, normalized conformance seed (contract/sut-interface.md §2, schemas/seed.schema.json). */
export interface SeedClient {
  clientId: string;
  /** Plaintext only until applySeed hashes it; null for public clients. */
  clientSecret: string | null;
  /** Registered RFC 7591 method, when the seed names one explicitly. */
  tokenEndpointAuthMethod?: string | undefined;
  /** private_key_jwt only: the client's public JWKS (RFC 7523 §2.2). */
  jwks?: Jwks | undefined;
  redirectUris: string[];
  grantTypes: string[];
  scopes: string[];
  /** RFC 8693 delegation allow-list (client_ids). */
  allowedActors?: string[];
  /** OIDC logout client metadata (T-LOGOUT ticket 1). */
  postLogoutRedirectUris?: string[];
  backchannelLogoutUri?: string | null;
  backchannelLogoutSessionRequired?: boolean;
  frontchannelLogoutUri?: string | null;
  frontchannelLogoutSessionRequired?: boolean;
  /** OIDC Registration §2; validated against the configured keyring before startup. */
  idTokenSignedResponseAlg?: string;
  /** RFC 9701 §6; stored only in this slice. */
  introspectionSignedResponseAlg?: string;
}
export interface SeedUser {
  username: string;
  password: string;
  autoApproveClients: string[];
  acrLevels?: string[] | undefined;
  email?: string | undefined;
}
export interface SeedSigningKey {
  kid: string;
  alg: string;
}
/** RFC 9728 §3.1 path-insertion registry entry from the conformance seed. */
export interface SeedProtectedResource {
  resource: string;
  scopesSupported?: string[] | undefined;
  /**
   * Seeded RFC 8707 client allow-list (contract §2b). Validated fail-closed
   * here (§5: unknown/duplicate/whitespace entries throw SeedError; `[]` is the
   * explicit empty allow-list) and retained for the serialized T-11.6
   * `protected-resource-registry` capability. Not enforced at runtime this
   * slice: B2 forbids advertising the capability, so §2b:32 leaves the field
   * semantically inert (RFC 8707 §2.2 open-URI default).
   */
  allowedClients?: string[] | undefined;
}
export interface Seed {
  issuer: string;
  clients: SeedClient[];
  users: SeedUser[];
  signingKeys: SeedSigningKey[];
  protectedResources: SeedProtectedResource[];
}

export class SeedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SeedError';
  }
}

/**
 * Diagnostic for a rejected seed value. Never serializes the value: a cyclic
 * collection would make JSON.stringify throw a TypeError instead of SeedError,
 * and echoing rejected content copies credential data into the message startup
 * prints to stderr. `undefined` is spelled out for existing diagnostics.
 */
function describe(v: unknown): string {
  if (v === undefined || v === null) return String(v);
  if (typeof v === 'number') return Number.isInteger(v) ? `the integer ${v}` : 'a non-integer number';
  if (typeof v === 'string') return 'a string';
  return Array.isArray(v) ? 'an array' : typeof v === 'object' ? 'an object' : `a ${typeof v}`;
}

const MAX_DOCUMENT_BYTES = 1024 * 1024;
const DEFAULT_SCOPES = ['openid', 'read'];
const DEFAULT_GRANT_TYPES = ['authorization_code'];
const GRANT_TYPES = new Set([
  'authorization_code',
  'refresh_token',
  'client_credentials',
  'urn:ietf:params:oauth:grant-type:device_code',
  'urn:ietf:params:oauth:grant-type:jwt-bearer',
  'urn:ietf:params:oauth:grant-type:token-exchange',
]);
const AUTH_METHODS = new Set(['none', 'client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt']);
const ALG_RE = /^(RS|ES|PS|HS)[0-9]{3}$|^EdDSA$/;
/**
 * D-TALG-1: issuer signing algorithms this server can provision in conformance
 * mode. `HS*` appears only in the seed *shape* (contract §2d legacy set) and is
 * rejected here, never silently dropped or substituted.
 */
const PROVISIONABLE_ALGS: ReadonlySet<string> = new Set([
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512', 'EdDSA',
]);

type Obj = Record<string, unknown>;

function fail(message: string): never {
  throw new SeedError(message);
}

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function obj(v: unknown, where: string): Obj {
  if (!isObj(v)) fail(`${where} must be an object`);
  return v;
}

function onlyKeys(o: Obj, allowed: readonly string[], where: string): void {
  for (const key of Object.keys(o)) {
    if (!allowed.includes(key)) fail(`${where}: unknown property ${JSON.stringify(key)}`);
  }
}

function str(o: Obj, key: string, where: string): string {
  const v = o[key];
  if (typeof v !== 'string' || v === '') fail(`${where}: ${key} must be a nonempty string`);
  return v;
}

function optStr(o: Obj, key: string, where: string): string | undefined {
  return o[key] === undefined ? undefined : str(o, key, where);
}

function strArray(o: Obj, key: string, where: string, opts: { min?: number } = {}): string[] {
  const v = o[key];
  if (!Array.isArray(v)) fail(`${where}: ${key} must be an array`);
  if (opts.min !== undefined && v.length < opts.min) fail(`${where}: ${key} must have at least ${opts.min} item(s)`);
  for (const item of v) if (typeof item !== 'string') fail(`${where}: ${key} entries must be strings`);
  return v as string[];
}

/**
 * A seed jwks entry is persisted as client metadata and later handed to the
 * verifier, so it must be a complete *public* verification key:
 *  - no private or symmetric material (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`),
 *  - a public asymmetric kty (never `oct`),
 *  - the public parameters the verifier needs (RFC 7518 §6.2 EC / §6.3 RSA).
 * Anything else would either leak a secret into storage or pass startup and then
 * silently fail every client assertion, so both cases fail here.
 */
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as const;
const PUBLIC_JWK_MEMBERS = ['kty', 'kid', 'use', 'alg', 'key_ops', 'x5c', 'x5t', 'x5t#S256', 'x5u', 'crv', 'x', 'y', 'n', 'e'];
const EC_COORDINATE_BYTES: Record<string, number> = { 'P-256': 32, 'P-384': 48, 'P-521': 66 };
const EC_CURVES = new Set(Object.keys(EC_COORDINATE_BYTES));
const MIN_RSA_MODULUS_BYTES = 256; // RFC 7518 §3.3: RSA keys of at least 2048 bits

function isBase64Url(v: unknown, minBytes = 1): boolean {
  if (typeof v !== 'string' || v === '' || !/^[A-Za-z0-9_-]+$/.test(v)) return false;
  const decoded = Buffer.from(v, 'base64url');
  return decoded.byteLength >= minBytes && decoded.toString('base64url').replace(/=+$/, '') === v.replace(/=+$/, '');
}

function checkVerificationKey(k: Obj, where: string): Obj {
  for (const member of PRIVATE_JWK_MEMBERS) {
    if (k[member] !== undefined) {
      fail(`${where}: must carry public key material only (${JSON.stringify(member)} is private or symmetric)`);
    }
  }
  for (const member of Object.keys(k)) {
    if (!PUBLIC_JWK_MEMBERS.includes(member)) fail(`${where}: unknown property ${JSON.stringify(member)}`);
  }
  const kty = k.kty;
  if (kty === 'oct') fail(`${where}: a symmetric key cannot be a client assertion verification key`);
  if (typeof kty !== 'string') fail(`${where}: unsupported kty ${describe(kty)}`);
  if (kty === 'EC') {
    if (typeof k.crv !== 'string' || !EC_CURVES.has(k.crv)) fail(`${where}: EC key needs crv P-256, P-384 or P-521`);
    // The reference accepts RS/ES/PS for assertions; these are the EC curves we can actually verify against.
    if (!isBase64Url(k.x, 1) || !isBase64Url(k.y, 1)) fail(`${where}: EC key needs base64url x and y`);
    // RFC 7518 §6.2.1.2/3: coordinates are the full curve field size, zero-padded.
    const size = EC_COORDINATE_BYTES[k.crv] as number;
    if (Buffer.from(k.x as string, 'base64url').byteLength !== size || Buffer.from(k.y as string, 'base64url').byteLength !== size) {
      fail(`${where}: EC ${k.crv} x and y must be ${size} bytes`);
    }
  } else if (kty === 'RSA') {
    if (!isBase64Url(k.n, MIN_RSA_MODULUS_BYTES)) fail(`${where}: RSA key needs n of at least 2048 bits`);
    if (!isBase64Url(k.e)) fail(`${where}: RSA key needs base64url e`);
    // Node's JWK import does not validate RSA parameters: reject a zero/even modulus or an unusable exponent here.
    const n = Buffer.from(k.n as string, 'base64url');
    const e = Buffer.from(k.e as string, 'base64url');
    if (n[0] === 0 || (n[n.length - 1]! & 1) === 0) fail(`${where}: RSA n must be an odd modulus with no leading zero bytes`);
    if (e.every((b) => b === 0) || (e[e.length - 1]! & 1) === 0 || (e.length === 1 && e[0] === 1)) fail(`${where}: RSA e must be an odd exponent of at least 3`);
  } else {
    fail(`${where}: unsupported kty ${describe(kty)} (only EC or RSA)`);
  }
  // A real import catches what the shape checks cannot (off-curve points, unusable RSA parameters):
  // such a key would pass startup and then silently fail every assertion.
  try {
    createPublicKey({ key: k as unknown as webcrypto.JsonWebKey, format: 'jwk' });
  } catch {
    fail(`${where}: not a valid public key (cannot be imported)`);
  }
  if (k.alg !== undefined && (typeof k.alg !== 'string' || !ALG_RE.test(k.alg))) fail(`${where}: alg is not a recognized JWS algorithm`);
  if (k.use !== undefined && k.use !== 'sig') fail(`${where}: use must be "sig"`);
  if (k.kid !== undefined && (typeof k.kid !== 'string' || k.kid === '')) fail(`${where}: kid must be a nonempty string`);
  return k;
}

function parseLogoutUri(value: unknown, field: string, where: string): string {
  const reason = logoutUriError(value);
  if (reason !== null) fail(`${where}: ${field} ${reason}`);
  return value as string;
}

function parseLogoutRedirectUris(value: unknown, where: string): string[] {
  if (!Array.isArray(value)) fail(`${where}: post_logout_redirect_uris must be an array`);
  return (value as unknown[]).map((entry, i) => parseLogoutUri(entry, `post_logout_redirect_uris[${i}]`, where));
}

function parseSessionRequired(value: unknown, field: string, where: string): boolean {
  if (typeof value !== 'boolean') fail(`${where}: ${field} must be a boolean`);
  return value as boolean;
}

function parseClient(raw: unknown, index: number): SeedClient {
  const at = `clients[${index}]`;
  const c = obj(raw, at);
  // Contract v2 additions the server does not implement yet are tolerated as
  // inert metadata so the pinned seed can boot; they are not acted upon.
  onlyKeys(c, ['client_id', 'name', 'client_secret', 'token_endpoint_auth_method', 'public', 'redirect_uris', 'scopes', 'grant_types', 'jwks', 'allowed_actors', 'post_logout_redirect_uris', 'backchannel_logout_uri', 'backchannel_logout_session_required', 'frontchannel_logout_uri', 'frontchannel_logout_session_required', 'tls_client_auth_subject_dn', 'tls_client_certificate_bound_access_tokens', 'introspection_signed_response_alg', 'id_token_signed_response_alg'], at);
  const clientId = str(c, 'client_id', at);
  const where = `client ${JSON.stringify(clientId)}`;
  optStr(c, 'name', where);
  const secret = optStr(c, 'client_secret', where) ?? null;
  const method = optStr(c, 'token_endpoint_auth_method', where);
  // tls_client_auth is a contract-v2 method this server does not implement;
  // tolerate the seeded entry as inert so unrelated profiles can run.
  const inertTlsClient = method === 'tls_client_auth';
  if (method !== undefined && !AUTH_METHODS.has(method) && !inertTlsClient) fail(`${where}: token_endpoint_auth_method ${JSON.stringify(method)} is not supported`);
  if (c.public !== undefined && typeof c.public !== 'boolean') fail(`${where}: public must be a boolean`);
  const isPublic = c.public === true;

  let jwks: Jwks | undefined;
  if (method === 'private_key_jwt') {
    if (isPublic) fail(`${where}: a public client cannot use private_key_jwt`);
    if (secret !== null) fail(`${where}: a private_key_jwt client must not carry a client_secret`);
    const raw = c.jwks;
    if (!isObj(raw) || !Array.isArray(raw.keys) || raw.keys.length === 0 || !raw.keys.every(isObj)) {
      fail(`${where}: private_key_jwt needs jwks with at least one key`);
    }
    jwks = { keys: raw.keys.map((key, i) => checkVerificationKey(obj(key, `${where}: jwks.keys[${i}]`), `${where}: jwks.keys[${i}]`)) };
  } else if (c.jwks !== undefined) {
    fail(`${where}: jwks is only valid with token_endpoint_auth_method private_key_jwt`);
  } else if (isPublic) {
    if (secret !== null) fail(`${where}: a public client must not carry a secret`);
    if (method !== undefined && method !== 'none') fail(`${where}: a public client must use method none`);
  } else if (inertTlsClient) {
    // No secret by design (RFC 8705 cert is the credential). Stored as a
    // secretless confidential client; requests using it fail client auth.
  } else {
    if (secret === null) fail(`${where}: a confidential client needs client_secret (or set public: true)`);
    if (method === 'none') fail(`${where}: method none is only valid for a public client`);
  }

  const redirectUris = strArray(c, 'redirect_uris', where, { min: 1 });
  for (const uri of redirectUris) {
    if (uri === '') fail(`${where}: redirect_uris entries must be nonempty`);
    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      fail(`${where}: redirect_uri ${JSON.stringify(uri)} is not an absolute URI`);
    }
    if (parsed.hash !== '' || uri.includes('#')) fail(`${where}: redirect_uri ${JSON.stringify(uri)} must not contain a fragment`);
  }

  const scopes = c.scopes === undefined ? [...DEFAULT_SCOPES] : strArray(c, 'scopes', where);
  for (const scope of scopes) {
    if (scope === '' || /\s/.test(scope)) fail(`${where}: invalid scope entry`);
  }
  const grantTypes = c.grant_types === undefined ? [...DEFAULT_GRANT_TYPES] : strArray(c, 'grant_types', where);
  for (const grant of grantTypes) {
    if (!GRANT_TYPES.has(grant)) fail(`${where}: unsupported grant type`);
  }
  const allowedActors = c.allowed_actors === undefined ? undefined : strArray(c, 'allowed_actors', where);
  if (allowedActors?.some((a) => a === '')) fail(`${where}: allowed_actors entries must be nonempty`);
  const signingAlgs: Record<string, string | undefined> = {};
  for (const field of ['id_token_signed_response_alg', 'introspection_signed_response_alg'] as const) {
    if (c[field] !== undefined) {
      const alg = c[field];
      if (typeof alg !== 'string' || !ALG_RE.test(alg)) fail(`${where}: ${field} must be a recognized JWS algorithm`);
      signingAlgs[field] = alg;
    }
  }
  const postLogoutRedirectUris = c.post_logout_redirect_uris === undefined ? undefined : parseLogoutRedirectUris(c.post_logout_redirect_uris, where);
  const backchannelLogoutUri = c.backchannel_logout_uri === undefined ? undefined : parseLogoutUri(c.backchannel_logout_uri, 'backchannel_logout_uri', where);
  const frontchannelLogoutUri = c.frontchannel_logout_uri === undefined ? undefined : parseLogoutUri(c.frontchannel_logout_uri, 'frontchannel_logout_uri', where);
  const backchannelLogoutSessionRequired = c.backchannel_logout_session_required === undefined ? undefined : parseSessionRequired(c.backchannel_logout_session_required, 'backchannel_logout_session_required', where);
  const frontchannelLogoutSessionRequired = c.frontchannel_logout_session_required === undefined ? undefined : parseSessionRequired(c.frontchannel_logout_session_required, 'frontchannel_logout_session_required', where);
  return {
    clientId, clientSecret: secret, ...(method ? { tokenEndpointAuthMethod: method } : {}), redirectUris, grantTypes, scopes, ...(jwks ? { jwks } : {}), ...(allowedActors ? { allowedActors } : {}),
    ...(signingAlgs.id_token_signed_response_alg ? { idTokenSignedResponseAlg: signingAlgs.id_token_signed_response_alg } : {}),
    ...(signingAlgs.introspection_signed_response_alg ? { introspectionSignedResponseAlg: signingAlgs.introspection_signed_response_alg } : {}),
    ...(postLogoutRedirectUris ? { postLogoutRedirectUris } : {}), ...(backchannelLogoutUri !== undefined ? { backchannelLogoutUri } : {}), ...(backchannelLogoutSessionRequired !== undefined ? { backchannelLogoutSessionRequired } : {}), ...(frontchannelLogoutUri !== undefined ? { frontchannelLogoutUri } : {}), ...(frontchannelLogoutSessionRequired !== undefined ? { frontchannelLogoutSessionRequired } : {}) };
}

/** Shared unique/nonempty/no-whitespace list check used by seed arrays. */
function uniqueStrings(values: string[], where: string, key: string, ids?: ReadonlySet<string>): string[] {
  const seen = new Set<string>();
  for (const value of values) {
    if (value === '' || /\s/.test(value) || seen.has(value)) fail(`${where}: invalid ${key} entry`);
    if (ids && !ids.has(value)) fail(`${where}: ${key} names an unknown client`);
    seen.add(value);
  }
  return values;
}

/**
 * Strict RFC 9728 §3.1 registry parsing. `scopes` is the contract's seed key
 * (sut-interface §2b); `scopes_supported` is the metadata-named spelling.
 * Both map to the same validated list; every other property fails closed.
 */
function parseProtectedResources(raw: unknown, clientIds: ReadonlySet<string>): SeedProtectedResource[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) fail('seed: protected_resources must be an array');
  const resources = new Set<string>();
  const pathKeys = new Set<string>();
  return raw.map((item, i): SeedProtectedResource => {
    const at = `protected_resources[${i}]`;
    const pr = obj(item, at);
    onlyKeys(pr, ['resource', 'scopes', 'scopes_supported', 'allowed_clients'], at);
    const resource = str(pr, 'resource', at);
    let url: URL;
    try { url = new URL(resource); } catch { fail(`${at}: resource ${JSON.stringify(resource)} is not a valid URL`); }
    const rawPath = resource.replace(/^https?:\/\/[^/?#]*/i, '').split(/[?#]/)[0] ?? '';
    if (!/^https?:\/\//.test(resource) || url!.hash !== '' || resource.includes('#') || url!.search !== ''
      || resource.includes('?') || url!.username || url!.password || url!.pathname === '/' || url!.pathname === ''
      || rawPath.split('/').slice(1).some((s) => s === '' || s === '.' || s === '..' || /%2e|%2f|%5c/i.test(s))) {
      fail(`${at}: resource must be an http(s) URL with a nonempty path, no query/fragment and no dot or empty segments`);
    }
    const pathKey = url!.pathname.slice(1);
    if (resources.has(resource)) fail(`seed: duplicate protected resource ${JSON.stringify(resource)}`);
    if (pathKeys.has(pathKey)) fail(`seed: duplicate protected resource path ${JSON.stringify(pathKey)}`);
    resources.add(resource);
    pathKeys.add(pathKey);
    let scopesSupported: string[] | undefined;
    if (pr.scopes !== undefined || pr.scopes_supported !== undefined) {
      // `scopes` is the contract spelling; `scopes_supported` is tolerated
      // because the card spec names the metadata spelling in seeds.
      const key = pr.scopes !== undefined ? 'scopes' : 'scopes_supported';
      scopesSupported = uniqueStrings(strArray(pr, key, at), at, key);
    }
    const allowedClients = pr.allowed_clients === undefined ? undefined : uniqueStrings(strArray(pr, 'allowed_clients', at), at, 'allowed_clients', clientIds);
    return { resource, ...(scopesSupported ? { scopesSupported } : {}), ...(allowedClients ? { allowedClients } : {}) };
  });
}

/** Parse and validate a YAML or JSON seed document. Any defect throws SeedError: no partial seed, no defaults for invalid input. */
export function parseSeed(text: string): Seed {
  if (Buffer.byteLength(text, 'utf8') > MAX_DOCUMENT_BYTES) fail('seed document is too large');
  let doc: unknown;
  try {
    doc = parseYaml(text);
  } catch (err) {
    fail(`seed document is not valid YAML/JSON: ${err instanceof Error ? err.message.split('\n')[0] : 'parse error'}`);
  }
  const root = obj(doc, 'seed document');
  onlyKeys(root, ['seed_version', 'issuer', 'signingKeys', 'clients', 'users', 'mtls', 'protected_resources'], 'seed');
  // D-SEED-1 (contract/sut-interface.md §2e): seed_version is optional; when
  // present it must be the integer 1. Omission is treated as 1.
  if (root.seed_version !== undefined
    && (typeof root.seed_version !== 'number' || !Number.isInteger(root.seed_version) || root.seed_version !== 1)) {
    fail(`seed: seed_version must be the integer 1 when present, got ${describe(root.seed_version)}`);
  }

  const issuer = str(root, 'issuer', 'seed');
  if (!/^https?:\/\//.test(issuer)) fail('seed: issuer must be an http(s) URL');
  try {
    new URL(issuer);
  } catch {
    fail('seed: issuer must be a valid URL');
  }
  // RFC 8414/9207: the issuer is compared as a string; the SUT must not normalize it.
  if (issuer.endsWith('/')) fail("seed: issuer must not end with '/'");

  const rawClients = root.clients;
  if (!Array.isArray(rawClients) || rawClients.length === 0) fail('seed: clients must be a nonempty array');
  const clients = rawClients.map(parseClient);
  const clientIds = new Set<string>();
  for (const c of clients) {
    if (clientIds.has(c.clientId)) fail(`seed: duplicate client_id ${JSON.stringify(c.clientId)}`);
    clientIds.add(c.clientId);
  }

  const rawUsers = root.users;
  if (!Array.isArray(rawUsers) || rawUsers.length === 0) fail('seed: users must be a nonempty array');
  const usernames = new Set<string>();
  const users = rawUsers.map((raw, i): SeedUser => {
    const at = `users[${i}]`;
    const u = obj(raw, at);
    onlyKeys(u, ['username', 'password', 'email', 'scopes', 'auto_approve_clients', 'acr_levels'], at);
    const username = str(u, 'username', at);
    const where = `user ${JSON.stringify(username)}`;
    const password = str(u, 'password', where);
    const email = optStr(u, 'email', where);
    if (email !== undefined && email.length < 3) fail(`${where}: email must be at least 3 characters`);
    if (u.scopes !== undefined) strArray(u, 'scopes', where);
    const autoApproveClients = u.auto_approve_clients === undefined ? [] : strArray(u, 'auto_approve_clients', where);
    for (const id of autoApproveClients) {
      if (!clientIds.has(id)) fail(`${where}: auto_approve_clients names unknown client ${JSON.stringify(id)}`);
    }
    if (usernames.has(username)) fail(`seed: duplicate username ${JSON.stringify(username)}`);
    usernames.add(username);
    const acrLevels = u.acr_levels === undefined ? undefined : strArray(u, 'acr_levels', where, { min: 1 });
    if (acrLevels && (acrLevels.some((level) => !level || /\s/.test(level)) || new Set(acrLevels).size !== acrLevels.length)) {
      fail(`${where}: acr_levels must contain distinct nonempty strings without whitespace`);
    }
    return { username, password, autoApproveClients, email, acrLevels };
  });

  const signingKeys: SeedSigningKey[] = [];
  if (root.signingKeys !== undefined) {
    if (!Array.isArray(root.signingKeys)) fail('seed: signingKeys must be an array');
    const kids = new Set<string>();
    root.signingKeys.forEach((raw, i) => {
      const at = `signingKeys[${i}]`;
      const k = obj(raw, at);
      onlyKeys(k, ['kid', 'alg', 'use'], at);
      const kid = str(k, 'kid', at);
      const alg = str(k, 'alg', at);
      if (!ALG_RE.test(alg)) fail(`${at}: alg ${JSON.stringify(alg)} is not a recognized JWS algorithm`);
      if (k.use !== undefined && k.use !== 'sig') fail(`${at}: use must be "sig"`);
      if (kids.has(kid)) fail(`seed: duplicate signing key kid ${JSON.stringify(kid)}`);
      kids.add(kid);
      signingKeys.push({ kid, alg });
    });
  }

  const protectedResources = parseProtectedResources(root.protected_resources, clientIds);
  return { issuer, clients, users, signingKeys, protectedResources };
}

/** Read and validate a seed file. A missing, unreadable or invalid file throws SeedError. */
export async function loadSeed(path: string): Promise<Seed> {
  let text: string;
  try {
    text = await readFile(path, 'utf8');
  } catch {
    throw new SeedError(`cannot read seed file ${JSON.stringify(path)}`);
  }
  return parseSeed(text);
}

/**
 * A validated provisioning plan: one current key per seeded `signingKeys[].alg`
 * (contract §2d). No key material is included — only the kid/alg pairs the
 * conformance bootstrap must realize.
 */
export type ProvisioningPlan = readonly SeedSigningKey[];

/**
 * Validate that the seed issuer matches the configured one and that every
 * seeded signing alg can be provisioned. `HS*` and unknown algs fail closed:
 * a partial seed must never become ready (§2d "no silent drop"). The configured
 * signing key id is deliberately NOT compared: seeded kids name generated
 * ephemeral keys and are independent of the legacy env key (D-TALG-4).
 */
export function assertProvisionable(
  seed: Seed,
  config: { issuer: string },
): ProvisioningPlan {
  if (seed.issuer !== config.issuer) {
    fail(`seed issuer ${JSON.stringify(seed.issuer)} does not match OAUTH2_ISSUER ${JSON.stringify(config.issuer)}`);
  }
  for (const key of seed.signingKeys) {
    if (!PROVISIONABLE_ALGS.has(key.alg)) {
      fail(`seed signing key ${JSON.stringify(key.kid)}: alg ${key.alg} cannot be provisioned`);
    }
  }
  return seed.signingKeys;
}

/**
 * Fail-closed startup validation (D-TALG-5): every per-client signing alg in
 * the seed must have a current key in the configured keyring. `none`, `HS*`,
 * unknown algs and algs that are merely provisionable but not configured are
 * all refused — never substituted with the default.
 */
export function assertSeedClientAlgs(seed: Seed, signer: { algs(): readonly string[] }): void {
  const configured = new Set(signer.algs());
  for (const client of seed.clients) {
    for (const field of ['idTokenSignedResponseAlg', 'introspectionSignedResponseAlg'] as const) {
      const alg = client[field];
      if (alg !== undefined && !configured.has(alg)) {
        fail(`client ${JSON.stringify(client.clientId)}: ${field} ${JSON.stringify(alg)} is not configured in the signing keyring`);
      }
    }
  }
}

/** Options for seed application. `idempotent` is only for disposable shared-store conformance runs. */
export interface ApplySeedOptions {
  /** Accept an already-present seed client when it matches the seed exactly. */
  idempotent?: boolean;
}

/**
 * Compare a stored client with a seed-derived record. Scrypt hashes carry a
 * random salt, so the plaintext secret is verified directly; sealed HMAC keys
 * carry a random IV and are compared by unsealing with the same key.
 */
async function sameClient(
  stored: ClientRecord,
  expected: ClientRecord,
  plaintextSecret: string | null,
  hmacKey: Buffer | undefined,
): Promise<boolean> {
  if (stored.clientSecretHash === null || expected.clientSecretHash === null) {
    if (stored.clientSecretHash !== expected.clientSecretHash) return false;
  } else if (plaintextSecret === null || !(await verifyClientSecret(plaintextSecret, stored.clientSecretHash))) {
    return false;
  }
  const storedKey = stored.clientSecretKey ?? null;
  const expectedKey = expected.clientSecretKey ?? null;
  if (storedKey !== expectedKey) {
    if (!hmacKey || plaintextSecret === null) return false;
    const a = await unsealClientHmacSecret(storedKey, stored.clientId, hmacKey);
    const b = await unsealClientHmacSecret(expectedKey, expected.clientId, hmacKey);
    if (a !== b || a === null) return false;
  }
  const fields = ['redirectUris', 'grantTypes', 'scopes', 'enabled', 'tokenEndpointAuthMethod', 'jwks', 'allowedActors',
    'postLogoutRedirectUris', 'backchannelLogoutUri', 'backchannelLogoutSessionRequired',
    'frontchannelLogoutUri', 'frontchannelLogoutSessionRequired',
    'idTokenSignedResponseAlg', 'introspectionSignedResponseAlg'] as const;
  for (const key of fields) {
    if (JSON.stringify(stored[key] ?? null) !== JSON.stringify(expected[key] ?? null)) return false;
  }
  return true;
}

/** Apply the seed atomically to a store. Existing clients are never overwritten: the store must be empty of them. */
export async function applySeed(seed: Seed, store: Store, hmacKey?: Buffer, options?: ApplySeedOptions): Promise<void> {
  const records: ClientRecord[] = [];
  for (const c of seed.clients) {
    const sealed = c.clientSecret !== null && c.tokenEndpointAuthMethod === 'client_secret_jwt' && hmacKey
      ? await sealClientHmacSecret(c.clientSecret, c.clientId, hmacKey) : null;
    records.push({
      clientId: c.clientId,
      clientSecretHash: c.clientSecret === null ? null : await hashClientSecret(c.clientSecret),
      redirectUris: c.redirectUris,
      grantTypes: c.grantTypes,
      scopes: c.scopes,
      enabled: true,
      ...(c.tokenEndpointAuthMethod ? { tokenEndpointAuthMethod: c.tokenEndpointAuthMethod as ClientRecord['tokenEndpointAuthMethod'] } : {}),
      ...(sealed ? { clientSecretKey: sealed } : {}),
      ...(c.jwks ? { tokenEndpointAuthMethod: 'private_key_jwt', jwks: c.jwks } : {}),
      ...(c.allowedActors ? { allowedActors: c.allowedActors } : {}),
      ...(c.postLogoutRedirectUris ? { postLogoutRedirectUris: c.postLogoutRedirectUris } : {}),
      ...(c.backchannelLogoutUri !== undefined ? { backchannelLogoutUri: c.backchannelLogoutUri } : {}),
      ...(c.backchannelLogoutSessionRequired !== undefined ? { backchannelLogoutSessionRequired: c.backchannelLogoutSessionRequired } : {}),
      ...(c.frontchannelLogoutUri !== undefined ? { frontchannelLogoutUri: c.frontchannelLogoutUri } : {}),
      ...(c.frontchannelLogoutSessionRequired !== undefined ? { frontchannelLogoutSessionRequired: c.frontchannelLogoutSessionRequired } : {}),
      ...(c.idTokenSignedResponseAlg !== undefined ? { idTokenSignedResponseAlg: c.idTokenSignedResponseAlg } : {}),
      ...(c.introspectionSignedResponseAlg !== undefined ? { introspectionSignedResponseAlg: c.introspectionSignedResponseAlg } : {}),
    });
  }
  const plaintextByClient = new Map(seed.clients.map((c) => [c.clientId, c.clientSecret]));
  await store.transaction(async (tx) => {
    for (const record of records) {
      const existing = await tx.getClient(record.clientId);
      if (existing !== null) {
        if (!options?.idempotent || !(await sameClient(existing, record, plaintextByClient.get(record.clientId) ?? null, hmacKey))) {
          throw new SeedError(`cannot apply seed: client ${JSON.stringify(record.clientId)} already exists`);
        }
        continue;
      }
      await tx.saveClient(record);
    }
  });
}
