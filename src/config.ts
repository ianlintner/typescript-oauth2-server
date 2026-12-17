import { isIP } from 'node:net';
import { readFileSync } from 'node:fs';
import { DEFAULT_SWEEP_INTERVAL_SECONDS } from './sweep.js';
import { X509Certificate } from 'node:crypto';
import { DEFAULT_CERT_HEADER, type MtlsConfig } from './mtls.js';
import { SUPPORTING_ALGS, resolveLegacyDefaultAlg, validateSigningKeyMaterial, type KeyringEntry, type KeyringMaterial } from './signer.js';
import { validateAcrValuesSupported } from './protected-resource.js';

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

/**
 * Endpoint templates for social providers. An operator may override any of
 * the three endpoints with `OAUTH2_<PROVIDER>_AUTH_URL`, `_TOKEN_URL` and
 * `_USERINFO_URL`. Conformance mode points all three at the runner-owned mock
 * IdP; production always requires https and never accepts a loopback http URL.
 */
export interface SocialProviderConfig {
  name: string;
  /** Fixed public authorize endpoint, or null for per-tenant providers (okta, auth0). */
  authorizeUrl: string | null;
  /** Configured/derived token endpoint; null when the provider cannot exchange a code. */
  tokenUrl: string | null;
  /** Configured/derived userinfo endpoint; null when the provider has no userinfo. */
  userinfoUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;
  /** Both credentials present and, for per-tenant providers, a valid tenant domain supplied. */
  configured: boolean;
}

/** Known providers only; a provider is enabled when both credentials are set. */
export type SocialProviders = Readonly<Record<string, SocialProviderConfig>>;

const PER_TENANT_AUTHORIZE_URL: Readonly<Record<string, string>> = Object.freeze({
  okta: '/oauth2/default/v1/authorize',
  auth0: '/authorize',
});

/** Known fixed-endpoint providers and their authorize / token / userinfo URLs. */
export const SOCIAL_PROVIDERS: Readonly<Record<string, string>> = Object.freeze({
  google: 'https://accounts.google.com/o/oauth2/v2/auth',
  microsoft: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
  github: 'https://github.com/login/oauth/authorize',
  azure: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
});

const GOOGLE_TOKEN = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERINFO = 'https://openidconnect.googleapis.com/v1/userinfo';
const MICROSOFT_TOKEN = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
const MICROSOFT_USERINFO = 'https://graph.microsoft.com/oidc/userinfo';

/** Default token and userinfo endpoints for the fixed providers. */
export const SOCIAL_ENDPOINTS: Readonly<Record<string, { token: string; userinfo: string }>> = Object.freeze({
  google: { token: GOOGLE_TOKEN, userinfo: GOOGLE_USERINFO },
  microsoft: { token: MICROSOFT_TOKEN, userinfo: MICROSOFT_USERINFO },
  azure: { token: MICROSOFT_TOKEN, userinfo: MICROSOFT_USERINFO },
  // GitHub has no standard OIDC userinfo endpoint; operators must configure
  // both URLs explicitly before a code exchange can be attempted.
  github: { token: 'https://github.com/login/oauth/access_token', userinfo: '' },
});

const PER_TENANT_ENDPOINTS: Readonly<Record<string, { token: string; userinfo: string }>> = Object.freeze({
  okta: { token: '/oauth2/default/v1/token', userinfo: '/oauth2/default/v1/userinfo' },
  auth0: { token: '/oauth2/token', userinfo: '/userinfo' },
});

/** Host-name pattern for operator-supplied tenant domains: no scheme, path, query or userinfo. */
const TENANT_DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const perTenant: Readonly<Record<string, boolean>> = Object.freeze({
  okta: true,
  auth0: true,
});

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

function parseBoundedInt(env: Env, name: string, fallback: number, max: number): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  if (!/^\d+$/.test(raw.trim()) || Number(raw) < 1 || Number(raw) > max) throw new ConfigError(`${name} must be an integer between 1 and ${max}`);
  return Number(raw);
}

/**
 * Validate a provider endpoint. `https` is required everywhere; only
 * conformance mode may point an endpoint at a loopback `http` origin (the
 * runner-owned mock IdP). Credentials, fragments and non-http(s) schemes are
 * always refused, so a typo cannot silently send a code to an attacker.
 */
function parseEndpoint(raw: string, name: string, conformance: boolean): string {
  let url: URL;
  try { url = new URL(raw); } catch { throw new ConfigError(`${name} must be an absolute URL`); }
  if (!['https:', 'http:'].includes(url.protocol) || url.username !== '' || url.password !== '' || url.hash !== '') {
    throw new ConfigError(`${name} must be an http(s) URL without credentials or fragment`);
  }
  if (url.protocol === 'http:' && !(conformance && LOOPBACK_HOSTS.has(url.hostname) && url.port !== '')) {
    throw new ConfigError(`${name} must use https (loopback http is allowed only in conformance mode)`);
  }
  return url.toString();
}

function parseSocialProviders(env: Env, conformance: boolean): SocialProviders {
  // Null prototype: URL path segments such as __proto__ or constructor must
  // never resolve to inherited Object.prototype members.
  const providers: Record<string, SocialProviderConfig> = Object.create(null) as Record<string, SocialProviderConfig>;
  for (const name of [...Object.keys(SOCIAL_PROVIDERS), ...Object.keys(PER_TENANT_AUTHORIZE_URL)]) {
    const prefix = `OAUTH2_${name.toUpperCase()}_`;
    const id = env[`${prefix}CLIENT_ID`]?.trim() || null;
    const secret = env[`${prefix}CLIENT_SECRET`]?.trim() || null;
    const domain = env[`${prefix}DOMAIN`]?.trim() || null;
    const fixed = SOCIAL_PROVIDERS[name];
    let authorizeUrl: string | null = fixed ?? null;
    let defaults = SOCIAL_ENDPOINTS[name];
    let domainOk = true;
    if (perTenant[name]) {
      domainOk = domain !== null && TENANT_DOMAIN.test(domain);
      authorizeUrl = domainOk ? `https://${domain}${PER_TENANT_AUTHORIZE_URL[name]}` : null;
      const tenantDefaults = PER_TENANT_ENDPOINTS[name];
      defaults = tenantDefaults && domainOk
        ? { token: `https://${domain}${tenantDefaults.token}`, userinfo: `https://${domain}${tenantDefaults.userinfo}` }
        : { token: '', userinfo: '' };
    }
    const tokenUrl = env[`${prefix}TOKEN_URL`]?.trim();
    const userinfoUrl = env[`${prefix}USERINFO_URL`]?.trim();
    const authOverride = env[`${prefix}AUTH_URL`]?.trim();
    if (authOverride) authorizeUrl = parseEndpoint(authOverride, `${prefix}AUTH_URL`, conformance);
    if (tokenUrl) validateTokenUrl(tokenUrl, prefix, conformance);
    if (userinfoUrl) parseEndpoint(userinfoUrl, `${prefix}USERINFO_URL`, conformance);
    providers[name] = {
      name,
      authorizeUrl: authorizeUrl ? parseEndpoint(authorizeUrl, `${prefix}AUTH_URL`, conformance) : null,
      tokenUrl: tokenUrl ? parseEndpoint(tokenUrl, `${prefix}TOKEN_URL`, conformance) : (defaults?.token || null),
      userinfoUrl: userinfoUrl ? parseEndpoint(userinfoUrl, `${prefix}USERINFO_URL`, conformance) : (defaults?.userinfo || null),
      clientId: id,
      clientSecret: secret,
      configured: Boolean(id && secret && domainOk),
    };
  }
  return providers;
}

/** Token URL must be a plain http(s) endpoint: no query/fragment that could carry a code. */
function validateTokenUrl(raw: string, prefix: string, conformance: boolean): void {
  const url = new URL(parseEndpoint(raw, `${prefix}TOKEN_URL`, conformance));
  if (url.search !== '') throw new ConfigError(`${prefix}TOKEN_URL must not contain a query`);
}

export interface Config {
  env: 'development' | 'test' | 'production';
  issuer: string;
  host: string;
  port: number;
  databasePath: string;
  storage: 'sqlite' | 'postgres' | 'mongo';
  databaseUrl: string | null;
  metricsEnabled: boolean;
  sessionSecret: string;
  signingKeyPem: string;
  signingKeyId: string;
  /** D-TALG-3 keyring, present only when OAUTH2_SIGNING_KEYS_FILE is configured. */
  signingKeys: readonly KeyringEntry[] | undefined;
  /** Algorithm used when a sign call has no explicit alg (ES256 for legacy config). */
  defaultSigningAlg: string;
  legacyDefaultSigningAlg: string;
  adminToken: string | undefined;
  /** Invalid-client rate limit (RFC 9700 §4.2): failures allowed per client per fixed window. */
  clientAuthLimit: { maxFailures: number; windowSeconds: number };
  /** Seconds between expired-record sweeps; 0 disables the scheduled sweep. */
  sweepIntervalSeconds: number;
  /** RFC 8693 act-chain depth limit (levels). */
  maxDelegationDepth: number;
  /** Comma-separated proxy IPs/CIDRs whose X-Forwarded-For is trusted; undefined = trust none. */
  trustedProxies: string | undefined;
  /** ACR values advertised in discovery. Defaults when OAUTH2_ACR_VALUES_SUPPORTED is unset. */
  acrValuesSupported: readonly string[];
  /** RFC 9449 §8 DPoP nonces: 'off' (default) or 'required' (every proof must carry a server nonce). */
  dpopNonce: 'off' | 'required';
  /** Social providers known to this server; configured only with both credentials. */
  socialProviders: SocialProviders;
  /** Per-source request bound on /oauth/userinfo and /oauth/logout: 'off', 'on' (default), or a positive integer requests/60s. */
  rateLimit: 'off' | 'on' | number;
  /** RFC 8705 trusted-proxy mTLS ingress; undefined = mTLS disabled (fail closed). */
  mtls: MtlsConfig | undefined;
}

type Env = Record<string, string | undefined>;

const MIN_SECRET_LENGTH = 32;
const PLACEHOLDER = /change[-_ ]?me|example|secret|password|default|insecure/i;
// Well-known weak admin values the placeholder pattern does not already cover.
const WEAK_ADMIN_TOKEN = /^(admin|token|test|dev)/i;
const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

function required(env: Env, name: string): string {
  const v = env[name];
  if (v === undefined || v.trim() === '') throw new ConfigError(`${name} is required`);
  return v;
}

function parseIssuer(raw: string, production: boolean): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConfigError('OAUTH2_ISSUER must be an absolute URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ConfigError('OAUTH2_ISSUER must use https (or http on loopback outside production)');
  }
  if (url.search !== '' || url.hash !== '' || url.username !== '' || url.password !== '') {
    throw new ConfigError('OAUTH2_ISSUER must not contain query, fragment or credentials');
  }
  if (url.protocol === 'http:' && (production || !LOOPBACK.has(url.hostname))) {
    throw new ConfigError(
      production
        ? 'OAUTH2_ISSUER must use https in production'
        : 'OAUTH2_ISSUER must use https unless it is a loopback address',
    );
  }
  return raw;
}

function parsePort(raw: string | undefined): number {
  if (raw === undefined) return 8080;
  if (!/^\d+$/.test(raw)) throw new ConfigError('OAUTH2_PORT must be an integer');
  const port = Number(raw);
  if (port < 1 || port > 65535) throw new ConfigError('OAUTH2_PORT must be between 1 and 65535');
  return port;
}

interface SigningFileEntry {
  kid?: unknown;
  alg?: unknown;
  pem_path?: unknown;
  jwk_path?: unknown;
}

function readSigningMaterial({ pem_path, jwk_path }: SigningFileEntry, kid: string, alg: string): KeyringMaterial {
  const label = `OAUTH2_SIGNING_KEYS_FILE signing key "${kid}" (alg "${alg}")`;
  if (typeof pem_path === 'string' && jwk_path === undefined) {
    try {
      return { privateKeyPem: readFileSync(pem_path, 'utf8') };
    } catch {
      throw new ConfigError(`${label}: cannot read PEM`);
    }
  }
  if (typeof jwk_path !== 'string' || pem_path !== undefined) {
    throw new ConfigError(`${label} requires exactly one string pem_path or jwk_path`);
  }
  let jwk: unknown;
  try {
    jwk = JSON.parse(readFileSync(jwk_path, 'utf8'));
  } catch {
    throw new ConfigError(`${label}: cannot read JWK as JSON`);
  }
  if (jwk === null || typeof jwk !== 'object' || Array.isArray(jwk)) {
    throw new ConfigError(`${label}: jwk_path must contain a JSON object`);
  }
  return { privateJwk: jwk as Record<string, unknown> };
}

/** Load and validate the D-TALG-3 keyring file. Errors never include key material. */
function loadSigningKeys(path: string): { signingKeys: KeyringEntry[]; defaultSigningAlg: string; legacyDefaultSigningAlg: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE must name a readable JSON file');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE must contain a JSON object');
  }
  const doc = parsed as Record<string, unknown>;
  const defaultAlg = doc.default_alg;
  if (typeof defaultAlg !== 'string' || !SUPPORTING_ALGS.includes(defaultAlg)) {
    throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE default_alg "${String(defaultAlg)}" is not a supported algorithm`);
  }

  const explicitLegacyAlg = doc.legacy_default_alg;
  if (explicitLegacyAlg !== undefined && typeof explicitLegacyAlg !== 'string') {
    throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE legacy_default_alg must be a string');
  }
  if (!Array.isArray(doc.keys) || doc.keys.length === 0) {
    throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE keys must be a nonempty array');
  }
  const seenKids = new Set<string>();
  const seenAlgs = new Set<string>();
  const signingKeys: KeyringEntry[] = [];
  for (const raw of doc.keys as unknown[]) {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE keys entries must be objects');
    }
    const entry = raw as SigningFileEntry;
    if (typeof entry.kid !== 'string' || typeof entry.alg !== 'string') {
      throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE entries require string kid and alg');
    }
    const kid = entry.kid;
    const alg = entry.alg;
    if (seenKids.has(kid)) throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE duplicate signing key kid "${kid}"`);
    if (seenAlgs.has(alg)) throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE duplicate signing alg "${alg}"`);
    seenKids.add(kid);
    seenAlgs.add(alg);
    if (kid.trim() === '') throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE signing key kid must be nonempty');
    const material = readSigningMaterial(entry, kid, alg);
    try {
      validateSigningKeyMaterial(kid, alg, material);
    } catch (err) {
      throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE: ${err instanceof Error ? err.message : 'invalid signing key'}`);
    }
    signingKeys.push({ kid, alg, ...material });
  }
  if (!seenAlgs.has(defaultAlg)) {
    throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE default_alg "${defaultAlg}" has no configured key`);
  }
  try {
    const legacyDefaultSigningAlg = resolveLegacyDefaultAlg(signingKeys, defaultAlg, explicitLegacyAlg);
    return { signingKeys, defaultSigningAlg: defaultAlg, legacyDefaultSigningAlg };
  } catch (err) {
    throw new ConfigError(`OAUTH2_SIGNING_KEYS_FILE: ${err instanceof Error ? err.message : 'invalid signing policy'}`);
  }
}

/** Validate environment at startup. Fails closed; messages never include secret values. */
export function loadConfig(env: Env): Config {
  const mode = required(env, 'OAUTH2_ENV');
  if (mode !== 'development' && mode !== 'test' && mode !== 'production') {
    throw new ConfigError('OAUTH2_ENV must be one of development, test, production');
  }
  const production = mode === 'production';
  const issuer = parseIssuer(required(env, 'OAUTH2_ISSUER'), production);

  const sessionSecret = required(env, 'OAUTH2_SESSION_SECRET');
  if (sessionSecret.length < MIN_SECRET_LENGTH) {
    throw new ConfigError(`OAUTH2_SESSION_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
  }
  if (production && PLACEHOLDER.test(sessionSecret)) {
    throw new ConfigError('OAUTH2_SESSION_SECRET looks like a placeholder; refusing to start in production');
  }

  const signingFile = env.OAUTH2_SIGNING_KEYS_FILE?.trim();
  const legacyPem = env.OAUTH2_SIGNING_KEY_PEM?.trim();
  const legacyKid = env.OAUTH2_SIGNING_KEY_ID?.trim();
  const hasLegacy = legacyPem !== undefined || legacyKid !== undefined;
  if (signingFile !== undefined && hasLegacy) {
    throw new ConfigError('OAUTH2_SIGNING_KEYS_FILE is mutually exclusive with OAUTH2_SIGNING_KEY_PEM / OAUTH2_SIGNING_KEY_ID');
  }
  let signingKeyPem = '';
  let signingKeyId = '';
  let signingKeys: readonly KeyringEntry[] | undefined;
  let defaultSigningAlg = 'ES256';
  let legacyDefaultSigningAlg = 'ES256';
  if (signingFile !== undefined) {
    const keyring = loadSigningKeys(signingFile);
    signingKeys = keyring.signingKeys;
    defaultSigningAlg = keyring.defaultSigningAlg;
    legacyDefaultSigningAlg = keyring.legacyDefaultSigningAlg;
  } else {
    signingKeyPem = required(env, 'OAUTH2_SIGNING_KEY_PEM');
    signingKeyId = required(env, 'OAUTH2_SIGNING_KEY_ID');
  }

  const storage = env.OAUTH2_STORAGE ?? 'sqlite';
  if (storage !== 'sqlite' && storage !== 'postgres' && storage !== 'mongo') throw new ConfigError('OAUTH2_STORAGE must be sqlite, postgres or mongo');
  let databaseUrl: string | null = null;
  if (storage !== 'sqlite') {
    databaseUrl = required(env, 'OAUTH2_DATABASE_URL');
    let url: URL;
    try { url = new URL(databaseUrl); } catch { throw new ConfigError('OAUTH2_DATABASE_URL is invalid'); }
    if (storage === 'postgres' ? !['postgres:', 'postgresql:'].includes(url.protocol) : !['mongodb:', 'mongodb+srv:'].includes(url.protocol)) {
      throw new ConfigError('OAUTH2_DATABASE_URL has wrong scheme');
    }
  }
  const metricsEnabled = env.OAUTH2_METRICS_ENABLED === '1';
  if (env.OAUTH2_METRICS_ENABLED && !['0', '1'].includes(env.OAUTH2_METRICS_ENABLED)) throw new ConfigError('OAUTH2_METRICS_ENABLED must be 0 or 1');
  const host = env.OAUTH2_HOST?.trim() || '127.0.0.1';
  if (metricsEnabled && !LOOPBACK.has(host)) throw new ConfigError('OAUTH2_METRICS_ENABLED requires a loopback host');

  const adminToken = env.OAUTH2_ADMIN_TOKEN?.trim() || undefined;
  if (adminToken !== undefined) {
    if (PLACEHOLDER.test(adminToken) || WEAK_ADMIN_TOKEN.test(adminToken)) {
      throw new ConfigError('OAUTH2_ADMIN_TOKEN looks like a placeholder or well-known value');
    }
    if (adminToken.length < MIN_SECRET_LENGTH) {
      throw new ConfigError(`OAUTH2_ADMIN_TOKEN must be at least ${MIN_SECRET_LENGTH} characters`);
    }
    if (!production && !LOOPBACK.has(host) && env.OAUTH2_ALLOW_ADMIN_ON_NON_LOOPBACK !== '1') {
      throw new ConfigError(
        'OAUTH2_ADMIN_TOKEN with a non-loopback OAUTH2_HOST requires OAUTH2_ALLOW_ADMIN_ON_NON_LOOPBACK=1 (only behind a trusted proxy)',
      );
    }
  }

  let maxDelegationDepth = 4;
  if (env.OAUTH2_MAX_DELEGATION_DEPTH !== undefined && env.OAUTH2_MAX_DELEGATION_DEPTH.trim() !== '') {
    const raw = env.OAUTH2_MAX_DELEGATION_DEPTH.trim();
    maxDelegationDepth = /^\d+$/.test(raw) ? Number(raw) : 0;
    if (maxDelegationDepth < 1 || maxDelegationDepth > 32) {
      throw new ConfigError('OAUTH2_MAX_DELEGATION_DEPTH must be an integer between 1 and 32');
    }
  }

  // Explicit proxy allow-list only (IP or CIDR); a blanket "trust everything" value is refused
  // because it would let any caller spoof X-Forwarded-For past the token-endpoint rate limiter.
  let trustedProxies: string | undefined;
  const rawProxies = env.OAUTH2_TRUSTED_PROXIES?.trim();
  if (rawProxies) {
    const entries = rawProxies.split(',').map((e) => e.trim());
    for (const e of entries) {
      const [addr = '', prefix, extra] = e.split('/');
      const family = isIP(addr);
      const maxPrefix = family === 4 ? 32 : 128;
      const prefixOk = prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) <= maxPrefix);
      const wildcard = prefix !== undefined && Number(prefix) === 0;
      if (family === 0 || extra !== undefined || !prefixOk || wildcard) {
        throw new ConfigError('OAUTH2_TRUSTED_PROXIES must be a comma-separated list of proxy IPs or CIDRs (not /0)');
      }
    }
    trustedProxies = entries.join(',');
  }

  let acrValuesSupported: readonly string[];
  try {
    acrValuesSupported = validateAcrValuesSupported(env.OAUTH2_ACR_VALUES_SUPPORTED);
  } catch (err) {
    throw new ConfigError(`OAUTH2_ACR_VALUES_SUPPORTED ${err instanceof Error ? err.message : 'is invalid'}`);
  }

  const dpopNonce = env.OAUTH2_DPOP_NONCE ?? 'off';
  if (dpopNonce !== 'off' && dpopNonce !== 'required') throw new ConfigError('OAUTH2_DPOP_NONCE must be off or required');

  const rateLimitRaw = env.OAUTH2_RATE_LIMIT ?? 'on';
  let rateLimit: 'off' | 'on' | number;
  if (rateLimitRaw === 'off' || rateLimitRaw === 'on') {
    rateLimit = rateLimitRaw;
  } else if (/^\d+$/.test(rateLimitRaw) && Number(rateLimitRaw) > 0) {
    rateLimit = Number(rateLimitRaw);
  } else {
    throw new ConfigError('OAUTH2_RATE_LIMIT must be off, on, or a positive integer (requests per 60s)');
  }

  // RFC 8705 trusted-proxy mTLS. A configured CA must parse now, not on first request.
  let mtls: MtlsConfig | undefined;
  const proxySecret = env.OAUTH2_MTLS_PROXY_SECRET?.trim();
  if (proxySecret) {
    if (proxySecret.length < MIN_SECRET_LENGTH) throw new ConfigError(`OAUTH2_MTLS_PROXY_SECRET must be at least ${MIN_SECRET_LENGTH} characters`);
    if (PLACEHOLDER.test(proxySecret)) throw new ConfigError('OAUTH2_MTLS_PROXY_SECRET looks like a placeholder');
    const certHeader = (env.OAUTH2_MTLS_CERT_HEADER?.trim() || DEFAULT_CERT_HEADER).toLowerCase();
    if (!/^[a-z0-9-]+$/.test(certHeader) || certHeader === 'authorization') throw new ConfigError('OAUTH2_MTLS_CERT_HEADER is not a valid header name');
    const caPem = env.OAUTH2_MTLS_CA_PEM?.trim() || undefined;
    let caCert: X509Certificate | undefined;
    if (caPem !== undefined) {
      try { caCert = new X509Certificate(caPem); } catch { throw new ConfigError('OAUTH2_MTLS_CA_PEM is not a valid PEM certificate'); }
    }
    mtls = { proxySecret, certHeader, caPem, ...(caCert !== undefined ? { caCert } : {}) };
  } else if (env.OAUTH2_MTLS_CERT_HEADER || env.OAUTH2_MTLS_CA_PEM) {
    throw new ConfigError('OAUTH2_MTLS_CERT_HEADER / OAUTH2_MTLS_CA_PEM require OAUTH2_MTLS_PROXY_SECRET');
  }

  let databasePath = env.OAUTH2_DATABASE_PATH;
  if (production && storage === 'sqlite') {
    if (databasePath === undefined || databasePath.trim() === '' || databasePath === ':memory:') {
      throw new ConfigError('OAUTH2_DATABASE_PATH must be a persistent file path in production');
    }
  } else if (databasePath === undefined || databasePath.trim() === '') {
    databasePath = ':memory:';
  }

  let sweepIntervalSeconds = DEFAULT_SWEEP_INTERVAL_SECONDS;
  if (env.OAUTH2_SWEEP_INTERVAL_SECONDS !== undefined) {
    if (!/^\d{1,7}$/.test(env.OAUTH2_SWEEP_INTERVAL_SECONDS)) throw new ConfigError('OAUTH2_SWEEP_INTERVAL_SECONDS must be a non-negative integer');
    sweepIntervalSeconds = Number(env.OAUTH2_SWEEP_INTERVAL_SECONDS);
  }

  const conformance = ['1', 'true'].includes(env.OAUTH2_CONFORMANCE_MODE?.trim().toLowerCase() ?? '');
  return {
    env: mode,
    issuer,
    host,
    port: parsePort(env.OAUTH2_PORT),
    databasePath: databasePath as string,
    storage,
    databaseUrl,
    metricsEnabled,
    sessionSecret,
    signingKeyPem,
    signingKeyId,
    signingKeys,
    defaultSigningAlg,
    legacyDefaultSigningAlg,
    adminToken,
    clientAuthLimit: {
      maxFailures: parseBoundedInt(env, 'OAUTH2_CLIENT_AUTH_MAX_FAILURES', 10, 100_000),
      windowSeconds: parseBoundedInt(env, 'OAUTH2_CLIENT_AUTH_WINDOW_SECONDS', 300, 86_400),
    },
    sweepIntervalSeconds,
    maxDelegationDepth,
    trustedProxies,
    acrValuesSupported,
    dpopNonce,
    socialProviders: parseSocialProviders(env, conformance),
    rateLimit,
    mtls,
  };
}
