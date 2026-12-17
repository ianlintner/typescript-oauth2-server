/**
 * RFC 9728 Protected Resource Metadata and RFC 6750 §3 Bearer challenges.
 * Pure helpers only: no Fastify, no store, no request-derived values.
 */
import { DPOP_SIGNING_ALGS } from './dpop.js';
import type { MtlsConfig } from './mtls.js';

/** A seeded RFC 9728 §3.1 resource advertised at the path-inserted well-known URL. */
export interface ProtectedResourceConfig {
  readonly resource: string;
  readonly scopesSupported?: readonly string[] | undefined;
  /** Seeded RFC 8707 client allow-list (contract §2b). `undefined` = open; `[]` admits nobody. */
  readonly allowedClients?: readonly string[] | undefined;
}

/** Exact path-insertion key: the URL pathname after its leading slash, literally. */
export function protectedResourcePathKey(resource: string): string | null {
  let url: URL;
  try {
    url = new URL(resource);
  } catch {
    return null;
  }
  if (!/^https?:\/\//.test(resource) || url.hash !== '' || url.search !== '' || url.username !== '' || url.password !== ''
    || url.pathname === '/' || url.pathname === '') return null;
  const path = url.pathname.slice(1);
  if (path.split('/').some((s) => s === '' || s === '.' || s === '..' || /%2e|%2f|%5c/i.test(s))) return null;
  return path;
}

export const DEFAULT_ACR_VALUES_SUPPORTED = ['urn:example:acr:basic', 'urn:mace:incommon:iap:silver'] as const;

const FORBIDDEN = /[Ss]ecret|[Pp]rivate_|[Pp]assword|^d$|^k$/;
const MAX_ACR_VALUES = 32;
const MAX_ACR_LENGTH = 256;

/** Resolve and validate the advertised ACR values; invalid input fails closed at startup. */
export function parseAcrValuesSupported(values: readonly string[] | undefined): readonly string[] {
  if (values === undefined) return DEFAULT_ACR_VALUES_SUPPORTED;
  if (!Array.isArray(values) || values.length === 0 || values.length > MAX_ACR_VALUES) {
    throw new Error(`acrValuesSupported must contain 1 to ${MAX_ACR_VALUES} entries`);
  }
  const seen = new Set<string>();
  for (const value of values) {
    if (typeof value !== 'string' || value.length === 0 || value.length > MAX_ACR_LENGTH || /\s/.test(value) || seen.has(value)) {
      throw new Error('acrValuesSupported entries must be unique, nonempty and without internal whitespace');
    }
    seen.add(value);
  }
  return [...values];
}

/** Environment form: comma-separated, trimmed, with the same bounds as the programmatic form. */
export function validateAcrValuesSupported(raw: string | undefined): readonly string[] {
  if (raw === undefined) return DEFAULT_ACR_VALUES_SUPPORTED;
  return parseAcrValuesSupported(raw.split(',').map((entry) => entry.trim()));
}

/** RFC 9728 §3 protected resource metadata. `issuer` is the configured value, never request-derived. */
export function protectedResourceMetadata(issuer: string, mtls?: MtlsConfig): Record<string, unknown> {
  const metadata: Record<string, unknown> = {
    resource: issuer,
    authorization_servers: [issuer],
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    bearer_methods_supported: ['header'],
    scopes_supported: ['openid', 'profile', 'email'],
    dpop_signing_alg_values_supported: [...DPOP_SIGNING_ALGS],
    ...(mtls ? { tls_client_certificate_bound_access_tokens: true } : {}),
  };
  const leaked = Object.keys(metadata).filter((key) => FORBIDDEN.test(key));
  if (leaked.length > 0) throw new Error(`protected resource metadata contains a forbidden key: ${leaked.join(', ')}`);
  return metadata;
}

/** RFC 9728 §3.1 metadata for one seeded resource, pinned to configured values only. */
export function protectedResourceMetadataFor(config: ProtectedResourceConfig, issuer: string, mtls?: MtlsConfig): Record<string, unknown> {
  const metadata: Record<string, unknown> = {
    ...protectedResourceMetadata(issuer, mtls),
    resource: config.resource,
    scopes_supported: config.scopesSupported ? [...config.scopesSupported] : ['openid', 'profile', 'email'],
  };
  const leaked = Object.keys(metadata).filter((key) => FORBIDDEN.test(key));
  if (leaked.length > 0) throw new Error(`protected resource metadata contains a forbidden key: ${leaked.join(', ')}`);
  return metadata;
}

/**
 * RFC 6750 §3 / §3.1 Bearer challenge and RFC 9449 §7 DPoP challenge.
 *
 * The RFC 9728 §5.1 `resource_metadata` parameter is deliberately NOT emitted
 * on any scheme. It is a MAY-level advertisement (RFC 9728 §5), whereas the
 * RFC 6750 §3 challenge-scheme-bearer contract MUSTs pin the `/oauth/userinfo`
 * Bearer challenge to the exact `Bearer` / `Bearer error="invalid_token"`
 * strings and RFC 9449 §7 pins the DPoP challenge shape. The contract itself
 * keeps `resource.metadata.www-authenticate-resource-metadata` as a
 * `reference-deviation` (deferred; the Rust reference also does not emit it).
 *
 * `algs` is DPoP-only: RFC 9449 §7 requires a proof-rejection challenge to
 * advertise the acceptable signing algorithms (`algs="... space-separated"`).
 * It is ignored for the Bearer scheme.
 */
export function formatWwwAuthenticate(
  scheme: 'Bearer' | 'DPoP',
  _issuer: string,
  error?: string,
  algs?: readonly string[],
): string {
  if (scheme === 'DPoP') {
    if (error === undefined) return 'DPoP';
    return algs !== undefined ? `DPoP error="${error}", algs="${algs.join(' ')}"` : `DPoP error="${error}"`;
  }
  return error ? `Bearer error="${error}"` : 'Bearer';
}
