import { decodeProtectedHeader, importJWK, jwtVerify, type JWTPayload, type JWK } from 'jose';
import type { Jwks, Signer } from './ports.js';

export interface VerifyOwnJwtOptions {
  issuer: string;
  /** Required JOSE `typ` header; an ID token is never an access token and vice versa. */
  typ: string;
  currentDate: Date;
}

/**
 * Verify a JWT issued by this server, selecting the public key by the token's
 * protected-header `kid` (never `keys[0]`) and accepting only algorithms with a
 * current configured key. An unconfigured `alg`, unknown `kid`, or a key whose
 * `alg` disagrees with the header is refused; no key is ever substituted.
 */
export async function verifyOwnJwt(
  signer: Signer,
  token: string,
  options: VerifyOwnJwtOptions,
): Promise<JWTPayload> {
  const header = decodeProtectedHeader(token);
  const configured = signer.algs();
  if (typeof header.alg !== 'string' || !configured.includes(header.alg)) {
    throw new Error('token signing alg is not configured on this server');
  }
  const jwks: Jwks = await signer.publicJwks();
  const jwk = jwks.keys.find((candidate) => candidate.kid === header.kid && candidate.alg === header.alg);
  if (!jwk) throw new Error('token signing key is not published by this server');
  const key = await importJWK(jwk as JWK, header.alg);
  const { payload } = await jwtVerify(token, key, {
    issuer: options.issuer,
    algorithms: [header.alg],
    typ: options.typ,
    currentDate: options.currentDate,
  });
  return payload;
}
