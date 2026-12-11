import { SignJWT, exportJWK, importPKCS8 } from 'jose';
import type { Jwks, Signer } from './ports.js';
import { createPrivateKey, createPublicKey } from 'node:crypto';

/** D-TALG-1: algorithms this issuer can be configured to sign with. */
export const SUPPORTING_ALGS: readonly string[] = Object.freeze([
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
  'EdDSA',
]);

const RSA_ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
const EC_CURVE: Record<string, string> = { ES256: 'prime256v1', ES384: 'secp384r1', ES512: 'secp521r1' };
const MIN_RSA_BITS = 3072;

export interface KeyringEntry {
  kid: string;
  alg: string;
  privateKeyPem: string;
}

interface CurrentKey {
  kid: string;
  key: Awaited<ReturnType<typeof importPKCS8>>;
  jwk: Record<string, unknown>;
}

/**
 * Synchronous key-material validation shared by config loading and the signer.
 * Errors name the kid and alg, never the PEM material.
 */
export function validateSigningKeyMaterial(kid: string, alg: string, pem: string): void {
  if (kid.trim() === '') throw new Error('signing key kid must be nonempty');
  if (!SUPPORTING_ALGS.includes(alg)) throw new Error(`signing key "${kid}" has unsupported alg "${alg}"`);
  let nodeKey;
  try {
    nodeKey = createPrivateKey(pem);
  } catch {
    throw new Error(`signing key "${kid}" is not a valid PKCS8 private key for alg "${alg}"`);
  }
  const details = nodeKey.asymmetricKeyDetails ?? {};
  if (RSA_ALGS.has(alg)) {
    if (nodeKey.asymmetricKeyType !== 'rsa') throw new Error(`signing key "${kid}" for alg "${alg}" must be an RSA key`);
    if ((details.modulusLength ?? 0) < MIN_RSA_BITS) {
      throw new Error(`signing key "${kid}" for alg "${alg}" must be at least ${MIN_RSA_BITS} bits`);
    }
  } else if (alg === 'EdDSA') {
    if (nodeKey.asymmetricKeyType !== 'ed25519') throw new Error(`signing key "${kid}" for alg "${alg}" must be an Ed25519 key`);
  } else {
    const curve = EC_CURVE[alg]!;
    if (nodeKey.asymmetricKeyType !== 'ec' || details.namedCurve !== curve) {
      throw new Error(`signing key "${kid}" for alg "${alg}" must use curve ${curve}`);
    }
  }
}

/**
 * Validate one keyring entry against D-TALG-1/D-TALG-3. Errors name the kid and
 * alg, never the PEM material.
 */
async function validateEntry(entry: KeyringEntry): Promise<CurrentKey> {
  const { kid, alg } = entry;
  validateSigningKeyMaterial(kid, alg, entry.privateKeyPem);
  // jose rejects a key whose kty/curve class is incompatible with the alg.
  let key;
  try {
    key = await importPKCS8(entry.privateKeyPem, alg);
  } catch {
    throw new Error(`signing key "${kid}" is not a valid PKCS8 private key for alg "${alg}"`);
  }
  const nodeKey = createPrivateKey(entry.privateKeyPem);
  const publicJwk = await exportJWK(createPublicKey(nodeKey));
  return { kid, key, jwk: { ...publicJwk, kid, alg, use: 'sig' } };
}

/**
 * Algorithm-aware keyring. `current` maps each configured alg to one active
 * signing key; `published` is the JWK list served at the JWKS endpoint and is
 * deliberately separate so a future per-alg rotation can keep the previous
 * public key published while replacing the current signing key.
 */
export async function createKeyringSigner(entries: readonly KeyringEntry[], defaultAlg: string): Promise<Signer> {
  if (entries.length === 0) throw new Error('signing keyring must contain at least one key');
  if (!SUPPORTING_ALGS.includes(defaultAlg)) throw new Error(`default signing alg "${defaultAlg}" is not supported`);
  const seenKids = new Set<string>();
  const seenAlgs = new Set<string>();
  const current = new Map<string, CurrentKey>();
  const published: Array<Record<string, unknown>> = [];
  for (const entry of entries) {
    if (seenKids.has(entry.kid)) throw new Error(`duplicate signing key kid "${entry.kid}"`);
    if (seenAlgs.has(entry.alg)) throw new Error(`duplicate signing alg "${entry.alg}"`);
    seenKids.add(entry.kid);
    seenAlgs.add(entry.alg);
    const validated = await validateEntry(entry);
    current.set(entry.alg, validated);
    published.push(validated.jwk);
  }
  if (!current.has(defaultAlg)) throw new Error(`default signing alg "${defaultAlg}" has no configured key`);
  const jwks: Jwks = { keys: published };
  return {
    sign: async (claims, options) => {
      const alg = options?.alg ?? defaultAlg;
      const entry = current.get(alg);
      if (!entry) throw new Error(`no configured signing key for alg "${alg}"`);
      return new SignJWT(claims)
        .setProtectedHeader({ alg, kid: entry.kid, typ: options?.typ ?? 'JWT' })
        .sign(entry.key);
    },
    publicJwks: async () => jwks,
    algs: () => Object.freeze([...current.keys()]),
    defaultAlg,
  };
}

/** Legacy single-key ES256 path: byte-for-byte identical JWKS and tokens. */
export async function createJoseSigner(pem: string, kid: string): Promise<Signer> {
  return createKeyringSigner([{ kid, alg: 'ES256', privateKeyPem: pem }], 'ES256');
}
