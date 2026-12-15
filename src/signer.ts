import { SignJWT, exportJWK, importJWK, importPKCS8, jwtVerify, type JWK } from 'jose';
import type { Clock, Jwks, Signer } from './ports.js';
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';

export const ML_DSA_ALGS = new Set(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
/** RFC 9964 Table 1: encoded public key sizes in octets. */
export const AKP_PUB_BYTES: Record<string, number> = {
  'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592,
};

/** D-TALG-1: algorithms this issuer can be configured to sign with. */
export const SUPPORTING_ALGS: readonly string[] = Object.freeze([
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
  'EdDSA',
  ...ML_DSA_ALGS,
]);

const RSA_ALGS = new Set(['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
const EC_CURVE: Record<string, string> = { ES256: 'prime256v1', ES384: 'secp384r1', ES512: 'secp521r1' };
const MIN_RSA_BITS = 3072;

export type KeyringMaterial = { privateKeyPem: string } | { privateJwk: Record<string, unknown> };
export type KeyringEntry = { kid: string; alg: string } & KeyringMaterial;

interface CurrentKey {
  kid: string;
  key: Awaited<ReturnType<typeof importPKCS8>> | Awaited<ReturnType<typeof importJWK>>;
  jwk: Record<string, unknown>;
}

function hasPrivateJwk(material: KeyringMaterial): material is { privateJwk: Record<string, unknown> } {
  return 'privateJwk' in material && material.privateJwk !== undefined;
}

function canonicalBytes(value: unknown, size: number): boolean {
  if (typeof value !== 'string' || value.length !== Math.ceil(size * 4 / 3)) return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === size && bytes.toString('base64url') === value;
}

/**
 * Synchronous key-material validation shared by config loading and the signer.
 * Errors name the kid and alg, never the key material.
 */
export function validateSigningKeyMaterial(kid: string, alg: string, material: KeyringMaterial): void {
  if (kid.trim() === '') throw new Error('signing key kid must be nonempty');
  if (!SUPPORTING_ALGS.includes(alg)) throw new Error(`signing key "${kid}" has unsupported alg "${alg}"`);
  const hasPem = 'privateKeyPem' in material && material.privateKeyPem !== undefined;
  const hasJwk = hasPrivateJwk(material);
  if (hasPem === hasJwk) throw new Error(`signing key "${kid}" must specify exactly one of privateKeyPem or privateJwk`);
  if (hasJwk) {
    if (!ML_DSA_ALGS.has(alg)) throw new Error(`signing key "${kid}" for alg "${alg}" requires privateKeyPem`);
    const jwk = material.privateJwk;
    if (typeof jwk !== 'object' || jwk === null || Array.isArray(jwk) ||
        (Object.getPrototypeOf(jwk) !== Object.prototype && Object.getPrototypeOf(jwk) !== null) ||
        jwk.kty !== 'AKP' || jwk.alg !== alg || 'd' in jwk ||
        (jwk.use !== undefined && jwk.use !== 'sig') ||
        (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.length === 1 && jwk.key_ops[0] === 'sign')) ||
        !canonicalBytes(jwk.pub, AKP_PUB_BYTES[alg]!) || !canonicalBytes(jwk.priv, 32)) {
      throw new Error(`signing key "${kid}" is not a valid AKP private JWK for alg "${alg}"`);
    }
    return;
  }
  if (typeof material.privateKeyPem !== 'string') throw new Error(`signing key "${kid}" requires a string privateKeyPem`);
  if (ML_DSA_ALGS.has(alg)) throw new Error(`signing key "${kid}" for alg "${alg}" requires jwk_path / privateJwk`);
  let nodeKey;
  try {
    nodeKey = createPrivateKey(material.privateKeyPem);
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
 * alg, never the key material.
 */
async function validateEntry(entry: KeyringEntry): Promise<CurrentKey> {
  const { kid, alg } = entry;
  validateSigningKeyMaterial(kid, alg, entry);
  if (hasPrivateJwk(entry)) {
    // Importing the seed alone does not prove that the supplied public key matches it.
    const pubJwk = { kty: 'AKP', alg, pub: entry.privateJwk.pub, kid, use: 'sig' };
    try {
      const key = await importJWK(entry.privateJwk as unknown as JWK, alg);
      const check = await new SignJWT({ sub: 'self-check' }).setProtectedHeader({ alg, kid }).sign(key);
      await jwtVerify(check, await importJWK(pubJwk as unknown as JWK, alg), { algorithms: [alg] });
      return { kid, key, jwk: pubJwk };
    } catch {
      throw new Error(`signing key "${kid}" for alg "${alg}" failed AKP self-check`);
    }
  }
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

/** A PQ default must not implicitly change the algorithm for existing clients. */
export function resolveLegacyDefaultAlg(
  entries: readonly { alg: string }[], defaultAlg: string, explicitLegacyAlg?: string,
): string {
  if (defaultAlg === 'ML-DSA-44') throw new Error('ML-DSA-44 is opt-in only and cannot be the default signing algorithm');
  const pqDefault = ML_DSA_ALGS.has(defaultAlg);
  if ((pqDefault || entries.some(({ alg }) => ML_DSA_ALGS.has(alg))) &&
      !entries.some(({ alg }) => alg === 'ES384' || RSA_ALGS.has(alg))) {
    throw new Error('PQ keyring requires at least one classical fallback key (ES384 or RSA >= 3072; ES256/ES512/EdDSA alone do not satisfy fallback policy)');
  }
  if (explicitLegacyAlg !== undefined) {
    if (!SUPPORTING_ALGS.includes(explicitLegacyAlg) || ML_DSA_ALGS.has(explicitLegacyAlg) ||
        !entries.some(({ alg }) => alg === explicitLegacyAlg)) {
      throw new Error('legacy_default_alg must name a configured classical signing algorithm');
    }
    return explicitLegacyAlg;
  }
  if (pqDefault) throw new Error('PQ keyring requires explicit legacy_default_alg for existing clients');
  return defaultAlg;
}

export interface KeyringRotationOptions {
  /** Time source for the grace deadline (whole epoch seconds). */
  clock: Clock;
  /**
   * Generates a fresh PKCS8 PEM or private AKP JWK for `alg`. Supplied only by
   * the guarded conformance bootstrap; production keys always come from config,
   * so a signer built without it has no `rotate`.
   */
  generateKey(alg: string): KeyringMaterial | Promise<KeyringMaterial>;
}

/**
 * Algorithm-aware keyring. `current` maps each configured alg to one active
 * signing key; the JWKS is the current keys plus any rotated-out public keys
 * still inside their grace window. `rotation` (conformance only) enables
 * per-algorithm `rotate`.
 */
export async function createKeyringSigner(
  entries: readonly KeyringEntry[],
  defaultAlg: string,
  rotation?: KeyringRotationOptions,
  legacyDefaultAlg?: string,
): Promise<Signer> {
  if (entries.length === 0) throw new Error('signing keyring must contain at least one key');
  if (!SUPPORTING_ALGS.includes(defaultAlg)) throw new Error(`default signing alg "${defaultAlg}" is not supported`);
  const seenKids = new Set<string>();
  const seenAlgs = new Set<string>();
  const current = new Map<string, CurrentKey>();
  for (const entry of entries) {
    if (seenKids.has(entry.kid)) throw new Error(`duplicate signing key kid "${entry.kid}"`);
    if (seenAlgs.has(entry.alg)) throw new Error(`duplicate signing alg "${entry.alg}"`);
    seenKids.add(entry.kid);
    seenAlgs.add(entry.alg);
    const validated = await validateEntry(entry);
    current.set(entry.alg, validated);
  }
  if (!current.has(defaultAlg)) throw new Error(`default signing alg "${defaultAlg}" has no configured key`);
  const resolvedLegacy = resolveLegacyDefaultAlg(entries, defaultAlg, legacyDefaultAlg);
  // Previous public keys kept published until their grace deadline. Empty
  // unless a rotation ran, so the legacy JWKS is unchanged byte-for-byte.
  let retired: Array<{ jwk: Record<string, unknown>; expiresAt: number }> = [];
  const publishedJwks = (): Jwks => {
    if (rotation) retired = retired.filter((r) => r.expiresAt > rotation.clock.now());
    return { keys: [...[...current.values()].map((c) => c.jwk), ...retired.map((r) => r.jwk)] };
  };
  let rotating: Promise<unknown> = Promise.resolve();
  const rotate = rotation
    ? (alg: string, graceSeconds: number): Promise<{ newKid: string; previousKid: string }> => {
      const run = rotating.then(async () => {
        const previous = current.get(alg);
        if (!previous) throw new Error(`no current signing key for alg "${alg}" to rotate`);
        let kid: string;
        do {
          kid = `${alg.toLowerCase()}-${randomBytes(6).toString('hex')}`;
        } while (seenKids.has(kid));
        const next = await validateEntry({ kid, alg, ...(await rotation.generateKey(alg)) });
        seenKids.add(kid);
        current.set(alg, next);
        if (graceSeconds > 0) retired.push({ jwk: previous.jwk, expiresAt: rotation.clock.now() + graceSeconds });
        return { newKid: next.kid, previousKid: previous.kid };
      });
      rotating = run.catch(() => undefined);
      return run;
    }
    : undefined;
  return {
    ...(rotate ? { rotate } : {}),
    sign: async (claims, options) => {
      const alg = options?.alg ?? defaultAlg;
      const entry = current.get(alg);
      if (!entry) throw new Error(`no configured signing key for alg "${alg}"`);
      return new SignJWT(claims)
        .setProtectedHeader({ alg, kid: entry.kid, typ: options?.typ ?? 'JWT' })
        .sign(entry.key);
    },
    publicJwks: async () => publishedJwks(),
    algs: () => Object.freeze([...current.keys()]),
    defaultAlg,
    legacyDefaultAlg: resolvedLegacy,
  };
}

/** Legacy single-key ES256 path: byte-for-byte identical JWKS and tokens. */
export async function createJoseSigner(pem: string, kid: string): Promise<Signer> {
  return createKeyringSigner([{ kid, alg: 'ES256', privateKeyPem: pem }], 'ES256');
}
