// Conformance-only signing-key provisioning (D-TALG-4).
//
// Production keys always come from operator configuration. Here, and only in
// the guarded conformance bootstrap, each seeded `signingKeys[].alg` gets one
// ephemeral current key. Generated private key material never leaves this
// module: no disk writes, no logging, only the in-memory keyring handed to the
// signer and its derived public JWK.

import { generateKeyPairSync } from 'node:crypto';
import { exportJWK, generateKeyPair } from 'jose';
import type { KeyringEntry, KeyringMaterial } from '../signer.js';
import { ML_DSA_ALGS, SUPPORTING_ALGS, resolveLegacyDefaultAlg } from '../signer.js';
import type { Seed } from '../sut/seed.js';
import { assertProvisionable } from '../sut/seed.js';

const EC_CURVES: Readonly<Record<string, string>> = Object.freeze({
  ES256: 'prime256v1',
  ES384: 'secp384r1',
  ES512: 'secp521r1',
});
const ALLOWED_RSA_BITS: ReadonlySet<number> = new Set([3072, 4096]);
const LEGACY_PREFERENCE = ['ES256', 'ES384', 'RS256', 'PS256', 'RS384', 'PS384', 'RS512', 'PS512', 'ES512', 'EdDSA'];

/** Parse the conformance RSA key-size policy. Default 3072; 2048 and other values fail closed. */
export function rsaKeyBitsFromEnv(env: Record<string, string | undefined>): number {
  const raw = env.OAUTH2_RSA_KEY_BITS?.trim();
  if (raw === undefined || raw === '') return 3072;
  if (!/^[0-9]+$/.test(raw) || !ALLOWED_RSA_BITS.has(Number(raw))) {
    throw new Error('OAUTH2_RSA_KEY_BITS must be 3072 or 4096');
  }
  return Number(raw);
}

/** Generate a fresh ephemeral PKCS8 PEM for `alg` (D-TALG-4); conformance bootstrap only. */
export function generateConformancePem(alg: string, rsaBits: number): string {
  let pair;
  if (alg.startsWith('RS') || alg.startsWith('PS')) {
    pair = generateKeyPairSync('rsa', { modulusLength: rsaBits });
  } else if (alg === 'EdDSA') {
    pair = generateKeyPairSync('ed25519');
  } else {
    const namedCurve = EC_CURVES[alg];
    if (namedCurve === undefined) throw new Error(`cannot generate a conformance key for alg ${alg}`);
    pair = generateKeyPairSync('ec', { namedCurve: namedCurve as 'prime256v1' | 'secp384r1' | 'secp521r1' });
  }
  return pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

export async function generateConformanceKeyMaterial(alg: string, rsaBits: number): Promise<KeyringMaterial> {
  if (!ML_DSA_ALGS.has(alg)) return { privateKeyPem: generateConformancePem(alg, rsaBits) };
  const { privateKey } = await generateKeyPair(alg, { extractable: true });
  const { kty, pub, priv } = await exportJWK(privateKey);
  return { privateJwk: { kty, alg, pub, priv } };
}

export interface ConformanceSigningPlan {
  /** Keyring entries in publication order: seeded keys first, configured key last when it still applies. */
  readonly entries: KeyringEntry[];
  /** Server default remains the configured key's alg (ES256 on the legacy env path). */
  readonly defaultAlg: string;
  readonly legacyDefaultAlg: string;
  /** The kid values actually published in JWKS, in publication order. */
  readonly keyIds: string[];
}

/**
 * Build the conformance keyring from a validated seed.
 *
 * - Every seeded alg gets one current generated key with its seeded kid.
 * - The configured key is kept only when its alg is not seeded. If the seed
 *   seeds the same alg (normally ES256), the seed entry wins and the configured
 *   key is deliberately not published — the JWKS must reflect the seed exactly.
 * - Keep the configured server default (D-TALG-2). Only conformance may infer
 *   the legacy algorithm for a PQ default; prefer ES256 regardless of seed order.
 */
export async function buildConformanceSigningPlan(
  seed: Seed,
  config: {
    issuer: string;
    signingKeyId: string;
    signingKeyPem: string;
    signingKeys?: readonly KeyringEntry[] | undefined;
    defaultSigningAlg?: string;
    legacyDefaultSigningAlg?: string | undefined;
  },
  env: Record<string, string | undefined>,
): Promise<ConformanceSigningPlan> {
  const seedAlgs = assertProvisionable(seed, { issuer: config.issuer });
  // Shared-store mode (restart / multi-instance) keeps one store across
  // processes. Generated seed keys are process-local: each process would
  // publish a different public key under the same seeded kid, so tokens
  // verified via kid lookup in another instance (or after a restart) would
  // fail and JWKS caches would see two keys for one kid. Fail closed before
  // generating anything; stable key material must come from configuration.
  if (seedAlgs.length > 0 && env.OAUTH2_CONFORMANCE_SHARED_STORE?.trim() === '1') {
    throw new Error('seeded signing keys are not supported with the shared-store conformance mode; configure stable signing keys instead');
  }
  const rsaBits = rsaKeyBitsFromEnv(env);
  const entries: KeyringEntry[] = await Promise.all(seedAlgs.map(async (key) => ({
    kid: key.kid,
    alg: key.alg,
    ...(await generateConformanceKeyMaterial(key.alg, rsaBits)),
  })));
  const defaultAlg = config.defaultSigningAlg ?? 'ES256';
  if (!SUPPORTING_ALGS.includes(defaultAlg)) throw new Error(`default signing alg ${defaultAlg} is not supported`);
  // Configured keys are retained only for algs the seed does not provision:
  // when the seed seeds an alg, its entry wins and the configured key for that
  // alg is not published (D-TALG-2/D-TALG-4).
  const configured = config.signingKeys && config.signingKeys.length > 0
    ? config.signingKeys
    : config.signingKeyPem !== ''
      ? [{ kid: config.signingKeyId, alg: 'ES256', privateKeyPem: config.signingKeyPem }]
      : [];
  for (const entry of configured) {
    if (!entries.some((e) => e.alg === entry.alg)) entries.push(entry);
  }
  if (!entries.some((entry) => entry.alg === defaultAlg)) {
    throw new Error(`default signing alg ${defaultAlg} has no configured key in the conformance keyring`);
  }
  let explicitLegacyAlg = config.legacyDefaultSigningAlg;
  if (explicitLegacyAlg === undefined && ML_DSA_ALGS.has(defaultAlg)) {
    explicitLegacyAlg = LEGACY_PREFERENCE.find((alg) => entries.some((entry) => entry.alg === alg));
  }
  const legacyDefaultAlg = resolveLegacyDefaultAlg(entries, defaultAlg, explicitLegacyAlg);
  return { entries, defaultAlg, legacyDefaultAlg, keyIds: entries.map((entry) => entry.kid) };
}
