import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { decodeProtectedHeader, decodeJwt } from 'jose';
import { buildServer } from '../src/server.js';
import { createKeyringSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { cryptoRandom, systemClock } from '../src/runtime.js';
import { consentAll } from '../src/oauth.js';
import { hashClientSecret } from '../src/client-auth.js';
import { parseSeed, assertProvisionable, SeedError } from '../src/sut/seed.js';
import { buildConformanceSigningPlan, generateConformanceKeyMaterial, rsaKeyBitsFromEnv } from '../src/conformance/signing.js';
import { startServer, type RunningServer } from '../src/main.js';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as createNetServer } from 'node:net';

const SEED_PATH = new URL('./fixtures/seed-signing-keys-only.yaml', import.meta.url).pathname;
const ISSUER = 'http://localhost:8080';
const CONFIGURED_PEM = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  .privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const config = { issuer: ISSUER, signingKeyId: 'k1' };

test('seed shape accepts D-TALG-1 algs, legacy HS* and EdDSA; provisioning rejects HS* and unknown', () => {
  const base = {
    issuer: ISSUER,
    clients: [{ client_id: 'c', public: true, redirect_uris: ['https://a.example/cb'] }],
    users: [{ username: 'u', password: 'p' }],
  };
  const algs = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA', 'HS256', 'HS512'];
  for (const alg of algs) {
    const seed = parseSeed(JSON.stringify({ ...base, signingKeys: [{ kid: `k-${alg}`, alg }] }));
    assert.equal(seed.signingKeys[0]?.alg, alg);
    if (alg.startsWith('HS')) {
      assert.throws(() => assertProvisionable(seed, { issuer: ISSUER }), (e) => e instanceof SeedError && /cannot be provisioned/.test(e.message));
    } else {
      assert.deepEqual(assertProvisionable(seed, config), [{ kid: `k-${alg}`, alg }]);
    }
  }
  assert.throws(
    () => parseSeed(JSON.stringify({ ...base, signingKeys: [{ kid: 'x', alg: 'ES256K' }] })),
    /not a recognized JWS algorithm/,
  );
});

test('a seed ES256 key with a different kid is provisionable (no kid match requirement)', () => {
  const seed = parseSeed(JSON.stringify({
    issuer: ISSUER,
    signingKeys: [{ kid: 'seed-es', alg: 'ES256' }],
    clients: [{ client_id: 'c', public: true, redirect_uris: ['https://a.example/cb'] }],
    users: [{ username: 'u', password: 'p' }],
  }));
  assert.doesNotThrow(() => assertProvisionable(seed, { issuer: ISSUER }));
});

test('OAUTH2_RSA_KEY_BITS defaults to 3072, permits 4096, rejects anything else', () => {
  assert.equal(rsaKeyBitsFromEnv({}), 3072);
  assert.equal(rsaKeyBitsFromEnv({ OAUTH2_RSA_KEY_BITS: '4096' }), 4096);
  assert.equal(rsaKeyBitsFromEnv({ OAUTH2_RSA_KEY_BITS: '3072' }), 3072);
  for (const bad of ['2048', '2049', '0', '-1', 'abc', '8192', '5120']) {
    assert.throws(() => rsaKeyBitsFromEnv({ OAUTH2_RSA_KEY_BITS: bad }), /OAUTH2_RSA_KEY_BITS/);
  }
});

test('PQ default conformance plan selects a deterministic classical legacy algorithm', async () => {
  const seed = { ...parseSeed(readFileSync(SEED_PATH, 'utf8')), signingKeys: [] };
  const alg = 'ML-DSA-65';
  const pq = await generateConformanceKeyMaterial(alg, 3072);
  assert.ok('privateJwk' in pq);
  assert.deepEqual(Object.keys(pq.privateJwk).sort(), ['alg', 'kty', 'priv', 'pub']);
  const signingKeys = [
    { kid: 'pq', alg, ...pq },
    { kid: 'ec', alg: 'ES384', ...await generateConformanceKeyMaterial('ES384', 3072) },
  ];
  const cfg = { ...config, signingKeyPem: '', signingKeys, defaultSigningAlg: alg, legacyDefaultSigningAlg: undefined };
  const plan = await buildConformanceSigningPlan(seed, cfg, {});
  assert.equal(plan.defaultAlg, alg);
  assert.equal(plan.legacyDefaultAlg, 'ES384');
  const withEs256 = { ...cfg, signingKeys: [...signingKeys, { kid: 'legacy', alg: 'ES256', privateKeyPem: CONFIGURED_PEM }] };
  assert.equal((await buildConformanceSigningPlan(seed, withEs256, {})).legacyDefaultAlg, 'ES256');
  const explicit = await buildConformanceSigningPlan(seed, { ...withEs256, legacyDefaultSigningAlg: 'ES384' }, {});
  assert.equal(explicit.legacyDefaultAlg, 'ES384');
});

async function setupPlan(bits?: string) {
  const seed = parseSeed(readFileSync(SEED_PATH, 'utf8'));
  assertProvisionable(seed, config);
  const env = bits === undefined ? {} : { OAUTH2_RSA_KEY_BITS: bits };
  const plan = await buildConformanceSigningPlan(seed, { ...config, signingKeyPem: CONFIGURED_PEM }, env);
  const signer = await createKeyringSigner(plan.entries, plan.defaultAlg);
  return { seed, plan, signer };
}

test('a signing-keys-only seed yields one current key per seeded alg with the right JWK shape', async () => {
  const { plan, signer } = await setupPlan();
  assert.deepEqual(plan.keyIds, ['test-rs256', 'test-ps256', 'test-es256', 'test-es384', 'test-eddsa']);
  // ES256 is seeded, so the configured ES256 key is not published (seed wins).
  assert.equal(plan.entries.length, 5);
  assert.equal(plan.defaultAlg, 'ES256');
  assert.deepEqual([...signer.algs()].sort(), ['ES256', 'ES384', 'EdDSA', 'PS256', 'RS256']);
  const jwks = await signer.publicJwks();
  assert.equal(jwks.keys.length, 5);
  const byAlg = new Map(jwks.keys.map((k) => [k.alg as string, k]));
  assert.deepEqual(byAlg.get('RS256') && { kty: byAlg.get('RS256')!.kty, alg: byAlg.get('RS256')!.alg, use: byAlg.get('RS256')!.use }, { kty: 'RSA', alg: 'RS256', use: 'sig' });
  assert.equal(byAlg.get('PS256')?.kty, 'RSA');
  assert.equal(byAlg.get('ES256')?.crv, 'P-256');
  assert.equal(byAlg.get('ES384')?.crv, 'P-384');
  assert.equal(byAlg.get('EdDSA')?.kty, 'OKP');
  assert.equal(byAlg.get('EdDSA')?.crv, 'Ed25519');
  for (const k of jwks.keys) {
    assert.ok(typeof k.kid === 'string' && k.kid.length > 0);
    assert.equal(k.use, 'sig');
    assert.equal((k as Record<string, unknown>).d, undefined, 'private material must never be published');
  }
  // A JWK modulus is base64url of an unsigned big-endian integer.
  const modulus = Buffer.from(byAlg.get('RS256')!.n as string, 'base64url');
  assert.ok(modulus.length >= 384, `expected RSA-3072 modulus, got ${modulus.length * 8} bits`);
});

test('RSA-4096 is generated when OAUTH2_RSA_KEY_BITS=4096', async () => {
  const { signer } = await setupPlan('4096');
  const jwks = await signer.publicJwks();
  const rs = jwks.keys.find((k) => k.alg === 'RS256')!;
  assert.equal(Buffer.from(rs.n as string, 'base64url').length, 512);
});

test('discovery and tokens derive from the seeded keyring; default alg remains configured ES256', async () => {
  const { plan, signer } = await setupPlan();
  const store = new SqliteStore(':memory:');
  await store.init();
  const secret = 'test-secret';
  await store.saveClient({
    clientId: 'c', clientSecretHash: await hashClientSecret(secret), redirectUris: [], grantTypes: ['client_credentials'],
    scopes: ['read'], enabled: true,
  });
  const server = buildServer({
    store, signer, clock: systemClock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'u', consent: consentAll('u'),
  });
  const metadata = (await server.inject({ method: 'GET', url: '/.well-known/openid-configuration' })).json();
  assert.deepEqual(metadata.id_token_signing_alg_values_supported.sort(), ['ES256', 'ES384', 'EdDSA', 'PS256', 'RS256']);
  assert.deepEqual(metadata.access_token_signing_alg_values_supported.sort(), ['ES256', 'ES384', 'EdDSA', 'PS256', 'RS256']);
  const jwks = (await server.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json();
  assert.equal(jwks.keys.length, 5);
  const tokenRes = await server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`c:${secret}`).toString('base64')}` },
    payload: 'grant_type=client_credentials&scope=read',
  });
  assert.equal(tokenRes.statusCode, 200, tokenRes.body);
  const token = tokenRes.json().access_token as string;
  assert.equal(decodeProtectedHeader(token).alg, plan.defaultAlg);
  assert.equal(decodeProtectedHeader(token).kid, 'test-es256');
  assert.ok(decodeJwt(token).sub);
  await server.close();
  await store.close();
});

test('configured key is kept when its alg is not seeded', async () => {
  const seed = parseSeed(JSON.stringify({
    issuer: ISSUER,
    signingKeys: [{ kid: 'seed-rs', alg: 'RS256' }],
    clients: [{ client_id: 'c', public: true, redirect_uris: ['https://a.example/cb'] }],
    users: [{ username: 'u', password: 'p' }],
  }));
  const plan = await buildConformanceSigningPlan(seed, { ...config, signingKeyPem: CONFIGURED_PEM }, {});
  assert.deepEqual(plan.keyIds, ['seed-rs', 'k1']);
  assert.equal(plan.defaultAlg, 'ES256');
});

async function freePort(): Promise<number> {
  const probe = createNetServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const port = (probe.address() as { port: number }).port;
  await new Promise<void>((r) => probe.close(() => r()));
  return port;
}

async function conformanceEnv(seedPath: string, extra: Record<string, string> = {}): Promise<Record<string, string>> {
  return {
    OAUTH2_ENV: 'test',
    OAUTH2_ISSUER: ISSUER,
    OAUTH2_SESSION_SECRET: 'x'.repeat(32),
    OAUTH2_SIGNING_KEY_PEM: CONFIGURED_PEM,
    OAUTH2_SIGNING_KEY_ID: 'k1',
    OAUTH2_PORT: String(await freePort()),
    OAUTH2_CONFORMANCE_MODE: '1',
    OAUTH2_CONFORMANCE_SEED: seedPath,
    ...extra,
  };
}

async function jsonGet(base: string, path: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${base}${path}`);
  assert.equal(res.status, 200, `${path} returned ${res.status}`);
  return (await res.json()) as Record<string, unknown>;
}

async function withStarted(env: Record<string, string>, fn: (base: string) => Promise<void>): Promise<void> {
  let running: RunningServer | undefined;
  try {
    running = await startServer(env);
    await fn(running.address);
  } finally {
    await running?.close();
  }
}

test('conformance startup publishes the seeded JWKS, discovery algs and /ready key ids', async () => {
  await withStarted(await conformanceEnv(SEED_PATH), async (base) => {
    const ready = (await jsonGet(base, '/ready')).conformance as { signing_key_ids: string[] };
    assert.deepEqual(ready.signing_key_ids, ['test-rs256', 'test-ps256', 'test-es256', 'test-es384', 'test-eddsa']);
    const jwks = await jsonGet(base, '/.well-known/jwks.json');
    assert.deepEqual((jwks.keys as Array<{ kid: string }>).map((k) => k.kid), ready.signing_key_ids);
    const metadata = await jsonGet(base, '/.well-known/openid-configuration');
    assert.deepEqual((metadata.id_token_signing_alg_values_supported as string[]).sort(), ['ES256', 'ES384', 'EdDSA', 'PS256', 'RS256']);
  });
});

test('buildConformanceSigningPlan refuses a seed whose issuer differs from config', async () => {
  const seed = parseSeed(readFileSync(SEED_PATH, 'utf8'));
  await assert.rejects(
    buildConformanceSigningPlan(seed, { ...config, issuer: 'http://localhost:9999', signingKeyPem: CONFIGURED_PEM }, {}),
    /does not match OAUTH2_ISSUER/,
  );
});

test('shared-store conformance refuses seeded signing keys before generating keys', async () => {
  const seed = parseSeed(readFileSync(SEED_PATH, 'utf8'));
  const shared = { OAUTH2_CONFORMANCE_SHARED_STORE: '1' };
  await assert.rejects(
    buildConformanceSigningPlan(seed, { ...config, signingKeyPem: CONFIGURED_PEM }, shared),
    /seeded signing keys are not supported with the shared-store conformance mode/,
  );
  // A seed without signing keys still works in shared-store mode: keys come
  // from configuration and are stable across processes and restarts.
  const core = parseSeed(readFileSync(new URL('./data/conformance-seed.yaml', import.meta.url).pathname, 'utf8'));
  const plan = await buildConformanceSigningPlan(core, { ...config, signingKeyPem: CONFIGURED_PEM }, shared);
  assert.deepEqual(plan.keyIds, ['k1']);
});

test('conformance startup rejects a shared-store seed with signing keys before listening', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'alg3-shared-'));
  const db = join(dir, 'shared.sqlite');
  const env = await conformanceEnv(SEED_PATH, {
    OAUTH2_CONFORMANCE_SHARED_STORE: '1',
    OAUTH2_DATABASE_PATH: db,
  });
  await assert.rejects(startServer(env), /seeded signing keys are not supported with the shared-store conformance mode/);
  await assert.rejects(fetch(`http://127.0.0.1:${env.OAUTH2_PORT}/health`));
});

test('conformance startup rejects HS256 seeds and invalid OAUTH2_RSA_KEY_BITS before listening', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'alg3-startup-'));
  const hs = join(dir, 'hs.yaml');
  await writeFile(hs, readFileSync(SEED_PATH, 'utf8').replace('alg: RS256', 'alg: HS256'));
  for (const [seedPath, extra, pattern] of [
    [hs, {}, /cannot be provisioned/],
    [SEED_PATH, { OAUTH2_RSA_KEY_BITS: '2048' }, /OAUTH2_RSA_KEY_BITS/],
  ] as const) {
    const env = await conformanceEnv(seedPath, extra);
    await assert.rejects(startServer(env), pattern);
    await assert.rejects(fetch(`http://127.0.0.1:${env.OAUTH2_PORT}/health`));
  }
});

test('a core seed keeps the single ES256 key and ES256-only discovery', async () => {
  const core = new URL('./data/conformance-seed.yaml', import.meta.url).pathname;
  await withStarted(await conformanceEnv(core), async (base) => {
    const jwks = await jsonGet(base, '/.well-known/jwks.json');
    const keys = jwks.keys as Array<{ kid: string; alg: string }>;
    assert.equal(keys.length, 1);
    assert.equal(keys[0]?.kid, 'k1');
    assert.equal(keys[0]?.alg, 'ES256');
    const metadata = await jsonGet(base, '/.well-known/openid-configuration');
    assert.deepEqual(metadata.id_token_signing_alg_values_supported, ['ES256']);
    assert.deepEqual(metadata.access_token_signing_alg_values_supported, ['ES256']);
  });
});
