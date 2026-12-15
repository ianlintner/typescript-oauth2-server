import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync, createPrivateKey, createPublicKey } from 'node:crypto';
import { decodeProtectedHeader, exportPKCS8, generateKeyPair, jwtVerify, importJWK, createLocalJWKSet, exportJWK } from 'jose';
import { createJoseSigner, createKeyringSigner, resolveLegacyDefaultAlg, SUPPORTING_ALGS, validateSigningKeyMaterial, type KeyringMaterial } from '../src/signer.js';

const CLASSICAL = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'] as const;
const PQ = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;
const ALGS = [...CLASSICAL, ...PQ];

function pemFor(alg: string, modulusLength = 3072): string {
  let privateKey;
  if (alg.startsWith('RS') || alg.startsWith('PS')) {
    privateKey = generateKeyPairSync('rsa', { modulusLength }).privateKey;
  } else if (alg === 'EdDSA') {
    privateKey = generateKeyPairSync('ed25519').privateKey;
  } else {
    const namedCurve = alg === 'ES256' ? 'prime256v1' : alg === 'ES384' ? 'secp384r1' : 'secp521r1';
    privateKey = generateKeyPairSync('ec', { namedCurve }).privateKey;
  }
  return privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
}

function entry(alg: string, bits = 3072) {
  return { kid: `k-${alg}`, alg, privateKeyPem: pemFor(alg, bits) };
}

async function akp(alg: string) {
  const { privateKey } = await generateKeyPair(alg, { extractable: true });
  return { kid: `k-${alg}`, alg, privateJwk: { ...await exportJWK(privateKey), alg } };
}

async function allEntries() {
  return [...CLASSICAL.map((alg) => entry(alg)), ...await Promise.all(PQ.map(akp))];
}

test('keyring signs with each supported alg and tokens verify against the published JWKS', async () => {
  const entries = await allEntries();
  const signer = await createKeyringSigner(entries, 'ES256');
  assert.deepEqual([...signer.algs()].sort(), [...ALGS].sort());
  assert.equal(signer.defaultAlg, 'ES256');
  const jwks = await signer.publicJwks();
  assert.equal(jwks.keys.length, ALGS.length);
  const verifier = createLocalJWKSet(jwks as Parameters<typeof createLocalJWKSet>[0]);
  for (const alg of ALGS) {
    const jwt = await signer.sign({ sub: `u-${alg}`, iss: 'https://i.example' }, { alg });
    const header = decodeProtectedHeader(jwt);
    assert.equal(header.alg, alg);
    assert.equal(header.kid, `k-${alg}`);
    const { payload } = await jwtVerify(jwt, verifier, { algorithms: [...ALGS] });
    assert.equal(payload.sub, `u-${alg}`);
  }
});

test('keyring defaults to defaultAlg and sets typ JWT by default', async () => {
  const signer = await createKeyringSigner([entry('RS256')], 'RS256');
  const jwt = await signer.sign({ sub: 'u1' });
  const header = decodeProtectedHeader(jwt);
  assert.equal(header.alg, 'RS256');
  assert.equal(header.kid, 'k-RS256');
  assert.equal(header.typ, 'JWT');
});

test('keyring refuses an unconfigured alg (no substitution)', async () => {
  const signer = await createKeyringSigner([entry('ES256')], 'ES256');
  await assert.rejects(signer.sign({ sub: 'u' }, { alg: 'RS256' }), /RS256/);
  await assert.rejects(signer.sign({ sub: 'u' }, { alg: 'none' }), /none/);
});

test('keyring rejects RSA keys below 3072 bits and accepts 3072/4096', async () => {
  await assert.rejects(
    createKeyringSigner([{ kid: 'weak', alg: 'RS256', privateKeyPem: pemFor('RS256', 2048) }], 'RS256'),
    /weak.*3072|3072.*weak/i,
  );
  for (const bits of [3072, 4096]) {
    const signer = await createKeyringSigner([{ kid: `rsa-${bits}`, alg: 'PS256', privateKeyPem: pemFor('PS256', bits) }], 'PS256');
    assert.equal((await signer.publicJwks()).keys.length, 1);
  }
});

test('keyring rejects a key whose type or curve does not match its alg', async () => {
  await assert.rejects(
    createKeyringSigner([{ kid: 'p256-as-es384', alg: 'ES384', privateKeyPem: pemFor('ES256') }], 'ES384'),
    /p256-as-es384.*ES384|ES384.*p256-as-es384/i,
  );
  await assert.rejects(
    createKeyringSigner([{ kid: 'rsa-as-eddsa', alg: 'EdDSA', privateKeyPem: pemFor('RS256') }], 'EdDSA'),
    /rsa-as-eddsa.*EdDSA|EdDSA.*rsa-as-eddsa/i,
  );
  await assert.rejects(
    createKeyringSigner([{ kid: 'ec-as-rs256', alg: 'RS256', privateKeyPem: pemFor('ES256') }], 'RS256'),
    /ec-as-rs256.*RS256|RS256.*ec-as-rs256/i,
  );
});

test('keyring rejects duplicate kid, duplicate alg, empty kid, unknown alg, and default alg not configured', async () => {
  const a = pemFor('ES256');
  const b = pemFor('RS256');
  await assert.rejects(createKeyringSigner([{ kid: 'dup', alg: 'ES256', privateKeyPem: a }, { kid: 'dup', alg: 'RS256', privateKeyPem: b }], 'ES256'), /dup/);
  await assert.rejects(createKeyringSigner([{ kid: 'k1', alg: 'ES256', privateKeyPem: a }, { kid: 'k2', alg: 'ES256', privateKeyPem: a }], 'ES256'), /ES256/);
  await assert.rejects(createKeyringSigner([{ kid: '  ', alg: 'ES256', privateKeyPem: a }], 'ES256'), /kid/i);
  await assert.rejects(createKeyringSigner([{ kid: 'k1', alg: 'HS256', privateKeyPem: a }], 'HS256'), /HS256/);
  await assert.rejects(createKeyringSigner([{ kid: 'k1', alg: 'ES256', privateKeyPem: a }], 'RS256'), /RS256/);
});

test('published JWKS never contains private members', async () => {
  const entries = await allEntries();
  const jwks = await (await createKeyringSigner(entries, 'ES256')).publicJwks();
  const privateMembers = ['priv', 'd', 'p', 'q', 'dp', 'dq', 'qi'];
  for (const key of jwks.keys) {
    if (key.kty === 'AKP') assert.deepEqual(Object.keys(key).sort(), ['alg', 'kid', 'kty', 'pub', 'use']);
    for (const member of privateMembers) assert.equal(member in key, false, `${member} leaked in JWKS`);
    assert.equal(key.use, 'sig');
    assert.ok(typeof key.kid === 'string' && key.kid.length > 0);
    assert.ok(typeof key.alg === 'string');
  }
});

test('legacy createJoseSigner keeps byte-identical JWKS shape', async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const pem = await exportPKCS8(privateKey);
  const signer = await createJoseSigner(pem, 'legacy-kid');
  const jwks = await signer.publicJwks();
  const expected = { keys: [{ ...await exportJWK(createPublicKey(createPrivateKey(pem))), kid: 'legacy-kid', alg: 'ES256', use: 'sig' }] };
  assert.equal(JSON.stringify(jwks), JSON.stringify(expected));
  assert.equal(signer.defaultAlg, 'ES256');
  assert.equal(signer.legacyDefaultAlg, 'ES256');
  assert.deepEqual(signer.algs(), ['ES256']);
  const jwt = await signer.sign({ sub: 'u1', iss: 'https://i.example' });
  assert.equal(decodeProtectedHeader(jwt).alg, 'ES256');
  const pub = await importJWK(jwks.keys[0]!, 'ES256');
  assert.equal((await jwtVerify(jwt, pub)).payload.sub, 'u1');
});

test('ML-DSA-65 and ML-DSA-87 defaults require a separate legacy algorithm', async () => {
  for (const alg of ['ML-DSA-65', 'ML-DSA-87']) {
    const entries = [await akp(alg), entry('ES384')];
    await assert.rejects(createKeyringSigner(entries, alg), /explicit legacy_default_alg/);
    const signer = await createKeyringSigner(entries, alg, undefined, 'ES384');
    assert.equal(signer.legacyDefaultAlg, 'ES384');
    const jwt = await signer.sign({ sub: 'u' });
    const result = await jwtVerify(jwt, createLocalJWKSet(await signer.publicJwks()), { algorithms: [alg] });
    assert.equal(result.protectedHeader.alg, alg);
  }
});

test('ML-DSA-44 is opt-in only and every mixed keyring needs ES384 or RSA', async () => {
  const key = await akp('ML-DSA-44');
  await assert.rejects(createKeyringSigner([key, entry('ES384')], key.alg, undefined, 'ES384'), /opt-in only/);
  for (const alg of ['ES256', 'ES512', 'EdDSA']) {
    await assert.rejects(createKeyringSigner([key, entry(alg)], alg), /classical fallback/);
  }
});

test('legacy algorithm follows the classical default unless explicitly pinned to a configured classical key', () => {
  const classical = [{ alg: 'ES256' }, { alg: 'RS256' }];
  assert.equal(resolveLegacyDefaultAlg(classical, 'RS256'), 'RS256');
  const mixed = [{ alg: 'ML-DSA-65' }, { alg: 'RS384' }, { alg: 'ES256' }];
  assert.equal(resolveLegacyDefaultAlg(mixed, 'ML-DSA-65', 'RS384'), 'RS384');
  assert.equal(resolveLegacyDefaultAlg(mixed, 'ML-DSA-65', 'ES256'), 'ES256');
  for (const bad of ['ML-DSA-65', 'HS256', 'ES384']) {
    assert.throws(() => resolveLegacyDefaultAlg(mixed, 'ML-DSA-65', bad), /legacy_default_alg/);
  }
});

test('all supported algs are exported', () => {
  assert.deepEqual([...SUPPORTING_ALGS].sort(), [...ALGS].sort());
});

test('signing material is validated synchronously and exclusively by key type', async () => {
  const { kid, alg, privateJwk } = await akp('ML-DSA-65');
  const pem = entry('ES384');
  for (const material of [{}, { ...pem, privateJwk }]) {
    assert.throws(() => validateSigningKeyMaterial(kid, alg, material as KeyringMaterial), /exactly one/);
  }
  assert.throws(() => validateSigningKeyMaterial(kid, alg, pem), /requires.*privateJwk/);
  assert.throws(() => validateSigningKeyMaterial(kid, 'ES384', { privateJwk }), /privateKeyPem/);
  assert.throws(() => validateSigningKeyMaterial(kid, 'ES384', { privateKeyPem: 1 } as unknown as KeyringMaterial), /string/);
  const valid = { ...privateJwk, use: 'sig', key_ops: ['sign'] };
  assert.equal(validateSigningKeyMaterial(kid, alg, { privateJwk: valid }), undefined);
  const malformed = [
    { kty: 'OKP' }, { alg: 'ML-DSA-44' }, { d: undefined }, { use: 'enc' },
    { key_ops: 'sign' }, { key_ops: [] }, { key_ops: ['verify'] }, { key_ops: ['sign', 'verify'] },
    { priv: Buffer.alloc(31).toString('base64url') }, { pub: Buffer.alloc(1312).toString('base64url') },
    { pub: `${valid.pub}=` }, { priv: `${valid.priv}=` }, { priv: 'A'.repeat(42) + 'B' },
  ].map((override) => ({ ...valid, ...override }));
  for (const bad of [null, [], 'not an object', new Date(), ...malformed]) {
    assert.throws(() => validateSigningKeyMaterial(kid, alg, { privateJwk: bad } as KeyringMaterial),
      (err: Error) => err.message.includes(kid) && !err.message.includes(valid.priv!));
  }
});

test('startup rejects an AKP public key from a different seed', async () => {
  const key = await akp('ML-DSA-65');
  key.privateJwk.pub = (await akp(key.alg)).privateJwk.pub!;
  await assert.rejects(createKeyringSigner([key, entry('ES384')], 'ES384'), /self-check/);
});
