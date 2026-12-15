import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from 'jose';
import { generateConformanceKeyMaterial } from '../src/conformance/signing.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildConformanceControls } from '../src/sut/capabilities.js';
import { buildServer } from '../src/server.js';
import { createKeyringSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import type { Clock } from '../src/ports.js';

function manualClock(start = 1_000_000): Clock & { advance(s: number): void } {
  let t = start;
  return { now: () => t, advance: (s) => { t += s; } };
}

function es256Pem(): string {
  return generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
}

async function setup(opts: { conformance?: boolean; rotation?: boolean; algAgility?: boolean; pq?: boolean } = {}) {
  const clock = manualClock();
  const generateKey = (alg: string) => generateConformanceKeyMaterial(alg, 3072);
  const entries = await Promise.all(['ES256', 'ES384', opts.pq ? 'ML-DSA-65' : 'PS256'].map(async (alg) => ({
    kid: `seed-${alg.toLowerCase()}`,
    alg,
    ...(await generateKey(alg)),
  })));
  const rotation = opts.rotation ?? true;
  const signer = await createKeyringSigner(entries, 'ES256', rotation
    ? { clock, generateKey }
    : undefined);
  const store = new SqliteStore(':memory:');
  await store.init();
  const controls = opts.conformance === false
    ? undefined
    : buildConformanceControls(undefined, {
      ...(signer.rotate ? { rotateSigningKey: signer.rotate.bind(signer) } : {}),
      algAgility: opts.algAgility ?? true,
    });
  const server = buildServer({
    store, signer, clock, random: cryptoRandom, issuer: 'http://localhost:8080',
    ...(controls ? { conformanceControls: controls } : {}),
  });
  return { server, store, signer, clock, controls };
}

async function kids(signer: { publicJwks(): Promise<{ keys: Array<Record<string, unknown>> }> }, alg?: string): Promise<string[]> {
  return (await signer.publicJwks()).keys.filter((k) => alg === undefined || k.alg === alg).map((k) => String(k.kid));
}

const rotate = (server: Awaited<ReturnType<typeof setup>>['server'], payload: unknown) =>
  server.inject({ method: 'POST', url: '/conformance/rotate-signing-key', payload: payload as object });

test('rotating ES384 makes new_kid the current ES384 signing key and leaves PS256/ES256 untouched', async () => {
  const { server, store, signer } = await setup();
  const ps256Before = await kids(signer, 'PS256');
  const es256Before = await kids(signer, 'ES256');
  const res = await rotate(server, { alg: 'ES384', grace_seconds: 3600 });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.deepEqual(Object.keys(body).sort(), ['new_kid', 'previous_kid']);
  assert.equal(body.previous_kid, 'seed-es384');
  assert.notEqual(body.new_kid, body.previous_kid);
  assert.equal(typeof body.new_kid, 'string');

  const token = await signer.sign({ sub: 'u' }, { alg: 'ES384' });
  const header = decodeProtectedHeader(token);
  assert.equal(header.alg, 'ES384');
  assert.equal(header.kid, body.new_kid);
  const verified = await jwtVerify(token, createLocalJWKSet(await signer.publicJwks()), { algorithms: ['ES384'] });
  assert.equal(verified.protectedHeader.kid, body.new_kid);

  assert.deepEqual(await kids(signer, 'PS256'), ps256Before);
  assert.equal(decodeProtectedHeader(await signer.sign({}, { alg: 'PS256' })).kid, ps256Before[0]);
  assert.deepEqual(await kids(signer, 'ES256'), es256Before);
  assert.deepEqual(signer.algs().slice().sort(), ['ES256', 'ES384', 'PS256']);
  await server.close();
  await store.close();
});

test('rotating ML-DSA-65 keeps the old AKP during grace and leaves ES384 untouched', async (t) => {
  const { server, store, signer, clock } = await setup({ pq: true });
  t.after(async () => { await server.close(); await store.close(); });
  const alg = 'ML-DSA-65';
  const es384 = (await signer.publicJwks()).keys.find((key) => key.alg === 'ES384');
  assert.ok(es384);
  const before = await signer.sign({}, { alg });
  const res = await rotate(server, { alg, grace_seconds: 3600 });
  assert.equal(res.statusCode, 200);
  const { previous_kid: previousKid, new_kid: newKid } = res.json();
  assert.equal(previousKid, 'seed-ml-dsa-65');
  assert.notEqual(newKid, previousKid);
  const after = await signer.sign({}, { alg });
  clock.advance(3599);
  const jwks = await signer.publicJwks();
  assert.deepEqual(jwks.keys.find((key) => key.alg === 'ES384'), es384);
  assert.deepEqual(jwks.keys.filter((key) => key.kty === 'AKP').map((key) => key.kid).sort(), [newKid, previousKid].sort());
  assert.ok(jwks.keys.every((key) => !('priv' in key) && !('d' in key)));
  const verify = createLocalJWKSet(jwks);
  assert.equal((await jwtVerify(before, verify, { algorithms: [alg] })).protectedHeader.kid, previousKid);
  assert.equal((await jwtVerify(after, verify, { algorithms: [alg] })).protectedHeader.kid, newKid);
  clock.advance(1);
  assert.deepEqual(await kids(signer, alg), [newKid]);
});

test('previous key stays published during grace and disappears once grace elapses', async () => {
  const { server, store, signer, clock } = await setup();
  const res = await rotate(server, { alg: 'ES384', grace_seconds: 60 });
  const { new_kid: newKid, previous_kid: previousKid } = res.json();
  const during = await kids(signer, 'ES384');
  assert.deepEqual(during.sort(), [newKid, previousKid].sort());

  clock.advance(59);
  assert.ok((await kids(signer)).includes(previousKid), 'still published at grace-1');
  const jwksRes = await server.inject('/.well-known/jwks.json');
  assert.ok(jwksRes.json().keys.some((k: { kid: string }) => k.kid === previousKid));

  clock.advance(1);
  assert.deepEqual(await kids(signer, 'ES384'), [newKid]);
  const after = await server.inject('/.well-known/jwks.json');
  assert.ok(!after.json().keys.some((k: { kid: string }) => k.kid === previousKid));
  await server.close();
  await store.close();
});

test('grace_seconds 0 drops the previous key immediately, and a second rotation chains previous_kid', async () => {
  const { server, store, signer } = await setup();
  const first = (await rotate(server, { alg: 'ES384', grace_seconds: 0 })).json();
  assert.deepEqual(await kids(signer, 'ES384'), [first.new_kid]);
  const second = (await rotate(server, { alg: 'ES384', grace_seconds: 10 })).json();
  assert.equal(second.previous_kid, first.new_kid);
  assert.notEqual(second.new_kid, first.new_kid);
  assert.notEqual(second.new_kid, 'seed-es384');
  assert.deepEqual((await kids(signer, 'ES384')).sort(), [first.new_kid, second.new_kid].sort());
  await server.close();
  await store.close();
});

test('rotate rejects an alg with no current key without changing anything', async () => {
  const { signer, clock } = await setup();
  const before = await kids(signer);
  await assert.rejects(() => signer.rotate!('RS256', 10), /RS256/);
  assert.deepEqual(await kids(signer), before);
  assert.equal(clock.now(), 1_000_000);
});

test('malformed, missing and out-of-range input is 400 and changes nothing', async () => {
  const { server, store, signer } = await setup();
  const before = JSON.stringify(await signer.publicJwks());
  const bad: Array<[string, unknown]> = [
    ['empty body', undefined],
    ['array body', []],
    ['missing alg', { grace_seconds: 1 }],
    ['missing grace', { alg: 'ES384' }],
    ['empty alg', { alg: '', grace_seconds: 1 }],
    ['non-string alg', { alg: 384, grace_seconds: 1 }],
    ['unconfigured alg', { alg: 'RS256', grace_seconds: 1 }],
    ['none alg', { alg: 'none', grace_seconds: 1 }],
    ['string grace', { alg: 'ES384', grace_seconds: '10' }],
    ['float grace', { alg: 'ES384', grace_seconds: 1.5 }],
    ['negative grace', { alg: 'ES384', grace_seconds: -1 }],
    ['too-large grace', { alg: 'ES384', grace_seconds: 31536001 }],
    ['null grace', { alg: 'ES384', grace_seconds: null }],
    ['extra member', { alg: 'ES384', grace_seconds: 1, extra: true }],
  ];
  for (const [name, payload] of bad) {
    const res = await rotate(server, payload);
    assert.equal(res.statusCode, 400, name);
    assert.equal(res.json().error, 'invalid_request', name);
  }
  assert.equal(JSON.stringify(await signer.publicJwks()), before);
  const max = await rotate(server, { alg: 'ES384', grace_seconds: 31536000 });
  assert.equal(max.statusCode, 200);
  await server.close();
  await store.close();
});

test('rotate-signing-key is 404 outside conformance mode', async () => {
  const { server, store, signer } = await setup({ conformance: false });
  const before = JSON.stringify(await signer.publicJwks());
  const res = await rotate(server, { alg: 'ES384', grace_seconds: 1 });
  assert.equal(res.statusCode, 404);
  assert.equal(JSON.stringify(await signer.publicJwks()), before);
  await server.close();
  await store.close();
});

test('response carries exactly new_kid and previous_kid and no key material', async () => {
  const { server, store } = await setup();
  const res = await rotate(server, { alg: 'PS256', grace_seconds: 5 });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.deepEqual(Object.keys(body).sort(), ['new_kid', 'previous_kid']);
  assert.ok(!/PRIVATE|"d"|"p"|"q"|BEGIN/.test(res.body));
  await server.close();
  await store.close();
});

test('capabilities advertise key-rotation and alg-agility only when provisioned', async () => {
  const full = await setup();
  const fullCaps = (await full.server.inject('/conformance/capabilities')).json().capabilities as string[];
  assert.ok(fullCaps.includes('key-rotation'));
  assert.ok(fullCaps.includes('alg-agility'));
  assert.ok(fullCaps.includes('storage-fault'));
  await full.server.close();
  await full.store.close();

  const noAlg = await setup({ algAgility: false });
  const noAlgCaps = (await noAlg.server.inject('/conformance/capabilities')).json().capabilities as string[];
  assert.ok(noAlgCaps.includes('key-rotation'));
  assert.ok(!noAlgCaps.includes('alg-agility'));
  await noAlg.server.close();
  await noAlg.store.close();

  const noRot = await setup({ rotation: false });
  const noRotCaps = (await noRot.server.inject('/conformance/capabilities')).json().capabilities as string[];
  assert.ok(!noRotCaps.includes('key-rotation'));
  assert.equal((await rotate(noRot.server, { alg: 'ES384', grace_seconds: 1 })).statusCode, 404);
  await noRot.server.close();
  await noRot.store.close();
});

test('a signer built without a key generator has no rotate and the legacy JWKS is unchanged', async () => {
  const signer = await createKeyringSigner([{ kid: 'k1', alg: 'ES256', privateKeyPem: es256Pem() }], 'ES256');
  assert.equal(signer.rotate, undefined);
  const jwks = await signer.publicJwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0]!.kid, 'k1');
});
