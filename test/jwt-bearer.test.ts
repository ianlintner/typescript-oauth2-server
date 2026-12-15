import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { test } from 'node:test';
import { SignJWT, decodeJwt, exportJWK, exportPKCS8, generateKeyPair, type CryptoKey, type JWK } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import type { Clock } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { consentAll } from '../src/oauth.js';
import { buildServer } from '../src/server.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { clearJwksCache, setJwksNetGuard, __setJwksClock } from '../src/jwks.js';

// These tests serve JWKS documents from a loopback listener, so the fetch-time
// address check is relaxed for this file only (test seam; not reachable from config).
setJwksNetGuard({ allowPrivate: true });

const ISSUER = 'http://localhost:8080';
const GT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const T0 = 1_000_000;
const EXT = 'https://idp.example'; // external trusted issuer
const ADMIN_TOKEN = 'test-admin-token-value'; // configured admin secret for trusted-issuer routes

async function setup(adminToken?: string) {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1');
  const store = new SqliteStore(':memory:'); await store.init();
  const ext = await generateKeyPair('ES256', { extractable: true });
  const pub = async (k: CryptoKey, kid: string): Promise<JWK> => ({ ...(await exportJWK(k)), kid });
  const base = { redirectUris: [], grantTypes: [GT], scopes: ['read', 'openid'], enabled: true };
  await store.saveClient({ ...base, clientId: 'conf', clientSecretHash: await hashClientSecret('s3cret-value-long-enough') });
  // trusted issuer with inline jwks
  await store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: { keys: [await pub(ext.publicKey, 'ext')] },
    allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const state = { v: T0 };
  const clock: Clock = { now: () => state.v };
  const server = buildServer({ store, signer, clock, random: cryptoRandom, issuer: ISSUER, adminToken, authenticate: async () => 'u', consent: consentAll('u') });
  const sign = (claims: Record<string, unknown> = {}, kid?: string) => {
    const body: Record<string, unknown> = { iss: EXT, sub: 'alice', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60, ...claims };
    for (const [k, v] of Object.entries(body)) if (v === undefined) delete body[k];
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', ...(kid ? { kid } : {}) }).sign(ext.privateKey);
  };
  const post = (form: Record<string, string>, headers: Record<string, string> = {}) =>
    server.inject({ method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers }, payload: new URLSearchParams(form).toString() });
  const jwtb = (assertion: string, extra: Record<string, string> = {}) =>
    post({ grant_type: GT, client_id: 'conf', client_secret: 's3cret-value-long-enough', assertion, ...extra });
  return { store, server, state, ext, sign, post, jwtb };
}

const subOf = (jwt: string): unknown => decodeJwt(jwt).sub;

test('valid assertion exchanges for a token with a namespaced subject', async () => {
  const c = await setup();
  const res = await c.jwtb(await c.sign());
  assert.equal(res.statusCode, 200, res.body);
  const body = res.json();
  assert.ok(body.access_token);
  assert.equal(body.token_type, 'Bearer');
  assert.equal(body.expires_in, 3600);
});

test('subject_mapping=email uses the email claim as subject', async () => {
  const c = await setup();
  await c.store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: (await c.store.getTrustedIssuer(EXT))!.jwks,
    allowedAudiences: [], subjectMapping: 'email', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const res = await c.jwtb(await c.sign({ sub: 'x', email: 'alice@example.com', email_verified: true }));
  assert.equal(res.statusCode, 200);
  assert.ok(res.json().access_token);
  assert.equal(subOf(res.json().access_token), `${EXT}:alice@example.com`);
});

test('subject_mapping=email requires email_verified', async () => {
  const c = await setup();
  await c.store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: (await c.store.getTrustedIssuer(EXT))!.jwks,
    allowedAudiences: [], subjectMapping: 'email', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  for (const extra of [{}, { email_verified: false }, { email_verified: 'true' }]) {
    const res = await c.jwtb(await c.sign({ sub: 'x', email: 'alice@example.com', ...extra }));
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_grant');
  }
  const ok = await c.jwtb(await c.sign({ sub: 'x', email: 'alice@example.com', email_verified: true }));
  assert.equal(ok.statusCode, 200, ok.body);
});

test('jwt-bearer subject never equals a local or client subject', async () => {
  const c = await setup();
  const res = await c.jwtb(await c.sign());
  assert.equal(res.statusCode, 200, res.body);
  const payload = decodeJwt(res.json().access_token);
  assert.notEqual(payload.sub, 'alice');
  assert.notEqual(payload.sub, 'conf');
  assert.equal(payload.client_id, 'conf');
});

test('two trusted issuers with the same claim value yield different subjects', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  await c.store.saveTrustedIssuer({
    id: 'ti-2', issuer: 'https://idp2.example', jwks: { keys: [{ ...(await exportJWK(ext2.publicKey)), kid: 'ext2' }] },
    allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const a1 = await c.jwtb(await c.sign());
  const a2 = await c.jwtb(await new SignJWT({ iss: 'https://idp2.example', sub: 'alice', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 })
    .setProtectedHeader({ alg: 'ES256' }).sign(ext2.privateKey));
  assert.equal(a1.statusCode, 200, a1.body);
  assert.equal(a2.statusCode, 200, a2.body);
  assert.notEqual(subOf(a1.json().access_token), subOf(a2.json().access_token));
});

test('allowedClientIds restricts which client may use the issuer', async () => {
  const c = await setup();
  await c.store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: (await c.store.getTrustedIssuer(EXT))!.jwks,
    allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: ['other-client'], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const res = await c.jwtb(await c.sign());
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'unauthorized_client');
});

test('allowedAudiences accepts additional audience values and rejects non-listed ones', async () => {
  const c = await setup();
  await c.store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: (await c.store.getTrustedIssuer(EXT))!.jwks,
    allowedAudiences: ['https://audience.example'], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  assert.equal((await c.jwtb(await c.sign({ aud: 'https://audience.example' }))).statusCode, 200);
  const bad = await c.jwtb(await c.sign({ aud: 'https://evil.example' }));
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.json().error, 'invalid_grant');
});

test('replayed assertion jti is rejected with opaque invalid_grant', async () => {
  const c = await setup();
  const ass = await c.sign({ jti: 'fixed' });
  assert.equal((await c.jwtb(ass)).statusCode, 200);
  const replay = await c.jwtb(ass);
  assert.equal(replay.statusCode, 400);
  assert.equal(replay.json().error, 'invalid_grant');
  assert.equal(replay.json().error_description, 'assertion is invalid'); // opaque
});

test('negative cases collapse to opaque invalid_grant', async () => {
  const c = await setup();
  const other = await generateKeyPair('ES256', { extractable: true });
  const cases: Record<string, string> = {
    'wrong key': await (async () => {
      const body = { iss: EXT, sub: 'alice', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 };
      return new SignJWT(body).setProtectedHeader({ alg: 'ES256' }).sign(other.privateKey);
    })(),
    'expired': await c.sign({ exp: T0 - 1 }),
    'missing exp': await c.sign({ exp: undefined }),
    'missing jti': await c.sign({ jti: undefined }),
    'missing sub': await c.sign({ sub: undefined }),
    'wrong aud': await c.sign({ aud: 'https://evil.example' }),
    'unknown kid': await c.sign({}, 'nope'),
    'unknown issuer': await (async () => {
      const body = { iss: 'https://unknown.example', sub: 'a', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 };
      return new SignJWT(body).setProtectedHeader({ alg: 'ES256' }).sign(c.ext.privateKey);
    })(),
    'not a jwt': 'garbage',
  };
  for (const [name, ass] of Object.entries(cases)) {
    const res = await c.jwtb(ass);
    assert.equal(res.statusCode, 400, name);
    assert.equal(res.json().error, 'invalid_grant', name);
  }
  // The disabled-issuer case must disable the issuer only for its own request,
  // so the other cases above still exercise their named validation (wrong key,
  // expired, missing claims, wrong audience, unknown kid) rather than all
  // collapsing at the disabled-issuer check.
  const rec = (await c.store.getTrustedIssuer(EXT))!;
  await c.store.saveTrustedIssuer({ ...rec, enabled: false });
  try {
    const res = await c.jwtb(await c.sign());
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_grant');
  } finally {
    await c.store.saveTrustedIssuer({ ...rec, enabled: true });
  }
});

test('null or non-object claims payload collapses to opaque invalid_grant', async () => {
  const c = await setup();
  const header = Buffer.from(JSON.stringify({ alg: 'ES256' })).toString('base64url');
  // A compact JWT whose payload segment decodes to JSON `null` (a valid but non-object value).
  for (const payloadText of ['null', '42', '"a string"']) {
    const seg = Buffer.from(payloadText).toString('base64url');
    // Signature is not reached: the guard must reject before touching payload.iss.
    const compact = `${header}.${seg}.AAAA`;
    const res = await c.jwtb(compact);
    assert.equal(res.statusCode, 400, payloadText);
    assert.equal(res.json().error, 'invalid_grant', payloadText);
  }
});

test('client must be allowed the jwt-bearer grant', async () => {
  const c = await setup();
  const base = { redirectUris: [], grantTypes: ['client_credentials'], scopes: ['read'], enabled: true };
  await c.store.saveClient({ ...base, clientId: 'other', clientSecretHash: await hashClientSecret('s3cret-value-long-enough') });
  const res = await c.post({ grant_type: GT, client_id: 'other', client_secret: 's3cret-value-long-enough', assertion: await c.sign() });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'unauthorized_client');
});

test('client must authenticate to use jwt-bearer', async () => {
  const c = await setup();
  const res = await c.post({ grant_type: GT, assertion: await c.sign() });
  assert.equal(res.statusCode, 401);
});

test('scope escalation is rejected', async () => {
  const c = await setup();
  const res = await c.jwtb(await c.sign(), { scope: 'admin' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_scope');
});

test('consolidated scope validation rejects before issuer lookup and does not burn the assertion', async () => {
  const c = await setup();
  const assertion = await c.sign();

  // Unsupported scope is rejected before the trusted issuer is resolved, so an
  // unknown issuer cannot be probed through the error difference.
  const unknown = await c.sign({ iss: 'https://unregistered.example' });
  const probe = await c.jwtb(unknown, { scope: 'admin' });
  assert.equal(probe.statusCode, 400);
  assert.equal(probe.json().error, 'invalid_scope');

  // An assertion refused for an unsupported scope remains exchangeable with an
  // allowed scope afterwards (the jti was never consumed).
  const refused = await c.jwtb(assertion, { scope: 'admin' });
  assert.equal(refused.statusCode, 400);
  assert.equal(refused.json().error, 'invalid_scope');
  const retry = await c.jwtb(assertion, { scope: 'read' });
  assert.equal(retry.statusCode, 200, retry.body);
  assert.equal((retry.json() as { scope?: string }).scope, 'read');
});

test('jwt-bearer verifies ML-DSA assertions against admin-registered AKP keys', async (t) => {
  const c = await setup(ADMIN_TOKEN);
  t.after(async () => { await c.server.close(); await c.store.close(); });
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    const { publicKey, privateKey } = await generateKeyPair(alg);
    const key = { ...await exportJWK(publicKey), alg, kid: alg };
    const registered = await c.server.inject({ method: 'POST', url: '/admin/trusted-issuers',
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` }, payload: { issuer: EXT, jwks: { keys: [key] } } });
    assert.equal(registered.statusCode, 201);
    const assertion = await new SignJWT({ iss: EXT, sub: 'alice', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 })
      .setProtectedHeader({ alg, kid: alg }).sign(privateKey);
    const result = await c.jwtb(assertion);
    assert.equal(result.statusCode, 200, result.body);
    assert.equal(subOf(result.json().access_token), `${EXT}:alice`);
  }
});

test('admin rejects private or unusable AKP keys before persistence', async (t) => {
  const c = await setup(ADMIN_TOKEN);
  t.after(async () => { await c.server.close(); await c.store.close(); });
  const alg = 'ML-DSA-65';
  const key = { ...await exportJWK((await generateKeyPair(alg)).publicKey), alg };
  const issuer = 'https://unregistered.example';
  for (const bad of [{ priv: 'private' }, { d: 'private' }, { key_ops: ['sign'] }, { alg: 'ML-DSA-87' }, { pub: 'AA' }]) {
    const res = await c.server.inject({ method: 'POST', url: '/admin/trusted-issuers',
      headers: { authorization: `Bearer ${ADMIN_TOKEN}` }, payload: { issuer, jwks: { keys: [{ ...key, ...bad }] } } });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_request');
    assert.equal(await c.store.getTrustedIssuer(issuer), null);
  }
});

test('admin rejects unimportable AKP updates without replacing a working issuer', async (t) => {
  const c = await setup(ADMIN_TOKEN);
  t.after(async () => { await c.server.close(); await c.store.close(); });
  const original = await c.store.getTrustedIssuer(EXT);
  const alg = 'ML-DSA-65';
  const key = { ...await exportJWK((await generateKeyPair(alg)).publicKey), alg };
  for (const bad of [{ key_ops: ['verify', 'verify'] }, { key_ops: ['verify', 1] },
    { key_ops: ['verify', 'sign'] }, { key_ops: ['verify', 'encrypt'] }, { ext: 'true' }]) {
    for (const keys of [[{ ...key, ...bad }], [key, { ...key, ...bad }]]) {
      const res = await c.server.inject({ method: 'POST', url: '/admin/trusted-issuers',
        headers: { authorization: `Bearer ${ADMIN_TOKEN}` }, payload: { issuer: EXT, jwks: { keys } } });
      assert.equal(res.statusCode, 400, JSON.stringify(bad));
      assert.equal(res.json().error, 'invalid_request');
      assert.deepEqual(await c.store.getTrustedIssuer(EXT), original);
    }
  }
  assert.equal((await c.jwtb(await c.sign())).statusCode, 200);
});

test('admin: create, list and delete trusted issuers', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({
    store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'),
    clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN,
  });
  const k = await exportJWK((await generateKeyPair('ES256', { extractable: true })).publicKey);
  const create = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: EXT, jwks: { keys: [k] }, subject_mapping: 'sub' }) });
  assert.equal(create.statusCode, 201);
  const id = create.json().id;
  assert.ok(id);
  const list = await server.inject({ method: 'GET', url: '/admin/trusted-issuers', headers: { authorization: `Bearer ${ADMIN_TOKEN}` } });
  assert.equal(list.statusCode, 200);
  assert.equal(list.json().trusted_issuers.length, 1);
  assert.equal(list.json().trusted_issuers[0].issuer, EXT);
  const del = await server.inject({ method: 'DELETE', url: `/admin/trusted-issuers/${id}`, headers: { authorization: `Bearer ${ADMIN_TOKEN}` } });
  assert.equal(del.statusCode, 200);
  const list2 = await server.inject({ method: 'GET', url: '/admin/trusted-issuers', headers: { authorization: `Bearer ${ADMIN_TOKEN}` } });
  assert.equal(list2.json().trusted_issuers.length, 0);
});

test('admin: jwks_uri must be https-only with a host and no fragment', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const mk = (issuer: string, jwksUri: string) => server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer, jwks_uri: jwksUri }) });
  for (const uri of ['http://idp.example/jwks.json', 'file:///etc/passwd', 'https:///', 'https://idp.example/jwks.json#frag']) {
    const res = await mk('https://x.example', uri);
    assert.equal(res.statusCode, 400, uri);
    assert.equal(res.json().error, 'invalid_request', uri);
  }
  assert.equal((await mk('https://ok.example', 'https://idp.example/jwks.json')).statusCode, 201);
});

test('jwks_uri with a private address is rejected at registration', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const res = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: 'https://x.example', jwks_uri: 'https://169.254.169.254/latest/meta-data/' }) });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request');
});

test('forced JWKS refresh is rate-bounded per URI', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'present' };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  try {
    clearJwksCache();
    await c.store.saveTrustedIssuer({
      id: 'ti-rate', issuer: 'https://rate.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    for (let i = 0; i < 5; i++) {
      const body = { iss: 'https://rate.example', sub: 'bob', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 };
      const assertion = await new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'absent' }).sign(ext2.privateKey);
      const res = await c.jwtb(assertion);
      assert.equal(res.statusCode, 400);
      assert.equal(res.json().error, 'invalid_grant');
    }
    // One initial fetch plus at most one forced refresh within the 10 s window.
    assert.ok(fetches <= 2, `fetches=${fetches}`);
  } finally {
    server.close();
    clearJwksCache();
  }
});

test('admin: one of jwks or jwksUri is required; invalid subject_mapping is rejected', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const mk = (body: unknown) => server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify(body) });
  assert.equal((await mk({ issuer: 'https://x.example' })).statusCode, 400);
  assert.equal((await mk({ issuer: 'https://x.example', jwksUri: 'https://idp.example/jwks.json', subject_mapping: 'nope' })).statusCode, 400);
  const k = await exportJWK((await generateKeyPair('ES256', { extractable: true })).publicKey);
  assert.equal((await mk({ issuer: 'https://x.example', jwks: { keys: [k] } })).statusCode, 201);
});

test('admin: inline jwks with private key parameters is rejected', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  // RFC 7517 private key material must never be accepted by a public-key registry.
  for (const badJwk of [
    { kty: 'RSA', n: '..', e: 'AQAB', d: 'private' },
    { kty: 'RSA', n: '..', e: 'AQAB', p: 'private', q: 'private' },
    { kty: 'EC', crv: 'P-256', x: '..', y: '..', d: 'private' },
    { kty: 'RSA', n: '..', e: 'AQAB', oth: [{ d: 'private' }] },
    { kty: 'oct', k: 'private-key-bytes' },
  ]) {
    const res = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: 'https://x.example', jwks: { keys: [badJwk] } }) });
    assert.equal(res.statusCode, 400, JSON.stringify(badJwk));
    assert.equal(res.json().error, 'invalid_request', JSON.stringify(badJwk));
  }
});

test('admin: malformed allowed_client_ids is rejected, not silently unrestricted', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const k = await exportJWK((await generateKeyPair('ES256', { extractable: true })).publicKey);
  for (const bad of ['conf', 123, ['conf', 123], [null], [{ id: 'x' }]]) {
    const res = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: 'https://x.example', jwks: { keys: [k] }, allowed_client_ids: bad }) });
    assert.equal(res.statusCode, 400, JSON.stringify(bad));
    assert.equal(res.json().error, 'invalid_request', JSON.stringify(bad));
  }
  // A proper array of strings is accepted and an empty array stays unrestricted by design.
  const ok = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: 'https://x.example', jwks: { keys: [k] }, allowed_client_ids: ['conf'] }) });
  assert.equal(ok.statusCode, 201);
});

test('delete with unknown id returns invalid_request', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const res = await server.inject({ method: 'DELETE', url: '/admin/trusted-issuers/nope', headers: { authorization: `Bearer ${ADMIN_TOKEN}` } });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_request');
});

test('admin: routes are unregistered (404) without a configured admin token', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER });
  for (const [method, url] of [['GET', '/admin/trusted-issuers'], ['POST', '/admin/trusted-issuers'], ['DELETE', '/admin/trusted-issuers/x']] as const) {
    const res = await server.inject({ method, url, headers: { authorization: `Bearer ${ADMIN_TOKEN}` } });
    assert.equal(res.statusCode, 404, `${method} ${url}`);
  }
});

test('admin: requests are rejected without or with a wrong bearer token', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  // No auth header: 401.
  const noAuth = await server.inject({ method: 'GET', url: '/admin/trusted-issuers' });
  assert.equal(noAuth.statusCode, 401);
  assert.equal(noAuth.json().error, 'invalid_token');
  // Wrong token: 401.
  const wrong = await server.inject({ method: 'GET', url: '/admin/trusted-issuers', headers: { authorization: 'Bearer wrong-token' } });
  assert.equal(wrong.statusCode, 401);
  assert.equal(wrong.json().error, 'invalid_token');
});

test('discovery advertises the jwt-bearer grant type', async () => {
  const c = await setup();
  const meta = (await c.server.inject({ method: 'GET', url: '/.well-known/oauth-authorization-server' })).json();
  assert.ok(meta.grant_types_supported.includes(GT));
});

test('jwksUri-backed trusted issuer verifies via a fetched document', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'ext2' };
  const served: object = { keys: [pubJwk] };
  const server: Server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(served));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  try {
    await c.store.saveTrustedIssuer({
      id: 'ti-2', issuer: 'https://remote.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    const body = { iss: 'https://remote.example', sub: 'bob', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 };
    const assertion = await new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'ext2' }).sign(ext2.privateKey);
    const res = await c.jwtb(assertion);
    assert.equal(res.statusCode, 200, res.body);
    assert.ok(res.json().access_token);
  } finally {
    server.close();
  }
});

test('jwksUri fetch failures collapse to opaque invalid_grant', async () => {
  const c = await setup();
  // Unreachable jwks_uri (nothing listening on this port).
  const probe: Server = createServer();
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const addr = probe.address(); assert.ok(addr && typeof addr !== 'string');
  const deadPort = addr.port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));

  await c.store.saveTrustedIssuer({
    id: 'ti-3', issuer: 'https://dead.example', jwksUri: `http://127.0.0.1:${deadPort}/jwks.json`,
    allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const body = { iss: 'https://dead.example', sub: 'x', aud: ISSUER, jti: randomUUID(), iat: T0, exp: T0 + 60 };
  const assertion = await new SignJWT(body).setProtectedHeader({ alg: 'ES256' }).sign(c.ext.privateKey);
  const res = await c.jwtb(assertion);
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_grant');
});

test('an assertion that expires during the JWKS fetch is rejected', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'ext2' };
  await c.store.saveTrustedIssuer({
    id: 'ti-4', issuer: 'https://expiring.example', jwksUri: 'https://expiring.example/jwks.json',
    allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  // The assertion is valid for one more second when the request starts.
  const exp = c.state.v + 1;
  const body = { iss: 'https://expiring.example', sub: 'bob', aud: ISSUER, jti: randomUUID(), iat: c.state.v, exp };
  const assertion = await new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'ext2' }).sign(ext2.privateKey);

  // Advance the clock from inside the fetch: this runs after the handler has
  // already read its pre-fetch clock, so the assertion's expiry is crossed
  // *during* key retrieval. Verification must read the clock again after the
  // fetch and reject, rather than issuing a token from the stale timestamp.
  const prev = globalThis.fetch;
  globalThis.fetch = (async () => {
    c.state.v = exp + 5;
    return new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  try {
    const res = await c.jwtb(assertion);
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_grant');
  } finally {
    globalThis.fetch = prev;
  }
});

test('an invalid DPoP proof does not consume the assertion', async () => {
  const c = await setup();
  const assertion = await c.sign({ jti: 'keep-me' });
  // A malformed proof is rejected before the assertion is consumed, so the same
  // assertion remains usable on a retry without a proof (or with a valid one).
  const bad = await c.post(
    { grant_type: GT, client_id: 'conf', client_secret: 's3cret-value-long-enough', assertion },
    { dpop: 'not-a-jwt' },
  );
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.json().error, 'invalid_dpop_proof');
  const retry = await c.jwtb(assertion);
  assert.equal(retry.statusCode, 200, retry.body);
  assert.ok(retry.json().access_token);
});

test('an unsupported scope does not consume the assertion for a corrected-scope retry', async () => {
  const c = await setup();
  const assertion = await c.sign({ jti: 'scope-retry' });
  // A valid assertion with an unsupported scope must fail with invalid_scope
  // *without* burning the assertion's replay entry, so retrying the same
  // assertion with an allowed scope still succeeds.
  const bad = await c.jwtb(assertion, { scope: 'admin' });
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.json().error, 'invalid_scope');
  const retry = await c.jwtb(assertion);
  assert.equal(retry.statusCode, 200, retry.body);
  assert.ok(retry.json().access_token);
});

test('jwksUri documents are cached: repeated exchanges do not refetch', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'cache-1' };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string) => {
    const body = { iss: 'https://cached.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'cache-1' }).sign(ext2.privateKey);
  };
  try {
    clearJwksCache();
    await c.store.saveTrustedIssuer({
      id: 'ti-cache', issuer: 'https://cached.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    assert.equal((await c.jwtb(await signFor('a'))).statusCode, 200);
    assert.equal((await c.jwtb(await signFor('b'))).statusCode, 200);
    assert.equal(fetches, 1);
  } finally {
    server.close();
    clearJwksCache();
  }
});

test('a JWKS endpoint outage does not invalidate cached verification keys', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'outage-1' };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string) => {
    const body = { iss: 'https://outage.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'outage-1' }).sign(ext2.privateKey);
  };
  try {
    clearJwksCache();
    await c.store.saveTrustedIssuer({
      id: 'ti-outage', issuer: 'https://outage.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    assert.equal((await c.jwtb(await signFor('1'))).statusCode, 200);
    assert.equal(fetches, 1);
    // Outage: the endpoint is now unreachable, but the cached document must
    // still verify an unchanged assertion without another outbound request.
    server.close();
    const res = await c.jwtb(await signFor('2'));
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(fetches, 1);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

test('a rotated verification key is refreshed when the cached document lacks the kid', async () => {
  const c = await setup();
  const oldKey = await generateKeyPair('ES256', { extractable: true });
  const newKey = await generateKeyPair('ES256', { extractable: true });
  const oldJwk = { ...(await exportJWK(oldKey.publicKey)), kid: 'old' };
  const newJwk = { ...(await exportJWK(newKey.publicKey)), kid: 'new' };
  let current: object = { keys: [oldJwk] };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify(current));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signWith = (key: CryptoKey, kid: string, jti: string) => {
    const body = { iss: 'https://rotating.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid }).sign(key);
  };
  try {
    clearJwksCache();
    await c.store.saveTrustedIssuer({
      id: 'ti-rotate', issuer: 'https://rotating.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    // First exchange caches {keys:[old]}.
    assert.equal((await c.jwtb(await signWith(oldKey.privateKey, 'old', '1'))).statusCode, 200);
    assert.equal(fetches, 1);
    // Rotate: the endpoint now publishes only the new key. The assertion names
    // a kid the cached document lacks, so the handler must refresh once -- but
    // only after the forced-refresh cooldown has elapsed. Advance the JWKS clock
    // past the cooldown so the rotation is actually re-fetched.
    __setJwksClock(() => Date.now() + 60_000);
    current = { keys: [newJwk] };
    const res = await c.jwtb(await signWith(newKey.privateKey, 'new', '2'));
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(fetches, 2);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

test('an outage past the cache TTL is served stale for matching kids, but an unknown kid fails closed', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'stale-1' };
  let fetches = 0;
  let up = true;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    if (!up) { res.writeHead(500); res.end(); return; }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string, kid = 'stale-1') => {
    const body = { iss: 'https://stale.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid }).sign(ext2.privateKey);
  };
  // A virtual wall-clock for the cache, decoupled from the handler's assertion clock.
  let cacheNow = Date.now();
  __setJwksClock(() => cacheNow);
  try {
    await c.store.saveTrustedIssuer({
      id: 'ti-stale', issuer: 'https://stale.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    // Populate the cache.
    assert.equal((await c.jwtb(await signFor('1'))).statusCode, 200);
    assert.equal(fetches, 1);
    // Advance past the TTL, then take the endpoint down. A kid the stale
    // document covers must still verify: the failed non-forced refresh keeps
    // the stale entry, so the in-handler forced retry is served from it during
    // the cooldown instead of failing closed.
    cacheNow += 3600 * 1000;
    up = false;
    const res = await c.jwtb(await signFor('2'));
    assert.equal(res.statusCode, 200, res.body);
    // The expired entry hit the endpoint once; the failed attempt starts the
    // cooldown, so the in-handler forced retry was served from cache and the
    // endpoint was not hit a second time.
    assert.equal(fetches, 2);
    // An unknown kid cannot be verified from the stale document; once the
    // cooldown has passed the forced refresh fails and must fail closed rather
    // than be papered over with stale keys.
    cacheNow += 60_000;
    const unknown = await c.jwtb(await signFor('3', 'rotated-away'));
    assert.equal(unknown.statusCode, 400);
    assert.equal(unknown.json().error, 'invalid_grant');
    // One more cache-miss fetch; the forced retry is held off by the cooldown
    // that the failed attempt started.
    assert.equal(fetches, 3);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

test('forceFresh does not refetch a document younger than the cooldown', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'cool-1' };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string, kid: string) => {
    const body = { iss: 'https://cooldown.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid }).sign(ext2.privateKey);
  };
  try {
    await c.store.saveTrustedIssuer({
      id: 'ti-cool', issuer: 'https://cooldown.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    assert.equal((await c.jwtb(await signFor('1', 'cool-1'))).statusCode, 200);
    assert.equal(fetches, 1);
    // An unknown kid would normally trigger a forced refresh, but the document
    // was fetched moments ago: the cooldown serves the cached doc instead of
    // hitting the endpoint again, so this request fails without a second fetch.
    const res = await c.jwtb(await signFor('2', 'other-kid'));
    assert.equal(res.statusCode, 400);
    assert.equal(fetches, 1);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

test('a failed forceFresh refresh past the cooldown does not serve stale keys (no fetch amplification)', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'fresh-1' };
  let fetches = 0;
  let up = true;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    if (!up) { res.writeHead(500); res.end(); return; }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string, kid: string) => {
    const body = { iss: 'https://fresh.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid }).sign(ext2.privateKey);
  };
  let cacheNow = Date.now();
  __setJwksClock(() => cacheNow);
  try {
    await c.store.saveTrustedIssuer({
      id: 'ti-fresh', issuer: 'https://fresh.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    assert.equal((await c.jwtb(await signFor('1', 'fresh-1'))).statusCode, 200);
    assert.equal(fetches, 1);

    // Past the TTL, with the endpoint down. The initial lookup cannot refresh,
    // so it serves the stale document; the unknown kid then forces a refresh,
    // which fails. That failure must surface (opaque invalid_grant) rather than
    // returning the stale document, which would look like a key mismatch and
    // let the next request hit the dead endpoint all over again.
    cacheNow += 3600 * 1000;
    up = false;
    const first = await c.jwtb(await signFor('2', 'unknown-kid'));
    assert.equal(first.statusCode, 400);
    assert.equal(first.json().error, 'invalid_grant');
    // Initial setup (1) + cache-miss lookup (2). The failed attempt starts the
    // cooldown, so the forced retry does not hit the dead endpoint again.
    assert.equal(fetches, 2);
    // Once the cooldown elapses a third exchange refetches once, fails, and
    // still fails closed for the unknown kid.
    cacheNow += 60_000;
    const second = await c.jwtb(await signFor('3', 'unknown-kid'));
    assert.equal(second.statusCode, 400);
    assert.equal(second.json().error, 'invalid_grant');
    assert.equal(fetches, 3);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

/** Loopback JWKS endpoint whose availability and latency the test controls. */
async function startJwksEndpoint(doc: () => object) {
  const st = { fetches: 0, up: true, delayMs: 0 };
  const server: Server = createServer((_req, res) => {
    st.fetches += 1;
    const respond = () => {
      if (!st.up) { res.writeHead(500); res.end(); return; }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(doc()));
    };
    if (st.delayMs > 0) setTimeout(respond, st.delayMs); else respond();
  });
  await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  return { st, server, jwksUri: `http://127.0.0.1:${addr.port}/jwks.json` };
}

test('consecutive requests during an outage probe the endpoint once per cooldown, not per request', async () => {
  const c = await setup();
  const k = await generateKeyPair('ES256', { extractable: true });
  const jwk = { ...(await exportJWK(k.publicKey)), kid: 'att-1' };
  const ep = await startJwksEndpoint(() => ({ keys: [jwk] }));
  const signFor = (jti: string) => new SignJWT({ iss: 'https://attempt.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 })
    .setProtectedHeader({ alg: 'ES256', kid: 'att-1' }).sign(k.privateKey);
  let cacheNow = Date.now();
  __setJwksClock(() => cacheNow);
  try {
    await c.store.saveTrustedIssuer({ id: 'ti-att', issuer: 'https://attempt.example', jwksUri: ep.jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true, createdAt: T0, updatedAt: T0 });
    assert.equal((await c.jwtb(await signFor('1'))).statusCode, 200);
    assert.equal(ep.st.fetches, 1);
    cacheNow += 3600 * 1000; // past the TTL
    ep.st.up = false;
    // No clock advance between requests: only the first may hit the dead endpoint.
    for (const jti of ['2', '3', '4']) {
      const r = await c.jwtb(await signFor(jti));
      assert.equal(r.statusCode, 200, r.body);
    }
    assert.equal(ep.st.fetches, 2);
    // After the cooldown a single further probe is allowed.
    cacheNow += 60_000;
    assert.equal((await c.jwtb(await signFor('5'))).statusCode, 200);
    assert.equal(ep.st.fetches, 3);
  } finally {
    ep.server.close();
    clearJwksCache();
  }
});

test('concurrent valid exchanges during an outage all get the stale-key policy', async () => {
  const c = await setup();
  const k = await generateKeyPair('ES256', { extractable: true });
  const jwk = { ...(await exportJWK(k.publicKey)), kid: 'conc-1' };
  const ep = await startJwksEndpoint(() => ({ keys: [jwk] }));
  const signFor = (jti: string) => new SignJWT({ iss: 'https://conc.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 })
    .setProtectedHeader({ alg: 'ES256', kid: 'conc-1' }).sign(k.privateKey);
  let cacheNow = Date.now();
  __setJwksClock(() => cacheNow);
  try {
    await c.store.saveTrustedIssuer({ id: 'ti-conc', issuer: 'https://conc.example', jwksUri: ep.jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true, createdAt: T0, updatedAt: T0 });
    assert.equal((await c.jwtb(await signFor('1'))).statusCode, 200);
    cacheNow += 3600 * 1000;
    ep.st.up = false;
    ep.st.delayMs = 50; // keep the failing refresh in flight so the others join it
    const assertions = await Promise.all(['2', '3', '4'].map(signFor));
    const results = await Promise.all(assertions.map((a) => c.jwtb(a)));
    for (const r of results) assert.equal(r.statusCode, 200, r.body);
    assert.equal(ep.st.fetches, 2); // one shared failed refresh
  } finally {
    ep.server.close();
    clearJwksCache();
  }
});

test('stale keys stop verifying once the stale grace period from the last good fetch expires', async () => {
  const c = await setup();
  const k = await generateKeyPair('ES256', { extractable: true });
  const jwk = { ...(await exportJWK(k.publicKey)), kid: 'age-1' };
  const ep = await startJwksEndpoint(() => ({ keys: [jwk] }));
  const signFor = (jti: string) => new SignJWT({ iss: 'https://age.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 })
    .setProtectedHeader({ alg: 'ES256', kid: 'age-1' }).sign(k.privateKey);
  let cacheNow = Date.now();
  __setJwksClock(() => cacheNow);
  try {
    await c.store.saveTrustedIssuer({ id: 'ti-age', issuer: 'https://age.example', jwksUri: ep.jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true, createdAt: T0, updatedAt: T0 });
    assert.equal((await c.jwtb(await signFor('1'))).statusCode, 200);
    ep.st.up = false;
    cacheNow += 23 * 3600 * 1000; // inside the grace period
    assert.equal((await c.jwtb(await signFor('2'))).statusCode, 200);
    cacheNow += 2 * 3600 * 1000; // 25h since the last good fetch: beyond the grace period
    const expired = await c.jwtb(await signFor('3'));
    assert.equal(expired.statusCode, 400);
    assert.equal(expired.json().error, 'invalid_grant');
    // Fails closed on a repeat request too, rather than reviving the stale document.
    const again = await c.jwtb(await signFor('4'));
    assert.equal(again.statusCode, 400);
    // Recovery: once the endpoint is back and the cooldown has passed, verification resumes.
    ep.st.up = true;
    cacheNow += 60_000;
    assert.equal((await c.jwtb(await signFor('5'))).statusCode, 200);
  } finally {
    ep.server.close();
    clearJwksCache();
  }
});

test('an assertion that expires while the rotation refresh is in flight is rejected', async () => {
  const c = await setup();
  const oldKey = await generateKeyPair('ES256', { extractable: true });
  const newKey = await generateKeyPair('ES256', { extractable: true });
  const oldJwk = { ...(await exportJWK(oldKey.publicKey)), kid: 'old' };
  const newJwk = { ...(await exportJWK(newKey.publicKey)), kid: 'new' };
  let current: object = { keys: [oldJwk] };
  let expireWhileServing = false;
  // While serving the rotation refresh, the handler's clock passes the assertion's exp.
  const ep = await startJwksEndpoint(() => { if (expireWhileServing) c.state.v = T0 + 120; return current; });
  const signWith = (key: CryptoKey, kid: string, jti: string) =>
    new SignJWT({ iss: 'https://rotexp.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 })
      .setProtectedHeader({ alg: 'ES256', kid }).sign(key);
  try {
    clearJwksCache();
    await c.store.saveTrustedIssuer({ id: 'ti-rotexp', issuer: 'https://rotexp.example', jwksUri: ep.jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true, createdAt: T0, updatedAt: T0 });
    assert.equal((await c.jwtb(await signWith(oldKey.privateKey, 'old', '1'))).statusCode, 200);
    __setJwksClock(() => Date.now() + 60_000); // past the forced-refresh cooldown
    current = { keys: [newJwk] };
    expireWhileServing = true;
    const assertion = await signWith(newKey.privateKey, 'new', '2'); // valid at T0
    const res = await c.jwtb(assertion);
    assert.equal(c.state.v, T0 + 120); // the refresh really did run
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(res.json().error, 'invalid_grant');
  } finally {
    ep.server.close();
    clearJwksCache();
  }
});

test('subject_mapping=email with an empty email is an opaque invalid_grant', async () => {
  const c = await setup();
  await c.store.saveTrustedIssuer({
    id: 'ti-1', issuer: EXT, jwks: (await c.store.getTrustedIssuer(EXT))!.jwks,
    allowedAudiences: [], subjectMapping: 'email', allowedClientIds: [], enabled: true,
    createdAt: T0, updatedAt: T0,
  });
  const res = await c.jwtb(await c.sign({ sub: 'x', email: '' }));
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_grant');
});

test('scope with doubled separators filters empty tokens and rejects unknown scope', async () => {
  const c = await setup();
  // 'read' is allowed, 'admin' is not; the empty token between doubled spaces
  // must be dropped rather than matched (and thus must not itself fail).
  const res = await c.jwtb(await c.sign(), { scope: 'read  admin' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_scope');
  // Purely doubled separators around an allowed scope resolve to just 'read'.
  const ok = await c.jwtb(await c.sign(), { scope: ' read ' });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.ok(ok.json().access_token);
});

test('concurrent exchanges coalesce onto a single in-flight JWKS fetch', async () => {
  const c = await setup();
  const ext2 = await generateKeyPair('ES256', { extractable: true });
  const pubJwk = { ...(await exportJWK(ext2.publicKey)), kid: 'coalesce-1' };
  let fetches = 0;
  const server: Server = createServer((_req, res) => {
    fetches += 1;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [pubJwk] }));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address(); assert.ok(addr && typeof addr !== 'string');
  const jwksUri = `http://127.0.0.1:${addr.port}/jwks.json`;
  const signFor = (jti: string) => {
    const body = { iss: 'https://coalesce.example', sub: 'bob', aud: ISSUER, jti, iat: T0, exp: T0 + 60 };
    return new SignJWT(body).setProtectedHeader({ alg: 'ES256', kid: 'coalesce-1' }).sign(ext2.privateKey);
  };
  try {
    await c.store.saveTrustedIssuer({
      id: 'ti-coalesce', issuer: 'https://coalesce.example', jwksUri,
      allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
      createdAt: T0, updatedAt: T0,
    });
    const results = await Promise.all([c.jwtb(await signFor('1')), c.jwtb(await signFor('2')), c.jwtb(await signFor('3'))]);
    for (const r of results) assert.equal(r.statusCode, 200, r.body);
    // All three shared the single fetch already in flight.
    assert.equal(fetches, 1);
  } finally {
    if (server.listening) server.close();
    clearJwksCache();
  }
});

test('admin: Bearer scheme is accepted case-insensitively', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const res = await server.inject({ method: 'GET', url: '/admin/trusted-issuers', headers: { authorization: `bearer ${ADMIN_TOKEN}` } });
  assert.equal(res.statusCode, 200);
  assert.ok(res.json().trusted_issuers);
});

test('admin: an empty inline JWKS is rejected before upsert', async () => {
  const sigKey = await generateKeyPair('ES256', { extractable: true });
  const store = new SqliteStore(':memory:'); await store.init();
  const server = buildServer({ store, signer: await createJoseSigner(await exportPKCS8(sigKey.privateKey), 'k1'), clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER, adminToken: ADMIN_TOKEN });
  const res = await server.inject({ method: 'POST', url: '/admin/trusted-issuers', headers: { 'content-type': 'application/json', authorization: `Bearer ${ADMIN_TOKEN}` }, payload: JSON.stringify({ issuer: 'https://x.example', jwks: { keys: [] } }) });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request');
  assert.equal((await store.listTrustedIssuers()).length, 0);
});
