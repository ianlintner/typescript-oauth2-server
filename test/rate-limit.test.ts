import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { exportPKCS8, generateKeyPair } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import type { Clock } from '../src/ports.js';
import { consentAll } from '../src/oauth.js';
import { cryptoRandom } from '../src/runtime.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { buildServer } from '../src/server.js';

const ISSUER = 'http://localhost:8080';
const CB = 'https://app.example/cb';
const GOOD = 's3cret-value-long-enough';
const LIMIT = { maxFailures: 3, windowSeconds: 60 };
const authKey = (id: string) => `cauth:${createHash('sha256').update(id).digest('base64url')}`;

/** Setup for the RFC 9700 invalid-client lockout tests (§4.2). */
async function clientSetup(store?: SqliteStore, state = { v: 1_000_000 }) {
  const key = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(key.privateKey), 'k1');
  const s = store ?? new SqliteStore(':memory:');
  await s.init();
  const base = { redirectUris: [], grantTypes: ['client_credentials'], scopes: ['read'], enabled: true };
  await s.saveClient({ ...base, clientId: 'a', clientSecretHash: await hashClientSecret(GOOD) });
  await s.saveClient({ ...base, clientId: 'b', clientSecretHash: await hashClientSecret(GOOD) });
  const clock: Clock = { now: () => state.v };
  const server = buildServer({ store: s, signer, clock, random: cryptoRandom, issuer: ISSUER, clientAuthLimit: LIMIT });
  const token = (id: string, secret: string) => server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ grant_type: 'client_credentials', client_id: id, client_secret: secret }).toString(),
  });
  return { store: s, server, state, token, signer, clock };
}

/** Setup for the per-source revocation, userinfo and logout request throttle tests. */
async function setup(opts: { rateLimit?: boolean | number } = {}) {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'conf', clientSecretHash: await hashClientSecret('confidential-client-secret-value'), redirectUris: [CB],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
  });
  const server = buildServer({
    store, signer, clock: { now: () => 1_700_000_000 }, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'alice', consent: consentAll('alice'),
    rateLimit: opts.rateLimit,
  });
  return { server };
}

const userinfo = (s: Awaited<ReturnType<typeof setup>>, address = '198.51.100.10') =>
  s.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: 'Bearer not-a-token' }, remoteAddress: address });

// --- RFC 9700 invalid-client lockout -------------------------------------------------------

test('store window counter: counts, keeps window end, expires and restarts', async () => {
  const s = new SqliteStore(':memory:'); await s.init();
  await s.recordWindowHit('k', 60, 100);
  assert.equal((await s.peekWindow('k', 100))?.count, 1);
  assert.equal((await s.peekWindow('k', 130))?.count, 1); // does not extend the window
  assert.equal((await s.peekWindow('k', 159))?.count, 1);
  assert.equal(await s.peekWindow('k', 160), null); // window ended at 160
  await s.recordWindowHit('k', 60, 160);
  assert.equal((await s.peekWindow('k', 160))?.count, 1);
  assert.equal(await s.peekWindow('other', 160), null);
  await s.close();
});

test('repeated invalid_client locks out that client with 429 + Retry-After, even for correct credentials', async () => {
  const c = await clientSetup();
  for (let i = 0; i < LIMIT.maxFailures; i++) assert.equal((await c.token('a', 'wrong')).statusCode, 401);
  const locked = await c.token('a', GOOD);
  assert.equal(locked.statusCode, 429);
  assert.equal(locked.headers['retry-after'], String(LIMIT.windowSeconds));
  assert.equal(locked.json().error, 'temporarily_unavailable');
  assert.equal((await c.token('b', GOOD)).statusCode, 200); // another client is unaffected
  c.state.v += LIMIT.windowSeconds; // lockout lifts once the window elapses
  assert.equal((await c.token('a', GOOD)).statusCode, 200);
});

test('successful authentications are not counted', async () => {
  const c = await clientSetup();
  for (let i = 0; i < LIMIT.maxFailures * 3; i++) assert.equal((await c.token('a', GOOD)).statusCode, 200);
  assert.equal(await c.store.peekWindow(authKey('a'), c.state.v), null);
});

test('unknown client ids are limited too, so existence is not probeable by volume', async () => {
  const c = await clientSetup();
  for (let i = 0; i < LIMIT.maxFailures; i++) assert.equal((await c.token('ghost', 'x')).statusCode, 401);
  assert.equal((await c.token('ghost', 'x')).statusCode, 429);
});

test('limit is store-backed: a second server instance on the same database sees the lockout', async () => {
  const c1 = await clientSetup();
  for (let i = 0; i < LIMIT.maxFailures; i++) await c1.token('a', 'wrong');
  const second = buildServer({ store: c1.store, signer: c1.signer, clock: c1.clock, random: cryptoRandom, issuer: ISSUER, clientAuthLimit: LIMIT });
  const res = await second.inject({
    method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'a', client_secret: GOOD }).toString(),
  });
  assert.equal(res.statusCode, 429);
});

test('Basic-header credentials are keyed to the same client counter', async () => {
  const c = await clientSetup();
  const basic = (id: string, secret: string) => c.server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64') },
    payload: 'grant_type=client_credentials',
  });
  for (let i = 0; i < LIMIT.maxFailures; i++) assert.equal((await basic('a', 'wrong')).statusCode, 401);
  assert.equal((await c.token('a', GOOD)).statusCode, 429);
});

test('throttle:false disables the RFC 9700 lockout too (conformance mode relies on it)', async () => {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const before = buildServer({ store, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER, clientAuthLimit: LIMIT, throttle: false });
  const post = (id: string, secret: string) => before.inject({
    method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ grant_type: 'client_credentials', client_id: id, client_secret: secret }).toString(),
  });
  for (let i = 0; i < LIMIT.maxFailures + 2; i++) assert.equal((await post('a', 'wrong')).statusCode, 401);
  assert.equal(await store.peekWindow(authKey('a'), 1_000_000), null);
  await before.close();
});

test('merge leftovers are absent: no ratelimit store kind or dead port methods', async () => {
  const { readFile } = await import('node:fs/promises');
  const ports = await readFile(new URL('../src/ports.ts', import.meta.url), 'utf8');
  const documents = await readFile(new URL('../src/document-store.ts', import.meta.url), 'utf8');
  const sqlite = await readFile(new URL('../src/sqlite-store.ts', import.meta.url), 'utf8');
  assert.equal(ports.includes('rateLimitCount') || ports.includes('rateLimitHit'), false);
  assert.equal(documents.includes("'ratelimit'"), false);
  assert.equal(sqlite.includes('rate_limits'), false);
  assert.equal(/\/\*\*\s*\n\s*\/\*\*/.test(ports), false, 'no duplicated doc-comment marker');
});

test('authorize redirects carry no-referrer and no-store (RFC 9700 §4.2.4)', async () => {
  const c = await clientSetup();
  await c.store.saveClient({ clientId: 'web', clientSecretHash: null, redirectUris: ['https://app.example/cb'], grantTypes: ['authorization_code'], scopes: ['read'], enabled: true });
  const res = await c.server.inject({ method: 'GET', url: '/oauth/authorize?client_id=web&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&response_type=token&state=s' });
  assert.equal(res.statusCode, 302);
  assert.equal(res.headers['referrer-policy'], 'no-referrer');
  assert.equal(res.headers['cache-control'], 'no-store');
});

// --- Main-line per-source request throttle -------------------------------------------------

const revoke = (s: Awaited<ReturnType<typeof setup>>, fields: Record<string, string>, remoteAddress = '198.51.100.10') =>
  s.server.inject({
    method: 'POST', url: '/oauth/revoke', remoteAddress,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams(fields).toString(),
  });

test('revocation preserves RFC 7009 responses until the per-source budget is exhausted', async (t) => {
  const s = await setup({ rateLimit: 3 });
  t.after(() => s.server.close());
  const invalid = { token: 'not-a-token' };
  assert.equal((await revoke(s, {})).statusCode, 200);
  const unauthenticated = await revoke(s, invalid);
  assert.equal(unauthenticated.statusCode, 401);
  assert.equal(unauthenticated.json().error, 'invalid_client');
  const authenticated = { ...invalid, client_id: 'conf', client_secret: 'confidential-client-secret-value' };
  assert.equal((await revoke(s, authenticated)).statusCode, 200);
  const refused = await revoke(s, authenticated);
  assert.equal(refused.statusCode, 429);
  assert.equal(refused.json().error, 'temporarily_unavailable');
  assert.ok(Number(refused.headers['retry-after']) > 0);
  assert.equal((await revoke(s, {}, '198.51.100.11')).statusCode, 200);
});

test('rateLimit:false disables the default 300 request revocation bound', async (t) => {
  const s = await setup({ rateLimit: false });
  t.after(() => s.server.close());
  for (let i = 0; i < 301; i++) assert.equal((await revoke(s, {})).statusCode, 200);
});

test('userinfo is refused with 429 after the configured number of requests from one source', async () => {
  const s = await setup({ rateLimit: 3 });
  for (let i = 0; i < 3; i += 1) assert.equal((await userinfo(s)).statusCode, 401);
  const refused = await userinfo(s);
  assert.equal(refused.statusCode, 429);
  assert.equal((refused.json() as { error: string }).error, 'temporarily_unavailable');
  assert.equal((await userinfo(s, '198.51.100.11')).statusCode, 401); // a different source has its own budget
});

test('logout is bounded independently of userinfo', async () => {
  const s = await setup({ rateLimit: 3 });
  for (let i = 0; i < 3; i += 1) assert.equal((await userinfo(s)).statusCode, 401);
  const logout = await s.server.inject({ method: 'GET', url: '/oauth/logout', remoteAddress: '198.51.100.10' });
  assert.equal(logout.statusCode, 400); // no hint: the hardening rejects it
  for (let i = 0; i < 3; i += 1) {
    await s.server.inject({ method: 'GET', url: '/oauth/logout', remoteAddress: '198.51.100.10' });
  }
  const refused = await s.server.inject({ method: 'GET', url: '/oauth/logout', remoteAddress: '198.51.100.10' });
  assert.equal(refused.statusCode, 429);
  assert.equal((refused.json() as { error: string }).error, 'temporarily_unavailable');
  for (let i = 0; i < 8; i += 1) {
    assert.equal((await s.server.inject({ method: 'GET', url: '/health' })).statusCode, 200);
  }
});

test('unbounded routes and the disabled limiter are never refused', async () => {
  const unbounded = await setup({ rateLimit: 3 });
  for (let i = 0; i < 8; i += 1) {
    assert.equal((await unbounded.server.inject({ method: 'GET', url: '/.well-known/openid-configuration' })).statusCode, 200);
  }
  const disabled = await setup({ rateLimit: false });
  for (let i = 0; i < 8; i += 1) assert.equal((await userinfo(disabled)).statusCode, 401);
});
