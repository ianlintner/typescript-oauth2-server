import assert from 'node:assert/strict';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair } from 'jose';
import Fastify, { type FastifyInstance } from 'fastify';
import { loadConfig, type Config } from '../src/config.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { registerSocialLoginRoutes, SOCIAL_STATE_COOKIE } from '../src/social-login.js';

const ISSUER = 'http://localhost:8080';
const SECRET = 'x'.repeat(32);
const KEY = '[REDACTED PRIVATE KEY]';
const BASE_ENV: Record<string, string | undefined> = {
  OAUTH2_ENV: 'test', OAUTH2_ISSUER: ISSUER, OAUTH2_SESSION_SECRET: SECRET,
  OAUTH2_SIGNING_KEY_PEM: KEY, OAUTH2_SIGNING_KEY_ID: 'k1',
  OAUTH2_GOOGLE_CLIENT_ID: 'conformance-dummy-client',
  OAUTH2_GOOGLE_CLIENT_SECRET: 'conformance-dummy-secret',
  // Never contact a live provider from tests: the callback's token/userinfo
  // endpoints point at an unreachable loopback port in conformance mode.
  OAUTH2_CONFORMANCE_MODE: '1',
  OAUTH2_GOOGLE_TOKEN_URL: 'http://127.0.0.1:1/token',
  OAUTH2_GOOGLE_USERINFO_URL: 'http://127.0.0.1:1/userinfo',
};

async function setup(env: Record<string, string | undefined> = {}) {
  const config: Config = loadConfig({ ...BASE_ENV, ...env });
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const server: FastifyInstance = buildServer({
    store, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
  });
  registerSocialLoginRoutes(server, { providers: config.socialProviders, secret: config.sessionSecret, random: cryptoRandom, issuer: ISSUER });
  return { server, store };
}

type S = Awaited<ReturnType<typeof setup>>;

function firstCookie(res: { headers: Record<string, unknown> }) {
  const raw = res.headers['set-cookie'];
  const value = Array.isArray(raw) ? raw[0] : raw;
  assert.ok(typeof value === 'string', 'expected Set-Cookie');
  return value.split(';')[0] as string;
}

async function login(s: S, provider = 'google') {
  const res = await s.server.inject({ method: 'GET', url: `/auth/login/${provider}`, headers: { accept: 'application/json' } });
  return { res, cookie: firstCookie(res) };
}

test('configured provider login redirects to authorize URL with high-entropy state and signed session cookie', async () => {
  const s = await setup();
  const a = await login(s);
  assert.equal(a.res.statusCode, 302);
  const location = new URL(a.res.headers.location as string);
  assert.equal(location.hostname, 'accounts.google.com');
  assert.equal(location.searchParams.get('client_id'), 'conformance-dummy-client');
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('redirect_uri'), `${ISSUER}/auth/callback/google`);
  const state = location.searchParams.get('state');
  assert.ok(state && state.length >= 32, 'state must be high entropy');
  assert.ok(a.cookie.startsWith(`${SOCIAL_STATE_COOKIE}=`));
  const setCookie = a.res.headers['set-cookie'] as string | string[] | undefined;
  const raw = Array.isArray(setCookie) ? setCookie[0] : setCookie;
  assert.ok(typeof raw === 'string', 'expected Set-Cookie header');
  assert.match(raw, /HttpOnly/i);
  assert.match(raw, /SameSite=Lax/i);
  const b = await login(s);
  assert.notEqual(new URL(b.res.headers.location as string).searchParams.get('state'), state);
});

test('known provider without both credentials answers provider_not_configured', async () => {
  const s = await setup();
  const res = await s.server.inject({ method: 'GET', url: '/auth/login/github', headers: { accept: 'application/json' } });
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.json(), { error: 'provider_not_configured' });

  const half = await setup({ OAUTH2_OKTA_CLIENT_ID: 'only-id' });
  const partial = await half.server.inject({ method: 'GET', url: '/auth/login/okta', headers: { accept: 'application/json' } });
  assert.equal(partial.statusCode, 400);
  assert.deepEqual(partial.json(), { error: 'provider_not_configured' });
});

test('unknown provider on login answers invalid_request', async () => {
  const s = await setup();
  const res = await s.server.inject({ method: 'GET', url: '/auth/login/not-a-provider', headers: { accept: 'application/json' } });
  assert.equal(res.statusCode, 400);
  assert.deepEqual(res.json(), { error: 'invalid_request' });
});

test('callback without state is access_denied even with valid session', async () => {
  const s = await setup();
  const { cookie } = await login(s);
  const res = await s.server.inject({ method: 'GET', url: '/auth/callback/google?code=dummy-code', headers: { accept: 'application/json', cookie } });
  assert.equal(res.statusCode, 403);
  assert.deepEqual(res.json(), { error: 'access_denied' });
  assert.ok(!res.body.includes('dummy-code'));
});

test('callback with state different from session state is access_denied', async () => {
  const s = await setup();
  const { cookie } = await login(s);
  const res = await s.server.inject({
    method: 'GET', url: '/auth/callback/google?code=dummy-code&state=tampered-not-the-issued-state',
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(res.statusCode, 403);
  assert.deepEqual(res.json(), { error: 'access_denied' });
});

test('callback for another known provider is invalid_request', async () => {
  const s = await setup();
  const { res, cookie } = await login(s);
  const state = new URL(res.headers.location as string).searchParams.get('state');
  const cb = await s.server.inject({
    method: 'GET', url: `/auth/callback/github?code=dummy-code&state=${state}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(cb.statusCode, 400);
  assert.deepEqual(cb.json(), { error: 'invalid_request' });
});

test('callback for unsupported provider is invalid_request', async () => {
  const s = await setup();
  const { res, cookie } = await login(s);
  const state = new URL(res.headers.location as string).searchParams.get('state');
  const cb = await s.server.inject({
    method: 'GET', url: `/auth/callback/conformance-unsupported-provider?code=dummy-code&state=${state}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(cb.statusCode, 400);
  assert.deepEqual(cb.json(), { error: 'invalid_request' });
});

test('callback with no session or tampered cookie is access_denied', async () => {
  const s = await setup();
  const missing = await s.server.inject({ method: 'GET', url: '/auth/callback/google?code=dummy-code&state=s', headers: { accept: 'application/json' } });
  assert.equal(missing.statusCode, 403);
  assert.deepEqual(missing.json(), { error: 'access_denied' });
  const { cookie } = await login(s);
  const tampered = await s.server.inject({
    method: 'GET', url: '/auth/callback/google?code=dummy-code&state=s',
    headers: { accept: 'application/json', cookie: `${SOCIAL_STATE_COOKIE}=${cookie.split('=')[1]?.slice(0, -2)}xx` },
  });
  assert.equal(tampered.statusCode, 403);
  assert.deepEqual(tampered.json(), { error: 'access_denied' });
});

test('valid callback reaches the exchange path, fails opaquely and clears state (single-use)', async () => {
  const s = await setup();
  const { res, cookie } = await login(s);
  const state = new URL(res.headers.location as string).searchParams.get('state') as string;
  const cb = await s.server.inject({
    method: 'GET', url: `/auth/callback/google?code=dummy-code&state=${encodeURIComponent(state)}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(cb.statusCode, 502);
  assert.deepEqual(cb.json(), { error: 'upstream_unavailable' });
  assert.ok(!cb.body.includes('dummy-code') && !cb.body.includes(state));
  const reuse = await s.server.inject({
    method: 'GET', url: `/auth/callback/google?code=dummy-code&state=${encodeURIComponent(state)}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(reuse.statusCode, 403);
  assert.deepEqual(reuse.json(), { error: 'access_denied' });
});

test('unsupported provider names that collide with Object.prototype are invalid_request', async () => {
  const s = await setup();
  for (const name of ['constructor', '__proto__', 'toString', 'hasOwnProperty']) {
    const loginRes = await s.server.inject({ method: 'GET', url: `/auth/login/${name}`, headers: { accept: 'application/json' } });
    assert.equal(loginRes.statusCode, 400, `login ${name}`);
    assert.deepEqual(loginRes.json(), { error: 'invalid_request' }, `login ${name}`);
    const cb = await s.server.inject({ method: 'GET', url: `/auth/callback/${name}?code=dummy-code&state=s`, headers: { accept: 'application/json' } });
    assert.equal(cb.statusCode, 400, `callback ${name}`);
    assert.deepEqual(cb.json(), { error: 'invalid_request' }, `callback ${name}`);
  }
});

test('okta and auth0 require an explicit tenant domain before they count as configured', () => {
  const both = { OAUTH2_OKTA_CLIENT_ID: 'id', OAUTH2_OKTA_CLIENT_SECRET: 'secret-value' };
  const withoutDomain = loadConfig({ ...BASE_ENV, ...both });
  assert.equal(withoutDomain.socialProviders.okta?.configured, false);
  const withDomain = loadConfig({ ...BASE_ENV, ...both, OAUTH2_OKTA_DOMAIN: 'tenant.okta.com' });
  assert.equal(withDomain.socialProviders.okta?.configured, true);
  assert.ok(withDomain.socialProviders.okta?.authorizeUrl);
  assert.equal(new URL(withDomain.socialProviders.okta!.authorizeUrl as string).hostname, 'tenant.okta.com');
  assert.equal(loadConfig({ ...BASE_ENV, ...both, OAUTH2_OKTA_DOMAIN: 'https://evil.example/@tenant.okta.com' }).socialProviders.okta?.configured, false);
  const auth0Both = { OAUTH2_AUTH0_CLIENT_ID: 'id', OAUTH2_AUTH0_CLIENT_SECRET: 'secret-value' };
  assert.equal(loadConfig({ ...BASE_ENV, ...auth0Both }).socialProviders.auth0?.configured, false);
  assert.equal(loadConfig({ ...BASE_ENV, ...auth0Both, OAUTH2_AUTH0_DOMAIN: 'tenant.eu.auth0.com' }).socialProviders.auth0?.configured, true);
});

test('login redirect_uri preserves the issuer path component', async () => {
  const base = { ...BASE_ENV, OAUTH2_ISSUER: 'https://auth.example.com/tenant' };
  const config = loadConfig(base);
  const app = Fastify();
  registerSocialLoginRoutes(app, { providers: config.socialProviders, secret: config.sessionSecret, random: cryptoRandom, issuer: config.issuer });
  const res = await app.inject({ method: 'GET', url: '/auth/login/google' });
  assert.equal(res.statusCode, 302);
  assert.equal(new URL(res.headers.location as string).searchParams.get('redirect_uri'), 'https://auth.example.com/tenant/auth/callback/google');
  await app.close();
});

test('https issuers set a Secure attribute on the state cookie', async () => {
  const config = loadConfig({ ...BASE_ENV, OAUTH2_ISSUER: 'https://auth.example.com' });
  const app = Fastify();
  registerSocialLoginRoutes(app, { providers: config.socialProviders, secret: config.sessionSecret, random: cryptoRandom, issuer: config.issuer });
  const res = await app.inject({ method: 'GET', url: '/auth/login/google' });
  const raw = res.headers['set-cookie'] as string;
  assert.match(raw, /Secure/i);
  await app.close();
});

test('social routes are rate limited through buildServer', async () => {
  const config = loadConfig(BASE_ENV);
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const app = buildServer({
    store, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
    socialProviders: config.socialProviders, socialStateSecret: config.sessionSecret,
    rateLimit: 2,
  });
  const statuses = [];
  for (let i = 0; i < 4; i += 1) {
    const res = await app.inject({ method: 'GET', url: '/auth/login/google', headers: { accept: 'application/json' } });
    statuses.push(res.statusCode);
  }
  assert.deepEqual(statuses, [302, 302, 429, 429]);
  await app.close();
  await store.close();
});

test('callback validation order: unsupported provider before state checks', async () => {
  const s = await setup();
  const cb = await s.server.inject({ method: 'GET', url: '/auth/callback/nope?code=dummy-code', headers: { accept: 'application/json' } });
  assert.equal(cb.statusCode, 400);
  assert.deepEqual(cb.json(), { error: 'invalid_request' });
});

test('PKCE S256 challenge is included and has the expected shape', async () => {
  const s = await setup();
  const { res } = await login(s);
  const params = new URL(res.headers.location as string).searchParams;
  assert.match(params.get('code_challenge') ?? '', /^[A-Za-z0-9_-]{43}$/);
  assert.equal(params.get('code_challenge_method'), 'S256');
});
