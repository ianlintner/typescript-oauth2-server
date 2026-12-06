import assert from 'node:assert/strict';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair } from 'jose';
import type { FastifyInstance } from 'fastify';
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

test('valid callback answers documented 501 placeholder and clears state (single-use)', async () => {
  const s = await setup();
  const { res, cookie } = await login(s);
  const state = new URL(res.headers.location as string).searchParams.get('state') as string;
  const cb = await s.server.inject({
    method: 'GET', url: `/auth/callback/google?code=dummy-code&state=${encodeURIComponent(state)}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(cb.statusCode, 501);
  assert.ok(!cb.body.includes('dummy-code') && !cb.body.includes(state));
  const reuse = await s.server.inject({
    method: 'GET', url: `/auth/callback/google?code=dummy-code&state=${encodeURIComponent(state)}`,
    headers: { accept: 'application/json', cookie },
  });
  assert.equal(reuse.statusCode, 403);
  assert.deepEqual(reuse.json(), { error: 'access_denied' });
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
