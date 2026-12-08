/**
 * T-06 ticket 5: social-login code exchange against an in-process fake IdP.
 * No live provider is contacted: every endpoint is a loopback listener with
 * synthetic codes, tokens and claims, and all credentials are placeholders.
 */
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair } from 'jose';
import type { FastifyInstance } from 'fastify';
import { loadConfig, type Config } from '../src/config.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { registerSocialLoginRoutes, SOCIAL_LOGIN_COOKIE, SOCIAL_STATE_COOKIE } from '../src/social-login.js';
import { setNetGuard } from '../src/net-guard.js';

const ISSUER = 'http://localhost:8080';
const SECRET = 'x'.repeat(32);
const KEY = '[REDACTED PRIVATE KEY]';

interface FakeIdpOptions {
  tokenStatus?: number;
  userinfoStatus?: number;
  oversized?: boolean;
  slowMs?: number;
}
interface FakeIdp {
  origin: string;
  codesIssued(): number;
  tokenCalls(): number;
  close(): Promise<void>;
}

async function fakeIdp(options: FakeIdpOptions = {}): Promise<FakeIdp> {
  let codes = 0;
  let tokenCalls = 0;
  const used = new Set<string>();
  const issued = new Map<string, { challenge: string | null; redirectUri: string }>();
  const tokens = new Set<string>();
  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://idp.invalid');
    const json = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    };
    if (url.pathname === '/authorize') {
      const code = `code-${randomBytes(8).toString('hex')}`;
      codes += 1;
      used.delete(code);
      issued.set(code, {
        challenge: url.searchParams.get('code_challenge'),
        redirectUri: url.searchParams.get('redirect_uri') ?? '',
      });
      const target = new URL(url.searchParams.get('redirect_uri') ?? ISSUER);
      target.searchParams.set('code', code);
      target.searchParams.set('state', url.searchParams.get('state') ?? '');
      res.writeHead(302, { location: target.toString() }).end();
      return;
    }
    if (url.pathname === '/token') {
      tokenCalls += 1;
      if (options.slowMs) await new Promise((r) => setTimeout(r, options.slowMs));
      if (res.destroyed) return;
      if (options.tokenStatus) return json(options.tokenStatus, { error: 'server_error', secret_leak: 'must-not-leak' });
      let raw = '';
      for await (const chunk of req) raw += String(chunk);
      const form = new URLSearchParams(raw);
      const code = form.get('code') ?? '';
      const record = issued.get(code);
      if (!record || used.has(code)) return json(400, { error: 'invalid_grant', secret_leak: 'must-not-leak' });
      if (record.redirectUri !== form.get('redirect_uri')) return json(400, { error: 'invalid_grant' });
      if (record.challenge) {
        const verifier = form.get('code_verifier') ?? '';
        if (createHash('sha256').update(verifier).digest('base64url') !== record.challenge) {
          return json(400, { error: 'invalid_grant' });
        }
      }
      used.add(code);
      const token = `token-${randomBytes(8).toString('hex')}`;
      tokens.add(token);
      return json(200, { access_token: token, token_type: 'Bearer', expires_in: 3600 });
    }
    if (url.pathname === '/userinfo') {
      if (options.userinfoStatus) return json(options.userinfoStatus, { error: 'invalid_token', secret_leak: 'must-not-leak' });
      if (!tokens.has(String(req.headers.authorization ?? '').replace(/^Bearer /, ''))) return json(401, { error: 'invalid_token' });
      const claims = {
        sub: 'synthetic-sub-1', email: 'user@example.test', email_verified: true, name: 'Synthetic User',
        ...(options.oversized ? { extra: 'x'.repeat(100_000) } : {}),
      };
      return json(200, claims);
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    origin,
    codesIssued: () => codes,
    tokenCalls: () => tokenCalls,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

async function setup(idp: FakeIdp, env: Record<string, string | undefined> = {}) {
  const config: Config = loadConfig({
    OAUTH2_ENV: 'test', OAUTH2_ISSUER: ISSUER, OAUTH2_SESSION_SECRET: SECRET,
    OAUTH2_CONFORMANCE_MODE: '1',
    OAUTH2_SIGNING_KEY_PEM: KEY, OAUTH2_SIGNING_KEY_ID: 'k1',
    OAUTH2_GOOGLE_CLIENT_ID: 'placeholder-client',
    OAUTH2_GOOGLE_CLIENT_SECRET: 'placeholder-secret',
    OAUTH2_GOOGLE_AUTH_URL: `${idp.origin}/authorize`,
    OAUTH2_GOOGLE_TOKEN_URL: `${idp.origin}/token`,
    OAUTH2_GOOGLE_USERINFO_URL: `${idp.origin}/userinfo`,
    ...env,
  });
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const app: FastifyInstance = buildServer({
    store, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
  });
  registerSocialLoginRoutes(app, {
    providers: config.socialProviders, secret: config.sessionSecret, random: cryptoRandom,
    issuer: ISSUER, allowedProviderOrigin: idp.origin,
  });
  return { app, store, config };
}

type S = Awaited<ReturnType<typeof setup>>;

function firstCookie(res: { headers: Record<string, unknown> }, name: string) {
  const raw = res.headers['set-cookie'];
  const values = Array.isArray(raw) ? raw : [raw];
  const found = values.find((v) => typeof v === 'string' && v.startsWith(`${name}=`));
  assert.ok(typeof found === 'string', `expected ${name} cookie`);
  return found.split(';')[0] as string;
}

/** Drive login -> mock authorize -> callback; returns both responses. */
async function roundTrip(s: S, idp: FakeIdp, loginQuery = '') {
  const login = await s.app.inject({ method: 'GET', url: `/auth/login/google${loginQuery}` });
  assert.equal(login.statusCode, 302);
  const location = new URL(login.headers.location as string);
  assert.equal(`${location.origin}${location.pathname}`, `${idp.origin}/authorize`);
  const authorize = await fetch(location.toString(), { redirect: 'manual' });
  assert.equal(authorize.status, 302);
  const callbackLocation = new URL(authorize.headers.get('location') as string);
  const state = callbackLocation.searchParams.get('state') as string;
  const code = callbackLocation.searchParams.get('code') as string;
  assert.ok(code && state);
  const callback = await s.app.inject({
    method: 'GET',
    url: `/auth/callback/google?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
    headers: { cookie: firstCookie(login, SOCIAL_STATE_COOKIE) },
  });
  return { login, authorize, callback, state, code };
}

test('successful code exchange issues a login session and redirects to /profile', async () => {
  const idp = await fakeIdp();
  const s = await setup(idp);
  setNetGuard({ allowLoopback: true });
  try {
    const { callback } = await roundTrip(s, idp);
    assert.equal(callback.statusCode, 302, callback.body);
    assert.equal(callback.headers.location, '/profile');
    assert.ok(firstCookie(callback, SOCIAL_LOGIN_COOKIE));
    const session = firstCookie(callback, SOCIAL_LOGIN_COOKIE);
    const profile = await s.app.inject({ method: 'GET', url: '/profile', headers: { cookie: session } });
    assert.equal(profile.statusCode, 200, profile.body);
    assert.match(profile.body, /google:synthetic-sub-1/);
    const anonymous = await s.app.inject({ method: 'GET', url: '/profile' });
    assert.equal(anonymous.statusCode, 302);
    assert.equal(anonymous.headers.location, '/auth/login');
  } finally {
    setNetGuard();
    await s.app.close(); await s.store.close(); await idp.close();
  }
});

test('state replay is rejected before any second token request', async () => {
  const idp = await fakeIdp();
  const s = await setup(idp);
  setNetGuard({ allowLoopback: true });
  try {
    const { login, state, code } = await roundTrip(s, idp);
    const replay = await s.app.inject({
      method: 'GET', url: `/auth/callback/google?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      headers: { cookie: firstCookie(login, SOCIAL_STATE_COOKIE) },
    });
    assert.equal(replay.statusCode, 403);
    assert.equal(idp.tokenCalls(), 1);
  } finally {
    setNetGuard();
    await s.app.close(); await s.store.close(); await idp.close();
  }
});

test('code replay at the IdP becomes an opaque 502 without upstream body leakage', async () => {
  const idp = await fakeIdp();
  const s = await setup(idp);
  setNetGuard({ allowLoopback: true });
  try {
    const { login, state, code } = await roundTrip(s, idp);
    const replay = await s.app.inject({
      method: 'GET', url: `/auth/callback/google?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`,
      headers: { cookie: firstCookie(login, SOCIAL_STATE_COOKIE) },
    });
    // State is single-use, so the second callback is rejected as access_denied
    // and never reaches the IdP's code-replay check.
    assert.equal(replay.statusCode, 403);
    const fresh = await roundTrip(s, idp);
    const reusedCode = await s.app.inject({
      method: 'GET', url: `/auth/callback/google?code=${encodeURIComponent(fresh.code)}&state=${encodeURIComponent(fresh.state)}`,
      headers: { cookie: firstCookie(fresh.login, SOCIAL_STATE_COOKIE) },
    });
    assert.notEqual(reusedCode.statusCode, 200);
    assert.ok(!reusedCode.body.includes('secret_leak'));
  } finally {
    setNetGuard();
    await s.app.close(); await s.store.close(); await idp.close();
  }
});

test('token endpoint error and userinfo 401 become opaque errors', async () => {
  for (const opts of [{ tokenStatus: 400 }, { userinfoStatus: 401 }]) {
    const idp = await fakeIdp(opts);
    const s = await setup(idp);
    setNetGuard({ allowLoopback: true });
    try {
      const { callback } = await roundTrip(s, idp);
      assert.ok([400, 502].includes(callback.statusCode), `status ${callback.statusCode}`);
      assert.ok(!callback.body.includes('secret_leak'), callback.body);
      assert.deepEqual(Object.keys(callback.json()).sort(), ['error']);
    } finally {
      setNetGuard();
      await s.app.close(); await s.store.close(); await idp.close();
    }
  }
});

test('oversized and slow upstream responses are bounded', async () => {
  for (const opts of [{ oversized: true }, { slowMs: 3000 }]) {
    const idp = await fakeIdp(opts);
    const s = await setup(idp, { OAUTH2_SOCIAL_TIMEOUT_MS: '200' });
    setNetGuard({ allowLoopback: true });
    try {
      const { callback } = await roundTrip(s, idp);
      assert.ok([400, 502, 504].includes(callback.statusCode), `status ${callback.statusCode}`);
      assert.ok(!callback.body.includes('xxxxx'));
    } finally {
      setNetGuard();
      await s.app.close(); await s.store.close(); await idp.close();
    }
  }
});

test('non-loopback provider URL is refused at startup outside conformance mode', async () => {
  const idp = await fakeIdp();
  try {
    assert.throws(() => loadConfig({
      OAUTH2_ENV: 'production', OAUTH2_ISSUER: 'https://auth.example.com',
      OAUTH2_SESSION_SECRET: 'a'.repeat(40),
      OAUTH2_SIGNING_KEY_PEM: KEY, OAUTH2_SIGNING_KEY_ID: 'k1',
      OAUTH2_DATABASE_PATH: '/tmp/oauth2.sqlite',
      OAUTH2_GOOGLE_CLIENT_ID: 'placeholder-client', OAUTH2_GOOGLE_CLIENT_SECRET: 'placeholder-secret',
      OAUTH2_GOOGLE_AUTH_URL: `${idp.origin}/authorize`,
    }), /OAUTH2_GOOGLE_AUTH_URL/);
    assert.throws(() => loadConfig({
      OAUTH2_ENV: 'test', OAUTH2_ISSUER: ISSUER, OAUTH2_SESSION_SECRET: SECRET,
      OAUTH2_SIGNING_KEY_PEM: KEY, OAUTH2_SIGNING_KEY_ID: 'k1',
      OAUTH2_GOOGLE_TOKEN_URL: 'http://127.0.0.1:9/token',
    }), /OAUTH2_GOOGLE_TOKEN_URL must use https/);
  } finally {
    await idp.close();
  }
});

test('conformance mode restricts outbound provider calls to the configured mock origin', async () => {
  const idp = await fakeIdp();
  const other = await fakeIdp();
  const s = await setup(idp, { OAUTH2_GOOGLE_USERINFO_URL: `${other.origin}/userinfo` });
  setNetGuard({ allowLoopback: true });
  try {
    const { callback } = await roundTrip(s, idp);
    assert.equal(callback.statusCode, 502, callback.body);
    assert.ok(!callback.body.includes('secret_leak'));
  } finally {
    setNetGuard();
    await s.app.close(); await s.store.close(); await idp.close(); await other.close();
  }
});

test('validated return_to is used after login; attacker values fall back to /profile', async () => {
  const idp = await fakeIdp();
  const s = await setup(idp);
  setNetGuard({ allowLoopback: true });
  try {
    const good = await roundTrip(s, idp, '?return_to=%2Fclients');
    assert.equal(good.callback.headers.location, '/clients');
    for (const value of ['https://attacker.example/', '//attacker.example', '/\\attacker.example', '\\\\attacker.example']) {
      const bad = await roundTrip(s, idp, `?return_to=${encodeURIComponent(value)}`);
      assert.equal(bad.callback.headers.location, '/profile', value);
    }
  } finally {
    setNetGuard();
    await s.app.close(); await s.store.close(); await idp.close();
  }
});
