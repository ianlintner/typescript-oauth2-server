import assert from 'node:assert/strict';
import { createServer as createNetServer } from 'node:net';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair } from 'jose';
import { startServer, type RunningServer } from '../src/main.js';

const SEED_PATH = new URL('./data/conformance-seed.yaml', import.meta.url).pathname;

async function freePort(): Promise<number> {
  const probe = createNetServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const port = (probe.address() as { port: number }).port;
  await new Promise<void>((r) => probe.close(() => r()));
  return port;
}

async function baseEnv(): Promise<Record<string, string>> {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  return {
    OAUTH2_ENV: 'test',
    OAUTH2_ISSUER: 'http://localhost:8080',
    OAUTH2_SESSION_SECRET: 'x'.repeat(32),
    OAUTH2_SIGNING_KEY_PEM: await exportPKCS8(privateKey),
    OAUTH2_SIGNING_KEY_ID: 'k1',
    OAUTH2_PORT: String(await freePort()),
    OAUTH2_CONFORMANCE_MODE: '1',
    OAUTH2_CONFORMANCE_SEED: SEED_PATH,
  };
}

async function withServer(fn: (base: string) => Promise<void>): Promise<void> {
  let running: RunningServer | undefined;
  try {
    running = await startServer(await baseEnv());
    await fn(running.address);
  } finally {
    await running?.close();
  }
}

test('HTML auth pages carry Referrer-Policy: no-referrer; JSON endpoints do not', async () => {
  await withServer(async (base) => {
    // Login page (test-login GET /auth/login) is text/html.
    const login = await fetch(`${base}/auth/login`);
    assert.equal(login.status, 200);
    assert.match(login.headers.get('content-type') ?? '', /^text\/html/);
    assert.equal(login.headers.get('referrer-policy'), 'no-referrer');

    // Log in so a session cookie exists for the authenticated device page.
    const loginPost = await fetch(`${base}/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ username: 'alice', password: 'test-only-password' }).toString(),
    });
    const cookie = (loginPost.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.match(cookie, /^oauth2_test_session=.+/);

    // Device verification page (GET /oauth/device/verify) is text/html.
    const device = await fetch(`${base}/oauth/device/verify`, { headers: { cookie } });
    assert.equal(device.status, 200);
    assert.match(device.headers.get('content-type') ?? '', /^text\/html/);
    assert.equal(device.headers.get('referrer-policy'), 'no-referrer');

    // Consent (client/scope approve/deny) form: obtain a live pending device
    // code, then fetch the verification page bound to that user_code with the
    // authenticated session. This exercises the decision form path
    // (src/device-grant.ts decisionForm), not just the code-entry form.
    const deviceAuth = await fetch(`${base}/oauth/device_authorization`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: 'Basic ' + Buffer.from('client-dev:test-only-dev-secret').toString('base64'),
      },
      body: new URLSearchParams({ client_id: 'client-dev' }).toString(),
    });
    assert.equal(deviceAuth.status, 200);
    const deviceAuthBody = (await deviceAuth.json()) as { user_code?: string };
    assert.match(deviceAuthBody.user_code ?? '', /.+/);
    const consent = await fetch(`${base}/oauth/device/verify?user_code=${encodeURIComponent(deviceAuthBody.user_code!)}`, { headers: { cookie } });
    assert.equal(consent.status, 200);
    assert.match(consent.headers.get('content-type') ?? '', /^text\/html/);
    assert.equal(consent.headers.get('referrer-policy'), 'no-referrer');
    const consentText = await consent.text();
    assert.match(consentText, /Client client-dev/);
    assert.match(consentText, /Approve/);
    assert.match(consentText, /Deny/);

    // JSON endpoints are untouched: no Referrer-Policy header is added.
    const discovery = await fetch(`${base}/.well-known/openid-configuration`);
    assert.equal(discovery.status, 200);
    assert.equal(discovery.headers.get('referrer-policy'), null);
    assert.equal(discovery.headers.get('cache-control'), 'no-store');
  });
});

test('JWKS advertises short private max-age caching; other routes stay no-store', async () => {
  await withServer(async (base) => {
    const jwks = await fetch(`${base}/.well-known/jwks.json`);
    assert.equal(jwks.status, 200);
    assert.equal(jwks.headers.get('cache-control'), 'private, max-age=60, must-revalidate');

    // Discovery, token and other non-JWKS routes keep the no-store default.
    const discovery = await fetch(`${base}/.well-known/openid-configuration`);
    assert.equal(discovery.headers.get('cache-control'), 'no-store');

    // Hit the token endpoint with the seed's client and a bad code: client auth
    // succeeds but the code can't be redeemed, so the response is 400
    // invalid_grant and must still carry the no-store default.
    const token = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: 'Basic ' + Buffer.from('client-a:test-only-secret').toString('base64'),
      },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: 'nope', redirect_uri: 'https://client.example/callback', code_verifier: 'v'.repeat(43) }).toString(),
    });
    assert.equal(token.status, 400);
    assert.match(await token.text(), /invalid_grant/);
    assert.equal(token.headers.get('cache-control'), 'no-store');

    const health = await fetch(`${base}/health`);
    assert.equal(health.headers.get('cache-control'), 'no-store');
  });
});
