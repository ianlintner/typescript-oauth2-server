import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPair, exportPKCS8 } from 'jose';
import { createJoseSigner } from '../src/signer.js';
import { cryptoRandom } from '../src/runtime.js';
import { hashClientSecret } from '../src/client-auth.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { consentAll } from '../src/oauth.js';
import { buildServer } from '../src/server.js';
import type { ClientRecord } from '../src/ports.js';

const ISSUER = 'http://localhost:8080';
const DEVICE_SECRET = 'device-client-secret';

async function setup(opts: {
  deviceConsent?: (s: string, c: string, request: { scope: string[] }) => boolean;
  authenticate?: () => Promise<string | null>;
  withoutUserCodeLookup?: boolean;
} = {}) {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const base: Omit<ClientRecord, 'clientId' | 'clientSecretHash'> = {
    redirectUris: ['https://app.example/cb'],
    grantTypes: ['authorization_code', 'refresh_token'], scopes: ['openid', 'read', 'write'], enabled: true,
  };
  await store.saveClient({
    ...base, clientId: 'device', clientSecretHash: await hashClientSecret(DEVICE_SECRET),
    grantTypes: ['urn:ietf:params:oauth:grant-type:device_code'],
  });
  let now = 1_000_000;
  const clock = { now: () => now };
  // Embedder-supplied stores may predate getDeviceCodeByUserCode; delegate every
  // method except that one so the compatibility path is exercised for real.
  const legacyStore = opts.withoutUserCodeLookup
    ? new Proxy(store, {
      get(target, prop, receiver) {
        if (prop === 'getDeviceCodeByUserCode') return undefined;
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    })
    : store;
  const server = buildServer({
    store: legacyStore,
    signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: opts.authenticate ?? (async () => 'user-1'), consent: consentAll('user-1'),
    ...(opts.deviceConsent ? { deviceConsent: opts.deviceConsent } : {}),
  });
  return {
    server, store,
    advance: (s: number) => { now += s; },
    authorization: async (scope = 'read') => {
      const res = await server.inject({
        method: 'POST', url: '/oauth/device_authorization',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({ client_id: 'device', client_secret: DEVICE_SECRET, scope }).toString(),
      });
      assert.equal(res.statusCode, 200);
      return res.json() as { device_code: string; user_code: string; interval: number };
    },
    verifyPage: (userCode: string) => server.inject({
      method: 'GET', url: `/oauth/device/verify?user_code=${encodeURIComponent(userCode)}`,
    }),
    decision: (userCode: string, action: 'approve' | 'deny', csrf?: string, headers: Record<string, string> = {}) => server.inject({
      method: 'POST', url: '/oauth/device/verify',
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      payload: new URLSearchParams({
        user_code: userCode, action, ...(csrf === undefined ? {} : { csrf }),
      }).toString(),
    }),
    poll: (deviceCode: string) => server.inject({
      method: 'POST', url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code', client_id: 'device',
        client_secret: DEVICE_SECRET, device_code: deviceCode,
      }).toString(),
    }),
  };
}

function csrfFrom(body: string): string {
  const match = body.match(/name="csrf" value="([a-f0-9]+)"/);
  if (!match?.[1]) assert.fail('verification page must issue a csrf value');
  return match[1];
}

test('device verify rejects a POST without the anti-forgery value and leaves the code pending', async () => {
  const s = await setup();
  const dev = await s.authorization();
  const res = await s.decision(dev.user_code, 'approve');
  assert.equal(res.statusCode, 403);
  assert.equal((await s.poll(dev.device_code)).json().error, 'authorization_pending');
  await s.server.close();
});

test('device verify page shows the client and scope and issues a fresh anti-forgery value per request', async () => {
  const s = await setup();
  const dev = await s.authorization('read');
  const first = await s.verifyPage(dev.user_code);
  const second = await s.verifyPage(dev.user_code);
  assert.equal(first.statusCode, 200);
  assert.match(first.headers['content-type'] as string, /text\/html/);
  assert.match(first.body, /client device/i);
  assert.match(first.body, /scope read/i);
  const a = csrfFrom(first.body);
  const b = csrfFrom(second.body);
  assert.notEqual(a, b, 'anti-forgery value is single-use');
  assert.match(a, /^[a-f0-9]+$/);
  // Must never echo the code or another caller-provided string without escaping it.
  const injected = await s.verifyPage('<img src=x onerror=alert(1)>');
  assert.ok(!injected.body.includes('<img src=x onerror=alert(1)>'));
  assert.match(injected.body, /&lt;img src=x onerror=alert\(1\)&gt;/, 'user code is HTML-escaped exactly once');
  await s.server.close();
});

test('device verify approval succeeds with a valid anti-forgery value and rejects its replay', async () => {
  const s = await setup();
  const dev = await s.authorization('read');
  const csrf = csrfFrom((await s.verifyPage(dev.user_code)).body);
  const approved = await s.decision(dev.user_code.toLowerCase().replace('-', ''), 'approve', csrf);
  assert.equal(approved.statusCode, 200);
  const replay = await s.decision(dev.user_code, 'approve', csrf);
  assert.ok(replay.statusCode === 400 || replay.statusCode === 403);
  s.advance(dev.interval + 1);
  assert.equal((await s.poll(dev.device_code)).statusCode, 200);
  await s.server.close();
});

test('anti-forgery value is bound to the shown user code', async () => {
  const s = await setup();
  const shown = await s.authorization('read');
  const other = await s.authorization('write');
  const csrf = csrfFrom((await s.verifyPage(shown.user_code)).body);
  const res = await s.decision(other.user_code, 'approve', csrf);
  assert.ok(res.statusCode === 400 || res.statusCode === 403);
  assert.equal((await s.poll(other.device_code)).json().error, 'authorization_pending');
  await s.server.close();
});

test('device verify rejects a cross-origin POST when Origin is present', async () => {
  const s = await setup();
  const dev = await s.authorization('read');
  const csrf = csrfFrom((await s.verifyPage(dev.user_code)).body);
  const same = await s.decision(dev.user_code, 'approve', csrf, { origin: ISSUER });
  assert.equal(same.statusCode, 200);
  const dev2 = await s.authorization('read');
  const csrf2 = csrfFrom((await s.verifyPage(dev2.user_code)).body);
  const cross = await s.decision(dev2.user_code, 'approve', csrf2, { origin: 'https://evil.example' });
  assert.equal(cross.statusCode, 403);
  assert.equal((await s.poll(dev2.device_code)).json().error, 'authorization_pending');
  await s.server.close();
});

test('device approval is denied when the embedder consent hook refuses', async () => {
  const s = await setup({ deviceConsent: () => false });
  const dev = await s.authorization('read');
  const csrf = csrfFrom((await s.verifyPage(dev.user_code)).body);
  const res = await s.decision(dev.user_code, 'approve', csrf);
  assert.equal(res.statusCode, 403);
  const poll = await s.poll(dev.device_code);
  assert.equal(poll.statusCode, 400);
  assert.equal(poll.json().error, 'access_denied');
  await s.server.close();
});

test('html responses forbid framing and every response forbids sniffing', async () => {
  const s = await setup();
  const dev = await s.authorization('read');
  const html = await s.verifyPage(dev.user_code);
  assert.equal(html.headers['x-frame-options'], 'DENY');
  assert.match(html.headers['content-security-policy'] as string, /frame-ancestors 'none'/);
  assert.equal(html.headers['x-content-type-options'], 'nosniff');
  const health = await s.server.inject({ method: 'GET', url: '/health' });
  assert.equal(health.headers['x-content-type-options'], 'nosniff');
  assert.equal(health.headers['cache-control'], 'no-store');
  await s.server.close();
});

// Review fix: the verification page must not become an unthrottled user-code oracle.
test('anonymous GET verify does not reveal client or scope and is not issued a token', async () => {
  const s = await setup({ authenticate: async () => null });
  const dev = await s.authorization('read');
  const page = await s.verifyPage(dev.user_code);
  assert.equal(page.statusCode, 403);
  assert.ok(!page.body.includes('Client device'));
  assert.ok(!page.body.includes('Scope read'));
  await s.server.close();
});

test('GET verify throttles repeated wrong codes for an authenticated user', async () => {
  const s = await setup();
  for (let i = 0; i < 5; i += 1) {
    const res = await s.verifyPage('BBBB-BBBB');
    assert.equal(res.statusCode, 200);
    assert.match(res.body, /unknown, expired or already used/i);
  }
  const throttled = await s.verifyPage('BBBB-BBBB');
  assert.equal(throttled.statusCode, 429);
  await s.server.close();
});

// Review round 3: legacy-store pages must offer approve (not just deny) and must not
// consume a guess window for codes the store cannot look up.
test('legacy store verification page offers approval and does not throttle valid codes', async () => {
  const s = await setup({ withoutUserCodeLookup: true });
  for (let i = 0; i < 7; i += 1) {
    const dev = await s.authorization('read');
    const page = await s.verifyPage(dev.user_code);
    assert.equal(page.statusCode, 200);
    assert.match(page.body, /name="action" value="approve"/);
  }
  await s.server.close();
});

// Review round 3: a GET with no user_code must not mint an unbounded number of CSRF states.
test('GET verify without a user code does not issue an anti-forgery value', async () => {
  const s = await setup();
  for (let i = 0; i < 200; i += 1) {
    const page = await s.server.inject({ method: 'GET', url: '/oauth/device/verify' });
    assert.equal(page.statusCode, 200);
    assert.ok(!page.body.includes('name="csrf"'));
  }
  await s.server.close();
});

// Review fix: an embedder Store without getDeviceCodeByUserCode can still approve.
test('approval succeeds with a legacy store lacking getDeviceCodeByUserCode', async () => {
  const s = await setup({ withoutUserCodeLookup: true });
  const dev = await s.authorization('read');
  const page = await s.verifyPage(dev.user_code);
  assert.equal(page.statusCode, 200);
  const csrf = csrfFrom(page.body);
  const approved = await s.decision(dev.user_code, 'approve', csrf);
  assert.equal(approved.statusCode, 200);
  s.advance(dev.interval + 1);
  assert.equal((await s.poll(dev.device_code)).statusCode, 200);
  await s.server.close();
});
