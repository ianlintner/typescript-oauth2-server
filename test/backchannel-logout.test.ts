import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { test, type TestContext } from 'node:test';
import { format } from 'node:util';
import { decodeJwt, decodeProtectedHeader, exportPKCS8, generateKeyPair, importJWK, jwtVerify } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { consentAll } from '../src/oauth.js';
import {
  BACKCHANNEL_LOGOUT_EVENT, LOGOUT_TOKEN_TYP, buildLogoutToken, createBackchannelLogoutHandler,
  formLogoutTokenPost, type LogoutTokenSender,
} from '../src/backchannel-logout.js';
import type { Clock, Random } from '../src/ports.js';
import { setNetGuard } from '../src/net-guard.js';
import type { LogoutContext } from '../src/session.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { buildServer } from '../src/server.js';
import {
  createTestRegistry, makeTestAuthenticate, makeTestAuthTime, makeTestEndSession,
  makeTestSessionId, registerTestLoginRoutes,
} from '../src/sut/routes.js';

const ISSUER = 'http://localhost:8080';
const CB = 'https://app.example/cb';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const SECRET = 'confidential-client-secret-value';
const basic = { authorization: `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}` };
const clock: Clock = { now: () => 1_700_000_000 };
const random: Random = { token: (bytes) => `random-${bytes}-${'x'.repeat(24)}` };

async function signerFixture() {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'bc-kid');
  return { signer, jwk: (await signer.publicJwks()).keys[0]! };
}

async function storeFixture() {
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'conf', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token'], scopes: ['openid'], enabled: true,
    backchannelLogoutUri: 'http://127.0.0.1:8099/backchannel-logout',
    backchannelLogoutSessionRequired: true,
  });
  await store.saveClient({
    clientId: 'idle', clientSecretHash: await hashClientSecret('idle-secret'), redirectUris: ['https://idle.example/cb'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    backchannelLogoutUri: 'http://127.0.0.1:8099/backchannel-logout-idle',
  });
  await store.saveClient({
    clientId: 'no-uri', clientSecretHash: await hashClientSecret('no-uri-secret'), redirectUris: ['https://no.example/cb'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
  });
  await store.saveClient({
    clientId: 'disabled', clientSecretHash: await hashClientSecret('disabled-secret'), redirectUris: ['https://d.example/cb'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: false,
    backchannelLogoutUri: 'http://127.0.0.1:8099/backchannel-logout-disabled',
  });
  return store;
}

// -- logout_token construction ------------------------------------------------

test('buildLogoutToken signs a JWKS-verifiable token with RFC-mandated claims and explicit typ', async () => {
  const { signer, jwk } = await signerFixture();
  const token = await buildLogoutToken({ signer, clock, random, issuer: ISSUER }, {
    audience: 'conf', sub: 'alice', sid: 'sid-abc',
  });
  assert.equal(decodeProtectedHeader(token).typ, LOGOUT_TOKEN_TYP);
  assert.equal(decodeProtectedHeader(token).alg, 'ES256');
  assert.equal(decodeProtectedHeader(token).kid, 'bc-kid');
  const pub = await importJWK(jwk, 'ES256');
  const { payload, protectedHeader } = await jwtVerify(token, pub, {
    issuer: ISSUER, audience: 'conf', currentDate: new Date(clock.now() * 1000),
  });
  assert.equal(protectedHeader.typ, LOGOUT_TOKEN_TYP);
  assert.equal(payload.iss, ISSUER);
  assert.equal(payload.aud, 'conf');
  assert.equal(payload.iat, clock.now());
  assert.equal(payload.exp, clock.now() + 120);
  assert.equal(payload.jti, random.token(16));
  assert.deepEqual(payload.events, { [BACKCHANNEL_LOGOUT_EVENT]: {} });
  assert.equal(payload.sub, 'alice');
  assert.equal(payload.sid, 'sid-abc');
  assert.equal(payload.nonce, undefined, 'logout tokens must never carry nonce');
  assert.equal(Object.hasOwn(payload, 'nonce'), false);
});

test('buildLogoutToken omits sid when it is unknown', async () => {
  const { signer } = await signerFixture();
  const payload = decodeJwt(await buildLogoutToken({ signer, clock, random, issuer: ISSUER }, {
    audience: 'conf', sub: 'alice', sid: null,
  }));
  assert.equal(Object.hasOwn(payload, 'sid'), false);
  assert.equal(payload.sub, 'alice');
});

test('buildLogoutToken refuses a token with neither sub nor sid', async () => {
  const { signer } = await signerFixture();
  await assert.rejects(buildLogoutToken({ signer, clock, random, issuer: ISSUER }, {
    audience: 'conf', sub: '', sid: null,
  }), /sub|sid/);
});

// -- handler fan-out ----------------------------------------------------------

test('handler notifies only participating clients with a registered backchannel URI', async () => {
  const { signer, jwk } = await signerFixture();
  const calls: Array<{ uri: string; token: string }> = [];
  const sender: LogoutTokenSender = async (uri, token) => { calls.push({ uri, token }); };
  const handler = createBackchannelLogoutHandler({
    store: await storeFixture(), signer, clock, random, issuer: ISSUER, sender,
  });
  // `idle` is registered with a back-channel URI but did not receive an ID token
  // in this session, so it is absent from the participation set (D2 / FCL client-logout-idle).
  await handler({ sid: 'sid-abc', sub: 'alice', clients: ['conf', 'no-uri', 'disabled', 'missing'] });
  assert.deepEqual(calls.map((c) => c.uri), ['http://127.0.0.1:8099/backchannel-logout']);
  const payload = decodeJwt(calls[0]!.token);
  assert.equal(payload.aud, 'conf');
  assert.equal(payload.sid, 'sid-abc');
  assert.equal(payload.sub, 'alice');
  const pub = await importJWK(jwk, 'ES256');
  await jwtVerify(calls[0]!.token, pub, { currentDate: new Date(clock.now() * 1000) });
});

test('handler attempts every eligible client even when one receiver fails', async () => {
  const { signer } = await signerFixture();
  const failures: unknown[] = [];
  const calls: string[] = [];
  const store = await storeFixture();
  await store.saveClient({
    clientId: 'conf2', clientSecretHash: await hashClientSecret('s2'), redirectUris: ['https://c2.example/cb'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    backchannelLogoutUri: 'http://127.0.0.1:8099/second',
  });
  const sender: LogoutTokenSender = async (uri) => {
    calls.push(uri);
    if (uri.endsWith('/backchannel-logout')) throw new Error('receiver down');
  };
  const handler = createBackchannelLogoutHandler({
    store, signer, clock, random, issuer: ISSUER, sender, onFailure: (err) => failures.push(err),
  });
  await handler({ sid: 'sid-abc', sub: 'alice', clients: ['conf', 'conf2'] });
  assert.equal(calls.length, 2, 'a failing receiver must not stop other deliveries');
  assert.equal(failures.length, 1);
  assert.match(String(failures[0]), /receiver down/);
});

test('handler uses best-effort default delivery and never rejects on a refused private receiver', async (t) => {
  setNetGuard();
  t.after(() => setNetGuard());
  const { signer } = await signerFixture();
  const failures: unknown[] = [];
  const handler = createBackchannelLogoutHandler({
    store: await storeFixture(), signer, clock, random, issuer: ISSUER,
    onFailure: (err) => failures.push(err),
  });
  await handler({ sid: 'sid-abc', sub: 'alice', clients: ['conf'] });
  assert.equal(failures.length, 1, 'the loopback receiver is refused outside the test policy');
});

// -- default HTTP sender ------------------------------------------------------

test('default failure sink renders an attacker-supplied client id literally', async (t) => {
  setNetGuard();
  t.after(() => setNetGuard());
  const { signer } = await signerFixture();
  const store = await storeFixture();
  // A printf specifier in a client id must not be consumed as a format token by
  // the default console.error sink (semgrep unsafe-formatstring / log forging).
  const trickyId = 'client%s%d';
  await store.saveClient({
    clientId: trickyId, clientSecretHash: await hashClientSecret('tricky'), redirectUris: ['https://t.example/cb'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    backchannelLogoutUri: 'http://127.0.0.1:8099/tricky',
  });
  const originalError = console.error;
  const captured: unknown[][] = [];
  console.error = (...args: unknown[]) => { captured.push(args); };
  t.after(() => { console.error = originalError; });

  const handler = createBackchannelLogoutHandler({
    store, signer, clock, random, issuer: ISSUER,
    // No sender override: the default sender refuses loopback under this policy,
    // which routes the failure through the default onFailure sink.
  });
  await handler({ sid: 'sid-abc', sub: 'alice', clients: [trickyId] });

  assert.equal(captured.length, 1, 'the default failure sink must be invoked once');
  const args = captured[0]!;
  const rendered = format(String(args[0]), ...args.slice(1));
  assert.match(rendered, /back-channel logout delivery failed for/);
  assert.ok(rendered.includes(trickyId), `client id must survive verbatim, got: ${rendered}`);
});

async function receiver(t: TestContext, opts: {
  status?: number; location?: string; path?: string; hang?: boolean;
} = {}) {
  const seen: Array<{ method: string; url: string; headers: Record<string, string | string[] | undefined>; body: string }> = [];
  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk: Buffer) => { body += chunk.toString(); });
    req.on('end', () => {
      seen.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      if (opts.hang) return; // never respond: exercises the timeout path
      if (opts.location) {
        res.writeHead(opts.status ?? 302, { location: opts.location });
        return res.end();
      }
      res.writeHead(opts.status ?? 200, { 'content-type': 'text/plain' });
      res.end('ok');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  return { seen, uri: `http://127.0.0.1:${address.port}${opts.path ?? '/backchannel-logout'}` };
}

test('default sender POSTs a form-encoded logout_token and accepts 2xx only under the loopback policy', async (t) => {
  setNetGuard({ allowLoopback: true });
  t.after(() => setNetGuard());
  const { seen, uri } = await receiver(t);
  await formLogoutTokenPost(uri, 'header.payload.signature+with/special=chars');
  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.method, 'POST');
  assert.equal(seen[0]!.url, '/backchannel-logout');
  assert.equal(seen[0]!.headers['content-type'], 'application/x-www-form-urlencoded');
  assert.equal(seen[0]!.body, new URLSearchParams({ logout_token: 'header.payload.signature+with/special=chars' }).toString());
  await assert.doesNotReject(formLogoutTokenPost(uri, 'token2'));
});

test('default sender does not follow a redirect response', async (t) => {
  setNetGuard({ allowLoopback: true });
  t.after(() => setNetGuard());
  const { seen, uri } = await receiver(t, { location: 'http://127.0.0.1:1/followed' });
  await assert.rejects(formLogoutTokenPost(uri, 'token'), /logout delivery failed/);
  assert.equal(seen.length, 1, 'redirects must not be followed');
});

test('default sender times out a stalled receiver', async (t) => {
  setNetGuard({ allowLoopback: true });
  t.after(() => setNetGuard());
  const { uri } = await receiver(t, { hang: true });
  const started = Date.now();
  await assert.rejects(formLogoutTokenPost(uri, 'token', { timeoutMs: 40 }), /logout delivery failed/);
  assert.ok(Date.now() - started < 2_000, 'delivery must abort on the configured timeout');
});

test('default sender refuses a private receiver outside the loopback policy', async (t) => {
  setNetGuard();
  t.after(() => setNetGuard());
  await assert.rejects(formLogoutTokenPost('http://127.0.0.1:8099/backchannel-logout', 'token'), /not permitted/);
});

// -- HTTP-level integration ---------------------------------------------------

async function setupConformance(handler: (ctx: LogoutContext) => Promise<void>) {
  const { signer } = await signerFixture();
  const store = await storeFixture();
  const registry = createTestRegistry([{ username: 'alice', password: 'pw', autoApproveClients: ['conf'] }], clock);
  const server = buildServer({
    store, signer, clock, random: cryptoRandomForTest, issuer: ISSUER,
    authenticate: makeTestAuthenticate(registry),
    consent: consentAll('alice'),
    authTime: makeTestAuthTime(registry),
    endSession: makeTestEndSession(registry),
    sessionId: makeTestSessionId(registry),
    onLogout: handler,
  });
  registerTestLoginRoutes(server, registry);
  return { server, registry };
}

const cryptoRandomForTest: Random = {
  token: (bytes) => random.token(bytes),
};

test('logout returns its normal response when back-channel delivery fails', async () => {
  const { signer } = await signerFixture();
  const handler = createBackchannelLogoutHandler({
    store: await storeFixture(), signer, clock, random, issuer: ISSUER,
    sender: async () => { throw new Error('RP unreachable'); },
  });
  const s = await setupConformance(handler);
  const loginRes = await s.server.inject({
    method: 'POST', url: '/auth/login',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ username: 'alice', password: 'pw' }).toString(),
  });
  assert.equal(loginRes.statusCode, 302);
  const setCookie = loginRes.headers['set-cookie'] as string | string[] | undefined;
  const cookie = (Array.isArray(setCookie) ? setCookie[0] : setCookie)!.split(';')[0]!;
  const q = new URLSearchParams({
    response_type: 'code', client_id: 'conf', redirect_uri: CB, code_challenge: CHALLENGE,
    code_challenge_method: 'S256', state: 'st', scope: 'openid',
  });
  const auth = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${q}`, headers: { cookie } });
  assert.equal(auth.statusCode, 302);
  const code = new URL(auth.headers.location as string).searchParams.get('code');
  assert.ok(code);
  const tok = await s.server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...basic },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER }).toString(),
  });
  assert.equal(tok.statusCode, 200);
  const idToken = (tok.json() as { id_token: string }).id_token;
  const out = await s.server.inject({
    method: 'GET', url: `/oauth/logout?id_token_hint=${encodeURIComponent(idToken)}`, headers: { cookie },
  });
  assert.equal(out.statusCode, 200, 'a failing RP must not change the logout response');
});

test('a throwing failure sink cannot break the best-effort logout', async () => {
  const { signer } = await signerFixture();
  const handler = createBackchannelLogoutHandler({
    store: await storeFixture(), signer, clock, random, issuer: ISSUER,
    sender: async () => { throw new Error('RP unreachable'); },
    onFailure: () => { throw new Error('metrics sink down'); },
  });
  await assert.doesNotReject(handler({ sid: 'sid-abc', sub: 'alice', clients: ['conf'] }));
});

test('discovery advertises back-channel logout support', async () => {
  const s = await setupConformance(async () => {});
  for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
    const doc = (await s.server.inject({ method: 'GET', url: path })).json() as Record<string, unknown>;
    assert.equal(doc.backchannel_logout_supported, true, path);
    assert.equal(doc.backchannel_logout_session_supported, true, path);
  }
});

test('discovery omits back-channel logout flags when no logout handler is wired', async () => {
  const { signer } = await signerFixture();
  const registry = createTestRegistry([], clock);
  const server = buildServer({
    store: await storeFixture(), signer, clock, random: cryptoRandomForTest, issuer: ISSUER,
    authenticate: makeTestAuthenticate(registry),
  });
  for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
    const doc = (await server.inject({ method: 'GET', url: path })).json() as Record<string, unknown>;
    assert.equal(Object.hasOwn(doc, 'backchannel_logout_supported'), false, `${path}: no handler wired`);
    assert.equal(Object.hasOwn(doc, 'backchannel_logout_session_supported'), false, `${path}: no sid source`);
  }
  await server.close();
});

test('discovery advertises session support only when a sid source is wired', async () => {
  const { signer } = await signerFixture();
  const registry = createTestRegistry([], clock);
  const server = buildServer({
    store: await storeFixture(), signer, clock, random: cryptoRandomForTest, issuer: ISSUER,
    authenticate: makeTestAuthenticate(registry),
    onLogout: async () => {},
    // Deliberately no sessionId: a handler exists but no sid claim can be issued.
  });
  for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
    const doc = (await server.inject({ method: 'GET', url: path })).json() as Record<string, unknown>;
    assert.equal(doc.backchannel_logout_supported, true, path);
    assert.equal(Object.hasOwn(doc, 'backchannel_logout_session_supported'), false, `${path}: no sid source`);
  }
  await server.close();
});
