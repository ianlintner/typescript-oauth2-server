import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test, type TestContext } from 'node:test';
import { decodeJwt, decodeProtectedHeader, exportPKCS8, generateKeyPair } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { consentAll } from '../src/oauth.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { buildConformanceControls } from '../src/sut/capabilities.js';
import { createTestRegistry, LOGIN_PATH, makeTestAcr, makeTestAuthenticate, makeTestAuthTime, registerTestLoginRoutes, SESSION_COOKIE } from '../src/sut/routes.js';

const issuer = 'http://localhost:8080';
const redirect = 'https://app.example/cb';
const secret = 'step-up-test-client-secret';
const form = { 'content-type': 'application/x-www-form-urlencoded' };
const verifier = 'v'.repeat(43);
const challenge = createHash('sha256').update(verifier).digest('base64url');
async function setup(t: TestContext, withTime = true) {
  let now = 1000;
  const clock = { now: () => now };
  const registry = createTestRegistry([
    { username: 'alice', password: 'p', autoApproveClients: [], acrLevels: ['low', 'high'] },
    { username: 'bob', password: 'p', autoApproveClients: [] },
  ], clock);
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k');
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({ clientId: 'c', clientSecretHash: await hashClientSecret(secret), redirectUris: [redirect],
    grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'], scopes: ['openid', 'read'], enabled: true });
  const server = buildServer({ issuer, clock, store, signer, random: cryptoRandom, consent: consentAll('alice'),
    conformanceControls: buildConformanceControls(undefined, { stepUpAcrLogin: true, stepUpProtectedResource: true }),
    authenticate: makeTestAuthenticate(registry), authTime: withTime ? makeTestAuthTime(registry) : undefined,
    acr: makeTestAcr(registry), loginPath: LOGIN_PATH });
  registerTestLoginRoutes(server, registry);
  t.after(async () => { await server.close(); await store.close(); });
  const login = (fields: Record<string, string>) => server.inject({ method: 'POST', url: LOGIN_PATH, headers: form,
    payload: new URLSearchParams({ username: 'alice', password: 'p', ...fields }).toString() });
  async function authorize(session: string | null, extra: string) {
    const params = new URLSearchParams({ client_id: 'c', response_type: 'code', scope: 'openid read', state: 'state',
      redirect_uri: redirect, code_challenge: challenge, code_challenge_method: 'S256' });
    return server.inject({ url: `/oauth/authorize?${params}&${extra}`, cookies: session ? { [SESSION_COOKIE]: session } : {} });
  }
  async function post(path: string, fields: Record<string, string>) {
    const authorization = `Basic ${Buffer.from(`c:${secret}`).toString('base64')}`;
    const res = await server.inject({ method: 'POST', url: `/oauth/${path}`, headers: { ...form, authorization },
      payload: new URLSearchParams(fields).toString() });
    assert.equal(res.statusCode, 200, res.body);
    return res.body ? res.json() : undefined;
  }
  async function issue(acr = 'low', extra = '') {
    const session = registry.loginWithAcr('alice', 'p', acr);
    assert.ok(session.ok);
    const res = await authorize(session.sessionId, extra);
    const code = new URL(String(res.headers.location)).searchParams.get('code');
    assert.ok(code);
    return post('token', { grant_type: 'authorization_code', redirect_uri: redirect, code_verifier: verifier, code });
  }
  async function resource(query: string, authorization?: string) {
    const res = await server.inject({ url: `/conformance/protected?${query}`, headers: authorization ? { authorization } : {} });
    assert.equal(res.headers['cache-control'], 'no-store');
    return res;
  }
  return { registry, store, login, authorize, issue, post, resource, advance: (seconds: number) => { now += seconds; } };
}

test('login checks credentials before ACR, sets only a permitted level and defaults to the first or null', async (t) => {
  const { registry, login } = await setup(t);
  for (const [fields, error] of [
    [{ acr: 'unknown' }, 'invalid_acr'], [{ username: 'bob', acr: 'low' }, 'invalid_acr'],
    [{ password: 'bad', acr: 'unknown' }, 'invalid_credentials'],
  ] as const) {
    const res = await login(fields);
    assert.equal(res.statusCode, 302);
    assert.equal(res.headers.location, `/auth/login?error=${error}`);
    assert.equal(res.headers['set-cookie'], undefined);
  }
  for (const [fields, level] of [[{ acr: ' high ' }, 'high'], [{}, 'low'], [{ username: 'bob' }, null]] as const) {
    const res = await login(fields);
    assert.equal(res.statusCode, 302);
    const id = res.cookies.find(c => c.name === SESSION_COOKIE)?.value;
    assert.ok(id);
    assert.equal(registry.acrFor(id), level);
    registry.end(id);
    assert.equal(registry.acrFor(id), null);
  }
  assert.equal(registry.acrFor(registry.login('alice', 'p')), 'low');
});

test('authorize checks session and prompt before enforcing acr_values, but rejects duplicate values', async t => {
  const { registry, authorize, advance } = await setup(t);
  const low = registry.login('alice', 'p');
  const high = 'acr_values=high';
  assert.equal((await authorize(null, high)).headers.location, LOGIN_PATH);
  assert.equal((await authorize(low, high + '&prompt=login')).headers.location, LOGIN_PATH);
  const result = async (id: string | null, extra: string) => new URL(String((await authorize(id, extra)).headers.location)).searchParams;
  assert.equal((await result(null, high + '&prompt=none')).get('error'), 'login_required');
  for (const extra of [high, high + '&prompt=none']) {
    const unmet = await result(low, extra);
    assert.equal(unmet.get('error'), 'unmet_authentication_requirements');
    assert.equal(unmet.get('state'), 'state');
    assert.equal(unmet.get('iss'), issuer);
  }
  assert.ok((await result(low, 'acr_values=high++low')).has('code'));
  const dup = await authorize(low, high + '&acr_values=low');
  assert.equal(dup.statusCode, 400);
  assert.equal(dup.json().error, 'invalid_request');
  advance(5);
  assert.equal((await result(low, high + '&max_age=1&prompt=none')).get('error'), 'login_required');
});

test('access JWT, introspection and rotated grants retain their own login context after step-up', async t => {
  const { issue, post, advance } = await setup(t);
  const first = await issue();
  assert.equal(decodeProtectedHeader(first.access_token).typ, 'at+jwt');
  assert.equal(decodeJwt(first.id_token).acr, 'low');
  assert.ok(!('auth_time' in decodeJwt(first.id_token)));
  advance(10);
  const second = await issue('high', 'max_age=10&acr_values=high');
  assert.equal(decodeJwt(second.id_token).auth_time, 1010);
  async function check(token: string, acr: string, time: number) {
    const active = await post('introspect', { token });
    assert.equal(active.active, true);
    for (const claims of [decodeJwt(token), active]) {
      assert.equal(claims.acr, acr);
      assert.equal(claims.auth_time, time);
    }
  }
  await check(second.access_token, 'high', 1010);
  await check(first.access_token, 'low', 1000);
  let refresh = first.refresh_token;
  for (let i = 0; i < 2; i++) {
    advance(5);
    const rotated = await post('token', { grant_type: 'refresh_token', refresh_token: refresh });
    await check(rotated.access_token, 'low', 1000);
    assert.equal(decodeJwt(rotated.id_token).acr, 'low');
    assert.equal(decodeJwt(rotated.id_token).auth_time, 1000);
    refresh = rotated.refresh_token;
  }
});

const metadata = `resource_metadata="${issuer}/.well-known/oauth-protected-resource"`;
const insufficient = { error: 'insufficient_user_authentication', error_description: 'step-up authentication required' };
const stepUp = `Bearer error="${insufficient.error}", error_description="${insufficient.error_description}"`;

test('protected resource rejects duplicate or unsafe challenge parameters before authentication', async t => {
  const { resource } = await setup(t);
  for (const [queries, description] of [
    [['acr=a&acr=b', 'max_age=1&max_age=2'], 'duplicate query parameter'],
    [['acr=a%22', 'acr=a%5Cb', 'acr=%0D%0AX-Header:bad', 'acr=a+b', 'acr=%00', 'acr=é', `acr=${'x'.repeat(257)}`], 'invalid acr parameter'],
    [['max_age=-1', 'max_age=1.5', 'max_age=no'], 'max_age must be a non-negative integer'],
  ] as const) for (const query of queries) {
    const res = await resource(query);
    assert.equal(res.statusCode, 400, query);
    assert.deepEqual(res.json(), { error: 'invalid_request', error_description: description });
    assert.equal(res.headers['www-authenticate'], undefined);
  }
});

test('protected resource authenticates a live user Bearer token before issuing a step-up challenge', async t => {
  const { resource, post, issue, store, advance } = await setup(t);
  async function denied(header?: string) {
    const res = await resource('acr=high&max_age=0', header);
    assert.equal(res.statusCode, 401);
    assert.deepEqual(res.json(), { error: 'invalid_token' });
    assert.equal(res.headers['www-authenticate'], `Bearer ${header?.startsWith('Bearer ') ? 'error="invalid_token", ' : ''}${metadata}`);
  }
  const { access_token, id_token } = await issue();
  await denied();
  const empty = await resource('acr=high', 'Bearer   ');
  assert.equal(empty.statusCode, 401);
  assert.equal(empty.headers['www-authenticate'], `Bearer ${metadata}`);
  await denied(`DPoP ${access_token}`);
  await denied('Bearer invalid');
  await denied(`Bearer ${id_token}`);
  const client = await post('token', { grant_type: 'client_credentials', scope: 'read' });
  await denied(`Bearer ${client.access_token}`);
  await post('revoke', { token: access_token });
  await denied(`Bearer ${access_token}`);
  const live = await issue();
  const record = await store.getClient('c');
  assert.ok(record);
  await store.saveClient({ ...record, enabled: false });
  await denied(`Bearer ${live.access_token}`);
  await store.saveClient(record);
  advance(live.expires_in);
  await denied(`Bearer ${live.access_token}`);
});

test('protected resource challenges only for requested levels and ages, including an unknown login time', async t => {
  for (const withTime of [true, false]) {
    const { resource, issue, advance } = await setup(t, withTime);
    const token = `Bearer ${(await issue()).access_token}`;
    advance(5);
    for (const [query, params] of [['acr=high', 'acr_values="high"'], ['max_age=0', 'max_age="0"'],
      ['acr=low&max_age=4', 'acr_values="low", max_age="4"']] as const) {
      const res = await resource(query, token);
      assert.equal(res.statusCode, 401);
      assert.deepEqual(res.json(), insufficient);
      assert.equal(res.headers['www-authenticate'], `${stepUp}, ${params}, ${metadata}`);
    }
    const ok = await resource(withTime ? 'acr=low&max_age=5' : 'acr=&max_age=', token);
    assert.equal(ok.statusCode, 200);
    assert.equal(ok.headers['content-type'], 'application/json; charset=utf-8');
    assert.deepEqual(ok.json(), { sub: 'alice', acr: 'low', auth_time: withTime ? 1000 : null });
  }
});
