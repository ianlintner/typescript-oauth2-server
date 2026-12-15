import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { createLocalJWKSet, exportPKCS8, generateKeyPair, jwtVerify } from 'jose';
import { consentAll } from '../src/oauth.js';
import type { ClientRecord, Clock } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { buildServer } from '../src/server.js';

const ISSUER = 'http://localhost:8080';
const CB = 'https://app.example/cb';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');

async function setup() {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const base: Omit<ClientRecord, 'clientId' | 'clientSecretHash'> = {
    redirectUris: [CB], grantTypes: ['authorization_code'], scopes: ['read', 'openid'], enabled: true,
  };
  await store.saveClient({ ...base, clientId: 'pub', clientSecretHash: null });
  const clock: Clock = { now: () => 1_000_000 };
  const server = buildServer({ store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'user-1', consent: consentAll('user-1') });
  return { server, store, signer };
}

function authz(server: FastifyInstance, extra: Record<string, string> = {}) {
  const q = new URLSearchParams({
    response_type: 'code', client_id: 'pub', redirect_uri: CB,
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'st-1', ...extra,
  });
  return server.inject({ method: 'GET', url: `/oauth/authorize?${q}` });
}

function fragmentParams(res: { headers: Record<string, unknown> }): URLSearchParams {
  const location = String(res.headers.location);
  const hash = new URL(location).hash;
  assert.ok(hash.startsWith('#'), `Location has a fragment: ${location}`);
  return new URLSearchParams(hash.slice(1));
}

function formInputs(body: string): Record<string, string> {
  const inputs: Record<string, string> = {};
  const decode = (value: string) => value.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => ({
    '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'",
  })[entity]!);
  for (const match of body.matchAll(/<input\s+type="hidden"\s+name="([^"]*)"\s+value="([^"]*)"\s*\/?>/g)) {
    inputs[decode(match[1]!)] = decode(match[2]!);
  }
  return inputs;
}

async function done(s: Awaited<ReturnType<typeof setup>>) {
  await s.server.close();
  await s.store.close();
}

/** A delivered authorization code must actually be redeemable at the token endpoint. */
async function redeem(s: Awaited<ReturnType<typeof setup>>, code: string) {
  const res = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code,
      redirect_uri: CB, client_id: 'pub', code_verifier: VERIFIER }).toString() });
  assert.equal(res.statusCode, 200, res.body);
  assert.ok(res.json().access_token);
  return res.json();
}

test('fragment mode delivers code/error, state and iss in the Location fragment', async () => {
  const s = await setup();
  const ok = await authz(s.server, { response_mode: 'fragment' });
  assert.equal(ok.statusCode, 302, ok.body);
  assert.equal(new URL(String(ok.headers.location)).hash.startsWith('#'), true);
  const good = fragmentParams(ok);
  assert.ok((good.get('code') ?? '').length >= 43);
  await redeem(s, good.get('code')!);
  assert.equal(good.get('state'), 'st-1');
  assert.equal(good.get('iss'), ISSUER);
  assert.equal(good.get('error'), null);
  assert.equal(new URL(String(ok.headers.location)).search, '');

  const err = await authz(s.server, { response_mode: 'fragment', response_type: 'unsupported-hardening' });
  assert.equal(err.statusCode, 302, err.body);
  const bad = fragmentParams(err);
  assert.equal(bad.get('error'), 'unsupported_response_type');
  assert.equal(bad.get('state'), 'st-1');
  assert.equal(bad.get('iss'), ISSUER);
  await done(s);
});

test('form_post mode delivers an auto-submit HTML form with hidden code/error, state and iss inputs', async () => {
  const s = await setup();
  const ok = await authz(s.server, { response_mode: 'form_post', state: 'post \'<&>" state' });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.match(String(ok.headers['content-type']), /^text\/html; charset=utf-8/);
  assert.equal(ok.headers['cache-control'], 'no-store');
  assert.equal(ok.headers['referrer-policy'], 'no-referrer');
  assert.equal(ok.headers['x-frame-options'], 'DENY');
  assert.match(String(ok.headers['content-security-policy'] ?? ''), /frame-ancestors/);
  assert.match(ok.body, /<form[^>]*method="post"/i);
  assert.match(ok.body, new RegExp(`action="${CB.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`));
  assert.match(ok.body, /<script[^>]*>\s*document\.forms\[0\]\.submit\(\);/);
  assert.match(ok.body, /<noscript>[\s\S]*<button[^>]*type="submit"[^>]*>Continue<\/button>[\s\S]*<\/noscript>/);
  // Exact literal expected by the contract scenario.
  assert.ok(ok.body.includes(`name="iss" value="${ISSUER}"`), ok.body);
  assert.ok((formInputs(ok.body).code ?? '').length >= 43);
  await redeem(s, formInputs(ok.body).code!);
  assert.equal(formInputs(ok.body).state, `post '<&>" state`);
  assert.ok(!ok.body.includes(`<&>`), 'unescaped state leaked into HTML');

  const err = await authz(s.server, { response_mode: 'form_post', response_type: 'unsupported-hardening', state: 'err-state' });
  assert.equal(err.statusCode, 200, err.body);
  const inputs = formInputs(err.body);
  assert.equal(inputs.error, 'unsupported_response_type');
  assert.equal(inputs.state, 'err-state');
  assert.equal(inputs.iss, ISSUER);
  assert.ok(err.body.includes(`name="error" value="unsupported_response_type"`));
  assert.ok(err.body.includes(`name="iss" value="${ISSUER}"`));
  await done(s);
});

test('unknown response_mode is a direct 400 invalid_request with no redirect', async () => {
  const s = await setup();
  for (const mode of ['bogus', 'QUERY', 'form-post']) {
    const res = await authz(s.server, { response_mode: mode });
    assert.equal(res.statusCode, 400, mode);
    assert.equal(res.json().error, 'invalid_request');
    assert.equal(res.headers.location, undefined);
  }
  const dup = await s.server.inject({ method: 'GET',
    url: `/oauth/authorize?response_type=code&client_id=pub&redirect_uri=${encodeURIComponent(CB)}&response_mode=query&response_mode=fragment` });
  assert.equal(dup.statusCode, 400);
  assert.equal(dup.json().error, 'invalid_request');
  await done(s);
});

test('JAR response_mode claim overrides the query parameter, including for errors and PAR', async () => {
  const s = await setup();
  const jar = async (mode: string, responseType = 'code') => {
    const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
    return `${enc({ alg: 'none' })}.${enc({
      iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
      response_type: responseType, client_id: 'pub', redirect_uri: CB, state: 'jar-state',
      code_challenge: CHALLENGE, code_challenge_method: 'S256', response_mode: mode,
    })}.`;
  };
  const ok = await authz(s.server, { request: await jar('fragment'), response_mode: 'query' });
  assert.equal(ok.statusCode, 302, ok.body);
  assert.equal(fragmentParams(ok).get('state'), 'jar-state');
  assert.equal(fragmentParams(ok).get('iss'), ISSUER);
  await redeem(s, fragmentParams(ok).get('code')!);
  const err = await authz(s.server, { request: await jar('form_post', 'unsupported-hardening'), response_mode: 'query' });
  assert.equal(err.statusCode, 200, err.body);
  assert.equal(formInputs(err.body).error, 'unsupported_response_type');
  assert.equal(formInputs(err.body).iss, ISSUER);

  const pushed = await s.server.inject({ method: 'POST', url: '/oauth/par',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
      state: 'par-state', code_challenge: CHALLENGE, code_challenge_method: 'S256',
      response_mode: 'fragment' }).toString() });
  assert.equal(pushed.statusCode, 201, pushed.body);
  const requestUri = pushed.json().request_uri as string;
  const par = await s.server.inject({ method: 'GET',
    url: `/oauth/authorize?client_id=pub&request_uri=${encodeURIComponent(requestUri)}&response_mode=query` });
  assert.equal(par.statusCode, 302, par.body);
  assert.equal(fragmentParams(par).get('state'), 'par-state');
  await redeem(s, fragmentParams(par).get('code')!);
  await done(s);
});

test('response iss is always the configured issuer, matching metadata and the ID token, never the request', async () => {
  const s = await setup();
  const forged = 'https://attacker.example/iss';
  const metadata = await s.server.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
  assert.equal(metadata.json().issuer, ISSUER);
  for (const mode of ['query', 'fragment', 'form_post']) {
    const res = await authz(s.server, { response_mode: mode, iss: forged, scope: 'openid', nonce: 'nonce-1' });
    const params = mode === 'form_post' ? new URLSearchParams(formInputs(res.body))
      : mode === 'fragment' ? fragmentParams(res)
        : new URL(String(res.headers.location)).searchParams;
    assert.equal(params.get('iss'), ISSUER, mode);
    assert.notEqual(params.get('iss'), forged, mode);
    assert.ok(params.get('code'), mode);
  }
  // The same configured issuer must appear in an ID token issued from one of
  // those codes (RFC 9207 §2.3): clients compare all three values.
  const ok = await authz(s.server, { scope: 'openid', nonce: 'nonce-2', iss: forged });
  const params = new URL(String(ok.headers.location)).searchParams;
  assert.equal(params.get('iss'), ISSUER);
  const tokens = await redeem(s, params.get('code')!);
  const jwks = createLocalJWKSet(await s.signer.publicJwks() as Parameters<typeof createLocalJWKSet>[0]);
  const { payload } = await jwtVerify(String(tokens.id_token), jwks,
    { issuer: ISSUER, audience: 'pub', currentDate: new Date(1_000_000 * 1000) });
  assert.equal(payload.iss, ISSUER);
  assert.equal(payload.iss, metadata.json().issuer);
  assert.equal(payload.iss, params.get('iss'));
  await done(s);
});

test('discovery advertises all supported response modes and RFC 9207 iss', async () => {
  const s = await setup();
  for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
    const res = await s.server.inject({ method: 'GET', url: path });
    assert.equal(res.statusCode, 200);
    assert.deepEqual(res.json().response_modes_supported, ['query', 'fragment', 'form_post']);
    assert.equal(res.json().authorization_response_iss_parameter_supported, true);
  }
  await done(s);
});

test('a non-string JAR response_mode claim is rejected, never silently dropped to query', async () => {
  const s = await setup();
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  // RFC 9101 §4: authorization parameters in the request object are strings. A
  // JSON array or number must be a malformed request, not a fallback to query.
  for (const mode of [['form_post'], 123]) {
    const jar = `${enc({ alg: 'none' })}.${enc({
      iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
      response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'jar-state',
      code_challenge: CHALLENGE, code_challenge_method: 'S256', response_mode: mode,
    })}.`;
    const res = await authz(s.server, { request: jar });
    assert.equal(res.statusCode, 400, `mode=${JSON.stringify(mode)}`);
    assert.equal(res.json().error, 'invalid_request');
    assert.equal(res.headers.location, undefined, 'must not redirect to a query delivery');
  }
  await done(s);
});

test('a numeric max_age JAR claim is normalized and honored; unsupported native claims/resource arrays are rejected', async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store2 = new SqliteStore(':memory:');
  await store2.init();
  await store2.saveClient({ redirectUris: [CB], grantTypes: ['authorization_code'], scopes: ['read', 'openid'], enabled: true, clientId: 'pub', clientSecretHash: null });
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  const jar = (extra: Record<string, unknown>) => `${enc({ alg: 'none' })}.${enc({
    iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'typed-state',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', response_mode: 'fragment',
    ...extra,
  })}.`;

  // RFC 9101 §4: max_age is a JSON number. With a fresh session (authTime ==
  // clock) it is honored (a code is issued and redeems), proving the number was
  // normalized to a valid decimal string that the session-age check accepted.
  const fresh = buildServer({ store: store2, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'user-1', consent: consentAll('user-1'), authTime: () => 1_000_000 });
  const ok = await authz(fresh, { request: jar({ max_age: 86400 }) });
  assert.equal(ok.statusCode, 302, ok.body);
  assert.equal(fragmentParams(ok).get('state'), 'typed-state');
  assert.equal(fragmentParams(ok).get('iss'), ISSUER);
  const code = fragmentParams(ok).get('code')!;
  const redeemed = await fresh.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CB, client_id: 'pub', code_verifier: VERIFIER }).toString() });
  assert.equal(redeemed.statusCode, 200, redeemed.body);

  // A number that would stringify in exponent notation is not a valid max_age;
  // it must be rejected outright rather than normalized to "1e+21" and then
  // surfacing as a mismatched /^\d+$/ redirect error.
  const exp = await authz(fresh, { request: jar({ max_age: 1e21 }) });
  assert.equal(exp.statusCode, 400, exp.body);
  assert.equal(exp.json().error, 'invalid_request');

  // claims (OIDC Core §5.5, an object) and resource (RFC 8707 §2.1, an array)
  // have no consumer in this SUT's authorize pipeline, so their native forms are
  // rejected loudly rather than silently dropped (a code must never be issued
  // while ignoring a requested resource or claim).
  for (const bad of [{ claims: { id_token: { email: null } } }, { resource: ['https://api.example'] }]) {
    const res = await authz(fresh, { request: jar(bad) });
    assert.equal(res.statusCode, 400, `${JSON.stringify(bad)} must be rejected, got ${res.statusCode}: ${res.body}`);
    assert.equal(res.json().error, 'invalid_request');
    assert.equal(res.headers.location, undefined);
  }

  await fresh.close();
  await store2.close();
});

test('a native authorization_details object in a JAR is reported as invalid_authorization_details', async () => {
  const s = await setup();
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  // RFC 9396 §2: authorization_details must be a JSON array. A native object
  // must yield invalid_authorization_details delivered through the selected
  // response mode (parity with a pre-serialized string that fails parsing),
  // not a bare invalid_request.
  const jar = `${enc({ alg: 'none' })}.${enc({
    iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'rar-state',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', response_mode: 'fragment',
    authorization_details: { type: 'not-an-array' },
  })}.`;
  const res = await authz(s.server, { request: jar });
  assert.equal(res.statusCode, 302, res.body);
  const frag = fragmentParams(res);
  assert.equal(frag.get('error'), 'invalid_authorization_details');
  assert.equal(frag.get('state'), 'rar-state');
  assert.equal(frag.get('iss'), ISSUER);
  await done(s);
});

test('an unsupported top-level response_mode is rejected at PAR push time with 400 and is not stored', async () => {
  const s = await setup();
  for (const mode of ['bogus', 'QUERY', 'form-post']) {
    const pushed = await s.server.inject({ method: 'POST', url: '/oauth/par',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
        state: 'par-state', code_challenge: CHALLENGE, code_challenge_method: 'S256',
        response_mode: mode }).toString() });
    assert.equal(pushed.statusCode, 400, mode);
    assert.equal(pushed.json().error, 'invalid_request', mode);
    assert.equal(pushed.json().request_uri, undefined, mode);
  }
  // A valid push still succeeds and its code redeems, proving the validation
  // did not gate the whole endpoint.
  const ok = await s.server.inject({ method: 'POST', url: '/oauth/par',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
      state: 'par-state', code_challenge: CHALLENGE, code_challenge_method: 'S256',
      response_mode: 'fragment' }).toString() });
  assert.equal(ok.statusCode, 201, ok.body);
  const authorize = await s.server.inject({ method: 'GET',
    url: `/oauth/authorize?client_id=pub&request_uri=${encodeURIComponent(ok.json().request_uri)}` });
  assert.equal(authorize.statusCode, 302, authorize.body);
  const frag = fragmentParams(authorize);
  await redeem(s, frag.get('code')!);
  assert.equal(frag.get('iss'), ISSUER);
  await done(s);
});

test('a nested JAR inside a PAR push is rejected at push time with 400', async () => {
  const s = await setup();
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  // This port does not support JAR-inside-PAR (RFC 9126 §4) because push-time
  // validation needs top-level response_type/redirect_uri/code_challenge. The
  // nested request is rejected explicitly, not dropped or deferred.
  const jar = `${enc({ alg: 'none' })}.${enc({
    iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'jar-in-par-state',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', response_mode: 'fragment',
  })}.`;
  // Complete outer authorization parameters, so that without the nested-JAR
  // guard the push would succeed (201). The rejection below can therefore only
  // come from the explicit `request`-inside-PAR guard, not a missing-parameter
  // check.
  const pushed = await s.server.inject({ method: 'POST', url: '/oauth/par',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
      state: 'par-state', code_challenge: CHALLENGE, code_challenge_method: 'S256',
      request: jar, response_mode: 'query' }).toString() });
  assert.equal(pushed.statusCode, 400, pushed.body);
  assert.equal(pushed.json().error, 'invalid_request');
  assert.match(String(pushed.json().error_description ?? ''), /request object is not supported inside/i);
  await done(s);
});
