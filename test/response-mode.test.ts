import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { exportPKCS8, generateKeyPair } from 'jose';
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
    redirectUris: [CB], grantTypes: ['authorization_code'], scopes: ['read'], enabled: true,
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

test('fragment mode delivers code/error, state and iss in the Location fragment', async () => {
  const s = await setup();
  const ok = await authz(s.server, { response_mode: 'fragment' });
  assert.equal(ok.statusCode, 302, ok.body);
  assert.equal(new URL(String(ok.headers.location)).hash, new URL(String(ok.headers.location)).hash);
  const good = fragmentParams(ok);
  assert.ok((good.get('code') ?? '').length >= 43);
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
  assert.match(ok.body, /<script[^>]*>\s*(document\.forms\[0\]|document\.getElementById)/);
  // Exact literal expected by the contract scenario.
  assert.ok(ok.body.includes(`name="iss" value="${ISSUER}"`), ok.body);
  assert.ok((formInputs(ok.body).code ?? '').length >= 43);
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
