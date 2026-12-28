import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { SignJWT, exportPKCS8, generateKeyPair, type JWK } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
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
const SECRET = 'confidential-client-secret-value';

interface SetupOpts {
  authMethod?: string;
  jwks?: ClientRecord['jwks'];
  requireSignedRequestObject?: boolean;
  clientRequireSignedRequestObject?: boolean;
  authorizationDetailsTypesSupported?: string[];
  clientAuthorizationDetailsTypes?: string[];
  clientCredentials?: boolean;
}
async function setup(opts: SetupOpts = {}) {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const base: Omit<ClientRecord, 'clientId' | 'clientSecretHash'> = {
    redirectUris: [CB], grantTypes: ['authorization_code', 'refresh_token'], scopes: ['read', 'write'], enabled: true,
  };
  // Every client gets a registered ES256 verification key so JAR tests exercise
  // the full signed path (alg=none is rejected unconditionally).
  const { privateKey: jarPrivateKey, publicKey: jarPublicKey } = await generateKeyPair('ES256', { extractable: true });
  const jarJwk = await exportJwkPublic(jarPublicKey);
  const jarJwks = { keys: [{ ...jarJwk, kid: 'pub-key', use: 'sig' }] };
  await store.saveClient({ ...base, clientId: 'pub', clientSecretHash: null, jwks: jarJwks,
    requireSignedRequestObject: opts.clientRequireSignedRequestObject });
  await store.saveClient({ ...base, clientId: 'conf', clientSecretHash: await hashClientSecret(SECRET),
    tokenEndpointAuthMethod: opts.authMethod ?? 'client_secret_basic', jwks: opts.jwks,
    authorizationDetailsTypesSupported: opts.clientAuthorizationDetailsTypes,
    requireSignedRequestObject: opts.clientRequireSignedRequestObject,
    grantTypes: [...base.grantTypes, ...(opts.clientCredentials ? ['client_credentials' as const] : [])] });
  let now = 1_000_000;
  const clock: Clock = { now: () => now };
  const server = buildServer({ store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'user-1', consent: consentAll('user-1'),
    authorizationDetailsTypesSupported: opts.authorizationDetailsTypesSupported,
    requireSignedRequestObject: opts.requireSignedRequestObject });
  return { server, store, advance: (s: number) => { now += s; },
    /** Signed ES256 JAR for the public client; claim overrides stay isolated per test. */
    jar: (claims: Record<string, unknown>, overrides: { iss?: string; aud?: string; exp?: number } = {}) =>
      new SignJWT({ iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000, iat: 1_000_000, ...claims, ...overrides })
        .setProtectedHeader({ alg: 'ES256', kid: 'pub-key' }).sign(jarPrivateKey) };
}

function authorize(server: FastifyInstance, extra: Record<string, string> = {}) {
  const q = new URLSearchParams({
    response_type: 'code', client_id: 'pub', redirect_uri: CB,
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'outer-state', ...extra,
  });
  return server.inject({ method: 'GET', url: `/oauth/authorize?${q}` });
}

async function codeFrom(res: { statusCode: number; headers: Record<string, unknown>; body: string }): Promise<string> {
  assert.equal(res.statusCode, 302, res.body);
  const code = new URL(res.headers.location as string).searchParams.get('code');
  assert.ok(code);
  return code;
}

/** Unsigned JARs are now rejected unconditionally; kept only for alg=none rejection tests. */
function noneJar(claims: Record<string, unknown>, alg = 'none', signature = ''): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
  return `${enc({ alg })}.${enc(claims)}.${signature}`;
}

async function hsJar(claims: Record<string, unknown>, secret = SECRET): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt().setExpirationTime('5m').setIssuer('conf').setAudience(`${ISSUER}/oauth/authorize`)
    .sign(new TextEncoder().encode(secret));
}

async function esJar(claims: Record<string, unknown>, kid: string, key: Parameters<SignJWT['sign']>[0]): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', kid })
    .setIssuedAt().setExpirationTime('5m').setIssuer('conf').setAudience(`${ISSUER}/oauth/authorize`)
    .sign(key);
}

async function rsJar(claims: Record<string, unknown>, kid: string, key: Parameters<SignJWT['sign']>[0]): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: 'RS256', kid })
    .setIssuedAt().setExpirationTime('5m').setIssuer('conf').setAudience(`${ISSUER}/oauth/authorize`)
    .sign(key);
}

async function done(s: Awaited<ReturnType<typeof setup>>) {
  await s.server.close();
  await s.store.close();
}

const RAR = [{ type: 'payment', actions: ['read'], locations: ['https://bank.example'] }];

test('JAR signed request object from public client overrides query claims', async () => {
  const s = await setup();
  const jar = await s.jar({
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'jar-state', scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' });
  const res = await authorize(s.server, { request: jar });
  const loc = new URL(res.headers.location as string);
  assert.equal(res.statusCode, 302, res.body);
  assert.equal(loc.searchParams.get('state'), 'jar-state');
  await done(s);
});

test('JAR request object is the sole source of authorization parameters (RFC 9101 §6.3)', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const jar = await s.jar({
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'jar-state', scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256',
    authorization_details: JSON.stringify(RAR) });
  // The outer URL keeps the trusted client_id/redirect_uri needed to select the
  // client, but every authorization parameter below comes only from the query.
  // A signed JAR must not inherit them: otherwise anyone who can edit the URL
  // can substitute PKCE, escalate scope or inject authorization_details.
  const res = await authorize(s.server, {
    request: jar, state: 'query-state', scope: 'write',
    code_challenge: createHash('sha256').update('x'.repeat(43)).digest('base64url'),
    code_challenge_method: 'S256',
    authorization_details: JSON.stringify([{ type: 'payment', actions: ['write'] }]),
    nonce: 'query-nonce', login_hint: 'attacker@example.test',
  });
  assert.equal(res.statusCode, 302, res.body);
  const loc = new URL(res.headers.location as string);
  assert.equal(loc.searchParams.get('state'), 'jar-state', 'unsigned state must not override the JAR');
  const code = loc.searchParams.get('code');
  assert.ok(code);
  const record = await s.store.consumeAuthorizationCode(
    createHash('sha256').update(code).digest('hex'), 1_000_000 + 1);
  assert.equal(record?.scope, 'read', 'unsigned query scope must not be merged');
  assert.equal(record?.nonce, null, 'unsigned query nonce must not be merged');
  assert.deepEqual(record?.authorizationDetails, RAR, 'unsigned query RAR must not be merged');
  await done(s);
});

test('JAR signed request object still succeeds when query adds unsigned extras', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const jar = await s.jar({
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'jar-state', scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256',
    authorization_details: JSON.stringify(RAR), nonce: 'jar-nonce' });
  const res = await authorize(s.server, { request: jar, prompt: 'login', max_age: '0',
    login_hint: 'attacker@example.test' });
  assert.equal(res.statusCode, 302, res.body);
  const loc = new URL(res.headers.location as string);
  assert.equal(loc.searchParams.get('state'), 'jar-state');
  const code = loc.searchParams.get('code');
  assert.ok(code);
  const record = await s.store.consumeAuthorizationCode(
    createHash('sha256').update(code).digest('hex'), 1_000_000 + 1);
  assert.deepEqual(record?.authorizationDetails, RAR);
  assert.equal(record?.nonce, 'jar-nonce');
  await done(s);
});

test('RAR authorization_details are returned in the token response and survive refresh', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const res = await authorize(s.server, { client_id: 'conf', scope: 'read', authorization_details: JSON.stringify(RAR) });
  const code = await codeFrom(res);
  const basic = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const exchanged = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code,
      redirect_uri: CB, code_verifier: VERIFIER }).toString() });
  assert.equal(exchanged.statusCode, 200, exchanged.body);
  assert.deepEqual(exchanged.json().authorization_details, RAR);
  const refresh = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'refresh_token',
      refresh_token: exchanged.json().refresh_token }).toString() });
  assert.equal(refresh.statusCode, 200, refresh.body);
  assert.deepEqual(refresh.json().authorization_details, RAR);
  await done(s);
});

test('RAR refresh rotation is revoked when the grant is revoked by a replayed parent', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const res = await authorize(s.server, { client_id: 'conf', scope: 'read', authorization_details: JSON.stringify(RAR) });
  const code = await codeFrom(res);
  const basic = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const exchange = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code,
      redirect_uri: CB, code_verifier: VERIFIER }).toString() });
  assert.equal(exchange.statusCode, 200, exchange.body);
  const originalRt = exchange.json().refresh_token;
  const rotated = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: originalRt }).toString() });
  assert.equal(rotated.statusCode, 200, rotated.body);
  assert.deepEqual(rotated.json().authorization_details, RAR);
  // A replay of the consumed parent revokes the grant, including the already-issued successor.
  const replay = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: originalRt }).toString() });
  assert.equal(replay.statusCode, 400, replay.body);
  const successor = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rotated.json().refresh_token }).toString() });
  assert.equal(successor.statusCode, 400, successor.body);
  await done(s);
});

test('JAR rejects tampered signed request objects and wrong client issuer', async () => {
  const s = await setup();
  const bad = await s.jar({ response_type: 'code', redirect_uri: CB });
  const tampered = bad.slice(0, -3) + (bad.at(-3) === 'A' ? 'B' : 'A') + bad.slice(-2);
  const res = await authorize(s.server, { request: tampered });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  const wrong = await s.jar({ response_type: 'code', redirect_uri: CB }, { iss: 'attacker' });
  const res2 = await authorize(s.server, { request: wrong });
  assert.equal(res2.statusCode, 400, res2.body);
  assert.equal(res2.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR HS256 is rejected for secret clients because this port stores no plaintext verification key', async () => {
  const s = await setup();
  const jar = await hsJar({ response_type: 'code', redirect_uri: CB, state: 'hs', scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' });
  const rejected = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${new URLSearchParams({
    response_type: 'code', client_id: 'conf', redirect_uri: CB, code_challenge: CHALLENGE,
    code_challenge_method: 'S256', request: jar })}` });
  assert.equal(rejected.statusCode, 400, rejected.body);
  assert.equal(rejected.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR RS256 verifies against registered client JWKS using kid', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const kid = 'client-key-1';
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid, use: 'sig' }] } });
  const jar = await rsJar({ response_type: 'code', redirect_uri: CB, state: 'rs', scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' }, kid, privateKey);
  const res = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${new URLSearchParams({
    response_type: 'code', client_id: 'conf', redirect_uri: CB, code_challenge: CHALLENGE,
    code_challenge_method: 'S256', request: jar })}` });
  assert.equal(res.statusCode, 302, res.body);
  assert.equal(new URL(res.headers.location as string).searchParams.get('state'), 'rs');
  await done(s);
});

test('require_signed_request_object rejects requests without a signed JAR', async () => {
  const s = await setup({ requireSignedRequestObject: true });
  const plain = await authorize(s.server);
  assert.equal(plain.statusCode, 400, plain.body);
  assert.equal(plain.json().error, 'invalid_request');
  const unsigned = noneJar({ iss: 'pub', response_type: 'code', redirect_uri: CB,
    code_challenge: CHALLENGE, code_challenge_method: 'S256' });
  const unprotected = await authorize(s.server, { request: unsigned });
  assert.equal(unprotected.statusCode, 400, unprotected.body);
  assert.equal(unprotected.json().error, 'invalid_request_object');
  await done(s);
});

test('RAR authorization_details survive authorize to tokens and introspection', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const res = await authorize(s.server, { client_id: 'conf', authorization_details: JSON.stringify(RAR) });
  const code = await codeFrom(res);
  const basic = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const exchanged = await s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'authorization_code', code,
      redirect_uri: CB, code_verifier: VERIFIER }).toString() });
  assert.equal(exchanged.statusCode, 200, exchanged.body);
  const body = exchanged.json();
  const encoded = String(body.access_token).split('.')[1] ?? '';
  const claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  assert.deepEqual(claims.authorization_details, RAR);
  const intro = await s.server.inject({ method: 'POST', url: '/oauth/introspect',
    headers: { 'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}` },
    payload: new URLSearchParams({ token: body.access_token }).toString() });
  assert.equal(intro.statusCode, 200, intro.body);
  assert.deepEqual(intro.json().authorization_details, RAR);
  await done(s);
});

test('RAR rejects unknown type, malformed JSON and non-array details at authorize by redirect', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  for (const value of [JSON.stringify([{ type: 'unknown' }]), 'not-json', '{}', JSON.stringify([{ actions: ['read'] }])]) {
    const res = await authorize(s.server, { authorization_details: value });
    assert.equal(res.statusCode, 302, `${value} ${res.body}`);
    assert.equal(new URL(res.headers.location as string).searchParams.get('error'), 'invalid_authorization_details');
  }
  await done(s);
});

test('RAR is validated at PAR and rejected with invalid_authorization_details', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const res = await s.server.inject({ method: 'POST', url: '/oauth/par',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
      code_challenge: CHALLENGE, code_challenge_method: 'S256',
      authorization_details: JSON.stringify([{ type: 'unknown' }]) }).toString() });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_authorization_details');
  await done(s);
});

test('JAR rejects expired request objects', async () => {
  const s = await setup();
  const jar = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB }, { exp: 999_999 });
  const res = await authorize(s.server, { request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR rejects a signature whose kid is not registered for the client', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid: 'known-key', use: 'sig' }] } });
  const jar = await rsJar({ response_type: 'code', redirect_uri: CB }, 'unknown-key', privateKey);
  const res = await authorize(s.server, { client_id: 'conf', request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('client-level require_signed_request_object rejects unsigned JARs', async () => {
  const s = await setup({ clientRequireSignedRequestObject: true });
  const jar = noneJar({ iss: 'pub', exp: 2_000_000, response_type: 'code', redirect_uri: CB });
  const res = await authorize(s.server, { request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('RAR authorization_details survive a PAR request_uri at the authorization endpoint', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const pushed = await s.server.inject({ method: 'POST', url: '/oauth/par',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'pub', response_type: 'code', redirect_uri: CB,
      code_challenge: CHALLENGE, code_challenge_method: 'S256',
      authorization_details: JSON.stringify(RAR) }).toString() });
  assert.equal(pushed.statusCode, 201, pushed.body);
  const requestUri = pushed.json().request_uri as string;
  const res = await authorize(s.server, { client_id: 'pub', request_uri: requestUri });
  assert.equal(res.statusCode, 302, res.body);
  await done(s);
});

test('required signed JAR verifies AKP request objects only with matching public keys', async (t) => {
  const s = await setup({ requireSignedRequestObject: true });
  t.after(() => done(s));
  const client = (await s.store.getClient('conf'))!;
  for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
    const { privateKey, publicKey } = await generateKeyPair(alg);
    const key = { ...await exportJwkPublic(publicKey), alg, kid: alg };
    const request = await new SignJWT({ iss: 'conf', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
      response_type: 'code', client_id: 'conf', redirect_uri: CB, scope: 'read',
      code_challenge: CHALLENGE, code_challenge_method: 'S256' }).setProtectedHeader({ alg, kid: alg }).sign(privateKey);
    const submit = async (overrides = {}) => {
      await s.store.saveClient({ ...client, jwks: { keys: [{ ...key, ...overrides }] } });
      return authorize(s.server, { client_id: 'conf', request });
    };
    await codeFrom(await submit());
    if (alg === 'ML-DSA-65') {
      for (const bad of [{ priv: 'private' }, { d: 'private' }, { alg: undefined }, { alg: 'ML-DSA-87' }, { key_ops: ['sign'] }, { pub: 'AA' }]) {
        const res = await submit(bad);
        assert.equal(res.statusCode, 400);
        assert.equal(res.json().error, 'invalid_request_object');
      }
    }
  }
});

test('discovery advertises JAR and RAR metadata', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  const res = await s.server.inject({ method: 'GET', url: '/.well-known/oauth-authorization-server' });
  assert.equal(res.statusCode, 200);
  const meta = res.json();
  assert.deepEqual(meta.request_object_signing_alg_values_supported, ['RS256', 'ES256', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
  assert.ok(meta.authorization_details_types_supported.includes('payment'));
  assert.equal(meta.require_signed_request_object, false);
  await done(s);
});

async function exportJwkPublic(key: unknown): Promise<JWK> {
  const { exportJWK } = await import('jose');
  return exportJWK(key as Parameters<typeof exportJWK>[0]) as Promise<JWK>;
}

test('JAR accepts an ES256 signed request object with a registered EC key', async () => {
  const { privateKey, publicKey } = await generateKeyPair('ES256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid: 'ec-1', use: 'sig' }] } });
  const jar = await esJar({ response_type: 'code', redirect_uri: CB, state: 'es' }, 'ec-1', privateKey);
  const res = await authorize(s.server, { client_id: 'conf', request: jar });
  assert.equal(res.statusCode, 302, res.body);
  assert.equal(new URL(res.headers.location as string).searchParams.get('state'), 'es');
  await done(s);
});

test('JAR rejects a signed request object with a client_id mismatch', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid: 'rs-1', use: 'sig' }] } });
  const jar = await rsJar({ response_type: 'code', redirect_uri: CB, client_id: 'pub', state: 'x' }, 'rs-1', privateKey);
  const res = await authorize(s.server, { client_id: 'conf', request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request');
  await done(s);
});

test('JAR rejects a signed request object with an unregistered redirect_uri', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid: 'rs-1', use: 'sig' }] } });
  const jar = await rsJar({ response_type: 'code', redirect_uri: 'https://attacker.example/cb' }, 'rs-1', privateKey);
  const res = await authorize(s.server, { client_id: 'conf', request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR rejects a signed request object addressed to another audience', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
  const jwk = await exportJwkPublic(publicKey);
  const s = await setup({ authMethod: 'private_key_jwt', jwks: { keys: [{ ...jwk, kid: 'rs-1', use: 'sig' }] } });
  const jar = await new SignJWT({ response_type: 'code', redirect_uri: CB })
    .setProtectedHeader({ alg: 'RS256', kid: 'rs-1' }).setIssuedAt().setExpirationTime('5m')
    .setIssuer('conf').setAudience(`${ISSUER}/oauth/token`).sign(privateKey);
  const res = await authorize(s.server, { client_id: 'conf', request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR rejects a signed request object with the wrong audience', async () => {
  const s = await setup();
  const jar = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB },
    { aud: `${ISSUER}/oauth/token` });
  const res = await authorize(s.server, { request: jar });
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR alg=none is rejected unconditionally for public clients (case-insensitive, non-redirectable)', async () => {
  const s = await setup();
  const claims = { iss: 'pub', aud: `${ISSUER}/oauth/authorize`, exp: 2_000_000,
    response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'none-state',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' };
  for (const [alg, signature] of [['none', ''], ['NONE', ''], ['none', 'x'], ['NoNe', 'eyJhbGciOiJub25lIn0']] as const) {
    for (const outer of [false, true]) {
      const q = new URLSearchParams({ response_type: 'code', client_id: 'pub',
        code_challenge: CHALLENGE, code_challenge_method: 'S256', request: noneJar(claims, alg, signature) });
      if (outer) q.set('redirect_uri', CB);
      const res = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${q}` });
      assert.equal(res.statusCode, 400, `${alg}/${signature}/${outer}: ${res.body}`);
      assert.equal(res.json().error, 'invalid_request_object', res.body);
      assert.equal(res.headers.location, undefined, 'must not redirect');
    }
  }
  // Plain non-JAR authorize for the same public client still works.
  assert.equal((await authorize(s.server)).statusCode, 302);
  await done(s);
});

test('JAR allows an omitted outer redirect_uri but requires one in the request object', async () => {
  const s = await setup();
  const jar = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 'no-outer',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' });
  const ok = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${new URLSearchParams({ client_id: 'pub', request: jar })}` });
  assert.equal(ok.statusCode, 302, ok.body);
  assert.equal(new URL(ok.headers.location as string).searchParams.get('state'), 'no-outer');
  const noRedirect = await s.jar({ response_type: 'code', client_id: 'pub', state: 'missing',
    code_challenge: CHALLENGE, code_challenge_method: 'S256' });
  const bad = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${new URLSearchParams({ client_id: 'pub', request: noRedirect })}` });
  assert.equal(bad.statusCode, 400, bad.body);
  assert.equal(bad.json().error, 'invalid_request');
  await done(s);
});

test('JAR rejects nested request and request_uri claims (RFC 9101 §4)', async () => {
  const s = await setup();
  for (const key of ['request', 'request_uri']) {
    const jar = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB,
      code_challenge: CHALLENGE, code_challenge_method: 'S256', [key]: 'https://attacker.example/jar' });
    const res = await authorize(s.server, { request: jar });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(res.json().error, 'invalid_request_object', res.body);
    assert.equal(res.headers.location, undefined);
  }
  await done(s);
});

test('RAR common fields must have the RFC 9396 §5 JSON types', async () => {
  const s = await setup({ authorizationDetailsTypesSupported: ['payment'] });
  for (const field of [{ locations: 'not-array' }, { actions: [123] }, { datatypes: {} },
    { privileges: [true] }, { identifier: 42 }]) {
    const res = await authorize(s.server, { authorization_details: JSON.stringify([{ type: 'payment', ...field }]) });
    assert.equal(res.statusCode, 302, res.body);
    assert.equal(new URL(res.headers.location as string).searchParams.get('error'), 'invalid_authorization_details');
  }
  await done(s);
});

test('client_credentials supports RAR in the token response, JWT and introspection', async () => {
  const s = await setup({ clientCredentials: true, authorizationDetailsTypesSupported: ['openid'] });
  const basic = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const post = (extra: Record<string, string> = {}) => s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'client_credentials', ...extra }).toString() });
  const details = [{ type: 'openid', actions: ['read'] }];
  const ok = await post({ authorization_details: JSON.stringify(details) });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.deepEqual(ok.json().authorization_details, details);
  const token = ok.json().access_token as string;
  const claims = JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'));
  assert.deepEqual(claims.authorization_details, details);
  const intro = await s.server.inject({ method: 'POST', url: '/oauth/introspect',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ token }).toString() });
  assert.equal(intro.statusCode, 200, intro.body);
  assert.deepEqual(intro.json().authorization_details, details);
  const revoke = await s.server.inject({ method: 'POST', url: '/oauth/revoke',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ token }).toString() });
  assert.equal(revoke.statusCode, 200, revoke.body);
  const after = await s.server.inject({ method: 'POST', url: '/oauth/introspect',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ token }).toString() });
  assert.equal(after.statusCode, 200, after.body);
  assert.equal(after.json().active, false);
  assert.equal(after.json().authorization_details, undefined);
  for (const bad of [JSON.stringify([{ type: 'unknown' }]), JSON.stringify([{ type: 'openid', identifier: 42 }])]) {
    const res = await post({ authorization_details: bad });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(res.json().error, 'invalid_authorization_details');
  }
  await done(s);
});

test('client_credentials RAR type allowlist: client record wins over server default and [] fails closed', async () => {
  const s = await setup({ clientCredentials: true, authorizationDetailsTypesSupported: ['openid'],
    clientAuthorizationDetailsTypes: ['payment'] });
  const basic = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const post = (type: string) => s.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
    payload: new URLSearchParams({ grant_type: 'client_credentials',
      authorization_details: JSON.stringify([{ type }]) }).toString() });
  const allowed = await post('payment');
  assert.equal(allowed.statusCode, 200, allowed.body);
  assert.deepEqual(allowed.json().authorization_details, [{ type: 'payment' }]);
  const denied = await post('openid');
  assert.equal(denied.statusCode, 400, denied.body);
  assert.equal(denied.json().error, 'invalid_authorization_details');
  const closed = await setup({ clientCredentials: true, authorizationDetailsTypesSupported: ['openid'],
    clientAuthorizationDetailsTypes: [] });
  const basic2 = `Basic ${Buffer.from(`conf:${SECRET}`).toString('base64')}`;
  const none = await closed.server.inject({ method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic2 },
    payload: new URLSearchParams({ grant_type: 'client_credentials',
      authorization_details: JSON.stringify([{ type: 'openid' }]) }).toString() });
  assert.equal(none.statusCode, 400, none.body);
  assert.equal(none.json().error, 'invalid_authorization_details');
  await done(s); await done(closed);
});

test('JAR replay/claim isolation: nested objects rejected and unsigned query claims ignored', async () => {
  const s = await setup();
  for (const key of ['request', 'request_uri']) {
    const nested = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB,
      code_challenge: CHALLENGE, code_challenge_method: 'S256', [key]: { scope: 'write' } });
    const res = await authorize(s.server, { request: nested, scope: 'read' });
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(res.json().error, 'invalid_request_object');
    assert.equal(res.headers.location, undefined);
  }
  // A signed JAR with a short exp cannot be replayed after expiry, even though
  // its captured URL still contains the original request= value.
  const short = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB,
    state: 'short-exp', code_challenge: CHALLENGE, code_challenge_method: 'S256' }, { exp: 1_000_100 });
  s.advance(200);
  const replay = await authorize(s.server, { request: short });
  assert.equal(replay.statusCode, 400, replay.body);
  assert.equal(replay.json().error, 'invalid_request_object');
  await done(s);
});

test('JAR error taxonomy is pinned: claim failures vs client_id mismatch', async () => {
  const s = await setup();
  const badClaim = await s.jar({ response_type: 'code', client_id: 'pub', redirect_uri: CB, state: 123 });
  const jarError = await authorize(s.server, { request: badClaim });
  assert.equal(jarError.json().error, 'invalid_request_object');
  const mismatch = await s.jar({ response_type: 'code', client_id: 'conf', redirect_uri: CB });
  const clientError = await authorize(s.server, { client_id: 'pub', request: mismatch });
  assert.equal(clientError.statusCode, 400, clientError.body);
  assert.equal(clientError.json().error, 'invalid_request');
  assert.equal(clientError.headers.location, undefined);
  await done(s);
});
