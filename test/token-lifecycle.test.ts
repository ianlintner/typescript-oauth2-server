import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import type { FastifyInstance } from 'fastify';
import { exportPKCS8, generateKeyPair, decodeJwt, decodeProtectedHeader } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import type { ClientRecord, Clock, Store } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { createJoseSigner } from '../src/signer.js';
import { refreshTokenId } from '../src/token-digest.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { consentAll } from '../src/oauth.js';
import { buildServer } from '../src/server.js';

const ISSUER = 'http://localhost:8080';
const CB = 'https://app.example/cb';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const SECRET = 'confidential-client-secret-value';
const otherAuth = { client_id: 'norc', client_secret: 'norc-secret' };

// Test helper: verify a JWT without checking exp/iat against real time.
async function verifyJwt(token: string, signer: Awaited<ReturnType<typeof createJoseSigner>>, issuer: string, audience: string) {
  const { jwtVerify, createLocalJWKSet } = await import('jose');
  const jwks = createLocalJWKSet(await signer.publicJwks() as Parameters<typeof createLocalJWKSet>[0]);
  return jwtVerify(token, jwks, {
    issuer,
    audience,
    currentDate: new Date(0), // accept any timestamp (tests use fake clocks)
  });
}

async function setup(opts: { user?: string | null; refreshTokenTtl?: number; wrapStore?: (store: SqliteStore) => Store } = {}) {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const base: Omit<ClientRecord, 'clientId' | 'clientSecretHash'> = {
    redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
    scopes: ['openid', 'read', 'write'],
    enabled: true,
  };
  await store.saveClient({ ...base, clientId: 'pub', clientSecretHash: null });
  await store.saveClient({ ...base, clientId: 'conf', clientSecretHash: await hashClientSecret(SECRET), resources: ['https://api.example'] });
  // Internal RS (resource server) for introspection. Explicit [] = deny-all under D-T11-1 Option A.
  await store.saveClient({ ...base, clientId: otherAuth.client_id, clientSecretHash: await hashClientSecret(otherAuth.client_secret), resources: [] });
  await store.saveClient({ ...base, clientId: 'rs-1', clientSecretHash: await hashClientSecret('rs-secret'), grantTypes: [] });
  let now = 1_000_000;
  const clock: Clock = { now: () => now };
  const user = opts.user === undefined ? 'user-1' : opts.user;
  const server = buildServer({
    store: opts.wrapStore ? opts.wrapStore(store) : store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => user, consent: consentAll(user),
    refreshTokenTtl: opts.refreshTokenTtl ?? 86_400,
  });
  return { server, store, signer, advance: (s: number) => { now += s; } };
}

function token(server: FastifyInstance, form: Record<string, string>, headers: Record<string, string> = {}) {
  return server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    payload: new URLSearchParams(form).toString(),
  });
}

async function done(s: Awaited<ReturnType<typeof setup>>) {
  await s.server.close();
  await s.store.close();
}

// -- Client Credentials --

test('client_credentials grant issues an access token for a confidential client', async () => {
  const s = await setup();
  const res = await token(s.server, {
    grant_type: 'client_credentials',
    client_id: 'conf',
    client_secret: SECRET,
    scope: 'read',
  });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.token_type, 'Bearer');
  assert.ok(body.access_token);
  assert.equal(body.scope, 'read');
  const { payload } = await verifyJwt(body.access_token, s.signer, ISSUER, 'conf');
  assert.equal(payload.sub, 'conf'); // sub is the client
  assert.equal(payload.client_id, 'conf');
  assert.equal(payload.scope, 'read');
  await done(s);
});

test('client_credentials rejects a public client', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'pub', scope: 'read' });
  assert.equal(res.statusCode, 401);
  assert.equal(res.json().error, 'invalid_client');
  await done(s);
});

test('client_credentials with wrong secret returns invalid_client', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: 'wrong', scope: 'read' });
  assert.equal(res.statusCode, 401);
  assert.equal(res.json().error, 'invalid_client');
  await done(s);
});

test('client_credentials requesting unauthorized scope gets standard error', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'admin' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_scope');
  await done(s);
});

test('client_credentials issues no refresh token', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'read' });
  assert.equal(res.json().refresh_token, undefined);
  await done(s);
});

// RFC 6749 §4.4.2 / RFC 9701 §5: omitting scope defaults to the client's registered scopes.
test('client_credentials without scope defaults to the client scopes', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.scope, 'openid read write');
  const { payload } = await verifyJwt(body.access_token, s.signer, ISSUER, 'conf');
  assert.equal(payload.scope, 'openid read write');
  await done(s);
});

// RFC 6749 §4.4.2: an explicit allowed subset is honored verbatim.
test('client_credentials with an explicit allowed scope subset narrows scope', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'read write' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().scope, 'read write');
  assert.equal(decodeJwt(res.json().access_token).scope, 'read write');
  await done(s);
});

// RFC 6749 §4.4.2: a client with no registered scopes omits scope cleanly.
test('client_credentials for a client with empty scopes omits scope without error', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'empty-scopes',
    clientSecretHash: await hashClientSecret('empty-secret'),
    redirectUris: [CB],
    grantTypes: ['client_credentials'],
    scopes: [],
    enabled: true,
  });
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'empty-scopes', client_secret: 'empty-secret' });
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json().scope, undefined);
  const at = res.json().access_token;
  assert.equal(decodeJwt(at).scope, undefined);
  await done(s);
});

// -- Authorization Code + Refresh Token --

async function exchangeCode(server: FastifyInstance, params: Record<string, string> = {}, extraToken: Record<string, string> = {}) {
  const q = new URLSearchParams({
    response_type: 'code', client_id: params.client_id ?? 'pub', redirect_uri: CB,
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'st-1',
    ...Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined)),
  });
  const authzRes = await server.inject({ method: 'GET', url: `/oauth/authorize?${q.toString()}` });
  assert.equal(authzRes.statusCode, 302);
  const code = new URL(authzRes.headers.location as string).searchParams.get('code');
  assert.ok(code);
  const form: Record<string, string> = {
    grant_type: 'authorization_code', code: code!, redirect_uri: CB,
    client_id: params.client_id ?? 'pub', code_verifier: VERIFIER, ...extraToken,
  };
  return server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams(form).toString(),
  });
}

test('authorization_code does not issue refresh token when client lacks refresh_token grant', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'pub-no-refresh',
    clientSecretHash: null,
    redirectUris: [CB],
    grantTypes: ['authorization_code'],
    scopes: ['openid', 'read'],
    enabled: true,
  });
  const res = await exchangeCode(s.server, { client_id: 'pub-no-refresh', scope: 'read' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().refresh_token, undefined);
  await done(s);
});

test('authorization_code issues a refresh token for a capable client', async () => {
  const s = await setup();
  const res = await exchangeCode(s.server, { scope: 'read' });
  assert.equal(res.statusCode, 200);
  assert.ok(res.json().access_token);
  assert.ok(res.json().refresh_token);
  await done(s);
});

// -- Refresh Token Grant --

test('refresh_token grant rotates tokens: old refresh consumed, new pair issued', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const firstRt = first.json().refresh_token;
  assert.ok(firstRt);
  const firstAt = first.json().access_token;

  const rot = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: firstRt,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(rot.statusCode, 200);
  assert.ok(rot.json().access_token);
  assert.ok(rot.json().refresh_token);
  assert.notEqual(rot.json().access_token, firstAt);
  assert.notEqual(rot.json().refresh_token, firstRt);

  // Old refresh is consumed
  const replay = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: firstRt,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(replay.statusCode, 400);
  assert.equal(replay.json().error, 'invalid_grant');
  await done(s);
});

test('refresh_token rotation replay revokes the token family', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const rt1 = first.json().refresh_token;

  // Normal rotation: rt1 consumed, rt2 issued
  const rot = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt1,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(rot.statusCode, 200);
  const rt2 = rot.json().refresh_token;

  // Attacker replays rt1 (already consumed) — must revoke family
  const replay = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt1,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(replay.statusCode, 400);
  assert.equal(replay.json().error, 'invalid_grant');

  // rt2 should also be revoked (family killed)
  const killed = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt2,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(killed.statusCode, 400);
  assert.equal(killed.json().error, 'invalid_grant');
  await done(s);
});

async function rotate(s: Awaited<ReturnType<typeof setup>>, rt: string) {
  return token(s.server, { grant_type: 'refresh_token', refresh_token: rt, client_id: 'conf', client_secret: SECRET });
}

async function chain(s: Awaited<ReturnType<typeof setup>>, rotations: number): Promise<string[]> {
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, { client_id: 'conf', client_secret: SECRET });
  const rts: string[] = [first.json().refresh_token];
  for (let i = 0; i < rotations; i++) {
    const res = await rotate(s, rts[i]!);
    assert.equal(res.statusCode, 200);
    rts.push(res.json().refresh_token);
  }
  return rts;
}

test('refresh replay after four rotations still revokes the live family', async () => {
  for (let replayIdx = 0; replayIdx < 4; replayIdx++) {
    const s = await setup();
    const rts = await chain(s, 4);
    const replay = await rotate(s, rts[replayIdx]!);
    assert.equal(replay.statusCode, 400);
    assert.equal(replay.json().error, 'invalid_grant');
    const live = await rotate(s, rts[4]!);
    assert.equal(live.statusCode, 400);
    assert.equal(live.json().error, 'invalid_grant');
    await done(s);
  }
});

test('linear rotation never flags a replay', async () => {
  const s = await setup();
  const rts = await chain(s, 3); // rt1..rt4, every rotation accepted
  assert.equal(rts.length, 4);
  // Nothing was revoked by rotating: the newest token is still redeemable via lookup.
  assert.ok(await s.store.getRefreshToken(refreshTokenId(rts[3]!), 1_000_000));
  assert.equal((await rotate(s, rts[0]!)).statusCode, 400);
  const afterFirst = await rotate(s, rts[3]!);
  assert.equal(afterFirst.statusCode, 400);
  assert.equal((await rotate(s, rts[1]!)).statusCode, 400);
  assert.equal((await rotate(s, rts[3]!)).statusCode, 400);
  await done(s);
});

test('refresh_token cannot escalate scope', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const rt = first.json().refresh_token;

  const rot = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt,
    client_id: 'conf',
    client_secret: SECRET,
    scope: 'write',
  });
  assert.equal(rot.statusCode, 400);
  assert.equal(rot.json().error, 'invalid_scope');
  await done(s);
});

test('refresh_token can narrow scope', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read write' },
    { client_id: 'conf', client_secret: SECRET });
  const rt = first.json().refresh_token;

  const rot = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt,
    client_id: 'conf',
    client_secret: SECRET,
    scope: 'read',
  });
  assert.equal(rot.statusCode, 200);
  assert.equal(rot.json().scope, 'read');
  await done(s);
});

test('refresh_token bound to client: another client cannot use it', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'conf-2',
    clientSecretHash: await hashClientSecret('second-secret'),
    redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token'],
    scopes: ['read'],
    enabled: true,
  });
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const rt = first.json().refresh_token;

  // Wrong client should NOT consume/burn the token
  const rot = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt,
    client_id: 'conf-2',
    client_secret: 'second-secret',
  });
  assert.equal(rot.statusCode, 400);
  assert.equal(rot.json().error, 'invalid_grant');

  // Own client can still use it (not consumed by the wrong attempt)
  const ok = await token(s.server, {
    grant_type: 'refresh_token',
    refresh_token: rt,
    client_id: 'conf',
    client_secret: SECRET,
  });
  assert.equal(ok.statusCode, 200);
  await done(s);
});

// -- Revocation --

function revoke(server: FastifyInstance, token: string, tokenTypeHint: string | undefined, auth: Record<string, string>) {
  return server.inject({
    method: 'POST', url: '/oauth/revoke',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ token, ...(tokenTypeHint ? { token_type_hint: tokenTypeHint } : {}), ...auth }).toString(),
  });
}

test('revocation without client authentication returns 401', async () => {
  const s = await setup();
  const res = await revoke(s.server, 'anything', 'access_token', {});
  assert.equal(res.statusCode, 401);
  await done(s);
});

test('revocation of an access token makes it unusable', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;

  const decoded = decodeJwt(at);
  const jti = decoded.jti as string;

  await revoke(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  const stored = await s.store.getAccessToken(jti, 1_000_000);
  assert.equal(stored, null);
  await done(s);
});

test('revocation with client authentication uses the tokens client binding', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;
  const decoded = decodeJwt(at);

  await revoke(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  const stored = await s.store.getAccessToken(decoded.jti as string, 1_000_000);
  assert.equal(stored, null);
  await done(s);
});

// -- JWKS Endpoint --

test('GET /.well-known/jwks.json returns public keys with kid and no private material', async () => {
  const s = await setup();
  const res = await s.server.inject({ method: 'GET', url: '/.well-known/jwks.json' });
  assert.equal(res.statusCode, 200);
  assert.match(String(res.headers['content-type']), /json/);
  const body = res.json();
  assert.ok(Array.isArray(body.keys));
  assert.ok(body.keys.length > 0);
  for (const k of body.keys) {
    assert.ok(k.kid);
    assert.equal('d' in k, false, 'private key must not be published');
  }
  await done(s);
});

// -- Discovery --

test('GET /.well-known/openid-configuration returns discovery document', async () => {
  const s = await setup();
  const res = await s.server.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
  assert.equal(res.statusCode, 200);
  const doc = res.json();
  assert.equal(doc.issuer, ISSUER);
  assert.equal(doc.authorization_endpoint, `${ISSUER}/oauth/authorize`);
  assert.equal(doc.token_endpoint, `${ISSUER}/oauth/token`);
  assert.equal(doc.jwks_uri, `${ISSUER}/.well-known/jwks.json`);
  assert.equal(doc.userinfo_endpoint, `${ISSUER}/oauth/userinfo`);
  assert.ok(doc.scopes_supported.includes('openid'));
  assert.ok(doc.response_types_supported.includes('code'));
  await done(s);
});

// -- ID Token --

test('authorization_code with openid scope issues an id_token', async () => {
  const s = await setup();
  const res = await exchangeCode(s.server, { scope: 'openid' });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.ok(body.id_token);
  const { payload } = await verifyJwt(body.id_token, s.signer, ISSUER, 'pub');
  assert.equal(payload.sub, 'user-1');
  assert.equal(payload.aud, 'pub');
  await done(s);
});

test('authorization_code without openid scope issues no id_token', async () => {
  const s = await setup();
  const res = await exchangeCode(s.server, { scope: 'read' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().id_token, undefined);
  await done(s);
});

// -- UserInfo --

test('GET /oauth/userinfo with valid token returns claims', async () => {
  const s = await setup();
  const res = await exchangeCode(s.server, { scope: 'openid' });
  const at = res.json().access_token;

  const ui = await s.server.inject({
    method: 'GET', url: '/oauth/userinfo',
    headers: { authorization: `Bearer ${at}` },
  });
  assert.equal(ui.statusCode, 200);
  assert.match(String(ui.headers['content-type']), /json/);
  const claims = ui.json();
  assert.equal(claims.sub, 'user-1');
  await done(s);
});

test('GET /oauth/userinfo with missing token returns 401 WWW-Authenticate', async () => {
  const s = await setup();
  const res = await s.server.inject({ method: 'GET', url: '/oauth/userinfo' });
  assert.equal(res.statusCode, 401);
  assert.match(String(res.headers['www-authenticate'] ?? ''), /Bearer/);
  await done(s);
});

test('GET /oauth/userinfo with invalid token returns 401', async () => {
  const s = await setup();
  const res = await s.server.inject({
    method: 'GET', url: '/oauth/userinfo',
    headers: { authorization: 'Bearer invalid-token' },
  });
  assert.equal(res.statusCode, 401);
  await done(s);
});

// -- Introspection --

function introspect(server: FastifyInstance, token: string, tokenTypeHint: string, auth: Record<string, string> = {}) {
  return server.inject({
    method: 'POST', url: '/oauth/introspect',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ token, token_type_hint: tokenTypeHint, ...auth }).toString(),
  });
}

test('introspection of an active access token returns active=true with metadata', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;

  const res = await introspect(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.equal(res.statusCode, 200);
  const body = res.json();
  assert.equal(body.active, true);
  assert.equal(body.client_id, 'conf');
  assert.equal(body.scope, 'read');
  assert.equal(body.token_type, 'Bearer');
  await done(s);
});

test('introspection of an unknown token returns active=false', async () => {
  const s = await setup();
  const res = await introspect(s.server, 'unknown-token', 'access_token', { client_id: 'rs-1', client_secret: 'rs-secret' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().active, false);
  await done(s);
});

test('introspection requires caller authentication', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;

  const res = await introspect(s.server, at, 'access_token', {});
  assert.equal(res.statusCode, 401);
  assert.equal(res.json().error, 'invalid_client');
  await done(s);
});

test('introspection of another clients token does not leak details', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'rs-2',
    clientSecretHash: await hashClientSecret('rs2-secret'),
    redirectUris: [CB],
    grantTypes: [],
    scopes: ['read'],
    enabled: true,
  });
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;

  // Cross-client: rs-2 should not see conf's token details
  const res = await introspect(s.server, at, 'access_token', { client_id: 'rs-2', client_secret: 'rs2-secret' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.json().active, false);
  await done(s);
});

function forgeUnsigned(claims: Record<string, unknown>): string {
  const b = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b({ alg: 'none', typ: 'JWT' })}.${b(claims)}.`;
}

async function seedTwoClients() {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'rs-2', clientSecretHash: await hashClientSecret('rs2-secret'),
    redirectUris: [CB], grantTypes: [], scopes: ['read'], enabled: true,
  });
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token as string;
  const real = decodeJwt(at);
  const forged = forgeUnsigned({ ...real, aud: 'rs-2' });
  return { s, at, real, forged };
}

test('introspection ignores forged unsigned JWT claiming another audience (cross-client)', async () => {
  const { s, forged } = await seedTwoClients();
  const res = await introspect(s.server, forged, 'access_token', { client_id: 'rs-2', client_secret: 'rs2-secret' });
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json(), { active: false });
  await done(s);
});

test('introspection with forged unsigned JWT is inactive even for the owning client', async () => {
  const { s, forged } = await seedTwoClients();
  const res = await introspect(s.server, forged, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.deepEqual(res.json(), { active: false });
  await done(s);
});

test('owner can still introspect its own valid token; unknown tokens stay inactive', async () => {
  const { s, at } = await seedTwoClients();
  const own = await introspect(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.equal(own.json().active, true);
  const unk = await introspect(s.server, forgeUnsigned({ jti: 'nope', aud: 'rs-2' }), 'access_token', { client_id: 'rs-2', client_secret: 'rs2-secret' });
  assert.deepEqual(unk.json(), { active: false });
  await done(s);
});

test('revocation ignores a forged unsigned JWT carrying a real jti', async () => {
  const { s, at, real } = await seedTwoClients();
  await s.server.inject({
    method: 'POST', url: '/oauth/revoke',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ token: forgeUnsigned({ ...real }), client_id: 'conf', client_secret: SECRET }).toString(),
  });
  const res = await introspect(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.equal(res.json().active, true);
  await done(s);
});

// -- Persistence across restart --

test('revoked access token stays revoked after store restart', async () => {
  const dir = (await import('node:fs')).mkdtempSync(
    (await import('node:os')).tmpdir() + '/oauth2-lifecycle-',
  );
  const path = (await import('node:path')).join(dir, 'db.sqlite');
  try {
    let store = new SqliteStore(path);
    await store.init();
    await store.saveClient({
      clientId: 'c0', clientSecretHash: null, redirectUris: [CB],
      grantTypes: ['authorization_code', 'refresh_token'], scopes: ['read'], enabled: true,
    });

    const iat = 1_000_000;
    await store.saveAccessToken({ jti: 'jti-001', clientId: 'c0', subject: 'u1', scope: 'read', expiresAt: iat + 3600, revokedAt: null, tokenHash: null });
    await store.revokeAccessToken('jti-001', 1_000_100);
    await store.close();
    await import('node:timers/promises').then(m => m.setTimeout(50));

    store = new SqliteStore(path);
    await store.init();
    assert.equal(await store.getAccessToken('jti-001', 1_000_200), null);
    await store.close();
  } finally {
    (await import('node:fs')).rmSync(dir, { recursive: true, force: true });
  }
});
// -- v0.2 contract regressions (token-lifecycle.introspection.active-token / revocation.hint-mismatch) --

test('introspection of an active access token includes jti and iat (RFC 7662 §2.2)', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;
  const claims = decodeJwt(at);

  const res = await introspect(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  const body = res.json();
  assert.equal(body.jti, claims.jti);
  assert.ok(typeof body.jti === 'string' && body.jti.length > 0);
  assert.equal(body.iat, claims.iat);
  assert.equal(typeof body.exp, 'number');
  await done(s);
});

test('revoking a refresh token with a wrong access_token hint still revokes it (RFC 7009 §2.1)', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const rt = first.json().refresh_token;
  assert.ok(rt);

  const res = await revoke(s.server, rt, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.equal(res.statusCode, 200);
  const redeem = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt, client_id: 'conf', client_secret: SECRET });
  assert.equal(redeem.statusCode, 400);
  assert.equal(redeem.json().error, 'invalid_grant');
  await done(s);
});

test('revoking an access token with a wrong refresh_token hint still revokes it', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' },
    { client_id: 'conf', client_secret: SECRET });
  const at = first.json().access_token;
  await revoke(s.server, at, 'refresh_token', { client_id: 'conf', client_secret: SECRET });
  const res = await introspect(s.server, at, 'access_token', { client_id: 'conf', client_secret: SECRET });
  assert.equal(res.json().active, false);
  await done(s);
});

// -- Token typing and resource indicators --

test('access tokens carry typ at+jwt and ID tokens carry typ JWT', async () => {
  const s = await setup();
  const body = (await exchangeCode(s.server, { scope: 'openid' })).json();
  assert.equal(decodeProtectedHeader(body.access_token).typ, 'at+jwt');
  assert.equal(decodeProtectedHeader(body.id_token).typ, 'JWT');
  await done(s);
});

test('userinfo rejects an ID token presented as a bearer token', async () => {
  const s = await setup();
  const body = (await exchangeCode(s.server, { scope: 'openid' })).json();
  const ui = await s.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${body.id_token}` } });
  assert.equal(ui.statusCode, 401);
  assert.equal(ui.json().error, 'invalid_token');
  await done(s);
});

test('resource parameter sets the access-token audience', async () => {
  const s = await setup();
  const ok = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'read', resource: 'https://api.example' });
  assert.equal(ok.statusCode, 200);
  assert.equal(decodeJwt(ok.json().access_token).aud, 'https://api.example');
  assert.equal(decodeJwt(ok.json().access_token).client_id, 'conf');

  const none = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'read' });
  assert.equal(decodeJwt(none.json().access_token).aud, 'conf');

  const bad = await token(s.server, { grant_type: 'client_credentials', client_id: 'conf', client_secret: SECRET, scope: 'read', resource: 'https://other.example' });
  assert.equal(bad.statusCode, 400);
  assert.equal(bad.json().error, 'invalid_target');
  await done(s);
});

test('resource is refused for a client with no registered resources, and before the code is consumed', async () => {
  const s = await setup();
  const res = await token(s.server, { grant_type: 'client_credentials', client_id: 'norc', client_secret: 'norc-secret', scope: 'read', resource: 'https://api.example' });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'invalid_target');

  const authz = await s.server.inject({
    method: 'GET',
    url: `/oauth/authorize?${new URLSearchParams({ response_type: 'code', client_id: 'conf', redirect_uri: CB, code_challenge: CHALLENGE, code_challenge_method: 'S256', scope: 'read' })}`,
  });
  const code = new URL(authz.headers.location as string).searchParams.get('code')!;
  const form = { grant_type: 'authorization_code', code, redirect_uri: CB, client_id: 'conf', client_secret: SECRET, code_verifier: VERIFIER };
  const refused = await token(s.server, { ...form, resource: 'https://other.example' });
  assert.equal(refused.statusCode, 400);
  assert.equal(refused.json().error, 'invalid_target');
  // The refusal did not burn the code.
  const retry = await token(s.server, { ...form, resource: 'https://api.example' });
  assert.equal(retry.statusCode, 200);
  assert.equal(decodeJwt(retry.json().access_token).aud, 'https://api.example');
  await done(s);
});

test('refresh carries the resource audience forward', async () => {
  const s = await setup();
  const first = (await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, { client_secret: SECRET, resource: 'https://api.example' })).json();
  assert.equal(decodeJwt(first.access_token).aud, 'https://api.example');

  const refreshed = await token(s.server, { grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: first.refresh_token });
  assert.equal(refreshed.statusCode, 200);
  assert.equal(decodeJwt(refreshed.json().access_token).aud, 'https://api.example');
  assert.equal(decodeProtectedHeader(refreshed.json().access_token).typ, 'at+jwt');

  // The resource cannot be changed on refresh, even to another allowed value, and the refusal does not burn the token.
  const changed = await token(s.server, { grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: refreshed.json().refresh_token, resource: 'https://other.example' });
  assert.equal(changed.statusCode, 400);
  assert.equal(changed.json().error, 'invalid_target');
  const again = await token(s.server, { grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: refreshed.json().refresh_token, resource: 'https://api.example' });
  assert.equal(again.statusCode, 200);
  assert.equal(decodeJwt(again.json().access_token).aud, 'https://api.example');
  await done(s);
});

test('refresh of a token issued without a resource keeps aud = client id and rejects a new resource', async () => {
  const s = await setup();
  const first = (await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, { client_secret: SECRET })).json();
  const widened = await token(s.server, { grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: first.refresh_token, resource: 'https://api.example' });
  assert.equal(widened.statusCode, 400);
  assert.equal(widened.json().error, 'invalid_target');
  const plain = await token(s.server, { grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: first.refresh_token });
  assert.equal(decodeJwt(plain.json().access_token).aud, 'conf');
  await done(s);
});

test('refresh revalidates the resource against the client allow-list', async () => {
  for (const repeat of [false, true]) {
    const s = await setup();
    const first = (await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, { client_secret: SECRET, resource: 'https://api.example' })).json();
    const c = (await s.store.getClient('conf'))!;
    await s.store.saveClient({ ...c, resources: [] });
    const res = await token(s.server, {
      grant_type: 'refresh_token', client_id: 'conf', client_secret: SECRET, refresh_token: first.refresh_token,
      ...(repeat ? { resource: 'https://api.example' } : {}),
    });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_target');
    await done(s);
  }
});

test('userinfo rejects an access token addressed to another API', async () => {
  const s = await setup();
  const body = (await exchangeCode(s.server, { client_id: 'conf', scope: 'openid' }, { client_secret: SECRET, resource: 'https://api.example' })).json();
  assert.equal(decodeJwt(body.access_token).aud, 'https://api.example');
  const ui = await s.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${body.access_token}` } });
  assert.equal(ui.statusCode, 401);
  assert.equal(ui.json().error, 'invalid_token');
  const plain = (await exchangeCode(s.server, { client_id: 'conf', scope: 'openid' }, { client_secret: SECRET })).json();
  const ok = await s.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${plain.access_token}` } });
  assert.equal(ok.statusCode, 200);
  await done(s);
});

test('discovery advertises access token signing algorithms', async () => {
  const s = await setup();
  const doc = (await s.server.inject({ method: 'GET', url: '/.well-known/openid-configuration' })).json();
  assert.deepEqual(doc.access_token_signing_alg_values_supported, ['ES256']);
  await done(s);
});

// -- Grant cascade --

async function authorizeCode(server: FastifyInstance, clientId: string): Promise<string> {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CB, scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'st-1',
  });
  const res = await server.inject({ method: 'GET', url: `/oauth/authorize?${q.toString()}` });
  assert.equal(res.statusCode, 302);
  return new URL(res.headers.location as string).searchParams.get('code')!;
}

function redeemCode(server: FastifyInstance, code: string) {
  return token(server, {
    grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: 'conf', client_secret: SECRET,
  });
}

const confAuth = { client_id: 'conf', client_secret: SECRET };

async function accessTokenState(s: Awaited<ReturnType<typeof setup>>, at: string) {
  const ui = await s.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${at}` } });
  const intro = await introspect(s.server, at, 'access_token', confAuth);
  return { userinfo: ui.statusCode, active: intro.json().active as boolean };
}

test('authorization code replay revokes the tokens issued from it', async () => {
  const s = await setup();
  const code = await authorizeCode(s.server, 'conf');
  const first = await redeemCode(s.server, code);
  assert.equal(first.statusCode, 200);
  assert.deepEqual(await accessTokenState(s, first.json().access_token), { userinfo: 200, active: true });

  const again = await redeemCode(s.server, code);
  assert.equal(again.statusCode, 400);
  assert.equal(again.json().error, 'invalid_grant');

  assert.deepEqual(await accessTokenState(s, first.json().access_token), { userinfo: 401, active: false });
  const rot = await token(s.server, { grant_type: 'refresh_token', refresh_token: first.json().refresh_token, ...confAuth });
  assert.equal(rot.statusCode, 400);
  assert.equal(rot.json().error, 'invalid_grant');
  await done(s);
});

test('authorization code replay leaves other grants of the same user untouched', async () => {
  const s = await setup();
  const one = await redeemCode(s.server, await authorizeCode(s.server, 'conf'));
  const code2 = await authorizeCode(s.server, 'conf');
  assert.equal((await redeemCode(s.server, code2)).statusCode, 200);
  assert.equal((await redeemCode(s.server, code2)).statusCode, 400);
  assert.deepEqual(await accessTokenState(s, one.json().access_token), { userinfo: 200, active: true });
  assert.equal((await token(s.server, { grant_type: 'refresh_token', refresh_token: one.json().refresh_token, ...confAuth })).statusCode, 200);
  await done(s);
});

test('refresh replay revokes access tokens issued from the family', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const rt1 = first.json().refresh_token;
  const rot = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt1, ...confAuth });
  assert.equal(rot.statusCode, 200);
  const at2 = rot.json().access_token;
  assert.deepEqual(await accessTokenState(s, at2), { userinfo: 200, active: true });

  const replay = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt1, ...confAuth });
  assert.equal(replay.statusCode, 400);
  assert.deepEqual(await accessTokenState(s, at2), { userinfo: 401, active: false });
  assert.deepEqual(await accessTokenState(s, first.json().access_token), { userinfo: 401, active: false });
  await done(s);
});

test('revoking a refresh token revokes its access tokens', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const { access_token: at, refresh_token: rt } = first.json();
  const res = await revoke(s.server, rt, 'refresh_token', confAuth);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body, '');
  assert.deepEqual(await accessTokenState(s, at), { userinfo: 401, active: false });
  await done(s);
});

for (const type of ['access_token', 'refresh_token'] as const) {
  for (const hint of [undefined, 'access_token', 'refresh_token']) {
    test(`cross-client revocation of ${type} with hint ${hint ?? 'absent'} preserves the grant`, async (t) => {
      const s = await setup();
      t.after(() => done(s));
      const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
      assert.equal(first.statusCode, 200);
      const pair = first.json();
      const live = { userinfo: 200, active: true };
      assert.deepEqual(await accessTokenState(s, pair.access_token), live);
      assert.ok(await s.store.getRefreshToken(refreshTokenId(pair.refresh_token), 1_000_000));

      const res = await revoke(s.server, pair[type], hint, otherAuth);
      assert.equal(res.statusCode, 400);
      assert.deepEqual(res.json(), { error: 'invalid_request' });
      assert.deepEqual(await accessTokenState(s, pair.access_token), live);
      const rotated = await token(s.server, { grant_type: 'refresh_token', refresh_token: pair.refresh_token, ...confAuth });
      assert.equal(rotated.statusCode, 200);
      assert.deepEqual(await accessTokenState(s, rotated.json().access_token), live);
    });
  }

  test(`revocation of ${type} is idempotent for the owner and other clients after revocation or expiry`, async (t) => {
    const s = await setup();
    t.after(() => done(s));
    const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
    const expired = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
    assert.equal(first.statusCode, 200);
    assert.equal(expired.statusCode, 200);
    for (const auth of [confAuth, confAuth, otherAuth]) {
      const res = await revoke(s.server, first.json()[type], type, auth);
      assert.equal(res.statusCode, 200);
      assert.equal(res.body, '');
    }
    s.advance(86_401);
    const res = await revoke(s.server, expired.json()[type], type, otherAuth);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, '');
  });
}

test('cross-client revocation ignores unknown, invalid and rotated-out tokens', async (t) => {
  const s = await setup();
  t.after(() => done(s));
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const { access_token: at, refresh_token: rt } = first.json();
  const rotated = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt, ...confAuth });
  assert.equal(rotated.statusCode, 200);
  for (const value of ['unknown', forgeUnsigned(decodeJwt(at))]) {
    const res = await revoke(s.server, value, undefined, otherAuth);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, '');
  }
  for (const hint of [undefined, 'refresh_token', 'access_token']) {
    const res = await revoke(s.server, rt, hint, otherAuth);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, '');
  }
  assert.deepEqual(await accessTokenState(s, at), { userinfo: 200, active: true });
  const next = await token(s.server, { grant_type: 'refresh_token', refresh_token: rotated.json().refresh_token, ...confAuth });
  assert.equal(next.statusCode, 200);
});

test('cross-client revocation guards legacy store lookups omitting consumedAt without breaking rotation, owner revocation, or replay detection', async (t) => {
  const stripConsumedAt = (store: SqliteStore): Store => new Proxy(store, {
    get(target, prop, receiver) {
      if (prop === 'getRefreshToken') {
        return async (jti: string, now: number) => {
          const rec = await target.getRefreshToken(jti, now);
          if (!rec) return null;
          const legacy = { ...rec } as Record<string, unknown>;
          delete legacy.consumedAt;
          return legacy;
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  const s = await setup({ wrapStore: stripConsumedAt });
  t.after(() => done(s));

  // Grant 1: rotated-out refresh token under legacy lookup omitting consumedAt must
  // return empty 200 across every hint path and leave the successor grant untouched.
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  assert.equal(first.statusCode, 200);
  const { access_token: at1, refresh_token: rt1 } = first.json();
  const rotated = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt1, ...confAuth });
  assert.equal(rotated.statusCode, 200);
  const { access_token: at2, refresh_token: rt2 } = rotated.json();
  assert.equal((await s.store.getRefreshToken(refreshTokenId(rt1), 1_000_000))?.consumedAt, 1_000_000);
  assert.equal((await s.store.getRefreshToken(refreshTokenId(rt2), 1_000_000))?.consumedAt, null);

  for (const hint of [undefined, 'refresh_token', 'access_token']) {
    const res = await revoke(s.server, rt1, hint, otherAuth);
    assert.equal(res.statusCode, 200, `expected 200 for hint ${String(hint)}`);
    assert.equal(res.body, '');
  }
  const live = { userinfo: 200, active: true };
  assert.deepEqual(await accessTokenState(s, at1), live);
  assert.deepEqual(await accessTokenState(s, at2), live);
  assert.equal((await s.store.getRefreshToken(refreshTokenId(rt2), 1_000_000))?.consumedAt, null);

  // Successor refresh token remains usable after the foreign revocation attempts.
  const next = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt2, ...confAuth });
  assert.equal(next.statusCode, 200);
  assert.deepEqual(await accessTokenState(s, next.json().access_token), live);

  // Replay detection remains active when the owner replays the rotated-out token.
  const replay = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt1, ...confAuth });
  assert.equal(replay.statusCode, 400);
  assert.equal(replay.json().error, 'invalid_grant');
  assert.equal(await s.store.getRefreshToken(refreshTokenId(next.json().refresh_token), 1_000_000), null);

  // Grant 2: indeterminate unconsumed lookup from a legacy store does not mutate the
  // owner grant on foreign revocation, while the original owner can still revoke it.
  const second = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  assert.equal(second.statusCode, 200);
  const { access_token: atB, refresh_token: rtB } = second.json();
  const foreignUnconsumed = await revoke(s.server, rtB, 'refresh_token', otherAuth);
  assert.equal(foreignUnconsumed.statusCode, 200);
  assert.equal(foreignUnconsumed.body, '');
  assert.deepEqual(await accessTokenState(s, atB), live);

  const ownerRevoke = await revoke(s.server, rtB, 'refresh_token', confAuth);
  assert.equal(ownerRevoke.statusCode, 200);
  assert.equal(ownerRevoke.body, '');
  assert.deepEqual(await accessTokenState(s, atB), { userinfo: 401, active: false });
  assert.equal(await s.store.getRefreshToken(refreshTokenId(rtB), 1_000_000), null);
});

test('cross-client revocation treats tokens of a disabled owner as inactive without mutating the grant', async (t) => {
  const s = await setup();
  t.after(() => done(s));
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  assert.equal(first.statusCode, 200);
  const { access_token: at, refresh_token: rt } = first.json();

  const owner = (await s.store.getClient('conf'))!;
  await s.store.saveClient({ ...owner, enabled: false });

  // Authentication rules are unchanged: a disabled owner cannot authenticate to /oauth/revoke.
  const ownerAttempt = await revoke(s.server, at, 'access_token', confAuth);
  assert.equal(ownerAttempt.statusCode, 401);
  assert.equal(ownerAttempt.json().error, 'invalid_client');

  // Foreign confidential caller gets empty 200 (token is inactive while owner is disabled)
  // and the stored grant is not mutated.
  for (const [value, hint] of [[at, undefined], [at, 'access_token'], [rt, undefined], [rt, 'refresh_token'], [rt, 'access_token']] as const) {
    const res = await revoke(s.server, value, hint, otherAuth);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, '');
  }

  // Re-enabling the owner proves neither token nor grant was revoked or mutated.
  await s.store.saveClient({ ...owner, enabled: true });
  assert.deepEqual(await accessTokenState(s, at), { userinfo: 200, active: true });
  const rotated = await token(s.server, { grant_type: 'refresh_token', refresh_token: rt, ...confAuth });
  assert.equal(rotated.statusCode, 200);
  assert.deepEqual(await accessTokenState(s, rotated.json().access_token), { userinfo: 200, active: true });
});

test('revocation does not disclose token activity to a public client identified by ID alone', async (t) => {
  const s = await setup();
  t.after(() => done(s));
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const { access_token: at, refresh_token: rt } = first.json();
  for (const value of [at, rt, 'unknown']) {
    const res = await revoke(s.server, value, undefined, { client_id: 'pub' });
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, '');
  }
  assert.deepEqual(await accessTokenState(s, at), { userinfo: 200, active: true });
  assert.equal((await token(s.server, { grant_type: 'refresh_token', refresh_token: rt, ...confAuth })).statusCode, 200);
});

test('revocation distinguishes invalid credentials and duplicate parameters from ownership errors', async (t) => {
  const s = await setup();
  t.after(() => done(s));
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const at = first.json().access_token;
  const badAuth = await revoke(s.server, at, 'access_token', { ...otherAuth, client_secret: 'wrong' });
  assert.equal(badAuth.statusCode, 401);
  assert.equal(badAuth.json().error, 'invalid_client');
  const form = new URLSearchParams({ ...confAuth, token: at });
  form.append('token', at);
  const duplicate = await s.server.inject({
    method: 'POST', url: '/oauth/revoke', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: form.toString(),
  });
  assert.equal(duplicate.statusCode, 400);
  assert.equal(duplicate.json().error, 'invalid_request');
  assert.deepEqual(await accessTokenState(s, at), { userinfo: 200, active: true });
});

test('concurrent authorization code redemption leaves no live token from a replayed code', async () => {
  const s = await setup();
  const code = await authorizeCode(s.server, 'conf');
  const results = await Promise.all([redeemCode(s.server, code), redeemCode(s.server, code), redeemCode(s.server, code)]);
  for (const r of results) {
    if (r.statusCode !== 200) continue;
    assert.deepEqual(await accessTokenState(s, r.json().access_token), { userinfo: 401, active: false });
    const rot = await token(s.server, { grant_type: 'refresh_token', refresh_token: r.json().refresh_token, ...confAuth });
    assert.equal(rot.statusCode, 400);
  }
  await done(s);
});

test('wrong-client authorization code replay does not revoke the issuing client tokens', async () => {
  const s = await setup();
  const otherSecret = 'another-confidential-secret-value';
  await s.store.saveClient({
    clientId: 'conf-2', clientSecretHash: await hashClientSecret(otherSecret),
    redirectUris: [CB], grantTypes: ['authorization_code', 'refresh_token'],
    scopes: ['openid', 'read', 'write'], enabled: true,
  });
  const code = await authorizeCode(s.server, 'conf');
  const first = await redeemCode(s.server, code);
  assert.equal(first.statusCode, 200);
  assert.deepEqual(await accessTokenState(s, first.json().access_token), { userinfo: 200, active: true });

  const wrongClient = await token(s.server, {
    grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: 'conf-2', client_secret: otherSecret,
  });
  assert.equal(wrongClient.statusCode, 400);
  assert.deepEqual(await accessTokenState(s, first.json().access_token), { userinfo: 200, active: true });
  await done(s);
});

test('concurrent refresh rotation leaves no live token once the grant is revoked', async () => {
  const s = await setup();
  const first = await exchangeCode(s.server, { client_id: 'conf', scope: 'read' }, confAuth);
  const rt = first.json().refresh_token;
  const results = await Promise.all([1, 2, 3].map(() => token(s.server, { grant_type: 'refresh_token', refresh_token: rt, ...confAuth })));
  assert.ok(results.some((r) => r.statusCode === 400));
  for (const r of results) {
    if (r.statusCode !== 200) continue;
    assert.deepEqual(await accessTokenState(s, r.json().access_token), { userinfo: 401, active: false });
    const rot = await token(s.server, { grant_type: 'refresh_token', refresh_token: r.json().refresh_token, ...confAuth });
    assert.equal(rot.statusCode, 400);
  }
  await done(s);
});

// -- RFC 8707 resource indicators (D-T11-1 Option A) --

function authorizeWithResources(server: FastifyInstance, clientId: string, resources: string[], extra: Record<string, string> = {}) {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CB, scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'st-1', ...extra,
  });
  for (const r of resources) q.append('resource', r);
  return server.inject({ method: 'GET', url: `/oauth/authorize?${q.toString()}` });
}

async function grantWithResources(
  server: FastifyInstance,
  clientId: string,
  resources: string[],
  extraToken: Record<string, string> = {},
  secret: string | null = clientId === 'conf' || clientId === 'multi' ? SECRET : null,
) {
  const authz = await authorizeWithResources(server, clientId, resources);
  assert.equal(authz.statusCode, 302);
  const code = new URL(authz.headers.location as string).searchParams.get('code')!;
  return token(server, {
    grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: clientId, ...(secret ? { client_secret: secret } : {}), ...extraToken,
  });
}

test('isValidResourceUri accepts RFC 8707 URIs and rejects malformed ones', async () => {
  const { isValidResourceUri } = await import('../src/resource-indicator.js');
  for (const v of ['https://api.example.com/', 'http://127.0.0.1:8080/api?v=1', 'urn:example:api', 'mailto:user@example.com']) {
    assert.equal(isValidResourceUri(v), true, `accept ${v}`);
  }
  for (const v of ['', '/relative/path', 'not a uri', 'https://api.example/#frag', 'https:', 'https://',
    'urn:', 'urn::', 'https://api.example/ with space', `https://api.example/${'x'.repeat(2031)}`]) {
    assert.equal(isValidResourceUri(v), false, `reject ${v.slice(0, 30)}`);
  }
});

test('authorization code binds multiple resources to one aud array, deduplicated in order', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'multi', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token'], scopes: ['read'], enabled: true,
    resources: ['https://a.example/', 'https://b.example/'],
  });
  const granted = await grantWithResources(s.server, 'multi',
    ['https://a.example/', 'https://b.example/', 'https://a.example/']);
  assert.equal(granted.statusCode, 200);
  assert.deepEqual(decodeJwt(granted.json().access_token).aud, ['https://a.example/', 'https://b.example/']);

  const authz = await authorizeWithResources(s.server, 'multi', ['https://a.example/', 'https://b.example/']);
  const code = new URL(authz.headers.location as string).searchParams.get('code')!;
  const inherited = await token(s.server, {
    grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: 'multi', client_secret: SECRET,
  });
  assert.equal(inherited.statusCode, 200);
  assert.deepEqual(decodeJwt(inherited.json().access_token).aud, ['https://a.example/', 'https://b.example/']);

  // Token-only resource narrows the authorization; a mismatch rolls back without burning the code.
  const codeAuthz = await authorizeWithResources(s.server, 'multi', ['https://a.example/', 'https://b.example/']);
  const code2 = new URL(codeAuthz.headers.location as string).searchParams.get('code')!;
  const wrong = await token(s.server, {
    grant_type: 'authorization_code', code: code2, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: 'multi', client_secret: SECRET, resource: 'https://c.example/',
  });
  assert.equal(wrong.statusCode, 400);
  assert.equal(wrong.json().error, 'invalid_target');
  const retry = await token(s.server, {
    grant_type: 'authorization_code', code: code2, redirect_uri: CB, code_verifier: VERIFIER,
    client_id: 'multi', client_secret: SECRET, resource: 'https://b.example/',
  });
  assert.equal(retry.statusCode, 200);
  assert.equal(decodeJwt(retry.json().access_token).aud, 'https://b.example/');
  await done(s);
});

test('client_credentials multi-resource: aud array, dedup, >16 rejected, undefined means open URI', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'open', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['client_credentials'], scopes: ['read'], enabled: true,
  });
  const ok = await token(s.server, {
    grant_type: 'client_credentials', client_id: 'open', client_secret: SECRET, scope: 'read',
    resource: 'https://a.example/',
  });
  assert.equal(ok.statusCode, 200);
  assert.equal(decodeJwt(ok.json().access_token).aud, 'https://a.example/');

  const raw = new URLSearchParams({
    grant_type: 'client_credentials', client_id: 'open', client_secret: SECRET, scope: 'read',
  });
  for (const r of ['https://a.example/', 'https://b.example/', 'https://a.example/']) raw.append('resource', r);
  const dedup = await s.server.inject({
    method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: raw.toString(),
  });
  assert.equal(dedup.statusCode, 200);
  assert.deepEqual(decodeJwt(dedup.json().access_token).aud, ['https://a.example/', 'https://b.example/']);

  const many = new URLSearchParams({
    grant_type: 'client_credentials', client_id: 'open', client_secret: SECRET, scope: 'read',
  });
  for (let i = 0; i < 17; i++) many.append('resource', `https://api${i}.example/`);
  const over = await s.server.inject({
    method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: many.toString(),
  });
  assert.equal(over.statusCode, 400);
  assert.equal(over.json().error, 'invalid_target');
  await done(s);
});

test('malformed, empty and duplicated non-resource params are refused with the right error', async () => {
  const s = await setup();
  const base = { grant_type: 'client_credentials', client_id: 'open', client_secret: SECRET, scope: 'read' };
  await s.store.saveClient({
    clientId: 'open', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['client_credentials'], scopes: ['read'], enabled: true,
  });
  for (const resource of ['', '/relative', 'https://x/#frag', 'urn:']) {
    const res = await token(s.server, { ...base, resource });
    assert.equal(res.statusCode, 400, resource);
    assert.equal(res.json().error, 'invalid_target');
  }
  const dupScope = await s.server.inject({
    method: 'POST', url: '/oauth/token', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'grant_type=client_credentials&client_id=open&client_secret=x&scope=read&scope=write',
  });
  assert.equal(dupScope.statusCode, 400);
  assert.equal(dupScope.json().error, 'invalid_request');

  const q = new URLSearchParams({
    response_type: 'code', client_id: 'conf', redirect_uri: CB, scope: 'read',
    code_challenge: CHALLENGE, code_challenge_method: 'S256',
  });
  q.append('scope', 'write'); q.append('scope', 'read');
  const authz = await s.server.inject({ method: 'GET', url: `/oauth/authorize?${q.toString()}` });
  assert.equal(authz.statusCode, 400);
  assert.equal(authz.json().error, 'invalid_request');

  // Disallowed resource on authorize is delivered through the trusted redirect.
  const disallowed = await authorizeWithResources(s.server, 'conf', ['https://other.example/']);
  assert.equal(disallowed.statusCode, 302);
  const err = new URL(disallowed.headers.location as string).searchParams;
  assert.equal(err.get('error'), 'invalid_target');
  assert.equal(err.get('state'), 'st-1');
  assert.ok(err.get('iss'));
  await done(s);
});

test('refresh narrows multi-resource grants without widening or burning the token on refusal', async () => {
  const s = await setup();
  await s.store.saveClient({
    clientId: 'multi', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token'], scopes: ['read'], enabled: true,
    resources: ['https://a.example/', 'https://b.example/'],
  });
  const first = (await grantWithResources(s.server, 'multi',
    ['https://a.example/', 'https://b.example/'])).json();
  const narrowed = await token(s.server, {
    grant_type: 'refresh_token', client_id: 'multi', client_secret: SECRET,
    refresh_token: first.refresh_token, resource: 'https://a.example/',
  });
  assert.equal(narrowed.statusCode, 200);
  assert.equal(decodeJwt(narrowed.json().access_token).aud, 'https://a.example/');

  // The rotated RT keeps the whole authorized set, so a later refresh may pick the other target.
  const other = await token(s.server, {
    grant_type: 'refresh_token', client_id: 'multi', client_secret: SECRET,
    refresh_token: narrowed.json().refresh_token, resource: 'https://b.example/',
  });
  assert.equal(other.statusCode, 200);
  assert.equal(decodeJwt(other.json().access_token).aud, 'https://b.example/');

  const widening = await token(s.server, {
    grant_type: 'refresh_token', client_id: 'multi', client_secret: SECRET,
    refresh_token: other.json().refresh_token, resource: 'https://c.example/',
  });
  assert.equal(widening.statusCode, 400);
  assert.equal(widening.json().error, 'invalid_target');
  const again = await token(s.server, {
    grant_type: 'refresh_token', client_id: 'multi', client_secret: SECRET,
    refresh_token: other.json().refresh_token,
  });
  assert.equal(again.statusCode, 200);

  // A client switched to resources: [] can no longer refresh its bound grant.
  await s.store.saveClient({
    clientId: 'multi', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['authorization_code', 'refresh_token'], scopes: ['read'], enabled: true, resources: [],
  });
  const blocked = await token(s.server, {
    grant_type: 'refresh_token', client_id: 'multi', client_secret: SECRET,
    refresh_token: again.json().refresh_token,
  });
  assert.equal(blocked.statusCode, 400);
  assert.equal(blocked.json().error, 'invalid_target');
  await done(s);
});

test('resource-bound tokens are refused by userinfo and JWT introspection', async () => {
  const s = await setup();
  const body = (await grantWithResources(s.server, 'conf', ['https://api.example'])).json();
  const ui = await s.server.inject({
    method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${body.access_token}` },
  });
  assert.equal(ui.statusCode, 401);
  const intro = await s.server.inject({
    method: 'POST', url: '/oauth/introspect',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/token-introspection+jwt' },
    payload: new URLSearchParams({ token: body.access_token, token_type_hint: 'access_token', ...confAuth }).toString(),
  });
  assert.equal(intro.statusCode, 200);
  const ti = decodeJwt(intro.body).token_introspection as { active: boolean };
  assert.equal(ti.active, false);
  await done(s);
});

test('DCR clients (no resources metadata) use the RFC 8707 open-URI default', async () => {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const server = buildServer({
    store, signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'user-1', consent: consentAll('user-1'), dynamicRegistration: true,
    registrationPolicy: { allowedScopes: ['openid', 'read'] },
  });
  const reg = await server.inject({
    method: 'POST', url: '/connect/register',
    headers: { 'content-type': 'application/json' },
    payload: JSON.stringify({ redirect_uris: [CB], grant_types: ['authorization_code', 'refresh_token'], scope: 'openid read', token_endpoint_auth_method: 'client_secret_post' }),
  });
  assert.equal(reg.statusCode, 201, reg.body);
  const { client_id: clientId, client_secret: clientSecret } = reg.json();
  const record = await store.getClient(clientId);
  assert.ok(record);
  assert.equal(record!.resources, undefined);

  const granted = await grantWithResources(server, clientId, ['https://dcr.example/'], {}, clientSecret);
  assert.equal(granted.statusCode, 200, granted.body);
  assert.equal(decodeJwt(granted.json().access_token).aud, 'https://dcr.example/');

  const malformed = await authorizeWithResources(server, clientId, ['not a uri']);
  assert.equal(malformed.statusCode, 302);
  assert.equal(new URL(malformed.headers.location as string).searchParams.get('error'), 'invalid_target');
  await server.close();
  await store.close();
});
