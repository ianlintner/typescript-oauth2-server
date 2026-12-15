import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { decodeProtectedHeader } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { createBackchannelLogoutHandler } from '../src/backchannel-logout.js';
import { ACCESS_TOKEN_TYP, consentAll } from '../src/oauth.js';
import type { Clock, Signer } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { createKeyringSigner } from '../src/signer.js';
import { verifyOwnJwt } from '../src/own-jwt.js';
import { SqliteStore } from '../src/sqlite-store.js';

const ISSUER = 'http://localhost:8080';
const T0 = 1_000_000;
const SECRET = 'alg-agility-client-secret';
const basic = (id: string) => `Basic ${Buffer.from(`${id}:${SECRET}`).toString('base64')}`;

function pemFor(alg: string): string {
  let privateKey;
  if (alg.startsWith('RS') || alg.startsWith('PS')) {
    privateKey = generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey;
  } else if (alg === 'EdDSA') {
    privateKey = generateKeyPairSync('ed25519').privateKey;
  } else {
    privateKey = generateKeyPairSync('ec', {
      namedCurve: alg === 'ES256' ? 'prime256v1' : alg === 'ES384' ? 'secp384r1' : 'secp521r1',
    }).privateKey;
  }
  return privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
}

async function setup(entries: Array<{ kid: string; alg: string; privateKeyPem: string }>, defaultAlg: string) {
  const signer = await createKeyringSigner(entries, defaultAlg);
  const store = new SqliteStore(':memory:');
  await store.init();
  const secretHash = await hashClientSecret(SECRET);
  await store.saveClient({
    clientId: 'a', clientSecretHash: secretHash, redirectUris: [], grantTypes: ['client_credentials', 'urn:ietf:params:oauth:grant-type:token-exchange'],
    scopes: ['read', 'openid'], enabled: true,
  });
  const clock: Clock = { now: () => T0 };
  const server = buildServer({
    store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'u', consent: consentAll('u'),
  });
  const post = (url: string, form: Record<string, string>, headers: Record<string, string> = {}) =>
    server.inject({
      method: 'POST', url,
      headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      payload: new URLSearchParams(form).toString(),
    });
  const issue = async (): Promise<string> => {
    const res = await post('/oauth/token', { grant_type: 'client_credentials', scope: 'read' }, { authorization: basic('a') });
    assert.equal(res.statusCode, 200, res.body);
    return res.json().access_token as string;
  };
  /** A server-signed, recorded user token (client_credentials tokens are not accepted at userinfo). */
  const mintUserToken = async (): Promise<string> => {
    const jti = `u-${Date.now()}`;
    const token = await signer.sign({
      iss: ISSUER, sub: 'u', aud: 'a', client_id: 'a', scope: 'read',
      iat: T0, exp: T0 + 3600, jti,
    }, { typ: ACCESS_TOKEN_TYP });
    await store.saveAccessToken({
      jti, clientId: 'a', subject: 'u', scope: 'read', expiresAt: T0 + 3600, revokedAt: null, tokenHash: null,
    });
    return token;
  };
  const mintIdToken = async (): Promise<string> => {
    const jti = `id-${Date.now()}`;
    return signer.sign({
      iss: ISSUER, sub: 'u', aud: 'a', nonce: 'n', jti, iat: T0, exp: T0 + 3600,
    }, { typ: 'JWT' });
  };
  return { server, store, signer: signer as Signer, post, issue, mintUserToken, mintIdToken };
}

for (const { name, entries, defaultAlg } of [
  { name: 'RS256 default', entries: [{ kid: 'rsa', alg: 'RS256', privateKeyPem: pemFor('RS256') }], defaultAlg: 'RS256' },
  {
    name: 'multi-key with ES256 not first',
    entries: [
      { kid: 'rsa', alg: 'RS256', privateKeyPem: pemFor('RS256') },
      { kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') },
    ],
    defaultAlg: 'ES256',
  },
]) {
  test(`server verifies its own JWTs end to end: ${name}`, async () => {
    const c = await setup(entries, defaultAlg);
    try {
      const token = await c.issue();
      assert.equal(decodeProtectedHeader(token).alg, defaultAlg);
      const userToken = await c.mintUserToken();

      const userinfo = await c.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${userToken}` } });
      assert.equal(userinfo.statusCode, 200, userinfo.body);
      assert.equal(userinfo.json().sub, 'u');

      const introspect = await c.post('/oauth/introspect', { token: userToken }, { authorization: basic('a') });
      assert.equal(introspect.statusCode, 200, introspect.body);
      assert.equal(introspect.json().active, true);

      const idToken = await c.mintIdToken();
      const logout = await c.server.inject({ method: 'GET', url: `/oauth/logout?id_token_hint=${encodeURIComponent(idToken)}` });
      assert.notEqual(logout.statusCode, 400, logout.body);

      const revocation = await c.post('/oauth/revoke', { token: userToken }, { authorization: basic('a') });
      assert.equal(revocation.statusCode, 200, revocation.body);
      const afterRevoke = await c.post('/oauth/introspect', { token: userToken }, { authorization: basic('a') });
      assert.equal(afterRevoke.json().active, false);
    } finally {
      await c.server.close();
      await c.store.close();
    }
  });
}

test('removed client signing key fails issuance and exchange, but logout remains best effort', async () => {
  const c = await setup([{ kid: 'ec', alg: 'ES384', privateKeyPem: pemFor('ES384') }], 'ES384');
  try {
    const token = await c.issue();
    const client = await c.store.getClient('a');
    assert.ok(client);
    await c.store.saveClient({ ...client, defaultSigningAlg: 'ML-DSA-65', backchannelLogoutUri: 'https://app.example/logout' });
    const failures: unknown[] = [];
    const delivered: string[] = [];
    const logout = createBackchannelLogoutHandler({
      store: c.store, signer: c.signer, clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER,
      sender: async (uri) => { delivered.push(uri); }, onFailure: (err) => failures.push(err),
    });
    await logout({ clients: ['a'], sub: 'u', sid: null });
    const issue = await c.post('/oauth/token', { grant_type: 'client_credentials', scope: 'read' }, { authorization: basic('a') });
    const exchange = await c.post('/oauth/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: token,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    }, { authorization: basic('a') });
    assert.deepEqual([issue.statusCode, exchange.statusCode, delivered], [500, 500, []]);
    for (const res of [issue, exchange]) assert.deepEqual(res.json(), { error: 'server_error' });
    assert.equal(failures.length, 1);
    assert.match(String(failures[0]), /no configured signing key for alg "ML-DSA-65"/);
  } finally { await c.server.close(); await c.store.close(); }
});

test('discovery advertises the configured signing algorithms', async () => {
  const c = await setup([
    { kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') },
    { kid: 'rsa', alg: 'RS384', privateKeyPem: pemFor('RS384') },
  ], 'RS384');
  try {
    const discovery = await c.server.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    assert.equal(discovery.statusCode, 200);
    assert.deepEqual(discovery.json().id_token_signing_alg_values_supported, ['ES256', 'RS384']);
    assert.deepEqual(discovery.json().access_token_signing_alg_values_supported, ['ES256', 'RS384']);
  } finally {
    await c.server.close();
    await c.store.close();
  }
});

test('own-JWT verification refuses unconfigured algs and unknown kids', async () => {
  const signer = await createKeyringSigner([{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }], 'ES256');
  const token = await signer.sign({ sub: 'u', iss: ISSUER }, { typ: 'JWT' });
  const parts = token.split('.');
  const unsupported = `${Buffer.from(JSON.stringify({ alg: 'HS256', kid: 'ec', typ: 'JWT' })).toString('base64url')}.${parts[1]}.${parts[2]}`;
  await assert.rejects(
    verifyOwnJwt(signer, unsupported, { issuer: ISSUER, typ: 'JWT', currentDate: new Date(T0 * 1000) }),
    /not configured/,
  );
  // A forged header kid is refused even when the alg is configured.
  const forged = `${Buffer.from(JSON.stringify({ alg: 'ES256', kid: 'unknown', typ: 'JWT' })).toString('base64url')}.${parts[1]}.${parts[2]}`;
  await assert.rejects(
    verifyOwnJwt(signer, forged, { issuer: ISSUER, typ: 'JWT', currentDate: new Date(T0 * 1000) }),
    /not published/,
  );
  // The genuine token still verifies.
  const payload = await verifyOwnJwt(signer, token, { issuer: ISSUER, typ: 'JWT', currentDate: new Date(T0 * 1000) });
  assert.equal(payload.sub, 'u');
});

test('token exchange verifies server-issued access tokens with a non-ES256 keyring', async () => {
  const c = await setup([{ kid: 'rsa', alg: 'RS256', privateKeyPem: pemFor('RS256') }], 'RS256');
  try {
    const token = await c.issue();
    const res = await c.post('/oauth/token', {
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: token,
      subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    }, { authorization: basic('a') });
    assert.equal(res.statusCode, 200, res.body);
    assert.equal(decodeProtectedHeader(res.json().access_token).alg, 'RS256');
  } finally {
    await c.server.close();
    await c.store.close();
  }
});
