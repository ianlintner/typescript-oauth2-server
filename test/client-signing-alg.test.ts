// T-ALG ticket 4: per-client ID-token signing algorithm (D-TALG-5).
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify, SignJWT } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { buildLogoutToken, createBackchannelLogoutHandler } from '../src/backchannel-logout.js';
import { TOKEN_EXCHANGE_GRANT_TYPE } from '../src/token-exchange.js';
import { consentAll, JWT_BEARER_GRANT_TYPE, sha256Hex } from '../src/oauth.js';
import type { Clock } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { InMemorySessionParticipation, type LogoutContext } from '../src/session.js';
import { refreshTokenId } from '../src/token-digest.js';
import { createKeyringSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { startServer } from '../src/main.js';
import { createServer as createNetServer } from 'node:net';
import { parseSeed, applySeed, assertSeedClientAlgs } from '../src/sut/seed.js';

function pemForAlg(alg: string): string {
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
  return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

const ISSUER = 'http://localhost:8080';
const CB = 'https://app.example/cb';
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = createHash('sha256').update(VERIFIER).digest('base64url');
const SECRET = 'alg-client-secret';

async function makeServer(opts: {
  algs?: string[];
  defaultAlg?: string;
  legacyDefaultAlg?: string;
  clientAlg?: string | null;
  storePath?: string;
  dynamicRegistration?: boolean;
  sessionParticipation?: InMemorySessionParticipation;
  onLogout?: (ctx: LogoutContext) => void;
} = {}) {
  const algs = opts.algs ?? ['ES256', 'ES384', 'PS256'];
  const entries = await Promise.all(algs.map(async (alg) => {
    if (!alg.startsWith('ML-DSA-')) return { kid: alg, alg, privateKeyPem: pemForAlg(alg) };
    const { privateKey } = await generateKeyPair(alg, { extractable: true });
    return { kid: alg, alg, privateJwk: { ...await exportJWK(privateKey), alg } };
  }));
  const signer = await createKeyringSigner(entries, opts.defaultAlg ?? 'ES256', undefined, opts.legacyDefaultAlg);
  const store = new SqliteStore(opts.storePath ?? ':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'alg-client', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
    grantTypes: ['authorization_code', 'client_credentials'], scopes: ['openid', 'profile'], enabled: true,
    ...(opts.clientAlg ? { idTokenSignedResponseAlg: opts.clientAlg } : {}),
  });
  const clock: Clock = { now: () => 1_000_000 };
  const server = buildServer({
    store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'alice', consent: consentAll('alice'),
    dynamicRegistration: opts.dynamicRegistration,
    sessionId: opts.sessionParticipation ? () => 'session' : undefined,
    sessionParticipation: opts.sessionParticipation, onLogout: opts.onLogout,
  });
  const exchangeTokens = async (clientId: string, secret = SECRET) => {
    const q = new URLSearchParams({
      response_type: 'code', client_id: clientId, redirect_uri: CB, code_challenge: CHALLENGE,
      code_challenge_method: 'S256', scope: 'openid', state: 's',
    });
    const auth = await server.inject({ method: 'GET', url: `/oauth/authorize?${q}` });
    assert.equal(auth.statusCode, 302, auth.body);
    const code = new URL(auth.headers.location as string).searchParams.get('code');
    assert.ok(code);
    const tok = await server.inject({
      method: 'POST', url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${clientId}:${secret}`).toString('base64')}` },
      payload: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CB, code_verifier: VERIFIER }).toString(),
    });
    assert.equal(tok.statusCode, 200, tok.body);
    return tok.json<{ id_token: string; access_token: string }>();
  };
  const exchangeIdToken = async (clientId = 'alg-client') => (await exchangeTokens(clientId)).id_token;
  return { server, store, signer, exchangeIdToken, exchangeTokens };
}

const mixed = { algs: ['ML-DSA-65', 'ES256', 'ES384'], defaultAlg: 'ML-DSA-65', legacyDefaultAlg: 'ES256' };
type Server = Awaited<ReturnType<typeof makeServer>>;

function redeem(s: Server, form: Record<string, string>) {
  return s.server.inject({
    method: 'POST', url: '/oauth/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({ client_id: 'rp', client_secret: SECRET, ...form }).toString(),
  });
}

for (const grant of ['device access', 'device ID', 'JWT bearer']) {
  test(`${grant} signing failure leaves no tokens and permits exactly one retry after key restoration`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'signing-retry-'));
    const storePath = join(dir, 'retry.db');
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const s = await makeServer({ storePath, algs: ['ES256', 'ES384'] });
    let form: Record<string, string>;
    try {
      const client = await s.store.getClient('alg-client');
      assert.ok(client);
      await s.store.saveClient({
        ...client, clientId: 'rp', grantTypes: ['device_code', 'refresh_token', JWT_BEARER_GRANT_TYPE],
        ...(grant === 'device ID' ? { idTokenSignedResponseAlg: 'ML-DSA-65' } : { defaultSigningAlg: 'ML-DSA-65' }),
      });
      if (grant === 'JWT bearer') {
        const issuer = 'https://idp.example';
        const key = await generateKeyPair('ES256');
        await s.store.saveTrustedIssuer({
          id: 'external', issuer, jwks: { keys: [{ ...await exportJWK(key.publicKey), kid: 'external' }] },
          allowedAudiences: [], subjectMapping: 'sub', allowedClientIds: [], enabled: true,
          createdAt: 1_000_000, updatedAt: 1_000_000,
        });
        const assertion = await new SignJWT({ iss: issuer, aud: ISSUER, sub: 'alice', jti: 'one', iat: 1_000_000, exp: 1_000_060 })
          .setProtectedHeader({ alg: 'ES256', kid: 'external' }).sign(key.privateKey);
        form = { grant_type: JWT_BEARER_GRANT_TYPE, assertion };
      } else {
        await s.store.saveDeviceCode({
          deviceCodeHash: sha256Hex('device'), userCodeHash: sha256Hex('user'), clientId: 'rp',
          scope: 'openid', expiresAt: 1_000_060, interval: 5, lastPolledAt: null, status: 'approved', subject: 'alice',
        });
        form = { grant_type: 'device_code', device_code: 'device' };
      }
      const failed = await redeem(s, form);
      assert.equal(failed.statusCode, 500, failed.body);
      assert.equal(failed.json().error, 'server_error');
    } finally { await s.server.close(); await s.store.close(); }
    const db = new DatabaseSync(storePath);
    try {
      assert.equal(db.prepare('SELECT COUNT(*) AS n FROM access_tokens').get()?.n, 0);
      assert.equal(db.prepare('SELECT COUNT(*) AS n FROM refresh_tokens').get()?.n, 0);
    } finally { db.close(); }
    const restored = await makeServer({ ...mixed, storePath });
    try {
      const retry = await redeem(restored, form);
      assert.equal(retry.statusCode, 200, retry.body);
      const replay = await redeem(restored, form);
      assert.equal(replay.statusCode, 400);
      assert.equal(replay.json().error, 'invalid_grant');
    } finally { await restored.server.close(); await restored.store.close(); }
  });
}

for (const grant_type of ['authorization_code', 'refresh_token']) {
  test(`failed ${grant_type} ID signing does not add an RP to logout recipients`, async () => {
    const recipients: string[] = [];
    const sessionParticipation = new InMemorySessionParticipation();
    const s = await makeServer({
      ...mixed, sessionParticipation, onLogout: ({ clients }) => { recipients.push(...clients); },
    });
    try {
      const client = await s.store.getClient('alg-client');
      assert.ok(client);
      const rp = { ...client, clientId: 'rp', grantTypes: ['authorization_code', 'refresh_token'] };
      await s.store.saveClient({ ...rp, idTokenSignedResponseAlg: 'ML-DSA-87' });
      const common = { clientId: 'rp', scope: 'openid', subject: 'alice', sid: 'session', expiresAt: 1_000_060 };
      let form: Record<string, string>;
      if (grant_type === 'authorization_code') {
        await s.store.saveAuthorizationCode({
          ...common, codeHash: sha256Hex('code'), redirectUri: CB, codeChallenge: CHALLENGE,
          consumedAt: null, nonce: null, authTime: null,
        });
        form = { grant_type, code: 'code', redirect_uri: CB, code_verifier: VERIFIER };
      } else {
        await s.store.saveRefreshToken({
          ...common, jti: refreshTokenId('refresh'), family: 'family', parentJti: null, revokedByReplayAt: null, revokedAt: null,
        });
        form = { grant_type, refresh_token: 'refresh' };
      }
      const failed = await redeem(s, form);
      assert.equal(failed.statusCode, 500, failed.body);
      assert.equal(failed.json().error, 'server_error');
      const hint = await s.exchangeIdToken();
      const logout = await s.server.inject({ method: 'GET', url: `/oauth/logout?id_token_hint=${hint}` });
      assert.equal(logout.statusCode, 200, logout.body);
      assert.deepEqual(recipients, ['alg-client']);
      await s.store.saveClient(rp);
      const retry = await redeem(s, form);
      assert.equal(retry.statusCode, 200, retry.body);
      assert.deepEqual(sessionParticipation.clientsFor('session'), ['rp']);
    } finally { await s.server.close(); await s.store.close(); }
  });
}

test('a failed participation hook cannot hide tokens after commit', async () => {
  const sessionParticipation = new InMemorySessionParticipation();
  sessionParticipation.record = () => { throw new Error('session service unavailable'); };
  const s = await makeServer({ ...mixed, sessionParticipation });
  try {
    assert.equal(decodeJwt(await s.exchangeIdToken()).sid, 'session');
  } finally { await s.server.close(); await s.store.close(); }
});

async function issuedAlgs(s: Server, id: string, secret: string) {
  const tokens = await s.exchangeTokens(id, secret);
  const headers = {
    'content-type': 'application/x-www-form-urlencoded',
    authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`,
  };
  const response = await s.server.inject({
    method: 'POST', url: '/oauth/introspect', headers: { ...headers, accept: 'application/token-introspection+jwt' },
    payload: new URLSearchParams({ token: tokens.access_token }).toString(),
  });
  assert.equal(response.statusCode, 200, response.body);
  const jwks = createLocalJWKSet((await s.server.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json());
  const verify = (token: string) => jwtVerify(token, jwks, {
    issuer: ISSUER, audience: id, currentDate: new Date(1_000_000_000),
  });
  const introspection = await verify(response.body);
  assert.equal((introspection.payload.token_introspection as { active: boolean }).active, true);
  return {
    id: (await verify(tokens.id_token)).protectedHeader.alg, access: (await verify(tokens.access_token)).protectedHeader.alg,
    introspection: introspection.protectedHeader.alg,
  };
}

test('empty stored response pins survive SQLite round-trip instead of selecting the fallback', async () => {
  const s = await makeServer(mixed);
  try {
    const client = await s.store.getClient('alg-client');
    assert.ok(client);
    await s.store.saveClient({ ...client, idTokenSignedResponseAlg: '', introspectionSignedResponseAlg: '' });
    const stored = await s.store.getClient(client.clientId);
    assert.deepEqual([stored?.idTokenSignedResponseAlg, stored?.introspectionSignedResponseAlg], ['', '']);
  } finally { await s.server.close(); await s.store.close(); }
});

test('logout handler signs with the client fallback, not either response pin, and rejects an empty fallback', async () => {
  const s = await makeServer({ ...mixed, algs: [...mixed.algs, 'ML-DSA-87', 'ML-DSA-44'] });
  try {
    const client = await s.store.getClient('alg-client');
    assert.ok(client);
    const rp = {
      ...client, defaultSigningAlg: 'ML-DSA-87', backchannelLogoutUri: 'https://app.example/logout',
      idTokenSignedResponseAlg: 'ES384', introspectionSignedResponseAlg: 'ML-DSA-44',
    };
    await s.store.saveClient(rp);
    await s.store.saveClient({ ...rp, clientId: 'invalid', defaultSigningAlg: '' });
    const delivered: string[] = [];
    const failures: string[] = [];
    const logout = createBackchannelLogoutHandler({
      store: s.store, signer: s.signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
      sender: async (_, jwt) => { delivered.push(jwt); }, onFailure: (_, id) => { failures.push(id); },
    });
    await logout({ clients: [rp.clientId, 'invalid'], sub: 'alice', sid: 'session' });
    assert.deepEqual(failures, ['invalid']);
    assert.equal(delivered.length, 1);
    const jwks = createLocalJWKSet((await s.server.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json());
    const { payload } = await jwtVerify(delivered[0]!, jwks, {
      algorithms: ['ML-DSA-87'], issuer: ISSUER, audience: rp.clientId, typ: 'logout+jwt', currentDate: new Date(1_000_000_000),
    });
    assert.equal(payload.sid, 'session');
    assert.deepEqual(await issuedAlgs(s, rp.clientId, SECRET), { id: 'ES384', access: 'ML-DSA-87', introspection: 'ML-DSA-44' });
  } finally { await s.server.close(); await s.store.close(); }
});

for (const migrated of [true, false]) {
  const expected = migrated ? 'ES256' : 'ML-DSA-65';
  test(`${migrated ? 'pre-upgrade' : 'provisioned'} SQLite client keeps ${expected} across token types`, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'signing-upgrade-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const path = join(dir, 'clients.db');
    const old = new SqliteStore(path);
    await old.init();
    const id = 'persisted';
    await old.saveClient({
      clientId: id, clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB], enabled: true,
      scopes: ['openid', 'profile'], grantTypes: ['authorization_code', 'client_credentials', TOKEN_EXCHANGE_GRANT_TYPE],
      backchannelLogoutUri: 'https://app.example/logout', defaultSigningAlg: migrated ? null : expected,
    });
    await old.close();
    if (migrated) {
      const db = new DatabaseSync(path);
      db.exec('ALTER TABLE clients DROP COLUMN default_signing_alg');
      db.close();
    }
    // Neither expected algorithm is the signer's default in its test case.
    const s = await makeServer({ ...mixed, storePath: path, defaultAlg: migrated ? 'ML-DSA-65' : 'ES384' });
    try {
      const issued = await issuedAlgs(s, id, SECRET);
      const post = (form: Record<string, string>) => s.server.inject({
        method: 'POST', url: '/oauth/token', payload: new URLSearchParams(form).toString(),
        headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${id}:${SECRET}`).toString('base64')}` },
      });
      const subject = await post({ grant_type: 'client_credentials', scope: 'profile' });
      assert.equal(subject.statusCode, 200, subject.body);
      const exchanged = await post({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE, subject_token: subject.json().access_token,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      });
      assert.equal(exchanged.statusCode, 200, exchanged.body);
      const delivered: string[] = [];
      const logout = createBackchannelLogoutHandler({
        store: s.store, signer: s.signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER,
        sender: async (_, jwt) => { delivered.push(jwt); },
      });
      await logout({ clients: [id], sub: 'alice', sid: null });
      assert.deepEqual(issued, { id: expected, access: expected, introspection: expected });
      assert.equal(decodeProtectedHeader(exchanged.json().access_token).alg, expected);
      assert.deepEqual(delivered.map((jwt) => decodeProtectedHeader(jwt).alg), [expected]);
    } finally { await s.server.close(); await s.store.close(); }
  });
}

test('pinned ES384 client gets an ES384 ID token whose kid resolves in JWKS', async () => {
  const s = await makeServer({ clientAlg: 'ES384' });
  try {
    const idToken = await s.exchangeIdToken();
    const header = decodeProtectedHeader(idToken);
    assert.equal(header.alg, 'ES384');
    const jwks = (await s.server.inject({ method: 'GET', url: '/.well-known/jwks.json' })).json();
    const key = jwks.keys.find((k: { kid: string }) => k.kid === header.kid);
    assert.ok(key, `JWKS has no key for kid ${header.kid}`);
    assert.equal(key.alg, 'ES384');
    assert.equal(decodeJwt(idToken).aud, 'alg-client');
  } finally { await s.server.close(); await s.store.close(); }
});

test('pinned PS256 client gets PS256; an unpinned client keeps the server default ES256', async () => {
  const s = await makeServer({ clientAlg: 'PS256' });
  try {
    assert.equal(decodeProtectedHeader(await s.exchangeIdToken()).alg, 'PS256');
    // A second, unpinned client uses the same secret and default alg.
    await s.store.saveClient({
      clientId: 'unpinned', clientSecretHash: await hashClientSecret(SECRET), redirectUris: [CB],
      grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    });
    assert.equal(decodeProtectedHeader(await s.exchangeIdToken('unpinned')).alg, 'ES256');
  } finally { await s.server.close(); await s.store.close(); }
});

test('DCR keeps the registration-time legacy algorithm private and stable across PUT and reconfiguration', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'dcr-signing-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const options = { ...mixed, dynamicRegistration: true, storePath: join(dir, 'clients.db') };
  const s = await makeServer(options);
  try {
    const reg = await s.server.inject({ method: 'POST', url: '/connect/register', payload: { redirect_uris: [CB] } });
    assert.equal(reg.statusCode, 201, reg.body);
    const { client_id: id, client_secret: secret, registration_access_token: rat } = reg.json();
    assert.equal((await s.store.getClient(id))?.defaultSigningAlg, 'ES256');
    const next = await makeServer({ ...options, legacyDefaultAlg: 'ES384' });
    try {
      const url = `/connect/register/${id}`;
      const headers = { authorization: `Bearer ${rat}` };
      const get = await next.server.inject({ method: 'GET', url, headers });
      assert.equal(get.statusCode, 200, get.body);
      const put = await next.server.inject({
        method: 'PUT', url, headers,
        payload: { redirect_uris: [CB], defaultSigningAlg: 'ML-DSA-65', default_signing_alg: 'ML-DSA-65' },
      });
      assert.equal(put.statusCode, 200, put.body);
      for (const response of [reg, get, put]) {
        assert.equal(response.json().defaultSigningAlg, undefined);
        assert.equal(response.json().default_signing_alg, undefined);
      }
      assert.equal((await s.store.getClient(id))?.defaultSigningAlg, 'ES256');
      assert.deepEqual(await issuedAlgs(next, id, secret), { id: 'ES256', access: 'ES256', introspection: 'ES256' });
    } finally { await next.server.close(); await next.store.close(); }
  } finally { await s.server.close(); await s.store.close(); }
});

test('DCR ML-DSA pins select ID and introspection signing only', async () => {
  const s = await makeServer({ ...mixed, algs: [...mixed.algs, 'ML-DSA-87', 'ML-DSA-44'], dynamicRegistration: true });
  try {
    for (const alg of ['ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44']) {
      const reg = await s.server.inject({
        method: 'POST', url: '/connect/register',
        payload: { redirect_uris: [CB], id_token_signed_response_alg: alg, introspection_signed_response_alg: alg },
      });
      assert.equal(reg.statusCode, 201, reg.body);
      const { client_id: id, client_secret: secret } = reg.json();
      assert.equal((await s.store.getClient(id))?.defaultSigningAlg, 'ES256');
      assert.deepEqual(await issuedAlgs(s, id, secret), { id: alg, access: 'ES256', introspection: alg });
    }
  } finally { await s.server.close(); await s.store.close(); }
});

test('DCR rejects unconfigured, none, HS256 and unknown algs with invalid_client_metadata', async () => {
  const s = await makeServer({ dynamicRegistration: true });
  try {
    const reg = (body: unknown) => s.server.inject({
      method: 'POST', url: '/connect/register', headers: { 'content-type': 'application/json' }, payload: JSON.stringify(body),
    });
    for (const field of ['id_token_signed_response_alg', 'introspection_signed_response_alg']) {
      for (const alg of ['ES512', 'ML-DSA-65', 'none', 'HS256', 'XYZ']) {
        const res = await reg({ redirect_uris: [CB], [field]: alg });
        assert.equal(res.statusCode, 400, `${field}=${alg}: ${res.body}`);
        assert.equal(res.json().error, 'invalid_client_metadata');
      }
    }
  } finally { await s.server.close(); await s.store.close(); }
});

test('DCR accepts a configured alg, echoes it, allows PUT changes, and omits absent algs', async () => {
  const s = await makeServer({ dynamicRegistration: true });
  try {
    const reg = await s.server.inject({
      method: 'POST', url: '/connect/register', headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ redirect_uris: [CB], id_token_signed_response_alg: 'ES384', introspection_signed_response_alg: 'PS256' }),
    });
    assert.equal(reg.statusCode, 201, reg.body);
    assert.equal(reg.json().id_token_signed_response_alg, 'ES384');
    assert.equal(reg.json().introspection_signed_response_alg, 'PS256');
    const id = reg.json().client_id;
    const stored = await s.store.getClient(id);
    assert.equal(stored?.idTokenSignedResponseAlg, 'ES384');
    assert.equal(stored?.introspectionSignedResponseAlg, 'PS256');
    const rat = reg.json().registration_access_token;
    const get = await s.server.inject({ method: 'GET', url: `/connect/register/${id}`, headers: { authorization: `Bearer ${rat}` } });
    assert.equal(get.statusCode, 200);
    assert.equal(get.json().id_token_signed_response_alg, 'ES384');
    assert.equal(get.json().introspection_signed_response_alg, 'PS256');
    const put = await s.server.inject({
      method: 'PUT', url: `/connect/register/${id}`, headers: { 'content-type': 'application/json', authorization: `Bearer ${rat}` },
      payload: JSON.stringify({ redirect_uris: [CB], id_token_signed_response_alg: 'PS256', introspection_signed_response_alg: null }),
    });
    assert.equal(put.statusCode, 200, put.body);
    assert.equal(put.json().id_token_signed_response_alg, 'PS256');
    assert.equal(put.json().introspection_signed_response_alg, undefined);
    assert.equal((await s.store.getClient(id))?.idTokenSignedResponseAlg, 'PS256');
    const plain = await s.server.inject({
      method: 'POST', url: '/connect/register', headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ redirect_uris: [CB] }),
    });
    assert.equal(plain.statusCode, 201, plain.body);
    assert.equal(plain.json().id_token_signed_response_alg, undefined);
  } finally { await s.server.close(); await s.store.close(); }
});

test('sqlite round-trips both alg fields across a reopened file store', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'alg-client-store-'));
  const path = join(dir, 'store.db');
  const a = new SqliteStore(path);
  await a.init();
  await a.saveClient({
    clientId: 'pinned', clientSecretHash: null, redirectUris: [CB], grantTypes: [], scopes: [], enabled: true,
    idTokenSignedResponseAlg: 'ES384', introspectionSignedResponseAlg: 'PS256',
  });
  await a.close();
  const b = new SqliteStore(path);
  await b.init();
  try {
    const stored = await b.getClient('pinned');
    assert.equal(stored?.idTokenSignedResponseAlg, 'ES384');
    assert.equal(stored?.introspectionSignedResponseAlg, 'PS256');
  } finally { await b.close(); }
});

const seedText = (alg: string, field: string) => JSON.stringify({
  issuer: ISSUER,
  signingKeys: [{ kid: 'k-es384', alg: 'ES384' }, { kid: 'k-es256', alg: 'ES256' }],
  clients: [{ client_id: 'seed-client', client_secret: 'seed-secret', redirect_uris: [CB], [field]: alg }],
  users: [{ username: 'u', password: 'p', auto_approve_clients: ['seed-client'] }],
});

test('seed accepts configured per-client algs and applies them; unconfigured algs fail startup validation', async () => {
  const signer = await createKeyringSigner([
    { kid: 'k-es384', alg: 'ES384', privateKeyPem: pemForAlg('ES384') },
    { kid: 'k-es256', alg: 'ES256', privateKeyPem: pemForAlg('ES256') },
  ], 'ES256');
  for (const field of ['id_token_signed_response_alg', 'introspection_signed_response_alg']) {
    const good = parseSeed(seedText('ES384', field));
    assertSeedClientAlgs(good, signer);
    const store = new SqliteStore(':memory:');
    await store.init();
    try {
      await applySeed(good, store);
      const record = await store.getClient('seed-client');
      assert.equal(record?.idTokenSignedResponseAlg, field === 'id_token_signed_response_alg' ? 'ES384' : undefined);
      assert.equal(record?.introspectionSignedResponseAlg, field === 'introspection_signed_response_alg' ? 'ES384' : undefined);
    } finally { await store.close(); }
    for (const bad of ['ES512', 'none', 'HS256']) {
      assert.throws(() => assertSeedClientAlgs(parseSeed(seedText(bad, field)), signer), /recognized JWS|not configured|unsupported/i);
    }
  }
});

test('access tokens and logout tokens stay on the server default for a pinned client', async () => {
  const s = await makeServer({ clientAlg: 'ES384' });
  try {
    const tok = await s.server.inject({
      method: 'POST', url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`alg-client:${SECRET}`).toString('base64')}` },
      payload: new URLSearchParams({ grant_type: 'client_credentials', scope: 'profile' }).toString(),
    });
    assert.equal(tok.statusCode, 200, tok.body);
    assert.equal(decodeProtectedHeader(tok.json().access_token).alg, 'ES256');
    // Direct callers omitting alg retain the builder's keyring default.
    const logoutToken = await buildLogoutToken(
      { signer: s.signer, clock: { now: () => 1_000_000 }, random: cryptoRandom, issuer: ISSUER },
      { audience: 'alg-client', sub: 'u' },
    );
    assert.equal(decodeProtectedHeader(logoutToken).alg, 'ES256');
  } finally { await s.server.close(); await s.store.close(); }
});

test('startup fails closed when a seeded client pins an algorithm outside the keyring', async () => {
  const { generateKeyPairSync } = await import('node:crypto');
  const { writeFile, mkdtemp } = await import('node:fs/promises');
  const dir = await mkdtemp(join(tmpdir(), 'alg-startup-'));
  const seedPath = join(dir, 'seed.json');
  await writeFile(seedPath, seedText('ES512', 'id_token_signed_response_alg'));
  const probe = createNetServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const port = (probe.address() as { port: number }).port;
  await new Promise<void>((r) => probe.close(() => r()));
  const pem = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  await assert.rejects(
    startServer({
      OAUTH2_ENV: 'test', OAUTH2_ISSUER: ISSUER, OAUTH2_SESSION_SECRET: 'x'.repeat(32),
      OAUTH2_SIGNING_KEY_PEM: pem, OAUTH2_SIGNING_KEY_ID: 'k1',
      OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: seedPath,
      OAUTH2_PORT: String(port),
    }),
    /not configured in the signing keyring/,
  );
});

test('a seeded ES384 client issues an ES384 ID token in the running server', async () => {
  const seed = parseSeed(seedText('ES384', 'id_token_signed_response_alg'));
  const signer = await createKeyringSigner([
    { kid: 'k-es384', alg: 'ES384', privateKeyPem: pemForAlg('ES384') },
    { kid: 'k-es256', alg: 'ES256', privateKeyPem: pemForAlg('ES256') },
  ], 'ES256');
  const store = new SqliteStore(':memory:');
  await store.init();
  await applySeed(seed, store);
  const clock: Clock = { now: () => 1_000_000 };
  const server = buildServer({
    store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'u', consent: consentAll('u'),
  });
  try {
    const q = new URLSearchParams({
      response_type: 'code', client_id: 'seed-client', redirect_uri: CB, scope: 'openid', state: 's',
      code_challenge: CHALLENGE, code_challenge_method: 'S256',
    });
    const auth = await server.inject({ method: 'GET', url: `/oauth/authorize?${q}` });
    assert.equal(auth.statusCode, 302, auth.body);
    const code = new URL(auth.headers.location as string).searchParams.get('code');
    const tok = await server.inject({
      method: 'POST', url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from('seed-client:seed-secret').toString('base64')}` },
      payload: new URLSearchParams({ grant_type: 'authorization_code', code: code!, redirect_uri: CB, code_verifier: VERIFIER }).toString(),
    });
    assert.equal(tok.statusCode, 200, tok.body);
    assert.equal(decodeProtectedHeader(tok.json().id_token).alg, 'ES384');
  } finally { await server.close(); await store.close(); }
});
