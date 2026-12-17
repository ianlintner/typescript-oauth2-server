import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { ACCESS_TOKEN_TYP, consentAll } from '../src/oauth.js';
import type { Clock, Signer } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { createKeyringSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';

const ISSUER = 'http://localhost:8080';
const T0 = 1_000_000;
const SECRET = 'introspection-jwt-secret';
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

type InjectResponse = Awaited<ReturnType<Awaited<ReturnType<typeof buildServer>>['inject']>>;

interface Harness {
  server: Awaited<ReturnType<typeof buildServer>>;
  store: SqliteStore;
  signer: Signer;
  post(url: string, form: Record<string, string>, headers?: Record<string, string>): Promise<InjectResponse>;
  mintUserToken(clientId: string, jti: string, aud?: string): Promise<string>;
  close(): Promise<void>;
}

async function setup(opts: {
  entries: Array<{ kid: string; alg: string; privateKeyPem: string }>;
  defaultAlg: string;
  introspectionAlgByClient?: Record<string, string>;
}): Promise<Harness> {
  const signer = await createKeyringSigner(opts.entries, opts.defaultAlg);
  const store = new SqliteStore(':memory:');
  await store.init();
  const secretHash = await hashClientSecret(SECRET);
  for (const [clientId, alg] of [
    ['client-es', undefined],
    ['client-ps', opts.introspectionAlgByClient?.['client-ps'] ?? null],
  ] as Array<[string, string | null | undefined]>) {
    await store.saveClient({
      clientId,
      clientSecretHash: secretHash,
      redirectUris: [],
      grantTypes: ['client_credentials'],
      scopes: ['read'],
      enabled: true,
      ...(alg ? { introspectionSignedResponseAlg: alg } : {}),
    });
  }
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
  const mintUserToken = async (clientId: string, jti: string, aud: string = clientId): Promise<string> => {
    const token = await signer.sign({
      iss: ISSUER, sub: 'u', aud, client_id: clientId, scope: 'read',
      iat: T0, exp: T0 + 3600, jti,
    }, { typ: ACCESS_TOKEN_TYP });
    await store.saveAccessToken({
      jti, clientId, subject: 'u', scope: 'read', expiresAt: T0 + 3600, revokedAt: null, tokenHash: null,
    });
    return token;
  };
  return {
    server, store, signer, post, mintUserToken,
    close: async () => { await server.close(); await store.close(); },
  };
}

async function verifyAgainstJwks(h: Harness, token: string, algs: string[]) {
  const jwks = await h.signer.publicJwks();
  const jwksVerify = createLocalJWKSet(jwks as Parameters<typeof createLocalJWKSet>[0]);
  return jwtVerify(token, jwksVerify, {
    algorithms: algs,
    issuer: ISSUER,
    audience: 'client-es',
    currentDate: new Date(0), // fake-clock T0 is in the future relative to real wall clock
    typ: 'token-introspection+jwt',
  });
}

const ACCEPT_JWT = { accept: 'application/token-introspection+jwt' };

test('JWT introspection fails closed when the caller’s stored signing algorithm is no longer configured', async () => {
  const h = await setup({ entries: [{ kid: 'ec', alg: 'ES384', privateKeyPem: pemFor('ES384') }], defaultAlg: 'ES384' });
  try {
    const caller = await h.store.getClient('client-es');
    assert.ok(caller);
    await h.store.saveClient({ ...caller, defaultSigningAlg: 'ML-DSA-65' });
    const res = await h.post('/oauth/introspect', { token: 'inactive' }, { ...ACCEPT_JWT, authorization: basic(caller.clientId) });
    assert.equal(res.statusCode, 500);
    assert.deepEqual(res.json(), { error: 'server_error' });
  } finally { await h.close(); }
});

test('Accept: application/token-introspection+jwt returns a verifyable ES256 JWS with RFC 9701 shape', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const at = await h.mintUserToken('client-es', 'jti-1');
    const res = await h.post('/oauth/introspect', { token: at }, { ...ACCEPT_JWT, authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /^application\/token-introspection\+jwt/);

    const jws = res.body;
    const header = decodeProtectedHeader(jws);
    assert.equal(header.typ, 'token-introspection+jwt');
    assert.equal(header.alg, 'ES256');
    assert.equal(header.kid, 'ec');

    const { payload } = await verifyAgainstJwks(h, jws, ['ES256']);
    assert.equal(payload.iss, ISSUER);
    assert.equal(payload.aud, 'client-es');
    assert.equal(payload.iat, T0);
    assert.deepEqual(payload.token_introspection as object, {
      active: true, client_id: 'client-es', token_type: 'Bearer',
      exp: T0 + 3600, iat: T0, jti: 'jti-1', sub: 'u', scope: 'read',
    });
    const top = decodeJwt(jws);
    assert.equal(top.sub, undefined);
    assert.equal(top.exp, undefined);
    assert.equal(top.active, undefined);
    assert.equal(top.client_id, undefined);
  } finally {
    await h.close();
  }
});

test('a PS256-pinned client gets a PS256 introspection JWT verifiable against the JWKS', async () => {
  const h = await setup({
    entries: [
      { kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') },
      { kid: 'rsa', alg: 'PS256', privateKeyPem: pemFor('PS256') },
    ],
    defaultAlg: 'ES256',
    introspectionAlgByClient: { 'client-ps': 'PS256' },
  });
  try {
    const at = await h.mintUserToken('client-ps', 'jti-ps');
    const res = await h.post('/oauth/introspect', { token: at }, { ...ACCEPT_JWT, authorization: basic('client-ps') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /^application\/token-introspection\+jwt/);
    const header = decodeProtectedHeader(res.body);
    assert.equal(header.alg, 'PS256');
    assert.equal(header.kid, 'rsa');
    assert.equal(header.typ, 'token-introspection+jwt');
    const jwks = createLocalJWKSet(await h.signer.publicJwks() as Parameters<typeof createLocalJWKSet>[0]);
    const { payload } = await jwtVerify(res.body, jwks, {
      algorithms: ['PS256'], issuer: ISSUER, audience: 'client-ps', currentDate: new Date(0),
      typ: 'token-introspection+jwt',
    });
    assert.equal((payload.token_introspection as { active: boolean }).active, true);
  } finally {
    await h.close();
  }
});

test('an inactive token inside a JWT response has only active:false', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const res = await h.post('/oauth/introspect', { token: 'not-a-real-token' }, { ...ACCEPT_JWT, authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /^application\/token-introspection\+jwt/);
    const { payload } = await verifyAgainstJwks(h, res.body, ['ES256']);
    assert.deepEqual(payload.token_introspection, { active: false });
  } finally {
    await h.close();
  }
});

test('without the JWT Accept header the RFC 7662 JSON response is unchanged', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const at = await h.mintUserToken('client-es', 'jti-json');
    const res = await h.post('/oauth/introspect', { token: at }, { authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /application\/json/);
    const body = res.json();
    assert.deepEqual(body, {
      active: true, client_id: 'client-es', token_type: 'Bearer',
      exp: T0 + 3600, iat: T0, jti: 'jti-json', sub: 'u', scope: 'read',
    });
  } finally {
    await h.close();
  }
});

test('discovery advertises introspection_signing_alg_values_supported from the keyring', async () => {
  const h = await setup({
    entries: [
      { kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') },
      { kid: 'rsa', alg: 'PS256', privateKeyPem: pemFor('PS256') },
    ],
    defaultAlg: 'ES256',
  });
  try {
    for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
      const res = await h.server.inject({ method: 'GET', url: path });
      assert.equal(res.statusCode, 200, res.body);
      assert.deepEqual(res.json().introspection_signing_alg_values_supported, ['ES256', 'PS256']);
    }
  } finally {
    await h.close();
  }
});

test('JWT introspection still requires an authenticated caller', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const at = await h.mintUserToken('client-es', 'jti-anon');
    const res = await h.post('/oauth/introspect', { token: at }, ACCEPT_JWT);
    assert.equal(res.statusCode, 400);
    assert.equal(res.json().error, 'invalid_client');
  } finally {
    await h.close();
  }
});

// RFC 9701 §5: unauthenticated JWT introspection requests answer 400, not 401.
// The legacy JSON response must keep its existing 401 behavior.
test('RFC 9701 JWT introspection without client authentication answers 400', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const at = await h.mintUserToken('client-es', 'jti-anon-400');
    const jwtRes = await h.post('/oauth/introspect', { token: at }, ACCEPT_JWT);
    assert.equal(jwtRes.statusCode, 400, jwtRes.body);
    assert.equal(jwtRes.json().error, 'invalid_client');
    const jsonRes = await h.post('/oauth/introspect', { token: at }, {});
    assert.equal(jsonRes.statusCode, 401, jsonRes.body);
  } finally {
    await h.close();
  }
});

// RFC 9701 §5: a token whose verified aud is another resource is not intended
// for the caller, even when client_id matches. Only {active:false} may leak.
test('JWT introspection returns active:false for a same-owner token aimed at another audience', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const at = await h.mintUserToken('client-es', 'jti-wrong-aud', 'https://resource.example/api');
    assert.equal((decodeJwt(at).aud), 'https://resource.example/api');
    const res = await h.post('/oauth/introspect', { token: at }, { ...ACCEPT_JWT, authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /^application\/token-introspection\+jwt/);
    const { payload } = await verifyAgainstJwks(h, res.body, ['ES256']);
    assert.deepEqual(payload.token_introspection, { active: false });
  } finally {
    await h.close();
  }
});

// RFC 9701 §5 / RFC 6749 §4.4.2: a client_credentials grant that omits scope
// defaults the effective scope to the client's registered scopes.
test('client_credentials without scope defaults to the client scopes and introspects with token_introspection.scope', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const tok = await h.post('/oauth/token', { grant_type: 'client_credentials', client_id: 'client-es', client_secret: SECRET });
    assert.equal(tok.statusCode, 200, tok.body);
    assert.equal(tok.json().scope, 'read');
    const at = tok.json().access_token;
    assert.equal(decodeJwt(at).scope, 'read');

    const res = await h.post('/oauth/introspect', { token: at }, { ...ACCEPT_JWT, authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    assert.match(res.headers['content-type'] ?? '', /^application\/token-introspection\+jwt/);
    const { payload } = await verifyAgainstJwks(h, res.body, ['ES256']);
    const ti = payload.token_introspection as Record<string, unknown>;
    assert.equal(ti.active, true);
    assert.equal(ti.scope, 'read');
    assert.equal(ti.client_id, 'client-es');
    const top = decodeJwt(res.body);
    assert.equal(top.client_id, undefined);
  } finally {
    await h.close();
  }
});

// RFC 6749 §4.4.2: a client_credentials grant with an explicit subset narrows scope.
test('client_credentials with an explicit allowed scope subset narrows the effective scope', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const caller = await h.store.getClient('client-es');
    assert.ok(caller);
    await h.store.saveClient({ ...caller, scopes: ['read', 'write'] });
    const tok = await h.post('/oauth/token', { grant_type: 'client_credentials', client_id: 'client-es', client_secret: SECRET, scope: 'read' });
    assert.equal(tok.statusCode, 200, tok.body);
    assert.equal(tok.json().scope, 'read');
    assert.equal(decodeJwt(tok.json().access_token).scope, 'read');
  } finally {
    await h.close();
  }
});

// RFC 6749 §4.4.2: a client with empty registered scopes omits scope cleanly.
test('client_credentials for an empty-scopes client omits token_introspection.scope', async () => {
  const h = await setup({
    entries: [{ kid: 'ec', alg: 'ES256', privateKeyPem: pemFor('ES256') }],
    defaultAlg: 'ES256',
  });
  try {
    const caller = await h.store.getClient('client-es');
    assert.ok(caller);
    await h.store.saveClient({ ...caller, scopes: [] });
    const tok = await h.post('/oauth/token', { grant_type: 'client_credentials', client_id: 'client-es', client_secret: SECRET });
    assert.equal(tok.statusCode, 200, tok.body);
    assert.equal(tok.json().scope, undefined);
    const at = tok.json().access_token;
    assert.equal(decodeJwt(at).scope, undefined);

    const res = await h.post('/oauth/introspect', { token: at }, { ...ACCEPT_JWT, authorization: basic('client-es') });
    assert.equal(res.statusCode, 200, res.body);
    const { payload } = await verifyAgainstJwks(h, res.body, ['ES256']);
    const ti = payload.token_introspection as Record<string, unknown>;
    assert.equal(ti.active, true);
    assert.equal(ti.scope, undefined);
  } finally {
    await h.close();
  }
});
