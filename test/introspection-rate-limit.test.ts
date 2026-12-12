import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { hashClientSecret } from '../src/client-auth.js';
import { consentAll } from '../src/oauth.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { createKeyringSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';

const ISSUER = 'http://localhost:8080';
const T0 = 1_000_000;
const SECRET = 'introspection-jwt-secret';
const basic = (id: string) => `Basic ${Buffer.from(`${id}:${SECRET}`).toString('base64')}`;
const PEER = '198.51.100.20';

async function setup(rateLimit?: boolean | number) {
  const privateKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  const signer = await createKeyringSigner(
    [{ kid: 'ec', alg: 'ES256', privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string }],
    'ES256',
  );
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'client-es', clientSecretHash: await hashClientSecret(SECRET),
    redirectUris: [], grantTypes: ['client_credentials'], scopes: ['read'], enabled: true,
  });
  const server = buildServer({
    store, signer, clock: { now: () => T0 }, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'u', consent: consentAll('u'), rateLimit,
    // Isolate the route-level request budget from the store-backed failure throttle.
    throttle: false,
  });
  const auth = basic('client-es');
  const post = (headers: Record<string, string> = {}, peer = PEER) => server.inject({
    method: 'POST', url: '/oauth/introspect', remoteAddress: peer,
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: auth, ...headers },
    payload: new URLSearchParams({ token: 'not-a-real-token' }).toString(),
  });
  return {
    server,
    post,
    close: async () => { await server.close(); await store.close(); },
  };
}

test('introspection is bounded: 429 after the configured number of authenticated requests from one source', async () => {
  const h = await setup(3);
  try {
    for (let i = 0; i < 3; i += 1) {
      const res = await h.post({ accept: 'application/token-introspection+jwt' });
      assert.equal(res.statusCode, 200, res.body);
    }
    const refused = await h.post({ accept: 'application/token-introspection+jwt' });
    assert.equal(refused.statusCode, 429, refused.body);
    assert.equal(refused.json().error, 'temporarily_unavailable');
    assert.ok(Number(refused.headers['retry-after']) > 0);
    // A different source has its own budget.
    assert.equal((await h.post({}, '198.51.100.21')).statusCode, 200);
  } finally {
    await h.close();
  }
});

test('the introspection bound does not consume the userinfo budget', async () => {
  const h = await setup(3);
  try {
    for (let i = 0; i < 3; i += 1) assert.equal((await h.post()).statusCode, 200);
    const userinfo = await h.server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: 'Bearer not-a-token' }, remoteAddress: PEER });
    assert.equal(userinfo.statusCode, 401);
  } finally {
    await h.close();
  }
});
