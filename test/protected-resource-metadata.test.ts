import assert from 'node:assert/strict';
import { request as httpRequest } from 'node:http';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair, SignJWT } from 'jose';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { Metrics } from '../src/metrics.js';
import { buildServer } from '../src/server.js';
import { cryptoRandom } from '../src/runtime.js';
import { hashClientSecret } from '../src/client-auth.js';
import { DPOP_SIGNING_ALGS } from '../src/dpop.js';
import { formatWwwAuthenticate, parseAcrValuesSupported } from '../src/protected-resource.js';

const ISSUER = 'https://auth.example.test';
const RESOURCE_URL = '/.well-known/oauth-protected-resource';
const FORBIDDEN = /[Ss]ecret|[Pp]rivate_|[Pp]assword|^d$|^k$/;
const JWK_PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

async function setup(opts: { mtls?: boolean; acrValuesSupported?: readonly string[]; metrics?: boolean; protectedResources?: readonly { resource: string; scopesSupported?: readonly string[]; allowedClients?: readonly string[] }[] } = {}) {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const metrics = opts.metrics ? new Metrics() : undefined;
  const server = buildServer({
    store, signer, metrics,
    clock: { now: () => 1_000_000 },
    random: cryptoRandom,
    issuer: ISSUER,
    ...(opts.protectedResources !== undefined ? { protectedResources: opts.protectedResources } : {}),
    ...(opts.mtls ? { mtls: { proxySecret: 'x'.repeat(32), certHeader: 'x-client-cert' } } : {}),
    ...(opts.acrValuesSupported !== undefined ? { acrValuesSupported: opts.acrValuesSupported } : {}),
  });
  return { server, store, metrics, signer, privateKey };
}

async function withServer<T>(opts: Parameters<typeof setup>[0], fn: (ctx: Awaited<ReturnType<typeof setup>>) => Promise<T>): Promise<T> {
  const ctx = await setup(opts);
  try { return await fn(ctx); } finally { await ctx.server.close(); await ctx.store.close(); }
}

test('RFC 9728 metadata: headers, issuer-pinned fields and no request-derived host', async () => {
  await withServer({ metrics: true }, async ({ server, metrics }) => {
    const res = await server.inject({ method: 'GET', url: RESOURCE_URL, headers: {
      host: 'evil.example', 'x-forwarded-host': 'evil.example', 'x-forwarded-proto': 'http',
    } });
    assert.equal(res.statusCode, 200);
    assert.equal(res.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(res.headers['cache-control'], 'public, max-age=3600');
    // jsonSchema contract: every required property has the expected JSON type.
    const body = res.json();
    assert.equal(typeof body, 'object');
    assert.equal(body.resource, ISSUER);
    assert.deepEqual(body.authorization_servers, [ISSUER]);
    assert.equal(body.jwks_uri, `${ISSUER}/.well-known/jwks.json`);
    assert.equal(new URL(body.jwks_uri).protocol, new URL(ISSUER).protocol);
    assert.ok(['header', 'body', 'query'].includes(body.bearer_methods_supported[0]));
    assert.ok(body.bearer_methods_supported.every((m: unknown) => ['header', 'body', 'query'].includes(String(m))));
    assert.ok(Array.isArray(body.scopes_supported) && body.scopes_supported.length > 0);
    assert.deepEqual(body.dpop_signing_alg_values_supported, [...DPOP_SIGNING_ALGS]);
    for (const key of Object.keys(body)) {
      assert.doesNotMatch(key, FORBIDDEN, `secret-like metadata key: ${key}`);
      assert.ok(!JWK_PRIVATE.includes(key), `private JWK field in metadata: ${key}`);
    }
    assert.ok(!('tls_client_certificate_bound_access_tokens' in body));
    assert.match(metrics!.render(), /oauth_http_requests_total\{operation="discovery",status="2xx"\} 1/);
  });
});

test('mTLS metadata advertises certificate-bound access tokens', async () => {
  await withServer({ mtls: true }, async ({ server }) => {
    const body = (await server.inject(RESOURCE_URL)).json();
    assert.equal(body.tls_client_certificate_bound_access_tokens, true);
    assert.equal(body.resource, ISSUER);
  });
});

test('HEAD is supported and the app 404 handler applies to the discovery route', async () => {
  await withServer({}, async ({ server }) => {
    assert.equal((await server.inject({ method: 'HEAD', url: RESOURCE_URL })).statusCode, 200);
    assert.equal((await server.inject({ method: 'POST', url: RESOURCE_URL })).statusCode, 404);
    assert.equal((await server.inject('/nonsense')).statusCode, 404);
  });
});

test('userinfo 401 challenges: Bearer is exact per RFC 6750, DPoP never adds resource_metadata', async () => {
  await withServer({}, async ({ server }) => {
    const missing = await server.inject('/oauth/userinfo');
    assert.equal(missing.statusCode, 401);
    assert.equal(missing.headers['www-authenticate'], 'Bearer');

    const badBearer = await server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: 'Bearer not-a-jwt' } });
    assert.equal(badBearer.statusCode, 401);
    assert.equal(badBearer.headers['www-authenticate'], 'Bearer error="invalid_token"');

    const badDpop = await server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: 'DPoP not-a-jwt' } });
    assert.equal(badDpop.statusCode, 401);
    assert.equal(badDpop.headers['www-authenticate'], 'DPoP error="invalid_token"');
    assert.doesNotMatch(String(badDpop.headers['www-authenticate']), /resource_metadata/);
  });
});

test('expired/possibly revoked token challenge keeps DPoP and exact Bearer error', async () => {
  await withServer({}, async ({ server, privateKey }) => {
    const token = await new SignJWT({ sub: 'u1', client_id: 'c1', aud: 'c1', scope: 'openid', jti: 'unknown-jti' })
      .setProtectedHeader({ alg: 'ES256', kid: 'k1', typ: 'JWT' })
      .setIssuer(ISSUER).setIssuedAt(1_000_000).setExpirationTime(2_000_000).sign(privateKey);
    const bearer = await server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${token}` } });
    assert.equal(bearer.statusCode, 401);
    assert.equal(bearer.headers['www-authenticate'], 'Bearer error="invalid_token"');
    const dpop = await server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `DPoP ${token}` } });
    assert.equal(dpop.statusCode, 401);
    assert.equal(dpop.headers['www-authenticate'], 'DPoP error="invalid_token"');
  });
});

test('formatWwwAuthenticate helper preserves the documented shapes', () => {
  assert.equal(formatWwwAuthenticate('Bearer', ISSUER), 'Bearer');
  assert.equal(formatWwwAuthenticate('Bearer', ISSUER, 'invalid_token'), 'Bearer error="invalid_token"');
  assert.equal(formatWwwAuthenticate('DPoP', ISSUER), 'DPoP');
  assert.equal(formatWwwAuthenticate('DPoP', ISSUER, 'invalid_token'), 'DPoP error="invalid_token"');
  assert.equal(formatWwwAuthenticate('DPoP', ISSUER, 'invalid_dpop_proof', ['ES256', 'ES384']), 'DPoP error="invalid_dpop_proof", algs="ES256 ES384"');
  // Never add resource_metadata, and `algs` is DPoP-only.
  assert.equal(formatWwwAuthenticate('Bearer', ISSUER, 'invalid_token'), 'Bearer error="invalid_token"');
  assert.doesNotMatch(formatWwwAuthenticate('DPoP', ISSUER, 'invalid_token'), /resource_metadata/);
});

test('acr_values_supported is published by both discovery documents and validated at startup', async () => {
  await withServer({ acrValuesSupported: ['urn:example:acr:high'] }, async ({ server }) => {
    for (const url of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
      const body = (await server.inject(url)).json();
      assert.ok(Array.isArray(body.acr_values_supported));
      assert.ok(body.acr_values_supported.length > 0);
      assert.ok(body.acr_values_supported.every((a: unknown) => typeof a === 'string'));
      assert.deepEqual(body.acr_values_supported, ['urn:example:acr:high']);
    }
  });

  const invalid: readonly string[][] = [[], ['', 'ok'], ['urn:a b'], ['a', 'a'], ['x'.repeat(257)], Array.from({ length: 33 }, (_, i) => `acr-${i}`)];
  for (const values of invalid) {
    assert.throws(() => parseAcrValuesSupported(values), Error);
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const store = new SqliteStore(':memory:');
    await store.init();
    const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
    assert.throws(() => buildServer({
      store, signer, clock: { now: () => 0 }, random: cryptoRandom, issuer: ISSUER, acrValuesSupported: values,
    }), Error, `startup must reject ${JSON.stringify(values)}`);
    await store.close();
  }
});

const SEEDED = [
  { resource: 'https://resource.example.com/resource1', scopesSupported: ['read'] },
  { resource: 'https://resource.example.com/api/v2' },
] as const;

function expectNotFound(res: { statusCode: number; headers: Record<string, unknown>; json(): unknown }, label = '') {
  assert.equal(res.statusCode, 404, label);
  assert.equal(res.headers['content-type'], 'application/json; charset=utf-8', label);
  assert.equal(res.headers['cache-control'], 'no-store', label);
  assert.deepEqual(res.json(), { error: 'not_found' }, label);
}

test('RFC 9728 §3.1 path insertion serves seeded resources with exact metadata', async () => {
  await withServer({ protectedResources: SEEDED, mtls: true, metrics: true }, async ({ server, metrics }) => {
    const first = await server.inject(`${RESOURCE_URL}/resource1`);
    assert.equal(first.statusCode, 200);
    assert.equal(first.headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(first.headers['cache-control'], 'public, max-age=3600');
    assert.deepEqual(first.json(), {
      resource: 'https://resource.example.com/resource1',
      authorization_servers: [ISSUER],
      jwks_uri: `${ISSUER}/.well-known/jwks.json`,
      bearer_methods_supported: ['header'],
      scopes_supported: ['read'],
      dpop_signing_alg_values_supported: [...DPOP_SIGNING_ALGS],
      tls_client_certificate_bound_access_tokens: true,
    });
    const second = await server.inject({ method: 'GET', url: `${RESOURCE_URL}/api/v2`, headers: { host: 'evil.example' } });
    assert.equal(second.statusCode, 200);
    assert.equal(second.json().resource, 'https://resource.example.com/api/v2');
    assert.deepEqual(second.json().scopes_supported, ['openid', 'profile', 'email']);
    assert.equal(second.json().authorization_servers[0], ISSUER);
    assert.match(metrics!.render(), /oauth_http_requests_total\{operation="discovery",status="2xx"\} 2/);
  });
  await withServer({ protectedResources: SEEDED }, async ({ server }) => {
    assert.ok(!('tls_client_certificate_bound_access_tokens' in (await server.inject(`${RESOURCE_URL}/resource1`)).json()));
  });
});

/** Send an unnormalized request target: inject() resolves dot segments before routing. */
async function rawGet(address: string, path: string): Promise<{ statusCode: number; headers: Record<string, unknown>; json(): unknown }> {
  const url = new URL(address);
  return await new Promise((resolve, reject) => {
      const req = httpRequest({ host: url.hostname, port: Number(url.port), path, method: 'GET' }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers, json: () => JSON.parse(body) });
        });
      });
      req.on('error', reject);
      req.end();
    });
}

test('RFC 9728 §3.1 unknown, empty, encoded and traversal paths return a registry-backed 404', async () => {
  await withServer({ protectedResources: SEEDED }, async ({ server }) => {
    for (const suffix of ['/', '/no-such-resource', '/resource1/extra']) {
      expectNotFound(await server.inject(`${RESOURCE_URL}${suffix}`), suffix);
    }
    // Raw request targets keep their encoded/relative segments; inject() would
    // normalize them away before Fastify ever sees the path.
    const address = await server.listen({ port: 0, host: '127.0.0.1' });
    for (const suffix of ['/%2e%2e/resource1', '/resource1%2fapi', '/resource1%5capi', '/api/../resource1', '/']) {
      expectNotFound(await rawGet(address, `${RESOURCE_URL}${suffix}`), suffix);
    }
  });
  await withServer({}, async ({ server }) => {
    for (const suffix of ['/resource1', '/api/v2', '/no-such-resource']) {
      expectNotFound(await server.inject(`${RESOURCE_URL}${suffix}`));
    }
  });
  await withServer({ protectedResources: [] }, async ({ server }) => {
    expectNotFound(await server.inject(`${RESOURCE_URL}/resource1`));
  });
});

test('seeded allowed_clients gates registered RFC 8707 resources; unregistered stay open (B2)', async () => {
  await withServer({ protectedResources: [
    { resource: 'https://resource.example.com/resource1', scopesSupported: ['read'], allowedClients: ['allowed'] },
    { resource: 'https://resource.example.com/nobody', allowedClients: [] },
  ] }, async ({ server, store }) => {
    for (const clientId of ['allowed', 'denied']) {
      await store.saveClient({
        clientId, clientSecretHash: await hashClientSecret('secret'), redirectUris: [],
        grantTypes: ['client_credentials'], scopes: ['read'], enabled: true,
      });
    }
    const token = async (clientId: string, resource: string) => server.inject({
      method: 'POST', url: '/oauth/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ grant_type: 'client_credentials', client_id: clientId, client_secret: 'secret', resource }).toString(),
    });
    // Registered resource: only the seeded client gets a token (and an empty allow-list admits nobody).
    assert.equal((await token('allowed', 'https://resource.example.com/resource1')).statusCode, 200);
    const denied = await token('denied', 'https://resource.example.com/resource1');
    assert.equal(denied.statusCode, 400);
    assert.equal(denied.json().error, 'invalid_target');
    for (const clientId of ['allowed', 'denied']) {
      const empty = await token(clientId, 'https://resource.example.com/nobody');
      assert.equal(empty.statusCode, 400);
      assert.equal(empty.json().error, 'invalid_target');
    }
    // B2: no global registry allow-list — unregistered RFC 8707 resources keep the open-URI default.
    const outside = await token('denied', 'https://api.example.com/');
    assert.equal(outside.statusCode, 200);
  });
});
