import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFile, mkdtemp, readFile } from 'node:fs/promises';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { decodeJwt, exportPKCS8, generateKeyPair } from 'jose';
import { startServer, type RunningServer } from '../src/main.js';

const SEED_PATH = new URL('./data/conformance-seed.yaml', import.meta.url).pathname;
const CHALLENGE = createHash('sha256').update('v'.repeat(43)).digest('base64url');

async function freePort(): Promise<number> {
  const probe = createNetServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const port = (probe.address() as { port: number }).port;
  await new Promise<void>((r) => probe.close(() => r()));
  return port;
}

async function baseEnv(): Promise<Record<string, string>> {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  return {
    OAUTH2_ENV: 'test',
    OAUTH2_ISSUER: 'http://localhost:8080',
    OAUTH2_SESSION_SECRET: 'x'.repeat(32),
    OAUTH2_SIGNING_KEY_PEM: await exportPKCS8(privateKey),
    OAUTH2_SIGNING_KEY_ID: 'k1',
    OAUTH2_PORT: String(await freePort()),
  };
}

function authorizeUrl(base: string, clientId: string, extra: Record<string, string> = {}): string {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: 'https://client.example/callback',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', state: 'st', scope: 'openid', ...extra,
  });
  return `${base}/oauth/authorize?${q.toString()}`;
}

async function withServer(env: Record<string, string>, fn: (base: string) => Promise<void>): Promise<void> {
  let running: RunningServer | undefined;
  try {
    running = await startServer(env);
    await fn(running.address);
  } finally {
    await running?.close();
  }
}

async function login(base: string, username: string, password: string): Promise<Response> {
  return fetch(`${base}/auth/login`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username, password }).toString(),
  });
}

test('conformance mode publishes seeded readiness detail and Prometheus metrics', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    const response = await fetch(`${base}/ready`);
    assert.equal(response.status, 200);
    const ready = await response.json() as {
      checks: Record<string, string>;
      conformance: { seed_applied: boolean; clients: number; users: number; signing_key_ids: string[] };
    };
    assert.deepEqual(ready.checks, { database: 'ok' });
    assert.equal(ready.conformance.seed_applied, true);
    assert.ok(ready.conformance.clients > 0);
    assert.ok(ready.conformance.users > 0);
    assert.deepEqual(ready.conformance.signing_key_ids, ['k1']);
    assert.deepEqual(Object.keys(ready.conformance).sort(),
      ['clients', 'seed_applied', 'signing_key_ids', 'users']);
    const metrics = await fetch(`${base}/metrics`);
    assert.equal(metrics.status, 200);
    assert.match(await metrics.text(), /^oauth_failed_authentications_total \d+$/m);
  });
});

test('normal start exposes no test login, no seeded client, and authorize stays access_denied', async () => {
  const env = await baseEnv();
  await withServer(env, async (base) => {
    assert.equal((await fetch(`${base}/health`)).status, 200);
    assert.equal((await fetch(`${base}/auth/login`)).status, 404);
    assert.equal((await login(base, 'alice', 'test-only-password')).status, 404);
    // Unknown client: the seed was never applied.
    assert.equal((await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual' })).status, 401);
  });
});

test('a seed path without the mode switch is ignored', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    assert.equal((await fetch(`${base}/auth/login`)).status, 404);
    assert.equal((await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual' })).status, 401);
  });
});

test('conformance mode seeds, then drives login, auto-approval and the OAuth redirect', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    // Ready means seeded: the first request after listen already knows the client.
    assert.equal((await fetch(`${base}/health`)).status, 200);

    // Unauthenticated authorize goes to the login step (same-origin relative redirect).
    const first = await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual' });
    assert.equal(first.status, 302);
    assert.equal(first.headers.get('location'), '/auth/login');
    assert.equal((await fetch(`${base}/auth/login`)).status, 200);

    // Wrong password and unknown user are refused with error= and set no session.
    for (const [u, p] of [['alice', 'wrong'], ['mallory', 'test-only-password']] as const) {
      const refused = await login(base, u, p);
      assert.equal(refused.status, 302);
      assert.match(refused.headers.get('location') ?? '', /^\/auth\/login\?error=/);
      assert.equal(refused.headers.get('set-cookie'), null);
    }

    const ok = await login(base, 'alice', 'test-only-password');
    assert.equal(ok.status, 302);
    const cookie = (ok.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.match(cookie, /^oauth2_test_session=.+/);
    assert.match(ok.headers.get('set-cookie') ?? '', /HttpOnly/i);

    // Auto-approved client: normal redirect with code, state and iss.
    const granted = await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual', headers: { cookie: cookie } });
    assert.equal(granted.status, 302);
    const loc = new URL(granted.headers.get('location') ?? '');
    assert.equal(loc.origin + loc.pathname, 'https://client.example/callback');
    assert.ok((loc.searchParams.get('code') ?? '').length >= 32);
    assert.equal(loc.searchParams.get('state'), 'st');
    assert.equal(loc.searchParams.get('iss'), 'http://localhost:8080');

    // Protocol validation is unchanged for an authenticated user: bad scope still invalid_scope.
    const badScope = await fetch(authorizeUrl(base, 'client-public', { scope: 'admin' }), { redirect: 'manual', headers: { cookie } });
    assert.equal(new URL(badScope.headers.get('location') ?? '').searchParams.get('error'), 'invalid_scope');

    // Consent is not auto-granted outside auto_approve_clients: client-localhost is unlisted.
    const noConsent = await fetch(authorizeUrl(base, 'client-localhost', { redirect_uri: 'http://localhost/cb' }), { redirect: 'manual', headers: { cookie } });
    const denied = new URL(noConsent.headers.get('location') ?? '');
    assert.equal(denied.searchParams.get('error'), 'access_denied');
    assert.equal(denied.searchParams.get('code'), null);

    // A forged session cookie is not a session.
    const forged = await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual', headers: { cookie: 'oauth2_test_session=forged' } });
    assert.equal(forged.headers.get('location'), '/auth/login');
  });
});

test('the issued code redeems at the token endpoint for the seeded identity', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    const cookie = ((await login(base, 'alice', 'test-only-password')).headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    const granted = await fetch(authorizeUrl(base, 'client-public'), { redirect: 'manual', headers: { cookie } });
    const code = new URL(granted.headers.get('location') ?? '').searchParams.get('code') ?? '';
    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: 'client-public',
        code,
        redirect_uri: 'https://client.example/callback',
        code_verifier: 'v'.repeat(43),
      }).toString(),
    });
    assert.equal(res.status, 200);
    assert.equal(((await res.json()) as { token_type: string }).token_type, 'Bearer');
  });
});

test('confidential seeded secret authenticates only while conformance mode is on', async () => {
  const basic = `Basic ${Buffer.from('client-a:test-only-secret').toString('base64')}`;
  const tokenReq = (base: string) =>
    fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
      body: new URLSearchParams({ grant_type: 'authorization_code', code: 'nope', redirect_uri: 'https://client.example/callback', code_verifier: 'v'.repeat(43) }).toString(),
    });
  const on = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(on, async (base) => {
    // Client auth succeeds; the bogus code is what fails.
    assert.equal(((await (await tokenReq(base)).json()) as { error: string }).error, 'invalid_grant');
  });
  await withServer(await baseEnv(), async (base) => {
    assert.equal(((await (await tokenReq(base)).json()) as { error: string }).error, 'invalid_client');
  });
});

test('conformance login replays the authorize request that triggered it', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    const authorize = authorizeUrl(base, 'client-a', { state: 'replay-me' });
    const first = await fetch(authorize, { redirect: 'manual' });
    assert.equal(first.status, 302);
    assert.equal(first.headers.get('location'), '/auth/login');
    // The login step remembers the request so the runner can replay it via the return cookie.
    const returnCookie = (first.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.match(returnCookie, /^oauth2_test_return_to=.+/);

    const ok = await fetch(`${base}/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: returnCookie },
      body: new URLSearchParams({ username: 'alice', password: 'test-only-password' }).toString(),
    });
    assert.equal(ok.status, 302);
    const replay = ok.headers.get('location') ?? '';
    assert.match(replay, /^\/oauth\/authorize\?/);
    assert.equal(new URL(replay, base).searchParams.get('state'), 'replay-me');
    assert.equal(new URL(replay, base).searchParams.get('prompt'), null);
    const sessionCookie = (ok.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.match(sessionCookie, /^oauth2_test_session=.+/);

    const granted = await fetch(new URL(replay, base).toString(), { redirect: 'manual', headers: { cookie: sessionCookie } });
    assert.equal(granted.status, 302);
    const target = new URL(granted.headers.get('location') ?? '');
    assert.equal(target.searchParams.get('state'), 'replay-me');
    assert.ok((target.searchParams.get('code') ?? '').length >= 32);
  });
});

test('a max_age-triggered login replay still puts auth_time in the id_token', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    // No session: max_age=0 sends the browser to test login (OIDC Core requires auth_time).
    const first = await fetch(authorizeUrl(base, 'client-a', { max_age: '0', state: 'replay-max-age' }), { redirect: 'manual' });
    assert.equal(first.status, 302);
    assert.equal(first.headers.get('location'), '/auth/login');
    const returnCookie = (first.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    assert.match(returnCookie, /^oauth2_test_return_to=.+/);

    const ok = await fetch(`${base}/auth/login`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: returnCookie },
      body: new URLSearchParams({ username: 'alice', password: 'test-only-password' }).toString(),
    });
    assert.equal(ok.status, 302);
    const replay = ok.headers.get('location') ?? '';
    const replayParams = new URL(replay, base).searchParams;
    assert.match(replay, /^\/oauth\/authorize\?/);
    // The numeric max_age must not be replayed: a fresh session is already valid.
    assert.equal(replayParams.get('max_age'), null);
    assert.equal(replayParams.get('state'), 'replay-max-age');
    const sessionCookie = (ok.headers.get('set-cookie') ?? '').split(';')[0] ?? '';

    const granted = await fetch(new URL(replay, base).toString(), { redirect: 'manual', headers: { cookie: sessionCookie } });
    assert.equal(granted.status, 302);
    const code = new URL(granted.headers.get('location') ?? '').searchParams.get('code');
    assert.ok(code);

    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${Buffer.from('client-a:test-only-secret').toString('base64')}`,
      },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: 'https://client.example/callback',
        code_verifier: 'v'.repeat(43),
      }).toString(),
    });
    assert.equal(res.status, 200);
    const idToken = (await res.json() as { id_token?: string }).id_token;
    assert.ok(idToken);
    const claims = decodeJwt(idToken);
    assert.ok(
      typeof claims.auth_time === 'number' && typeof claims.exp === 'number' && claims.auth_time < claims.exp,
      `id_token must carry auth_time after a max_age login, got ${JSON.stringify(claims)}`,
    );
  });
});

test('prompt=login re-authenticates even a session established moments ago', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    const ok = await login(base, 'alice', 'test-only-password');
    const sessionCookie = (ok.headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    const reauth = await fetch(authorizeUrl(base, 'client-a', { prompt: 'login' }), {
      redirect: 'manual', headers: { cookie: sessionCookie },
    });
    assert.equal(reauth.status, 302);
    assert.match(reauth.headers.get('location') ?? '', /^\/auth\/login/);
    assert.equal(new URL(reauth.headers.get('location') ?? '', base).searchParams.get('code'), null);
  });
});

async function assertNotListening(port: string): Promise<void> {
  await assert.rejects(fetch(`http://127.0.0.1:${port}/health`));
}

test('startup aborts before listening for a missing, unreadable or invalid seed', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sut-seed-'));
  const bad = join(dir, 'bad.yaml');
  await writeFile(bad, 'issuer: http://localhost:8080\nclients: []\nusers: []\n');
  const mismatch = join(dir, 'mismatch.yaml');
  await writeFile(
    mismatch,
    'issuer: http://localhost:9999\nclients:\n  - client_id: c\n    public: true\n    redirect_uris: [https://a.example/cb]\nusers:\n  - username: u\n    password: p\n',
  );
  const unprovisionable = join(dir, 'hs.yaml');
  await writeFile(
    unprovisionable,
    'issuer: http://localhost:8080\nsigningKeys:\n  - kid: k1\n    alg: HS256\nclients:\n  - client_id: c\n    public: true\n    redirect_uris: [https://a.example/cb]\nusers:\n  - username: u\n    password: p\n',
  );
  for (const [path, pattern] of [
    [join(dir, 'missing.yaml'), /cannot read seed file/],
    [dir, /cannot read seed file/],
    [bad, /clients must be a nonempty array/],
    [mismatch, /does not match OAUTH2_ISSUER/],
    [unprovisionable, /cannot be provisioned/],
  ] as const) {
    const env: Record<string, string> = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: path };
    await assert.rejects(startServer(env), pattern);
    await assertNotListening(env.OAUTH2_PORT ?? '');
  }
});

async function failedTokenStatuses(base: string, attempts: number): Promise<number[]> {
  const statuses: number[] = [];
  for (let i = 0; i < attempts; i++) {
    const res = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from('client-cc:wrong').toString('base64')}` },
      body: 'grant_type=client_credentials',
    });
    statuses.push(res.status);
  }
  return statuses;
}

test('conformance mode does not throttle repeated failures; normal mode does', async () => {
  const conformance = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(conformance, async (base) => {
    assert.ok((await failedTokenStatuses(base, 25)).every((s) => s === 401));
    // A correct secret is still honoured after the failures.
    const ok = await fetch(`${base}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from('client-cc:test-only-cc-secret').toString('base64')}` },
      body: 'grant_type=client_credentials',
    });
    assert.equal(ok.status, 200);
  });
  const normal = await baseEnv();
  await withServer(normal, async (base) => {
    // No seed was applied, so the id is unknown; the per-source bound still applies.
    assert.ok((await failedTokenStatuses(base, 25)).includes(429));
  });
});

test('startup aborts for a missing seed variable or ambiguous mode value', async () => {
  const noSeed: Record<string, string> = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1' };
  await assert.rejects(startServer(noSeed), /OAUTH2_CONFORMANCE_SEED/);
  await assertNotListening(noSeed.OAUTH2_PORT ?? '');
  const typo: Record<string, string> = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: 'yes', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await assert.rejects(startServer(typo), /OAUTH2_CONFORMANCE_MODE/);
  await assertNotListening(typo.OAUTH2_PORT ?? '');
});

test('startup aborts for unsafe configuration in conformance mode', async () => {
  const on: Record<string, string> = { OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  const dir = await mkdtemp(join(tmpdir(), 'sut-db-'));
  const cases: Array<[Record<string, string>, RegExp]> = [
    [{ OAUTH2_ENV: 'production', OAUTH2_ISSUER: 'https://auth.example.com', OAUTH2_DATABASE_PATH: join(dir, 'db.sqlite'), OAUTH2_SESSION_SECRET: 'q'.repeat(40) }, /not a known non-production environment/],
    [{ APP_ENV: 'staging' }, /APP_ENV/],
    [{ OAUTH2_DATABASE_PATH: join(dir, 'db.sqlite') }, /in-memory database/],
    [{ OAUTH2_HOST: '0.0.0.0' }, /loopback bind address/],
  ];
  for (const [overrides, pattern] of cases) {
    const env: Record<string, string> = { ...(await baseEnv()), ...on, ...overrides };
    await assert.rejects(startServer(env), pattern);
    await assertNotListening(env.OAUTH2_PORT ?? '');
  }
});

test('conformance startup enables DCR lifecycle and advertises no required PAR; normal startup stays fail-closed', async () => {
  const conformance = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  const post = (base: string, body: unknown) => fetch(`${base}/connect/register`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  await withServer(conformance, async (base) => {
    const discovery = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json() as Record<string, unknown>;
    assert.equal(discovery.require_pushed_authorization_requests, false);
    const created = await post(base, { redirect_uris: ['https://client.example/cb'] });
    assert.equal(created.status, 201);
    const reg = await created.json() as { client_id: string; registration_access_token: string; registration_client_uri: string };
    assert.ok(reg.registration_access_token);
    const u = new URL(reg.registration_client_uri);
    const regPath = u.pathname + u.search;
    const headers = { authorization: `Bearer ${reg.registration_access_token}` };
    assert.equal((await fetch(`${base}${regPath}`, { headers })).status, 200);
    const put = await fetch(`${base}${regPath}`, { method: 'PUT', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: ['https://client.example/cb'], client_name: 'updated' }) });
    assert.equal(put.status, 200);
    assert.equal((await put.json() as { client_name: string }).client_name, 'updated');
    assert.equal((await fetch(`${base}${regPath}`, { method: 'DELETE', headers })).status, 204);
  });
  await withServer(await baseEnv(), async (base) => {
    const denied = await post(base, { redirect_uris: ['https://client.example/cb'] });
    assert.equal(denied.status, 403);
    assert.equal((await denied.json() as { error: string }).error, 'access_denied');
  });
});

test('conformance mode: a dynamically registered client can complete authorize -> code -> token', async () => {
  const env = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  await withServer(env, async (base) => {
    const created = await fetch(`${base}/connect/register`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://client.example/callback'], client_name: 'dcr-flow' }),
    });
    assert.equal(created.status, 201);
    const reg = await created.json() as { client_id: string; client_secret?: string };
    assert.ok(reg.client_id && reg.client_secret, 'DCR returns a confidential client');
    const cookie = ((await login(base, 'alice', 'test-only-password')).headers.get('set-cookie') ?? '').split(';')[0] ?? '';
    const authorize = await fetch(authorizeUrl(base, reg.client_id), { redirect: 'manual', headers: { cookie } });
    assert.equal(authorize.status, 302);
    const code = new URL(authorize.headers.get('location') ?? '').searchParams.get('code') ?? '';
    assert.ok(code.length >= 32, 'registered client must obtain an authorization code');
    const basic = `Basic ${Buffer.from(`${reg.client_id}:${reg.client_secret ?? ''}`).toString('base64')}`;
    const tok = await fetch(`${base}/oauth/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
      body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: 'https://client.example/callback', code_verifier: 'v'.repeat(43) }).toString(),
    });
    const body = await tok.json() as { token_type?: string; access_token?: string; error?: string };
    assert.equal(tok.status, 200, JSON.stringify(body));
    assert.equal(body.token_type, 'Bearer');
    assert.ok(body.access_token, 'token endpoint returns an access token');
  });
});

test('conformance startup advertises RAR openid support and validates client_credentials details', async () => {
  const conformance = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: SEED_PATH };
  const basic = `Basic ${Buffer.from('client-cc:test-only-cc-secret').toString('base64')}`;
  await withServer(conformance, async (base) => {
    for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
      const discovery = await (await fetch(`${base}${path}`)).json() as Record<string, unknown>;
      assert.deepEqual(discovery.authorization_details_types_supported, ['openid']);
      assert.equal(discovery.require_pushed_authorization_requests, false);
    }
    const token = async (details: string) => fetch(`${base}/oauth/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
      body: new URLSearchParams({ grant_type: 'client_credentials', authorization_details: details }).toString(),
    });
    const ok = await token(JSON.stringify([{ type: 'openid', actions: ['read'] }]));
    const okBody = await ok.text();
    assert.equal(ok.status, 200, okBody);
    const body = JSON.parse(okBody) as { access_token: string; authorization_details: unknown[] };
    assert.deepEqual(body.authorization_details, [{ type: 'openid', actions: ['read'] }]);
    const intro = await fetch(`${base}/oauth/introspect`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: basic },
      body: new URLSearchParams({ token: body.access_token }).toString(),
    });
    assert.equal(intro.status, 200);
    assert.deepEqual((await intro.json() as { authorization_details: unknown[] }).authorization_details,
      [{ type: 'openid', actions: ['read'] }]);
    const bad = await token(JSON.stringify([{ type: 'unknown' }]));
    assert.equal(bad.status, 400);
    assert.equal((await bad.json() as { error: string }).error, 'invalid_authorization_details');
  });
  await withServer(await baseEnv(), async (base) => {
    const discovery = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json() as Record<string, unknown>;
    assert.deepEqual(discovery.authorization_details_types_supported, []);
  });
});

test('conformance seed with seed_version: 1 starts cleanly and seed_version: 2 fails closed', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'oauth2-seedv-'));
  const seedText = await readFile(SEED_PATH, 'utf8');
  const withVersion = (v: string) => seedText.replace(/^/m, `seed_version: ${v}\n`);
  const v1 = join(dir, 'seed-v1.yaml');
  const v2 = join(dir, 'seed-v2.yaml');
  await writeFile(v1, withVersion('1'));
  await writeFile(v2, withVersion('2'));
  const conformance = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: v1 };
  await withServer(conformance, async (base) => {
    const ready = await fetch(`${base}/ready`);
    assert.equal(ready.status, 200);
  });
  const bad = { ...(await baseEnv()), OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_CONFORMANCE_SEED: v2 };
  await assert.rejects(startServer(bad), (err) => /seed_version/.test(String((err as Error).message)));
});
