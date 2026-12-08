import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ConfigError, loadConfig } from '../src/config.js';

const SECRET = 'x'.repeat(32);
const KEY = '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----';
const dev = {
  OAUTH2_ENV: 'development',
  OAUTH2_ISSUER: 'http://localhost:8080',
  OAUTH2_SESSION_SECRET: SECRET,
  OAUTH2_SIGNING_KEY_PEM: KEY,
  OAUTH2_SIGNING_KEY_ID: 'k1',
};
const prod = {
  ...dev,
  OAUTH2_ENV: 'production',
  OAUTH2_ISSUER: 'https://auth.example.com',
  OAUTH2_DATABASE_PATH: '/var/lib/oauth2/db.sqlite',
};

test('persistent adapters need a valid URL and metrics require loopback binding', () => {
  assert.equal(loadConfig({ ...prod, OAUTH2_STORAGE: 'postgres', OAUTH2_DATABASE_URL: 'postgres://localhost/oauth2' }).storage, 'postgres');
  assert.equal(loadConfig({ ...prod, OAUTH2_STORAGE: 'mongo', OAUTH2_DATABASE_URL: 'mongodb://localhost/oauth2' }).storage, 'mongo');
  rejects({ ...prod, OAUTH2_STORAGE: 'mongo' }, /OAUTH2_DATABASE_URL/);
  rejects({ ...dev, OAUTH2_STORAGE: 'redis' }, /OAUTH2_STORAGE/);
  rejects({ ...prod, OAUTH2_STORAGE: 'postgres', OAUTH2_DATABASE_URL: 'postgres://user:pass@localhost/db', OAUTH2_METRICS_ENABLED: '1', OAUTH2_HOST: '0.0.0.0' }, /OAUTH2_METRICS_ENABLED/);
});

test('client auth rate limit defaults and bounds', () => {
  assert.deepEqual(loadConfig(dev).clientAuthLimit, { maxFailures: 10, windowSeconds: 300 });
  assert.deepEqual(loadConfig({ ...dev, OAUTH2_CLIENT_AUTH_MAX_FAILURES: '5', OAUTH2_CLIENT_AUTH_WINDOW_SECONDS: '60' }).clientAuthLimit, { maxFailures: 5, windowSeconds: 60 });
  rejects({ ...dev, OAUTH2_CLIENT_AUTH_MAX_FAILURES: '0' }, /OAUTH2_CLIENT_AUTH_MAX_FAILURES/);
  rejects({ ...dev, OAUTH2_CLIENT_AUTH_WINDOW_SECONDS: 'abc' }, /OAUTH2_CLIENT_AUTH_WINDOW_SECONDS/);
});

function rejects(env: Record<string, string | undefined>, pattern: RegExp) {
  assert.throws(() => loadConfig(env), (e) => e instanceof ConfigError && pattern.test(e.message));
}

test('valid development config loads with defaults', () => {
  const c = loadConfig(dev);
  assert.equal(c.env, 'development');
  assert.equal(c.issuer, 'http://localhost:8080');
  assert.equal(c.host, '127.0.0.1');
  assert.equal(c.port, 8080);
  assert.equal(c.databasePath, ':memory:');
  assert.equal(c.signingKeyId, 'k1');
});

test('valid production config loads', () => {
  const c = loadConfig(prod);
  assert.equal(c.env, 'production');
  assert.equal(c.issuer, 'https://auth.example.com');
});

test('rate limit setting defaults on and accepts off or a positive integer', () => {
  assert.equal(loadConfig(dev).rateLimit, 'on');
  assert.equal(loadConfig({ ...dev, OAUTH2_RATE_LIMIT: 'off' }).rateLimit, 'off');
  assert.equal(loadConfig({ ...dev, OAUTH2_RATE_LIMIT: '600' }).rateLimit, 600);
  for (const bad of ['0', '-1', 'abc', '1.5']) rejects({ ...dev, OAUTH2_RATE_LIMIT: bad }, /OAUTH2_RATE_LIMIT/);
});

test('provider endpoint variables default to real endpoints and validate scheme', () => {
  const google = loadConfig({ ...dev, OAUTH2_GOOGLE_CLIENT_ID: 'id', OAUTH2_GOOGLE_CLIENT_SECRET: 'placeholder-secret-value' }).socialProviders.google!;
  assert.match(google.authorizeUrl!, /^https:\/\/accounts\.google\.com\//);
  assert.match(google.tokenUrl!, /^https:\/\/oauth2\.googleapis\.com\//);
  assert.match(google.userinfoUrl!, /^https:\/\/openidconnect\.googleapis\.com\//);
  assert.equal(google.configured, true);
  rejects({ ...dev, OAUTH2_GOOGLE_TOKEN_URL: 'http://127.0.0.1:9999/token' }, /OAUTH2_GOOGLE_TOKEN_URL must use https/);
  const conformance = loadConfig({ ...dev, OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_GOOGLE_TOKEN_URL: 'http://127.0.0.1:8098/token' });
  assert.equal(conformance.socialProviders.google!.tokenUrl, 'http://127.0.0.1:8098/token');
  rejects({ ...dev, OAUTH2_CONFORMANCE_MODE: '1', OAUTH2_GOOGLE_AUTH_URL: 'http://attacker.example:8080/auth' }, /OAUTH2_GOOGLE_AUTH_URL must use https/);
});

test('missing issuer fails closed', () => {
  rejects({ ...dev, OAUTH2_ISSUER: undefined }, /OAUTH2_ISSUER/);
  rejects({ ...dev, OAUTH2_ISSUER: '  ' }, /OAUTH2_ISSUER/);
});

test('missing signing key or key id fails closed', () => {
  rejects({ ...dev, OAUTH2_SIGNING_KEY_PEM: undefined }, /OAUTH2_SIGNING_KEY_PEM/);
  rejects({ ...dev, OAUTH2_SIGNING_KEY_ID: undefined }, /OAUTH2_SIGNING_KEY_ID/);
});

test('missing or short session secret fails closed', () => {
  rejects({ ...dev, OAUTH2_SESSION_SECRET: undefined }, /OAUTH2_SESSION_SECRET/);
  rejects({ ...dev, OAUTH2_SESSION_SECRET: 'short' }, /OAUTH2_SESSION_SECRET/);
});

test('unknown or missing environment fails closed (no implicit development)', () => {
  rejects({ ...dev, OAUTH2_ENV: undefined }, /OAUTH2_ENV/);
  rejects({ ...dev, OAUTH2_ENV: 'prod' }, /OAUTH2_ENV/);
});

test('issuer must be an absolute URL without query, fragment or credentials', () => {
  for (const bad of ['not a url', 'ftp://x.example', 'https://a.example/?q=1', 'https://a.example/#f', 'https://u:p@a.example']) {
    rejects({ ...dev, OAUTH2_ISSUER: bad }, /OAUTH2_ISSUER/);
  }
});

test('production rejects http issuer, in-memory database and placeholder secrets', () => {
  rejects({ ...prod, OAUTH2_ISSUER: 'http://auth.example.com' }, /https/);
  rejects({ ...prod, OAUTH2_ISSUER: 'http://localhost:8080' }, /https/);
  rejects({ ...prod, OAUTH2_DATABASE_PATH: undefined }, /OAUTH2_DATABASE_PATH/);
  rejects({ ...prod, OAUTH2_DATABASE_PATH: ':memory:' }, /OAUTH2_DATABASE_PATH/);
  rejects({ ...prod, OAUTH2_SESSION_SECRET: 'change-me'.padEnd(40, '!') }, /OAUTH2_SESSION_SECRET/);
});

test('admin token is optional, trimmed, and placeholder-gated in production', () => {
  assert.equal(loadConfig(dev).adminToken, undefined);
  assert.equal(loadConfig({ ...dev, OAUTH2_ADMIN_TOKEN: '  ' }).adminToken, undefined);
  assert.equal(loadConfig({ ...dev, OAUTH2_ADMIN_TOKEN: ` ${'g'.repeat(32)} ` }).adminToken, 'g'.repeat(32));
  rejects({ ...prod, OAUTH2_ADMIN_TOKEN: 'change-me'.padEnd(40, '!') }, /OAUTH2_ADMIN_TOKEN/);
});

test('production admin token must be at least MIN_SECRET_LENGTH characters', () => {
  // A single character would otherwise pass the placeholder gate and become the
  // sole authorization check for the trusted-issuer registry.
  rejects({ ...prod, OAUTH2_ADMIN_TOKEN: 'a' }, /OAUTH2_ADMIN_TOKEN/);
  rejects({ ...prod, OAUTH2_ADMIN_TOKEN: 'short-admin-token' }, /OAUTH2_ADMIN_TOKEN/);
  assert.equal(loadConfig({ ...prod, OAUTH2_ADMIN_TOKEN: 's'.repeat(32) }).adminToken, 's'.repeat(32));
});

test('development rejects a short admin token', () => {
  rejects({ ...dev, OAUTH2_ADMIN_TOKEN: 'short' }, /OAUTH2_ADMIN_TOKEN/);
  rejects({ ...dev, OAUTH2_ENV: 'test', OAUTH2_ADMIN_TOKEN: 'admin' }, /OAUTH2_ADMIN_TOKEN/);
});

test('development rejects a placeholder admin token', () => {
  rejects({ ...dev, OAUTH2_ADMIN_TOKEN: 'change-me'.padEnd(40, '!') }, /OAUTH2_ADMIN_TOKEN/);
  rejects({ ...dev, OAUTH2_ADMIN_TOKEN: 'admin'.padEnd(32, 'x') }, /OAUTH2_ADMIN_TOKEN/);
  rejects({ ...dev, OAUTH2_ADMIN_TOKEN: 'Test'.padEnd(32, 'x') }, /OAUTH2_ADMIN_TOKEN/);
});

test('development accepts a strong admin token', () => {
  assert.equal(loadConfig({ ...dev, OAUTH2_ADMIN_TOKEN: 's'.repeat(32) }).adminToken, 's'.repeat(32));
});

test('admin token with a non-loopback host is refused unless explicitly allowed', () => {
  const env = { ...dev, OAUTH2_HOST: '0.0.0.0', OAUTH2_ADMIN_TOKEN: 's'.repeat(32) };
  rejects(env, /non-loopback|OAUTH2_HOST/);
  assert.equal(loadConfig({ ...env, OAUTH2_ALLOW_ADMIN_ON_NON_LOOPBACK: '1' }).host, '0.0.0.0');
  assert.equal(loadConfig({ ...env, OAUTH2_HOST: 'localhost' }).host, 'localhost');
});

test('no admin token, non-loopback host is still allowed', () => {
  assert.equal(loadConfig({ ...dev, OAUTH2_HOST: '0.0.0.0' }).host, '0.0.0.0');
});

test('development allows http only for loopback issuers', () => {
  rejects({ ...dev, OAUTH2_ISSUER: 'http://auth.example.com' }, /https|loopback/);
  assert.equal(loadConfig({ ...dev, OAUTH2_ISSUER: 'http://127.0.0.1:9000' }).issuer, 'http://127.0.0.1:9000');
});

test('invalid port fails closed', () => {
  rejects({ ...dev, OAUTH2_PORT: '0' }, /OAUTH2_PORT/);
  rejects({ ...dev, OAUTH2_PORT: '70000' }, /OAUTH2_PORT/);
  rejects({ ...dev, OAUTH2_PORT: '80abc' }, /OAUTH2_PORT/);
});

test('social provider registry knows six providers and requires both credentials', () => {
  const c = loadConfig({ ...dev, OAUTH2_GOOGLE_CLIENT_ID: 'id', OAUTH2_GOOGLE_CLIENT_SECRET: 'secret-value' });
  assert.equal(Object.keys(c.socialProviders).sort().join(','), 'auth0,azure,github,google,microsoft,okta');
  assert.equal(c.socialProviders.google?.clientId, 'id');
  assert.equal(c.socialProviders.google?.clientSecret, 'secret-value');
  assert.equal(c.socialProviders.github?.clientId, null);
  assert.equal(c.socialProviders.github?.clientSecret, null);
  const partial = loadConfig({ ...dev, OAUTH2_OKTA_CLIENT_ID: 'id' });
  assert.equal(partial.socialProviders.okta?.clientId, 'id');
  assert.equal(partial.socialProviders.okta?.clientSecret, null);
});

test('config errors never echo secret values', () => {
  try {
    loadConfig({ ...dev, OAUTH2_SESSION_SECRET: 'tooshort-secret-value' });
    assert.fail('expected throw');
  } catch (e) {
    assert.equal(String((e as Error).message).includes('tooshort-secret-value'), false);
  }
});

test('OAUTH2_MAX_DELEGATION_DEPTH defaults to 4 and must be a positive integer', () => {
  assert.equal(loadConfig(dev).maxDelegationDepth, 4);
  assert.equal(loadConfig({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: '7' }).maxDelegationDepth, 7);
  rejects({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: '0' }, /OAUTH2_MAX_DELEGATION_DEPTH/);
  rejects({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: '-1' }, /OAUTH2_MAX_DELEGATION_DEPTH/);
  rejects({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: '2.5' }, /OAUTH2_MAX_DELEGATION_DEPTH/);
  rejects({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: 'abc' }, /OAUTH2_MAX_DELEGATION_DEPTH/);
  rejects({ ...dev, OAUTH2_MAX_DELEGATION_DEPTH: '100' }, /OAUTH2_MAX_DELEGATION_DEPTH/);
});

test('OAUTH2_TRUSTED_PROXIES is an explicit IP/CIDR list; unset trusts none and blanket values are refused', () => {
  assert.equal(loadConfig(dev).trustedProxies, undefined);
  assert.equal(loadConfig({ ...dev, OAUTH2_TRUSTED_PROXIES: '10.0.0.1, 192.168.0.0/16' }).trustedProxies, '10.0.0.1,192.168.0.0/16');
  rejects({ ...dev, OAUTH2_TRUSTED_PROXIES: 'true' }, /OAUTH2_TRUSTED_PROXIES/);
  rejects({ ...dev, OAUTH2_TRUSTED_PROXIES: '0.0.0.0/0' }, /OAUTH2_TRUSTED_PROXIES/);
  rejects({ ...dev, OAUTH2_TRUSTED_PROXIES: '10.0.0.1/33' }, /OAUTH2_TRUSTED_PROXIES/);
  rejects({ ...dev, OAUTH2_TRUSTED_PROXIES: 'proxy.internal' }, /OAUTH2_TRUSTED_PROXIES/);
});
