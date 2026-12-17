import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify } from 'jose';
import { createKeyringSigner } from '../src/signer.js';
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

// --- OAUTH2_SIGNING_KEYS_FILE keyring config ----------------------------------

function keyFile(dir: string, name: string, alg: string): string {
  let pem: string;
  if (alg.startsWith('RS') || alg.startsWith('PS')) {
    pem = generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  } else if (alg === 'EdDSA') {
    pem = generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  } else {
    const namedCurve = alg === 'ES256' ? 'prime256v1' : alg === 'ES384' ? 'secp384r1' : 'secp521r1';
    pem = generateKeyPairSync('ec', { namedCurve }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
  }
  const path = join(dir, `${name}.pem`);
  writeFileSync(path, pem, 'utf8');
  return path;
}

function keyringEnv(dir: string, body: (paths: Record<string, string>) => string, extra: Record<string, string | undefined> = {}) {
  const paths = {
    es256: keyFile(dir, 'es256', 'ES256'),
    rs256: keyFile(dir, 'rs256', 'RS256'),
    eddsa: keyFile(dir, 'eddsa', 'EdDSA'),
  };
  const file = join(dir, 'keys.json');
  writeFileSync(file, body(paths), 'utf8');
  const base = {
    OAUTH2_ENV: dev.OAUTH2_ENV,
    OAUTH2_ISSUER: dev.OAUTH2_ISSUER,
    OAUTH2_SESSION_SECRET: dev.OAUTH2_SESSION_SECRET,
  };
  return { ...base, OAUTH2_SIGNING_KEYS_FILE: file, ...extra };
}

test('OAUTH2_SIGNING_KEYS_FILE loads a keyring; legacy form stays exclusive', () => {
  const dir = mkdtempSync(join(tmpdir(), 'oauth2-keyring-'));
  try {
    const env = keyringEnv(dir, (p) => JSON.stringify({
      default_alg: 'ES256',
      keys: [
        { kid: 'k-es', alg: 'ES256', pem_path: p.es256 },
        { kid: 'k-rs', alg: 'RS256', pem_path: p.rs256 },
        { kid: 'k-ed', alg: 'EdDSA', pem_path: p.eddsa },
      ],
    }));
    const c = loadConfig(env);
    assert.equal(c.defaultSigningAlg, 'ES256');
    assert.deepEqual(c.signingKeys?.map((k) => `${k.kid}:${k.alg}`), ['k-es:ES256', 'k-rs:RS256', 'k-ed:EdDSA']);
    assert.equal(c.signingKeyPem, '');
    assert.equal(c.signingKeyId, '');
    rejects({ ...env, OAUTH2_SIGNING_KEY_PEM: KEY }, /OAUTH2_SIGNING_KEY_PEM.*OAUTH2_SIGNING_KEYS_FILE|mutually exclusive/);
    rejects({ ...env, OAUTH2_SIGNING_KEY_ID: 'legacy' }, /OAUTH2_SIGNING_KEYS_FILE|mutually exclusive/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('mixed keyring loads AKP files and signs with PQ defaults only with a valid legacy choice', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'oauth2-akp-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = keyringEnv(dir, () => '{}');
  const es = { kid: 'fallback', alg: 'ES384', pem_path: keyFile(dir, 'fallback', 'ES384') };
  const legacy = { kid: 'legacy', alg: 'ES256', pem_path: keyFile(dir, 'legacy', 'ES256') };
  const pq = await Promise.all(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'].map(async (alg) => {
    const { privateKey } = await generateKeyPair(alg, { extractable: true });
    const path = join(dir, `${alg}.json`);
    writeFileSync(path, JSON.stringify({ ...await exportJWK(privateKey), alg }));
    return { kid: alg, alg, jwk_path: path };
  }));
  const configure = (keys: unknown[], legacy_default_alg?: unknown, default_alg = 'ES384') => {
    writeFileSync(env.OAUTH2_SIGNING_KEYS_FILE, JSON.stringify({ default_alg, legacy_default_alg, keys }));
    return env;
  };
  const keys = [es, legacy, ...pq];
  const c = loadConfig(configure(keys, 'ES256'));
  assert.equal(c.defaultSigningAlg, 'ES384');
  assert.equal(c.legacyDefaultSigningAlg, 'ES256');
  assert.deepEqual(c.signingKeys?.filter((k) => 'privateJwk' in k).map((k) => k.alg), pq.map((k) => k.alg));
  assert.equal(loadConfig(configure(keys)).legacyDefaultSigningAlg, 'ES384');
  for (const alg of ['ML-DSA-65', 'ML-DSA-87']) {
    const config = loadConfig(configure(keys, 'ES384', alg));
    assert.equal(config.defaultSigningAlg, alg);
    assert.equal(config.legacyDefaultSigningAlg, 'ES384');
    const signer = await createKeyringSigner(config.signingKeys!, config.defaultSigningAlg, undefined, config.legacyDefaultSigningAlg);
    const jwks = await signer.publicJwks();
    assert.ok(jwks.keys.every((k) => !('priv' in k) && !('d' in k)));
    const jwt = await signer.sign({ sub: 'alice' });
    const verified = await jwtVerify(jwt, createLocalJWKSet(jwks), { algorithms: [alg] });
    assert.equal(verified.protectedHeader.alg, alg);
    rejects(configure(keys, undefined, alg), /legacy_default_alg/);
  }
  rejects(configure(keys, 'ES384', 'ML-DSA-44'), /opt-in only/);
  for (const bad of [null, 42, 'ML-DSA-65', 'RS256', 'none']) rejects(configure(keys, bad), /legacy_default_alg/);
  rejects(configure([legacy, ...pq], undefined, 'ES256'), /classical fallback/);
  const key = pq[1]!;
  rejects(configure([es, { ...key, pem_path: es.pem_path }]), /exactly one/);
  rejects(configure([es, { ...key, jwk_path: undefined }]), /exactly one/);
  rejects(configure([es, { ...key, jwk_path: 123 }]), /jwk_path/);
  rejects(configure([es, { ...key, jwk_path: undefined, pem_path: es.pem_path }]), /privateJwk/);
  for (const bad of ['{', 'null', '[]', '"secret"', '{"priv":"secret"}']) {
    writeFileSync(key.jwk_path, bad);
    assert.throws(() => loadConfig(configure(keys)), (e) => e instanceof ConfigError &&
      e.message.includes(key.kid) && !e.message.includes('secret'));
  }
});

test('legacy config keeps its ES256 default with no keyring entries', () => {
  const c = loadConfig(dev);
  assert.equal(c.defaultSigningAlg, 'ES256');
  assert.equal(c.legacyDefaultSigningAlg, 'ES256');
  assert.equal(c.signingKeys, undefined);
  assert.equal(c.signingKeyPem, KEY);
  assert.equal(c.signingKeyId, 'k1');
});

test('OAUTH2_ACR_VALUES_SUPPORTED defaults, parses comma-separated values and fails closed', () => {
  assert.deepEqual(loadConfig(dev).acrValuesSupported, ['urn:example:acr:basic', 'urn:mace:incommon:iap:silver']);
  assert.deepEqual(loadConfig(prod).acrValuesSupported, ['urn:example:acr:basic', 'urn:mace:incommon:iap:silver']);
  assert.deepEqual(loadConfig({ ...dev, OAUTH2_ACR_VALUES_SUPPORTED: ' urn:example:low , urn:example:high ' }).acrValuesSupported,
    ['urn:example:low', 'urn:example:high']);
  for (const bad of ['', '  ', 'a,,b', 'urn:a b', 'a,a', 'x'.repeat(257),
    Array.from({ length: 33 }, (_, i) => `acr-${i}`).join(',')]) {
    rejects({ ...dev, OAUTH2_ACR_VALUES_SUPPORTED: bad }, /OAUTH2_ACR_VALUES_SUPPORTED/);
  }
});

test('keyring config errors name the offending kid/alg and never echo PEM material', () => {
  const dir = mkdtempSync(join(tmpdir(), 'oauth2-keyring-'));
  try {
    const cases: Array<[string, (p: Record<string, string>) => string, RegExp]> = [
      ['unknown alg', (p) => JSON.stringify({ default_alg: 'ES256', keys: [{ kid: 'bad-unknown', alg: 'HS256', pem_path: p.es256 }] }), /HS256/],
      ['empty kid', (p) => JSON.stringify({ default_alg: 'ES256', keys: [{ kid: '', alg: 'ES256', pem_path: p.es256 }] }), /kid/i],
      ['duplicate kid', (p) => JSON.stringify({ default_alg: 'ES256', keys: [{ kid: 'dupe', alg: 'ES256', pem_path: p.es256 }, { kid: 'dupe', alg: 'RS256', pem_path: p.rs256 }] }), /dupe/],
      ['duplicate alg', (p) => JSON.stringify({ default_alg: 'ES256', keys: [{ kid: 'a', alg: 'ES256', pem_path: p.es256 }, { kid: 'b', alg: 'ES256', pem_path: p.es256 }] }), /ES256/],
      ['default not configured', (p) => JSON.stringify({ default_alg: 'RS512', keys: [{ kid: 'a', alg: 'ES256', pem_path: p.es256 }] }), /RS512/],
      ['EC key under ES384', (p) => JSON.stringify({ default_alg: 'ES384', keys: [{ kid: 'wrong-curve', alg: 'ES384', pem_path: p.es256 }] }), /wrong-curve.*ES384|ES384.*wrong-curve/i],
    ];
    for (const [name, body, pattern] of cases) {
      const env = keyringEnv(dir, body);
      try {
        loadConfig(env);
        assert.fail(`${name}: expected throw`);
      } catch (e) {
        assert.ok(e instanceof ConfigError, `${name}: expected ConfigError, got ${e}`);
        assert.match((e as Error).message, pattern, name);
        assert.equal((e as Error).message.includes('PRIVATE KEY'), false, `${name}: PEM leaked in error`);
      }
    }
    const missingFile = keyringEnv(dir, (p) => JSON.stringify({ default_alg: 'ES256', keys: [{ kid: 'missing-file', alg: 'ES256', pem_path: `${p.es256}.nope` }] }));
    rejects(missingFile, /OAUTH2_SIGNING_KEYS_FILE/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
