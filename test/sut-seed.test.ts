import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { verifyClientSecret } from '../src/client-auth.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { SeedError, applySeed, assertProvisionable, loadSeed, parseSeed } from '../src/sut/seed.js';

const SEED_PATH = new URL('./data/conformance-seed.yaml', import.meta.url).pathname;
const EXAMPLE = readFileSync(SEED_PATH, 'utf8');
const LOGOUT_SEED_PATH = new URL('./data/seed-logout.yaml', import.meta.url).pathname;
const LOGOUT_EXAMPLE = readFileSync(LOGOUT_SEED_PATH, 'utf8');

const minimal = {
  issuer: 'http://localhost:8080',
  clients: [{ client_id: 'c', public: true, token_endpoint_auth_method: 'none', redirect_uris: ['https://a.example/cb'] }],
  users: [{ username: 'u', password: 'p' }],
};

function rejects(mutate: (s: Record<string, unknown>) => void, needle: RegExp) {
  const seed = structuredClone(minimal) as Record<string, unknown>;
  mutate(seed);
  assert.throws(() => parseSeed(JSON.stringify(seed)), (e) => e instanceof SeedError && needle.test(e.message));
}

test('the pinned contract example seed parses', () => {
  const seed = parseSeed(EXAMPLE);
  assert.equal(seed.issuer, 'http://localhost:8080');
  assert.equal(seed.clients.length, 10);
  assert.equal(seed.users[0]?.username, 'alice');
  const pub = seed.clients.find((c) => c.clientId === 'client-public');
  assert.equal(pub?.clientSecret, null);
  assert.deepEqual(pub?.grantTypes, ['authorization_code']);
  const enc = seed.clients.find((c) => c.clientId === 'client-enc');
  assert.equal(enc?.clientSecret, 'p@ss:w+rd %');
});

test('acr_levels preserves ordered choices and rejects invalid or duplicate levels', () => {
  const seed = (acr_levels: unknown) => parseSeed(JSON.stringify({ ...minimal, users: [{ ...minimal.users[0], acr_levels }] }));
  assert.deepEqual(seed(['low', 'urn:high']).users[0]?.acrLevels, ['low', 'urn:high']);
  for (const bad of [null, 'low', [], [1], [''], ['a b'], ['a\tb'], ['low', 'low']]) {
    assert.throws(() => seed(bad), SeedError);
  }
});

test('JSON seeds parse and defaults apply', () => {
  const seed = parseSeed(JSON.stringify(minimal));
  assert.deepEqual(seed.clients[0]?.grantTypes, ['authorization_code']);
  assert.deepEqual(seed.clients[0]?.scopes, ['openid', 'read']);
  assert.deepEqual(seed.users[0]?.autoApproveClients, []);
});

test('unparseable, non-object and oversized documents are rejected', () => {
  assert.throws(() => parseSeed('a: [unclosed'), SeedError);
  assert.throws(() => parseSeed('- just\n- a list'), /object/);
  assert.throws(() => parseSeed('a: 1\na: 2'), SeedError);
  assert.throws(() => parseSeed(' '.repeat(2 * 1024 * 1024)), /too large/);
});

test('schema violations are rejected', () => {
  rejects((s) => delete s.issuer, /issuer/);
  rejects((s) => (s.issuer = 'ftp://x'), /issuer/);
  rejects((s) => (s.issuer = 'http://localhost:8080/'), /issuer.*'\/'/);
  rejects((s) => (s.issuer = 'not a url'), /issuer/);
  rejects((s) => (s.extra = 1), /unknown property "extra"/);
  rejects((s) => (s.clients = []), /clients/);
  rejects((s) => (s.users = []), /users/);
  rejects((s) => delete s.clients, /clients/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.client_id = ''), /client_id/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.nope = 1), /unknown property "nope"/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.redirect_uris = []), /redirect_uris/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.redirect_uris = ['not a uri']), /redirect_uri/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.redirect_uris = ['https://a.example/cb#f']), /fragment/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.grant_types = ['implicit']), /grant type/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.scopes = ['a b']), /scope/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.token_endpoint_auth_method = 'private_key_jwt'), /private_key_jwt/);
  rejects((s) => ((s.users as Array<Record<string, unknown>>)[0]!.password = ''), /password/);
  rejects((s) => ((s.users as Array<Record<string, unknown>>)[0]!.email = 'x'), /email/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.id_token_signed_response_alg = 123), /recognized JWS algorithm/);
  rejects((s) => ((s.clients as Array<Record<string, unknown>>)[0]!.introspection_signed_response_alg = 'none'), /recognized JWS algorithm/);
  assert.doesNotThrow(() => parseSeed(JSON.stringify({
    ...structuredClone(minimal),
    clients: [{ ...(minimal.clients[0] as object), id_token_signed_response_alg: 'ES384', introspection_signed_response_alg: 'PS256' }],
  })));
});

test('inconsistent client definitions are rejected', () => {
  const client = (s: Record<string, unknown>) => (s.clients as Array<Record<string, unknown>>)[0]!;
  rejects((s) => (client(s).client_secret = 's'), /public client must not carry a secret/);
  rejects((s) => (client(s).token_endpoint_auth_method = 'client_secret_basic'), /public client must use method none/);
  rejects((s) => {
    delete client(s).public;
    delete client(s).token_endpoint_auth_method;
  }, /confidential client needs client_secret/);
  rejects((s) => {
    delete client(s).public;
    client(s).token_endpoint_auth_method = 'client_secret_basic';
  }, /client_secret/);
});

test('duplicates and dangling references are rejected', () => {
  rejects((s) => ((s.clients as unknown[]).push(structuredClone((s.clients as unknown[])[0]))), /duplicate client_id/);
  rejects((s) => ((s.users as unknown[]).push(structuredClone((s.users as unknown[])[0]))), /duplicate username/);
  rejects((s) => ((s.users as Array<Record<string, unknown>>)[0]!.auto_approve_clients = ['ghost']), /unknown client "ghost"/);
});

test('signing keys follow the schema; unprovisionable keys are refused before readiness', () => {
  const ok = parseSeed(JSON.stringify({ ...minimal, signingKeys: [{ kid: 'k1', alg: 'ES256', use: 'sig' }] }));
  assert.deepEqual(ok.signingKeys, [{ kid: 'k1', alg: 'ES256' }]);
  assert.deepEqual(assertProvisionable(ok, { issuer: minimal.issuer }), [{ kid: 'k1', alg: 'ES256' }]);
  // Contract §2d: D-TALG-1 algs (incl. EdDSA) and legacy HS* parse, but only
  // D-TALG-1 can be provisioned — HS* and unknown algs fail closed.
  const ed = parseSeed(JSON.stringify({ ...minimal, signingKeys: [{ kid: 'k-ed', alg: 'EdDSA' }] }));
  assert.deepEqual(assertProvisionable(ed, { issuer: minimal.issuer }), [{ kid: 'k-ed', alg: 'EdDSA' }]);
  const hs = parseSeed(JSON.stringify({ ...minimal, signingKeys: [{ kid: 'k-hs', alg: 'HS256' }] }));
  assert.throws(() => assertProvisionable(hs, { issuer: minimal.issuer }), /cannot be provisioned/);
  rejects((s) => (s.signingKeys = [{ kid: '', alg: 'ES256' }]), /kid/);
  rejects((s) => (s.signingKeys = [{ kid: 'a', alg: 'nonsense' }]), /alg/);
  rejects((s) => (s.signingKeys = [{ kid: 'a', alg: 'ES256', use: 'enc' }]), /use/);
  rejects((s) => (s.signingKeys = [{ kid: 'a', alg: 'ES256', d: 'secret' }]), /unknown property "d"/);
  rejects((s) => (s.signingKeys = [{ kid: 'a', alg: 'ES256' }, { kid: 'a', alg: 'ES256' }]), /duplicate signing key/);
  assert.throws(() => assertProvisionable(ok, { issuer: 'http://other.example' }), /does not match OAUTH2_ISSUER/);
});

test('loadSeed aborts for a missing or unreadable file', async () => {
  await assert.rejects(loadSeed('/nonexistent/seed.yaml'), (e) => e instanceof SeedError && /cannot read/.test(e.message));
  await assert.rejects(loadSeed(new URL('./data', import.meta.url).pathname), SeedError);
  const seed = await loadSeed(SEED_PATH);
  assert.equal(seed.clients.length, 10);
});

test('applySeed stores clients with hashed secrets and never the plaintext', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  await applySeed(parseSeed(EXAMPLE), store);
  const a = await store.getClient('client-a');
  assert.ok(a?.clientSecretHash?.startsWith('scrypt$'));
  assert.ok(!JSON.stringify(a).includes('test-only-secret'));
  assert.equal(await verifyClientSecret('test-only-secret', a!.clientSecretHash!), true);
  const pub = await store.getClient('client-public');
  assert.equal(pub?.clientSecretHash, null);
  assert.deepEqual(pub?.redirectUris, ['https://client.example/callback']);
  assert.deepEqual(pub?.scopes, ['openid', 'read']);
  assert.equal(pub?.enabled, true);
  await store.close();
});

test('applySeed aborts on pre-existing conflicting state rather than overwriting it', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'client-a', clientSecretHash: null, redirectUris: ['https://x.example/'], grantTypes: [], scopes: [], enabled: true,
  });
  await assert.rejects(applySeed(parseSeed(EXAMPLE), store), /already exists/);
  assert.equal((await store.getClient('client-a'))?.redirectUris[0], 'https://x.example/');
  await store.close();
});

test('idempotent applySeed accepts an identical seed twice without touching runtime state', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  const seed = parseSeed(EXAMPLE);
  await applySeed(seed, store);
  await store.saveAuthorizationCode({
    codeHash: 'live-code', clientId: 'client-a', redirectUri: 'https://client.example/callback', subject: 'alice',
    scope: 'read', codeChallenge: 'x', expiresAt: 9999999999999, consumedAt: null, nonce: null, authTime: null,
  });
  await applySeed(seed, store, undefined, { idempotent: true });
  const record = await store.getClient('client-a');
  assert.ok(await verifyClientSecret('test-only-secret', record!.clientSecretHash!));
  assert.deepEqual(record?.redirectUris, ['https://client.example/callback']);
  assert.equal((await store.consumeAuthorizationCode('live-code', 1))?.subject, 'alice');
  await store.close();
});

test('idempotent applySeed still refuses a seed that conflicts with stored clients', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'client-a', clientSecretHash: null, redirectUris: ['https://x.example/'], grantTypes: [], scopes: [], enabled: true,
  });
  await assert.rejects(applySeed(parseSeed(EXAMPLE), store, undefined, { idempotent: true }), /already exists/);
  await store.close();
});

test('a private_key_jwt seed client keeps its public jwks and needs no secret', async () => {
  const seed = parseSeed(EXAMPLE);
  const jwt = seed.clients.find((c) => c.clientId === 'client-jwt');
  assert.equal(jwt?.clientSecret, null);
  const store = new SqliteStore(':memory:');
  await store.init();
  await applySeed(seed, store);
  const stored = await store.getClient('client-jwt');
  assert.equal(stored?.clientSecretHash, null);
  assert.equal(stored?.tokenEndpointAuthMethod, 'private_key_jwt');
  assert.equal(stored?.jwks?.keys[0]?.kid, 'client-assertion');
  await store.close();
});

test('private_key_jwt jwks entries must be public verification keys', () => {
  const pkj = (keys: unknown[]) => ({ client_id: 'k', token_endpoint_auth_method: 'private_key_jwt', redirect_uris: ['https://a.example/cb'], jwks: { keys } });
  const ec = { kty: 'EC', kid: 'k1', crv: 'P-256', x: 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4', y: '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM', alg: 'ES256' };
  const rsa = { kty: 'RSA', kid: 'k2', n: 'sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw', e: 'AQAB', alg: 'RS256' };
  const ok = parseSeed(JSON.stringify({ issuer: 'http://localhost:8080', clients: [pkj([ec, rsa])], users: [{ username: 'u', password: 'p' }] }));
  assert.equal(ok.clients[0]?.jwks?.keys.length, 2);
  // Private (EC/RSA `d`, symmetric `k`) key material must never be persisted as client metadata.
  rejects((s) => { s.clients = [pkj([{ ...ec, d: '0oRkRvQSYW09dVQpXUOrYcXVdZea3p1s4XDsC2Y0Yd8' }])]; }, /private|secret|must not/i);
  rejects((s) => { s.clients = [pkj([{ ...rsa, d: 'dGVzdA' }])]; }, /private|secret|must not/i);
  rejects((s) => { s.clients = [pkj([{ kty: 'oct', kid: 'k3', k: 'c2VjcmV0' }])]; }, /symmetric|oct|must not|kty/i);
  // Malformed verification keys could never verify an assertion: reject at startup, not at first client auth.
  rejects((s) => { s.clients = [pkj([{}])]; }, /unsupported kty undefined/);
  rejects((s) => { s.clients = [pkj([{ kid: 'nokty' }])]; }, /unsupported kty undefined/);
  rejects((s) => { s.clients = [pkj([{ kty: 'EC', kid: 'bad', crv: 'P-256', x: 'not-base64', y: 'also-not' }])]; }, /EC key needs base64url x and y/);
  rejects((s) => { s.clients = [pkj([{ kty: 'EC', kid: 'nomaterial' }])]; }, /EC key needs crv/);
  rejects((s) => { s.clients = [pkj([{ kty: 'oct', kid: 'k4' }])]; }, /symmetric key cannot be/);
  // Structurally plausible but cryptographically unusable keys are refused by a real import.
  rejects((s) => { s.clients = [pkj([{ kty: 'EC', kid: 'short', crv: 'P-256', x: 'AA', y: 'AA' }])]; }, /EC P-256 x and y must be 32 bytes/);
  rejects((s) => { s.clients = [pkj([{ ...ec, y: ec.x.replace(/.$/, 'A') }])]; }, /not a valid public key \(cannot be imported\)/);
  rejects((s) => { s.clients = [pkj([{ kty: 'RSA', kid: 'junk', n: 'A'.repeat(342), e: 'AQAB' }])]; }, /RSA n must be an odd modulus/);
  rejects((s) => { s.clients = [pkj([{ ...rsa, n: rsa.n.replace(/.$/, 'A') }])]; }, /RSA n must be an odd modulus/);
  rejects((s) => { s.clients = [pkj([{ ...rsa, e: 'AQ' }])]; }, /RSA e must be an odd exponent/);
});

test('private_key_jwt seed clients require a nonempty jwks and jwks is rejected elsewhere', () => {
  const pkj = { client_id: 'k', token_endpoint_auth_method: 'private_key_jwt', redirect_uris: ['https://a.example/cb'] };
  rejects((s) => { s.clients = [pkj]; }, /jwks/);
  rejects((s) => { s.clients = [{ ...pkj, jwks: { keys: [] } }]; }, /jwks/);
  rejects((s) => { s.clients = [{ ...pkj, client_secret: 's', jwks: { keys: [{ kty: 'EC' }] } }]; }, /secret/);
  rejects((s) => { s.clients = [{ client_id: 'p', public: true, token_endpoint_auth_method: 'none', redirect_uris: ['https://a.example/cb'], jwks: { keys: [{ kty: 'EC' }] } }]; }, /jwks/);
});

test('allowed_actors (RFC 8693) is parsed, validated and stored on the client', async () => {
  const withActors = (actors: unknown) => JSON.stringify({
    ...minimal,
    clients: [{ client_id: 'c', client_secret: 's3cret', redirect_uris: ['https://a.example/cb'], grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'], allowed_actors: actors }],
  });
  const seed = parseSeed(withActors(['svc-a', 'svc-b']));
  assert.deepEqual(seed.clients[0]?.allowedActors, ['svc-a', 'svc-b']);
  assert.throws(() => parseSeed(withActors('svc-a')), SeedError);
  assert.throws(() => parseSeed(withActors([''])), /nonempty/);
  const store = new SqliteStore(':memory:');
  await store.init();
  await applySeed(seed, store);
  assert.deepEqual((await store.getClient('c'))?.allowedActors, ['svc-a', 'svc-b']);
  assert.equal(parseSeed(JSON.stringify(minimal)).clients[0]?.allowedActors, undefined);
});

// --- OIDC logout client registration metadata (ticket 1/5) ---

const logoutSeedClient = (extra: Record<string, unknown>) => JSON.stringify({
  ...minimal,
  clients: [{ client_id: 'c', client_secret: 's3cret', redirect_uris: ['https://a.example/cb'], ...extra }],
});
const rejectsLogout = (extra: Record<string, unknown>, needle: RegExp) =>
  assert.throws(() => parseSeed(logoutSeedClient(extra)), (e: unknown) => e instanceof SeedError && needle.test((e as Error).message));

test('the contract logout seed parses and exposes the five registration fields', () => {
  const seed = parseSeed(LOGOUT_EXAMPLE);
  const client = seed.clients.find((c) => c.clientId === 'client-logout');
  assert.ok(client);
  assert.deepEqual(client.postLogoutRedirectUris, ['https://client.example/logged-out']);
  assert.equal(client.backchannelLogoutUri, 'http://127.0.0.1:8099/backchannel-logout');
  assert.equal(client.backchannelLogoutSessionRequired, true);
  assert.equal(client.frontchannelLogoutUri, 'http://127.0.0.1:8099/frontchannel-logout');
  assert.equal(client.frontchannelLogoutSessionRequired, true);
  const idle = seed.clients.find((c) => c.clientId === 'client-logout-idle');
  assert.ok(idle);
  assert.equal(idle.postLogoutRedirectUris, undefined);
  assert.equal(idle.backchannelLogoutSessionRequired, undefined);
  assert.equal(idle.frontchannelLogoutSessionRequired, undefined);
});

test('applySeed persists logout registration metadata on the client record', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  try {
    await applySeed(parseSeed(LOGOUT_EXAMPLE), store);
    const stored = await store.getClient('client-logout');
    assert.ok(stored);
    assert.deepEqual(stored.postLogoutRedirectUris, ['https://client.example/logged-out']);
    assert.equal(stored.backchannelLogoutUri, 'http://127.0.0.1:8099/backchannel-logout');
    assert.equal(stored.backchannelLogoutSessionRequired, true);
    assert.equal(stored.frontchannelLogoutUri, 'http://127.0.0.1:8099/frontchannel-logout');
    assert.equal(stored.frontchannelLogoutSessionRequired, true);
  } finally { await store.close(); }
});

test('seed rejects malformed logout URIs, session flags and post-logout redirect arrays', () => {
  rejectsLogout({ backchannel_logout_uri: 'not a url' }, /absolute/);
  rejectsLogout({ backchannel_logout_uri: 'https://a.example/cb#frag' }, /fragment/);
  rejectsLogout({ backchannel_logout_uri: 'ftp://a.example/cb' }, /http/);
  rejectsLogout({ backchannel_logout_uri: 'http://example.com/cb' }, /loopback/);
  rejectsLogout({ frontchannel_logout_uri: 42 }, /string/);
  rejectsLogout({ backchannel_logout_session_required: 'true' }, /boolean/);
  rejectsLogout({ frontchannel_logout_session_required: 1 }, /boolean/);
  rejectsLogout({ post_logout_redirect_uris: 'https://a.example/out' }, /array/);
  rejectsLogout({ post_logout_redirect_uris: ['https://a.example/out#f'] }, /fragment/);
});

const protectedResource = { resource: 'https://resource.example.com/resource1', scopes_supported: ['read'], allowed_clients: ['c'] };

function rejectsResource(mutate: (pr: Record<string, unknown>) => void, needle: RegExp) {
  const pr = structuredClone(protectedResource) as Record<string, unknown>;
  mutate(pr);
  rejects((s) => { s.protected_resources = [pr]; }, needle);
}

test('protected_resources defaults to empty and valid entries parse into Seed', () => {
  assert.deepEqual(parseSeed(JSON.stringify(minimal)).protectedResources, []);
  const seed = parseSeed(JSON.stringify({ ...structuredClone(minimal), protected_resources: [
    protectedResource,
    { resource: 'https://resource.example.com/api/v2', scopes: ['read', 'write'], allowed_clients: [] },
    { resource: 'https://resource.example.com/plain' },
    { resource: 'https://resource.example.com/empty-scopes', scopes_supported: [], allowed_clients: [] },
  ] }));
  assert.deepEqual(seed.protectedResources, [
    { resource: protectedResource.resource, scopesSupported: ['read'], allowedClients: ['c'] },
    { resource: 'https://resource.example.com/api/v2', scopesSupported: ['read', 'write'], allowedClients: [] },
    { resource: 'https://resource.example.com/plain' },
    { resource: 'https://resource.example.com/empty-scopes', scopesSupported: [], allowedClients: [] },
  ]);
});

test('protected_resources rejects malformed arrays, resources, scopes and clients', () => {
  rejects((s) => { s.protected_resources = {}; }, /protected_resources.*array/);
  rejects((s) => { s.protected_resources = [null]; }, /object/);
  rejectsResource((pr) => { delete pr.resource; }, /resource/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/'; }, /path/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/r?x=1'; }, /query/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/r#f'; }, /fragment/);
  rejectsResource((pr) => { pr.resource = 'ftp://resource.example.com/r'; }, /http\(s\)/);
  rejectsResource((pr) => { pr.resource = 'not a url'; }, /valid URL/);
  rejectsResource((pr) => { pr.resource = 'https://user:pass@resource.example.com/r'; }, /path/);
  rejectsResource((pr) => { pr.resource = 'https://user@resource.example.com/r'; }, /path/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/a/../b'; }, /dot or empty segments/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/a//b'; }, /dot or empty segments/);
  rejectsResource((pr) => { pr.resource = 'https://resource.example.com/a/./b'; }, /dot or empty segments/);
  rejectsResource((pr) => { pr.nope = 1; }, /unknown property "nope"/);
  rejectsResource((pr) => { pr.scopes_supported = ['a b']; }, /invalid scopes_supported entry/);
  rejectsResource((pr) => { pr.scopes_supported = ['a', 'a']; }, /invalid scopes_supported entry/);
  rejectsResource((pr) => { pr.scopes_supported = [1]; }, /strings/);
  rejectsResource((pr) => { pr.allowed_clients = ['ghost']; }, /unknown client/);
  rejectsResource((pr) => { pr.allowed_clients = ['c', 'c']; }, /invalid allowed_clients entry/);
  rejectsResource((pr) => { pr.allowed_clients = ['a b']; }, /invalid allowed_clients entry/);
  rejects((s) => { s.protected_resources = [structuredClone(protectedResource), structuredClone(protectedResource)]; }, /duplicate protected resource/);
  rejects((s) => { s.protected_resources = [structuredClone(protectedResource), { resource: 'https://other.example.com/resource1' }]; }, /duplicate protected resource path/);
});

test('seed_version is optional and only accepts integer 1 (D-SEED-1)', () => {
  // Omitted seed_version may stay valid (treated as 1 for backwards compatibility).
  assert.equal(parseSeed(JSON.stringify(minimal)).issuer, 'http://localhost:8080');
  // seed_version: 1 is accepted.
  assert.equal(parseSeed(JSON.stringify({ seed_version: 1, ...structuredClone(minimal) })).issuer, 'http://localhost:8080');
  // Anything else fails closed naming seed_version.
  for (const bad of [2, 0, -1, 1.5, '1', null, true]) {
    rejects((s) => { s.seed_version = bad; }, /seed_version/);
  }
  // Non-scalar rejected values: a recursive collection must still be a
  // SeedError (JSON.stringify would throw TypeError), and the rejected value
  // must not be echoed into the message (it may hold credential data).
  for (const bad of [[], {}, [{ a: 1 }], { secret: 'hunter2' }, 'secret-token', ['secret-token']]) {
    rejects((s) => { s.seed_version = bad; }, /seed_version must be the integer 1/);
    assert.throws(() => parseSeed(JSON.stringify({ seed_version: bad, ...minimal })),
      (e) => e instanceof SeedError && !/secret|hunter2/.test(e.message));
  }
  // Cyclic YAML collection (an alias pointing at itself) must surface as a
  // SeedError naming seed_version, never a TypeError from JSON.stringify.
  const anchored = EXAMPLE.replace(/^issuer:/m, 'seed_version: &seed_version [*seed_version]\nissuer:');
  assert.throws(() => parseSeed(anchored), (e) => e instanceof SeedError && /seed_version/.test(e.message));
  // Unknown top-level keys are still rejected (D-SEED-2/3 closed here).
  rejects((s) => { s.nope = 1; }, /unknown property "nope"/);
});
