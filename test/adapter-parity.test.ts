import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportPKCS8, generateKeyPair } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import { consentAll } from '../src/oauth.js';
import type { Store } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { buildServer } from '../src/server.js';
import { createJoseSigner } from '../src/signer.js';
import { refreshTokenId } from '../src/token-digest.js';
import { TransactionDocuments } from '../src/document-store.js';
import { PostgresStore } from '../src/postgres-store.js';
import { MongoClient } from 'mongodb';
import { MongoStore } from '../src/mongo-store.js';
import { SqliteStore } from '../src/sqlite-store.js';
import type { MigrationStatus } from '../src/migrations/ledger.js';
import { migratePostgres, statusPostgres } from '../src/migrations/postgres.js';
import { migrateMongo, statusMongo } from '../src/migrations/mongo.js';
import pg from 'pg';
import type { Db } from 'mongodb';

const sqliteDir = mkdtempSync(join(tmpdir(), 'adapter-parity-'));
process.on('exit', () => rmSync(sqliteDir, { recursive: true, force: true }));
const factories: Array<[string, () => Store]> = [['sqlite', () => new SqliteStore(join(sqliteDir, 'parity.db'))]];
if (process.env.TEST_POSTGRES_URL) factories.push(['postgres', () => new PostgresStore(process.env.TEST_POSTGRES_URL!, 'adapter_parity')]);
if (process.env.TEST_MONGO_URL) factories.push(['mongo', () => new MongoStore(process.env.TEST_MONGO_URL!, 'adapter_parity')]);

test('mongo: URI database paths isolate clients and tokens with database-scoped credentials', { skip: !process.env.TEST_MONGO_URL }, async () => {
  const base = new URL(process.env.TEST_MONGO_URL!);
  const prefix = `uri_${crypto.randomUUID().replaceAll('-', '')}`;
  const firstDb = `${prefix}_a`;
  const secondDb = `${prefix}_b`;
  const namespace = 'same_namespace';
  const clientId = `client-${prefix}`;
  const tokenId = `token-${prefix}`;
  const uri = (db: string, user?: string, password?: string) => {
    const url = new URL(base);
    url.pathname = `/${db}`;
    if (user && password) { url.username = user; url.password = password; url.searchParams.set('authSource', db); }
    return url.toString();
  };
  const admin = new MongoClient(base.toString());
  await admin.connect();
  const first = new MongoStore(uri(firstDb), namespace);
  const second = new MongoStore(uri(secondDb), namespace);
  const password = crypto.randomUUID();
  const user = `user_${prefix}`;
  try {
    await first.init(); await second.init();
    await first.saveClient({clientId, clientSecretHash:null, redirectUris:[], grantTypes:[], scopes:[], enabled:true});
    await first.saveRefreshToken({jti:tokenId, clientId, subject:'user', scope:'read', expiresAt:2000,
      family:tokenId, parentJti:null, revokedAt:null, revokedByReplayAt:null});
    assert.equal(await second.getClient(clientId), null);
    assert.equal(await second.getRefreshToken(tokenId, 1000), null);
    assert.equal(await admin.db(firstDb).collection('oauth2_documents').countDocuments({ namespace }), 3);
    assert.equal(await admin.db(secondDb).collection('oauth2_documents').countDocuments({ namespace, kind: 'client' }), 0);
    await admin.db(firstDb).command({ createUser: user, pwd: password, roles: [{ role: 'readWrite', db: firstDb }] });
    const scoped = new MongoStore(uri(firstDb, user, password), namespace);
    try {
      await scoped.init();
      assert.ok(await scoped.getClient(clientId));
      assert.ok(await scoped.getRefreshToken(tokenId, 1000));
      const deniedUrl = new URL(uri(secondDb, user, password));
      deniedUrl.searchParams.set('authSource', firstDb);
      const denied = new MongoClient(deniedUrl.toString());
      try {
        await denied.connect();
        await assert.rejects(denied.db(secondDb).collection('oauth2_documents').findOne({ namespace }), /not authorized/);
      } finally { await denied.close(); }
    } finally { await scoped.close(); }
  } finally {
    await first.close(); await second.close();
    await admin.db(firstDb).command({ dropDatabase: 1 });
    await admin.db(secondDb).command({ dropDatabase: 1 });
    await admin.close();
  }
});

test('mongo: explicit database cannot contradict URI path', () => {
  assert.throws(() => new MongoStore('mongodb://localhost/selected', 'oauth2', 'other'), /conflicts/);
});

for (const [name, make] of factories) {
  test(`${name}: step-up context round trips, normalizes new writes and defaults legacy documents`, async (t) => {
    const store = make(); await store.init();
    t.after(() => store.close());
    const clientId = crypto.randomUUID();
    await store.saveClient({ clientId, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true });
    for (const mode of ['set', 'absent', 'legacy']) {
      if (mode === 'legacy' && name === 'sqlite') continue; // raw SQL migration in sqlite-upgrade
      const id = `${mode}-${clientId}`;
      const base = { clientId, subject: 'user', scope: 'read', expiresAt: 2000,
        ...(mode === 'set' ? { acr: 'high', authTime: 0 } : {}) };
      await store.saveAuthorizationCode({ ...base, codeHash: id, redirectUri: 'https://app.example/cb', codeChallenge: 'c',
        consumedAt: null, nonce: null, authTime: base.authTime ?? 900, ...(mode === 'set' ? { authTimeRequired: true } : {}) });
      await store.saveAccessToken({ ...base, jti: id, tokenHash: null, revokedAt: null });
      await store.saveRefreshToken({ ...base, jti: id, family: id, parentJti: null, revokedAt: null, revokedByReplayAt: null });
      if (name !== 'sqlite' && mode !== 'set') await store.transaction(async (tx) => {
        assert.ok(tx instanceof TransactionDocuments);
        const db = tx.documents();
        for (const kind of ['code', 'access', 'refresh']) {
          const raw = await db.get<Record<string, unknown>>(kind, id);
          assert.ok(raw);
          assert.equal(raw.acr, null);
          assert.equal(raw.authTime, kind === 'code' ? 900 : null);
          if (kind === 'code') assert.equal(raw.authTimeRequired, false);
          if (mode === 'legacy') {
            delete raw.acr; delete raw.authTimeRequired;
            if (kind !== 'code') delete raw.authTime;
            await db.put(kind, id, raw);
          }
        }
      });
      const code = await store.consumeAuthorizationCode(id, 1000);
      assert.equal(code?.authTimeRequired, mode !== 'absent');
      assert.equal(code?.authTime, base.authTime ?? 900);
      assert.equal(code?.acr, base.acr ?? null);
      for (const token of [await store.getAccessToken(id, 1000), await store.getRefreshToken(id, 1000), await store.consumeRefreshToken(id, 1000)]) {
        assert.equal(token?.authTime, base.authTime ?? null);
        assert.equal(token?.acr, base.acr ?? null);
      }
    }
  });
  test(`${name}: PAR and device claims are single-use across restart and concurrent replicas`, async () => {
    const a = make(); await a.init();
    await a.healthcheck();
    const id = `restart-${crypto.randomUUID()}`;
    await a.savePar({ requestUriHash:id, clientId:id, params:{ scope:'read' }, expiresAt:2000, consumedAt:null });
    await a.saveDeviceCode({ deviceCodeHash:id, userCodeHash:id, clientId:id, scope:'read', expiresAt:2000,
      interval:5, lastPolledAt:null, status:'pending', subject:null });
    await a.close();
    const b = make(); const c = make(); await b.init(); await c.init();
    try {
      assert.equal(await b.resolveDeviceCode(id, 'approved', 'user', 1000), true);
      assert.equal(await c.resolveDeviceCode(id, 'denied', 'user', 1000), false);
      assert.equal((await Promise.all([b.consumePar(id, id, 1000), c.consumePar(id, id, 1000)])).filter(Boolean).length, 1);
      assert.equal((await Promise.all([b.consumeDeviceCode(id, 1000), c.consumeDeviceCode(id, 1000)])).filter(Boolean).length, 1);
      assert.equal(await c.consumePar(id, id, 1000), null);
    } finally { await b.close(); await c.close(); }
  });
  test(`${name}: replay of an ancestor after four rotations revokes the live token`, async () => {
    const a = make();
    await a.init();
    const id = `client-${crypto.randomUUID()}`;
    const mk = (p: string, family: string, n: number, parentJti: string | null) => ({
      jti: `${p}${n}-${id}`, clientId: id, subject: 'user', scope: 'read', expiresAt: 100_000, family, parentJti,
      revokedAt: null, revokedByReplayAt: null,
    });
    try {
      await a.saveClient({ clientId: id, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true });
      // Linear rotation: each token is presented once and none of them is treated as a replay.
      for (const [p, base] of [['r', 1000], ['s', 10_000]] as const) {
        const family = `family-${p}-${id}`;
        for (let n = 1; n <= 5; n++) await a.saveRefreshToken(mk(p, family, n, n === 1 ? null : `${p}${n - 1}-${id}`));
        for (let n = 1; n <= 4; n++) {
          assert.ok(await a.consumeRefreshToken(`${p}${n}-${id}`, base + n * 1001 - 1), `${p}${n} consumed`);
        }
      }
      // Replaying the oldest token revokes the live member of the first family only.
      assert.equal(await a.consumeRefreshToken(`r1-${id}`, 5000), null);
      assert.equal(await a.getRefreshToken(`r5-${id}`, 5000), null);
      assert.ok(await a.getRefreshToken(`s5-${id}`, 15_000));
    } finally { await a.close(); }
  });
  test(`${name}: transaction rollback, single-use and replay survive independent connections`, async () => {
    const a = make();
    const b = make();
    await a.init();
    await b.init();
    const id = `client-${crypto.randomUUID()}`;
    const code = `code-${id}`;
    const family = `family-${id}`;
    const proof = `proof-${id}`;
    try {
      await a.saveClient({clientId:id, clientSecretHash:null, redirectUris:[], grantTypes:[], scopes:[], enabled:true});
      await assert.rejects(a.transaction(async tx => {
        await tx.saveAuthorizationCode({codeHash: code, clientId:id, redirectUri:'https://example.test', subject:'user', scope:'read', codeChallenge:'challenge', expiresAt:2000, consumedAt:null, nonce:null, authTime:null});
        throw new Error('abort');
      }), /abort/);
      assert.equal(await b.consumeAuthorizationCode(code, 1000), null);
      await a.saveAuthorizationCode({codeHash: code, clientId:id, redirectUri:'https://example.test', subject:'user', scope:'read', codeChallenge:'challenge', expiresAt:2000, consumedAt:null, nonce:null, authTime:null});
      const claims = await Promise.all([a.consumeAuthorizationCode(code, 1000), b.consumeAuthorizationCode(code, 1000)]);
      assert.equal(claims.filter(Boolean).length, 1);
      await a.saveRefreshToken({jti:`rt-${id}`, clientId:id, subject:'user', scope:'read', expiresAt:2000, family, parentJti:null, revokedAt:null, revokedByReplayAt:null});
      assert.ok(await a.consumeRefreshToken(`rt-${id}`, 1000));
      await a.saveRefreshToken({jti:`child-${id}`, clientId:id, subject:'user', scope:'read', expiresAt:2000, family, parentJti:`rt-${id}`, revokedAt:null, revokedByReplayAt:null});
      assert.equal(await b.consumeRefreshToken(`rt-${id}`, 1001), null);
      assert.equal(await a.getRefreshToken(`child-${id}`, 1001), null);
      assert.deepEqual(await Promise.all([a.consumeDpopJti(proof, 2000, 1000), b.consumeDpopJti(proof, 2000, 1000)]).then(x => x.sort()), [false, true]);
      assert.equal(await b.consumeDpopJti(proof, 3000, 2000), true);
      const rl = `rl-${id}`;
      assert.equal(await a.peekWindow(rl, 1000), null);
      await Promise.all([a.recordWindowHit(rl, 60, 1000), b.recordWindowHit(rl, 60, 1000)]);
      assert.equal((await b.peekWindow(rl, 1059))?.count, 2);
      assert.equal(await a.peekWindow(rl, 1060), null);
      await a.recordWindowHit(rl, 60, 1060);
      assert.equal((await a.peekWindow(rl, 1060))?.count, 1);
    } finally { await a.close(); await b.close(); }
  });
  test(`${name}: grant cascade revokes access tokens in the same transaction`, async () => {
    const a = make();
    await a.init();
    const id = `client-${crypto.randomUUID()}`;
    const grant = `g-${id}`;
    const at = (jti: string, g: string | null) => ({ jti, clientId: id, subject: 'user', scope: 'read', expiresAt: 100_000, revokedAt: null, tokenHash: null, grant: g });
    const rt = (jti: string, family: string) => ({ jti, clientId: id, subject: 'user', scope: 'read', expiresAt: 100_000, family, parentJti: null, revokedAt: null, revokedByReplayAt: null });
    try {
      await a.saveClient({ clientId: id, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true });
      await a.saveAccessToken(at(`at-${id}`, grant));
      await a.saveAccessToken(at(`at-null-${id}`, null));
      await a.saveAccessToken(at(`at-other-${id}`, `other-${id}`));
      await a.saveRefreshToken(rt(`rt-${id}`, grant));
      await a.saveRefreshToken(rt(`rt-other-${id}`, `other-${id}`));
      // A different client never matches, so nothing is revoked.
      assert.equal(await a.revokeGrant(grant, 1000, `not-${id}`), 0);
      assert.ok(await a.getAccessToken(`at-${id}`, 1000));
      await a.transaction(async tx => { assert.equal(await tx.revokeGrant(grant, 1000, id), 1); });
      assert.equal(await a.getAccessToken(`at-${id}`, 1000), null);
      assert.equal(await a.getRefreshToken(`rt-${id}`, 1000), null);
      assert.ok(await a.getAccessToken(`at-null-${id}`, 1000));
      assert.ok(await a.getAccessToken(`at-other-${id}`, 1000));
      assert.ok(await a.getRefreshToken(`rt-other-${id}`, 1000));
    } finally { await a.close(); }
  });
}

for (const [name, make] of factories) {
  test(`${name}: RFC 8707 resource state round-trips across all adapter factories`, async () => {
    const a = make();
    await a.init();
    const id = `resources-${crypto.randomUUID()}`;
    try {
      const base = { clientId: id, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true };
      await a.saveClient(base);
      await a.saveClient({ ...base, clientId: `${id}-deny`, resources: [] });
      await a.saveClient({ ...base, clientId: `${id}-open`, resources: undefined });
      assert.deepEqual((await a.getClient(`${id}-deny`))?.resources, []);
      assert.equal((await a.getClient(`${id}-open`))?.resources, undefined);

      await a.saveAuthorizationCode({
        codeHash: `${id}-code`, clientId: id, redirectUri: 'https://example.test/cb', subject: 'user',
        scope: 'read', codeChallenge: 'challenge', expiresAt: 2000, consumedAt: null, nonce: null, authTime: null,
        resources: ['https://a.example/', 'https://b.example/'],
      });
      assert.deepEqual((await a.consumeAuthorizationCode(`${id}-code`, 1000))?.resources,
        ['https://a.example/', 'https://b.example/']);

      const rt = {
        jti: `${id}-rt`, clientId: id, subject: 'user', scope: 'read', expiresAt: 2000,
        family: `${id}-family`, parentJti: null, revokedAt: null, revokedByReplayAt: null,
        resources: ['https://a.example/', 'https://b.example/'], resource: 'https://a.example/',
      };
      await a.saveRefreshToken(rt);
      assert.deepEqual((await a.getRefreshToken(rt.jti, 1000))?.resources, rt.resources);
      assert.equal((await a.getRefreshToken(rt.jti, 1000))?.resource, rt.resource);

      // Legacy scalar write normalizes to a one-element resources array on read.
      await a.saveRefreshToken({ ...rt, jti: `${id}-legacy`, resources: undefined, resource: 'https://legacy.example/' });
      assert.deepEqual((await a.getRefreshToken(`${id}-legacy`, 1000))?.resources, ['https://legacy.example/']);
    } finally {
      await a.close();
    }
  });
}

for (const [name, make] of factories) {
  test(`${name}: per-client signing algs round-trip on the client record`, async () => {
    const a = make();
    await a.init();
    const id = `alg-${crypto.randomUUID()}`;
    try {
      await a.saveClient({
        clientId: id, clientSecretHash: null, redirectUris: ['https://client.example/cb'], grantTypes: [], scopes: ['openid'], enabled: true,
        defaultSigningAlg: 'ML-DSA-65', idTokenSignedResponseAlg: 'ES384', introspectionSignedResponseAlg: 'PS256',
      });
      const stored = await a.getClient(id);
      assert.equal(stored?.idTokenSignedResponseAlg, 'ES384');
      assert.equal(stored?.introspectionSignedResponseAlg, 'PS256');
      assert.equal(stored?.defaultSigningAlg, 'ML-DSA-65');
      // A partial update clears an absent field instead of leaving a stale pin.
      await a.saveClient({ clientId: id, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true });
      const updated = await a.getClient(id);
      assert.equal(updated?.idTokenSignedResponseAlg, undefined);
      assert.equal(updated?.introspectionSignedResponseAlg, undefined);
      assert.equal(updated?.defaultSigningAlg, undefined);
    } finally { await a.close(); }
  });
  test(`${name}: OIDC logout client registration metadata survives save/load and update`, async () => {
    const a = make();
    await a.init();
    const id = `logout-${crypto.randomUUID()}`;
    const base = { clientId: id, clientSecretHash: null, redirectUris: ['https://client.example/cb'], grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true };
    try {
      await a.saveClient({
        ...base,
        postLogoutRedirectUris: ['https://client.example/out'],
        backchannelLogoutUri: 'https://client.example/bcl',
        backchannelLogoutSessionRequired: true,
        frontchannelLogoutUri: 'https://client.example/fcl',
        frontchannelLogoutSessionRequired: false,
      });
      const stored = await a.getClient(id);
      assert.ok(stored);
      assert.deepEqual(stored.postLogoutRedirectUris, ['https://client.example/out']);
      assert.equal(stored.backchannelLogoutUri, 'https://client.example/bcl');
      assert.equal(stored.backchannelLogoutSessionRequired, true);
      assert.equal(stored.frontchannelLogoutUri, 'https://client.example/fcl');
      assert.equal(stored.frontchannelLogoutSessionRequired, false);
      // A partial update replaces the metadata rather than leaving stale values.
      await a.saveClient({ ...base, postLogoutRedirectUris: ['https://client.example/new'], backchannelLogoutSessionRequired: false });
      const updated = await a.getClient(id);
      assert.deepEqual(updated?.postLogoutRedirectUris, ['https://client.example/new']);
      assert.equal(updated?.backchannelLogoutSessionRequired, false);
      assert.equal(updated?.backchannelLogoutUri, undefined);
      assert.equal(updated?.frontchannelLogoutUri, undefined);
    } finally { await a.close(); }
  });
  test(`${name}: window counters, live counts and expiry sweep behave the same across replicas`, async () => {
    const a = make(); const b = make();
    await a.init(); await b.init();
    const id = `sweep-${crypto.randomUUID()}`;
    try {
      await a.saveClient({ clientId: id, clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true });
      // Counter: shared across replicas, concurrent hits are not lost, window resets after expiry.
      const hits = await Promise.all(Array.from({ length: 6 }, (_, i) => (i % 2 ? a : b).recordWindowHit(`w-${id}`, 60, 1000)));
      assert.deepEqual(hits.map(h => h.count).sort((x, y) => x - y), [1, 2, 3, 4, 5, 6]);
      assert.deepEqual(await b.peekWindow(`w-${id}`, 1030), { count: 6, resetAt: 1060 });
      assert.equal(await a.peekWindow(`w-${id}`, 1060), null);
      assert.deepEqual(await a.recordWindowHit(`w-${id}`, 60, 1060), { count: 1, resetAt: 1120 });
      // Live counts ignore expired rows and filter by client.
      await a.savePar({ requestUriHash: `old-${id}`, clientId: id, params: {}, expiresAt: 100, consumedAt: null });
      await a.savePar({ requestUriHash: `new-${id}`, clientId: id, params: {}, expiresAt: 900_000, consumedAt: null });
      await a.saveDeviceCode({ deviceCodeHash: `od-${id}`, userCodeHash: `ou-${id}`, clientId: id, scope: 'x', expiresAt: 100, interval: 5, lastPolledAt: null, status: 'pending', subject: null });
      assert.equal(await b.countLiveRecords('par', 500, id), 1);
      assert.equal(await b.countLiveRecords('device', 500, id), 0);
      assert.ok(await b.countLiveRecords('par', 500) >= 1);
      // Sweep removes expired rows only, is idempotent, and leaves live data usable.
      await a.saveAccessToken({ jti: `oa-${id}`, clientId: id, subject: 'u', scope: 'x', expiresAt: 100, revokedAt: null, tokenHash: null });
      await a.saveAccessToken({ jti: `na-${id}`, clientId: id, subject: 'u', scope: 'x', expiresAt: 900_000, revokedAt: null, tokenHash: null });
      await a.consumeDpopJti(`oj-${id}`, 100, 50);
      assert.ok(await b.sweepExpired(500) >= 4);
      assert.equal(await a.sweepExpired(500), 0);
      assert.equal(await a.getDeviceCode(`od-${id}`), null);
      assert.ok(await a.getPar(`new-${id}`, 500));
      assert.ok(await a.getAccessToken(`na-${id}`, 500));
      assert.equal(await a.consumeDpopJti(`oj-${id}`, 900, 500), true);
      // deleteClient still cascades through the filtered lookup.
      assert.equal(await a.deleteClient(id), true);
      assert.equal(await b.getPar(`new-${id}`, 500), null);
    } finally { await a.close(); await b.close(); }
  });
  test(`${name}: cross-client revocation handles active vs rotated refresh tokens over HTTP and preserves successor use`, async (t) => {
    const store = make();
    await store.init();
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
    const now = 1_000_000;
    const user = `user-${crypto.randomUUID()}`;
    const server = buildServer({
      store, signer, clock: { now: () => now }, random: cryptoRandom, issuer: 'http://localhost:8080',
      authenticate: async () => user, consent: consentAll(user), rateLimit: false, throttle: false,
    });
    t.after(async () => { await server.close(); await store.close(); });

    const id = crypto.randomUUID();
    const cb = 'https://app.example/cb';
    const ownerId = `owner-${id}`;
    const foreignId = `foreign-${id}`;
    const pubId = `pub-${id}`;
    const ownerSecret = `owner-secret-${id}`;
    const foreignSecret = `foreign-secret-${id}`;
    const baseClient = { redirectUris: [cb], grantTypes: ['authorization_code', 'refresh_token'], scopes: ['openid', 'read'], enabled: true };
    await store.saveClient({ ...baseClient, clientId: ownerId, clientSecretHash: await hashClientSecret(ownerSecret) });
    await store.saveClient({ ...baseClient, clientId: foreignId, clientSecretHash: await hashClientSecret(foreignSecret) });
    await store.saveClient({ ...baseClient, clientId: pubId, clientSecretHash: null });

    const postForm = (url: string, form: Record<string, string>) => server.inject({
      method: 'POST', url,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(form).toString(),
    });
    const revokeReq = (tok: string, hint: string | undefined, auth: Record<string, string>) =>
      postForm('/oauth/revoke', { token: tok, ...(hint ? { token_type_hint: hint } : {}), ...auth });
    const userinfoStatus = async (at: string) =>
      (await server.inject({ method: 'GET', url: '/oauth/userinfo', headers: { authorization: `Bearer ${at}` } })).statusCode;

    const ownerAuth = { client_id: ownerId, client_secret: ownerSecret };
    const foreignAuth = { client_id: foreignId, client_secret: foreignSecret };
    const verifier = 'v'.repeat(43);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const authz = await server.inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code', client_id: ownerId, redirect_uri: cb, scope: 'read',
        code_challenge: challenge, code_challenge_method: 'S256', state: 'st-1',
      }).toString()}`,
    });
    assert.equal(authz.statusCode, 302);
    const code = new URL(authz.headers.location as string).searchParams.get('code');
    assert.ok(code);
    const initial = await postForm('/oauth/token', {
      grant_type: 'authorization_code', code: code!, redirect_uri: cb, code_verifier: verifier, ...ownerAuth,
    });
    assert.equal(initial.statusCode, 200);
    const { access_token: at1, refresh_token: rt1 } = initial.json() as { access_token: string; refresh_token: string };
    assert.equal((await store.getRefreshToken(refreshTokenId(rt1), now))?.consumedAt, null);

    // Positive controls: active foreign access & refresh tokens return 400 invalid_request; public client gets empty 200.
    for (const [tok, hint] of [[at1, undefined], [at1, 'access_token'], [rt1, undefined], [rt1, 'refresh_token'], [rt1, 'access_token']] as const) {
      const res = await revokeReq(tok, hint, foreignAuth);
      assert.equal(res.statusCode, 400);
      assert.deepEqual(res.json(), { error: 'invalid_request' });
    }
    const pubRes = await revokeReq(rt1, 'refresh_token', { client_id: pubId });
    assert.equal(pubRes.statusCode, 200);
    assert.equal(pubRes.body, '');
    assert.equal(await userinfoStatus(at1), 200);

    // Rotate rt1 -> (at2, rt2); adapter lookup must expose consumedAt explicitly.
    const rotated = await postForm('/oauth/token', { grant_type: 'refresh_token', refresh_token: rt1, ...ownerAuth });
    assert.equal(rotated.statusCode, 200);
    const { access_token: at2, refresh_token: rt2 } = rotated.json() as { access_token: string; refresh_token: string };
    assert.equal((await store.getRefreshToken(refreshTokenId(rt1), now))?.consumedAt, now);
    assert.equal((await store.getRefreshToken(refreshTokenId(rt2), now))?.consumedAt, null);

    // Rotated-out refresh token presented by a foreign confidential client returns empty 200 across all hint paths.
    for (const hint of [undefined, 'refresh_token', 'access_token']) {
      const res = await revokeReq(rt1, hint, foreignAuth);
      assert.equal(res.statusCode, 200);
      assert.equal(res.body, '');
    }

    // Positive control on active successor: foreign confidential client still gets 400 invalid_request.
    const activeSuccessor = await revokeReq(rt2, 'refresh_token', foreignAuth);
    assert.equal(activeSuccessor.statusCode, 400);
    assert.deepEqual(activeSuccessor.json(), { error: 'invalid_request' });

    // Successor remains usable and issues a live grant.
    const next = await postForm('/oauth/token', { grant_type: 'refresh_token', refresh_token: rt2, ...ownerAuth });
    assert.equal(next.statusCode, 200);
    const { access_token: at3, refresh_token: rt3 } = next.json() as { access_token: string; refresh_token: string };
    assert.equal(await userinfoStatus(at2), 200);
    assert.equal(await userinfoStatus(at3), 200);

    // Replay detection still revokes the family when the owner replays the rotated-out token.
    const replay = await postForm('/oauth/token', { grant_type: 'refresh_token', refresh_token: rt1, ...ownerAuth });
    assert.equal(replay.statusCode, 400);
    assert.equal((replay.json() as { error: string }).error, 'invalid_grant');
    assert.equal(await store.getRefreshToken(refreshTokenId(rt3), now), null);
    assert.equal(await userinfoStatus(at3), 401);
  });
}
// -- versioned migration parity (real databases only; no silent skips) --
const pgUrl = process.env.TEST_POSTGRES_URL;
const mongoUrl = process.env.TEST_MONGO_URL;
const empty = (storage: 'postgres' | 'mongo'): MigrationStatus => ({ storage, currentVersion: 0, latestVersion: 1, applied: [], pending: [1] });
const PG_DOCUMENT_COLUMNS = `namespace TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, data JSONB NOT NULL, PRIMARY KEY (namespace, kind, id)`;
async function pgFreshDb(): Promise<{ pool: pg.Pool; drop: () => Promise<void> }> {
  const name = `mig_${crypto.randomUUID().replaceAll('-', '')}`;
  const admin = new pg.Pool({ connectionString: pgUrl! });
  await admin.query(`CREATE DATABASE "${name}"`);
  const url = new URL(pgUrl!); url.pathname = `/${name}`;
  const pool = new pg.Pool({ connectionString: url.toString() });
  return { pool, drop: async () => { await pool.end(); await admin.query(`DROP DATABASE IF EXISTS "${name}"`); await admin.end(); } };
}
interface Doc { _id: string; namespace: string; kind: string; id: string; data: unknown; }
interface LedgerDoc { _id: number; version: number; name: string; checksum: string; applied_at: number; }
const docsColl = (db: Db) => db.collection<Doc>('oauth2_documents');
const ledgerColl = (db: Db) => db.collection<LedgerDoc>('_schema_migrations');
async function mongoFreshDb() {
  const client = new MongoClient(mongoUrl!); await client.connect();
  const db = client.db(`mig_${crypto.randomUUID().replaceAll('-', '')}`);
  return { db, drop: async () => { await db.dropDatabase(); await client.close(); } };
}
test('postgres: fresh/status/legacy-adoption/indexes/idempotency round-trip', { skip: !pgUrl }, async () => {
  const f = await pgFreshDb();
  try {
    assert.deepEqual(await statusPostgres(f.pool), empty("postgres"));
    // status must not create anything.
    assert.equal((await f.pool.query(`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name='oauth2_documents') AS e`)).rows[0].e, false);
    assert.equal((await migratePostgres(f.pool)).currentVersion, 1);
    assert.equal((await migratePostgres(f.pool)).currentVersion, 1); // idempotent
    assert.equal(Number((await f.pool.query('SELECT COUNT(*) AS n FROM oauth2_schema_migrations')).rows[0].n), 1);
    const names = (await f.pool.query(`SELECT indexname FROM pg_indexes WHERE tablename='oauth2_documents'`)).rows.map((r: { indexname: string }) => r.indexname);
    for (const x of ['clientid', 'usercodehash', 'family', 'grant']) assert.ok(names.some((n) => n.includes(x)), `missing ${x}`);
  } finally { await f.drop(); }
});
test('postgres: legacy unversioned adoption preserves records; incompatible columns rejected fail-closed', { skip: !pgUrl }, async () => {
  const f = await pgFreshDb();
  try {
    await f.pool.query(`CREATE TABLE oauth2_documents (${PG_DOCUMENT_COLUMNS})`);
    await f.pool.query(`INSERT INTO oauth2_documents VALUES ('legacy','client','c1','{"x":1}'::jsonb)`);
    assert.equal((await migratePostgres(f.pool)).currentVersion, 1);
    assert.deepEqual((await f.pool.query(`SELECT data FROM oauth2_documents WHERE id='c1'`)).rows[0].data, { x: 1 });
  } finally { await f.drop(); }
  const g = await pgFreshDb();
  try {
    await g.pool.query(`CREATE TABLE oauth2_documents (namespace TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, payload JSONB NOT NULL, PRIMARY KEY (namespace,kind,id))`);
    await assert.rejects(migratePostgres(g.pool), /unrecognized unversioned postgres schema/);
    assert.equal((await g.pool.query(`SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name='oauth2_schema_migrations') AS e`)).rows[0].e, false);
  } finally { await g.drop(); }
});
test('postgres: newer version, checksum drift, concurrent cold starts and interrupted retry', { skip: !pgUrl }, async () => {
  const f = await pgFreshDb();
  try {
    await migratePostgres(f.pool);
    await f.pool.query(`INSERT INTO oauth2_schema_migrations VALUES (2,'0002_future','deadbeef',1)`);
    await assert.rejects(migratePostgres(f.pool), /newer than the latest declared version 1/);
    await f.pool.query(`DELETE FROM oauth2_schema_migrations WHERE version=2`);
    await f.pool.query(`UPDATE oauth2_schema_migrations SET checksum='deadbeef' WHERE version=1`);
    await assert.rejects(migratePostgres(f.pool), /checksum drift/);
  } finally { await f.drop(); }
  // Concurrent cold starts (fresh DB): the advisory lock serializes adoption.
  const g = await pgFreshDb();
  try {
    const rs = await Promise.all([migratePostgres(g.pool), migratePostgres(g.pool), migratePostgres(g.pool)]);
    assert.ok(rs.every((s) => s.currentVersion === 1));
    assert.equal(Number((await g.pool.query('SELECT COUNT(*) AS n FROM oauth2_schema_migrations')).rows[0].n), 1);
  } finally { await g.drop(); }
  // Interrupted migration (ledger table exists but empty) retries to v1.
  const h = await pgFreshDb();
  try {
    await h.pool.query(`CREATE TABLE oauth2_schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at BIGINT NOT NULL)`);
    assert.equal((await migratePostgres(h.pool)).currentVersion, 1);
  } finally { await h.drop(); }
});
test('mongo: fresh/status/legacy-adoption/indexes/idempotency round-trip', { skip: !mongoUrl }, async () => {
  const f = await mongoFreshDb();
  try {
    assert.deepEqual(await statusMongo(f.db), empty('mongo'));
    assert.equal((await f.db.listCollections().toArray()).length, 0); // status created nothing
    assert.equal((await migrateMongo(f.db)).currentVersion, 1);
    assert.equal((await migrateMongo(f.db)).currentVersion, 1); // idempotent
    assert.equal(await ledgerColl(f.db).countDocuments(), 1);
    const specs = (await docsColl(f.db).indexes()).filter((i) => i.name !== '_id_').map((i) => JSON.stringify(i.key));
    for (const k of ['{"namespace":1,"kind":1,"id":1}','{"namespace":1,"kind":1,"data.clientId":1}','{"namespace":1,"kind":1,"data.userCodeHash":1}','{"namespace":1,"kind":1,"data.family":1}','{"namespace":1,"kind":1,"data.grant":1}']) assert.ok(specs.includes(k), `missing ${k}`);
  } finally { await f.drop(); }
});
test('mongo: legacy unversioned adoption preserves records; incompatible collection rejected', { skip: !mongoUrl }, async () => {
  const f = await mongoFreshDb();
  try {
    const coll = docsColl(f.db);
    await coll.createIndex({ namespace: 1, kind: 1, id: 1 }, { unique: true });
    for (const field of ['clientId', 'userCodeHash', 'family', 'grant']) await coll.createIndex({ namespace: 1, kind: 1, [`data.${field}`]: 1 });
    await coll.insertOne({ _id: 'legacy:client:c1', namespace: 'legacy', kind: 'client', id: 'c1', data: { x: 1 } });
    assert.equal((await migrateMongo(f.db)).currentVersion, 1);
    assert.deepEqual((await coll.findOne({ id: 'c1' }))?.data, { x: 1 });
  } finally { await f.drop(); }
});
test('mongo: missing/extra index rejects fail-closed; concurrent cold starts; newer version + checksum drift refused', { skip: !mongoUrl }, async () => {
  const f = await mongoFreshDb();
  try {
    await docsColl(f.db).createIndex({ namespace: 1, kind: 1, id: 1 }, { unique: true });
    await assert.rejects(migrateMongo(f.db), /unrecognized unversioned mongo schema/);
    assert.equal(await ledgerColl(f.db).countDocuments(), 0);
    // Extra foreign index also rejects (fail-closed symmetry with postgres).
    const coll = docsColl(f.db);
    for (const field of ['clientId', 'userCodeHash', 'family', 'grant']) await coll.createIndex({ namespace: 1, kind: 1, [`data.${field}`]: 1 });
    await coll.createIndex({ foreign: 1 });
    await assert.rejects(migrateMongo(f.db), /unrecognized unversioned mongo schema/);
  } finally { await f.drop(); }
  // Competing concurrent cold starts: the lease serializes adoption without E11000.
  const c = await mongoFreshDb();
  try {
    const rs = await Promise.all([migrateMongo(c.db), migrateMongo(c.db), migrateMongo(c.db)]);
    assert.ok(rs.every((s) => s.currentVersion === 1));
    assert.equal(await ledgerColl(c.db).countDocuments(), 1);
  } finally { await c.drop(); }
  const g = await mongoFreshDb();
  try {
    await migrateMongo(g.db);
    const ledger = ledgerColl(g.db);
    await ledger.insertOne({ _id: 2, version: 2, name: '0002_future', checksum: 'deadbeef', applied_at: 1 });
    await assert.rejects(migrateMongo(g.db), /newer than the latest declared version 1/);
    await ledger.deleteOne({ _id: 2 });
    await ledger.updateOne({ _id: 1 }, { $set: { checksum: 'deadbeef' } });
    await assert.rejects(migrateMongo(g.db), /checksum drift/);
  } finally { await g.drop(); }
});
