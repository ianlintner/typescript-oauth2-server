import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { SqliteStore } from '../src/sqlite-store.js';
import { statusSqlite, sqliteMigrationModule, SCHEMA } from '../src/migrations/sqlite.js';
import { checksumMigration } from '../src/migrations/ledger.js';

const EXPECTED_CHECKSUM = checksumMigration(SCHEMA);
const EMPTY = { storage: 'sqlite', currentVersion: 0, latestVersion: 1, applied: [], pending: [1] };

async function withTmp<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try { return await fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('init() upgrades a database created with main (no access_tokens.grant_id)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'oauth-sqlite-upgrade-'));
  const path = join(dir, 'old.db');
  const legacy = new DatabaseSync(path);
  // Shape of access_tokens before grant linking was introduced on main.
  legacy.exec(`CREATE TABLE access_tokens (
    jti TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    subject TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    token_hash TEXT
  );`);
  legacy.close();

  const store = new SqliteStore(path);
  try {
    await store.init();
    const db = new DatabaseSync(path);
    const cols = db.prepare('PRAGMA table_info(access_tokens)').all() as unknown as Array<{ name: string }>;
    assert.ok(cols.some((c) => c.name === 'grant_id'), 'grant_id migration ran');
    const indexes = db.prepare('PRAGMA index_list(access_tokens)').all() as unknown as Array<{ name: string }>;
    assert.ok(indexes.some((i) => i.name === 'idx_access_tokens_grant'), 'grant index exists after upgrade');
    db.close();
  } finally {
    await store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('init() upgrades a pre-logout clients table with the five metadata columns (idempotently)', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sqlite-logout-upgrade-'));
  const path = join(dir, 'legacy.db');
  const legacy = new DatabaseSync(path);
  legacy.exec(`
    CREATE TABLE clients (
      client_id TEXT PRIMARY KEY, client_secret_hash TEXT,
      redirect_uris TEXT NOT NULL, grant_types TEXT NOT NULL, scopes TEXT NOT NULL,
      enabled INTEGER NOT NULL, registration TEXT, token_endpoint_auth_method TEXT,
      client_secret_key TEXT, jwks TEXT, jwks_uri TEXT, allowed_actors TEXT,
      require_signed_request_object INTEGER, authorization_details_types TEXT
    );
    INSERT INTO clients (client_id, client_secret_hash, redirect_uris, grant_types, scopes, enabled)
      VALUES ('legacy', NULL, '[]', '[]', '[]', 1);
  `);
  legacy.close();
  const store = new SqliteStore(path);
  try {
    await store.init();
    await store.init(); // re-running init on the upgraded DB must not re-ALTER
    const db = new DatabaseSync(path);
    const columns = db.prepare('PRAGMA table_info(clients)').all() as Array<{ name: string }>;
    assert.equal(columns.filter((c) => c.name === 'default_signing_alg').length, 1);
    assert.equal(db.prepare('SELECT default_signing_alg FROM clients').get()?.default_signing_alg, null);
    db.close();
    for (const col of ['post_logout_redirect_uris', 'backchannel_logout_uri', 'backchannel_logout_session_required', 'frontchannel_logout_uri', 'frontchannel_logout_session_required']) {
      assert.equal(columns.filter((c) => c.name === col).length, 1, `${col} appears exactly once`);
    }
    const oldClient = await store.getClient('legacy');
    assert.ok(oldClient);
    assert.equal(oldClient.postLogoutRedirectUris, undefined);
    assert.equal(oldClient.defaultSigningAlg, undefined);
    await store.saveClient({
      clientId: 'logout', clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true,
      postLogoutRedirectUris: ['https://client.example/out'],
      backchannelLogoutUri: 'https://client.example/bcl', backchannelLogoutSessionRequired: true,
      frontchannelLogoutUri: 'https://client.example/fcl', frontchannelLogoutSessionRequired: true,
    });
    const upgraded = await store.getClient('logout');
    assert.deepEqual(upgraded?.postLogoutRedirectUris, ['https://client.example/out']);
    assert.equal(upgraded?.backchannelLogoutUri, 'https://client.example/bcl');
    assert.equal(upgraded?.backchannelLogoutSessionRequired, true);
    assert.equal(upgraded?.frontchannelLogoutUri, 'https://client.example/fcl');
    assert.equal(upgraded?.frontchannelLogoutSessionRequired, true);
  } finally {
    await store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('init() adds authorization_codes.resources idempotently and normalizes legacy refresh resources', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sqlite-resource-upgrade-'));
  const path = join(dir, 'legacy.db');
  const legacy = new DatabaseSync(path);
  legacy.exec(`
    CREATE TABLE clients (
      client_id TEXT PRIMARY KEY, client_secret_hash TEXT,
      redirect_uris TEXT NOT NULL, grant_types TEXT NOT NULL, scopes TEXT NOT NULL,
      enabled INTEGER NOT NULL, registration TEXT, token_endpoint_auth_method TEXT,
      client_secret_key TEXT, jwks TEXT, jwks_uri TEXT, resources TEXT
    );
    CREATE TABLE authorization_codes (
      code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(client_id),
      redirect_uri TEXT NOT NULL, subject TEXT NOT NULL, scope TEXT NOT NULL,
      code_challenge TEXT NOT NULL, expires_at INTEGER NOT NULL, consumed_at INTEGER,
      nonce TEXT, auth_time INTEGER, authorization_details TEXT, sid TEXT
    );
    CREATE TABLE access_tokens (
      jti TEXT PRIMARY KEY, client_id TEXT NOT NULL, subject TEXT NOT NULL,
      scope TEXT NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER, token_hash TEXT
    );
    CREATE TABLE refresh_tokens (
      jti TEXT PRIMARY KEY, client_id TEXT NOT NULL, subject TEXT NOT NULL,
      scope TEXT NOT NULL, expires_at INTEGER NOT NULL, family TEXT NOT NULL,
      parent_jti TEXT, consumed_at INTEGER, revoked_at INTEGER, revoked_by_replay_at INTEGER,
      dpop_jkt TEXT, resource TEXT, authorization_details TEXT, sid TEXT
    );
    INSERT INTO clients (client_id, client_secret_hash, redirect_uris, grant_types, scopes, enabled)
      VALUES ('legacy', NULL, '[]', '[]', '[]', 1);
    INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, subject, scope, code_challenge, expires_at, auth_time)
      VALUES ('aged', 'legacy', 'https://app.example/cb', 'u', 'read', 'c', 2000, 0),
             ('plain', 'legacy', 'https://app.example/cb', 'u', 'read', 'c', 2000, NULL);
    INSERT INTO access_tokens (jti, client_id, subject, scope, expires_at)
      VALUES ('legacy-at', 'legacy', 'u', 'read', 2000);
    INSERT INTO refresh_tokens (jti, client_id, subject, scope, expires_at, family, resource)
      VALUES ('legacy-rt', 'legacy', 'u', 'read', 2000, 'g', 'https://legacy.example/');
  `);
  legacy.close();
  const store = new SqliteStore(path);
  try {
    await store.init();
    await store.init(); // idempotent: no duplicate column
    const db = new DatabaseSync(path);
    const cols = db.prepare('PRAGMA table_info(authorization_codes)').all() as Array<{ name: string }>;
    assert.equal(cols.filter((c) => c.name === 'resources').length, 1);
    for (const table of ['authorization_codes', 'access_tokens', 'refresh_tokens']) {
      const names = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
      assert.ok(names.includes('acr'));
      assert.ok(names.includes(table === 'authorization_codes' ? 'auth_time_required' : 'auth_time'));
    }
    db.close();

    const old = await store.getRefreshToken('legacy-rt', 1000);
    for (const key of ['aged', 'plain']) {
      const code = await store.consumeAuthorizationCode(key, 1000);
      assert.equal(code?.authTimeRequired, key === 'aged');
      assert.equal(code?.authTime, key === 'aged' ? 0 : null);
      assert.equal(code?.acr, null);
    }
    for (const token of [old, await store.getAccessToken('legacy-at', 1000), await store.consumeRefreshToken('legacy-rt', 1000)]) {
      assert.equal(token?.authTime, null);
      assert.equal(token?.acr, null);
    }
    assert.equal(old?.resource, 'https://legacy.example/');
    assert.deepEqual(old?.resources, ['https://legacy.example/']);

    const base = { clientId: 'legacy', clientSecretHash: null, redirectUris: [], grantTypes: [], scopes: [], enabled: true };
    await store.saveClient({ ...base, clientId: 'deny', resources: [] });
    assert.deepEqual((await store.getClient('deny'))?.resources, []);
    await store.saveClient({ ...base, clientId: 'open', resources: undefined });
    assert.equal((await store.getClient('open'))?.resources, undefined);

    await store.saveAuthorizationCode({
      codeHash: 'h', clientId: 'legacy', redirectUri: 'https://app.example/cb', subject: 'u', scope: 'read',
      codeChallenge: 'c', expiresAt: 2000, consumedAt: null, nonce: null, authTime: null,
      resources: ['https://a.example/', 'https://b.example/'],
    });
    assert.deepEqual((await store.consumeAuthorizationCode('h', 1000))?.resources, ['https://a.example/', 'https://b.example/']);

    await store.saveRefreshToken({
      jti: 'rt-json', clientId: 'legacy', subject: 'u', scope: 'read', expiresAt: 2000,
      family: 'g', parentJti: null, revokedAt: null, revokedByReplayAt: null,
      resources: ['https://a.example/', 'https://b.example/'], resource: 'https://a.example/',
    });
    const stored = await store.getRefreshToken('rt-json', 1000);
    assert.deepEqual(stored?.resources, ['https://a.example/', 'https://b.example/']);
    assert.equal(stored?.resource, 'https://a.example/');
  } finally {
    await store.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fresh file-backed and :memory: DBs record version 1 with a valid checksum and applied_at', async () => {
  await withTmp('sqlite-ledger-fresh-', async (dir) => {
    const path = join(dir, 'fresh.db');
    const store = new SqliteStore(path);
    await store.init();
    const db = new DatabaseSync(path);
    const row = db.prepare('SELECT version, name, checksum, applied_at FROM schema_migrations').get() as Record<string, number | string>;
    assert.deepEqual({ v: row.version, n: row.name, c: row.checksum, t: typeof row.applied_at }, { v: 1, n: '0001_v1_baseline', c: EXPECTED_CHECKSUM, t: 'number' });
    db.close();
    await store.close();
    const mem = new DatabaseSync(':memory:');
    assert.equal((await sqliteMigrationModule.migrate(mem)).currentVersion, 1);
  });
});

test('an unversioned database with a foreign table is rejected fail-closed', async () => {
  await withTmp('sqlite-foreign-', async (dir) => {
    const path = join(dir, 'foreign.db');
    const legacy = new DatabaseSync(path);
    legacy.exec('CREATE TABLE clients (client_id TEXT PRIMARY KEY); CREATE TABLE alientable (x INTEGER);');
    legacy.close();
    const store = new SqliteStore(path);
    await assert.rejects(store.init(), /foreign tables alientable/);
    await assert.rejects(statusSqlite(path), /foreign tables alientable/);
    const db = new DatabaseSync(path);
    assert.deepEqual((db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>).map((t) => t.name).sort(), ['alientable', 'clients']);
    db.close();
    await store.close();
  });
});

test('statusSqlite never creates a file or WAL artifacts', async () => {
  await withTmp('sqlite-status-', async (dir) => {
    const missing = join(dir, 'nope.db');
    assert.deepEqual(await statusSqlite(missing), EMPTY);
    assert.equal(existsSync(missing), false);
    const existing = join(dir, 'existing.db');
    { const db = new DatabaseSync(existing); db.exec('CREATE TABLE clients (client_id TEXT PRIMARY KEY);'); db.close(); }
    const before = readdirSync(dir);
    assert.deepEqual(await statusSqlite(existing), EMPTY);
    assert.deepEqual(readdirSync(dir), before); // read-only: no WAL/-wal/-shm artifacts
  });
});

test('a tampered checksum or version 2 in schema_migrations fails closed', async () => {
  await withTmp('sqlite-tamper-', async (dir) => {
    const ddl = 'CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)';
    const cases: Array<[string, string]> = [
      [`${ddl}; INSERT INTO schema_migrations VALUES (1,'0001_v1_baseline','deadbeef',1)`, 'checksum drift'],
      [`${ddl}; INSERT INTO schema_migrations VALUES (2,'0002_future','${EXPECTED_CHECKSUM}',1)`, 'newer than the latest declared version'],
    ];
    for (const [sql, err] of cases) {
      const path = join(dir, `${Math.random().toString(36).slice(2)}.db`);
      { const db = new DatabaseSync(path); db.exec(sql); db.close(); }
      const store = new SqliteStore(path);
      await assert.rejects(store.init(), new RegExp(err));
      await assert.rejects(statusSqlite(path), new RegExp(err));
      await store.close();
    }
  });
});

test('eight simultaneous file-backed opens with initLock:false record version 1 once', async () => {
  await withTmp('sqlite-concurrent-', async (dir) => {
    const path = join(dir, 'shared.db');
    await Promise.all(Array.from({ length: 8 }, () => new SqliteStore(path)).map((s) => s.init().then(() => s.close())));
    const db = new DatabaseSync(path);
    const rows = db.prepare('SELECT version, checksum FROM schema_migrations').all() as Array<{ version: number; checksum: string }>;
    assert.deepEqual(rows.map((r) => [r.version, r.checksum]), [[1, EXPECTED_CHECKSUM]]);
    db.close();
  });
});
