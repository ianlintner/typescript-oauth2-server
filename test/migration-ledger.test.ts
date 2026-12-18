import assert from 'node:assert/strict';
import { test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  checksumMigration, DECLARED_MIGRATIONS, validateLedger,
} from '../src/migrations/ledger.js';
import { SCHEMA as SQLITE_SCHEMA, migrateSqlite, statusSqlite } from '../src/migrations/sqlite.js';
import type { AppliedMigration } from '../src/migrations/ledger.js';

const checksum1 = checksumMigration(SQLITE_SCHEMA);
const v1 = (overrides: Partial<AppliedMigration> = {}): AppliedMigration => ({
  version: 1, name: '0001_v1_baseline', checksum: checksum1, appliedAt: 1_700_000_000,
  ...overrides,
});

test('validateLedger: fresh (empty) ledger yields currentVersion 0 and pending [1]', () => {
  const r = validateLedger([]);
  assert.equal(r.ok, true);
  assert.equal(r.currentVersion, 0);
  assert.equal(r.latestVersion, 1);
  assert.deepEqual(r.applied, []);
  assert.deepEqual(r.pending, [1]);
});

test('validateLedger: up-to-date ledger is current at latest with no pending', () => {
  const r = validateLedger([v1()], new Map([[1, checksum1]]));
  assert.equal(r.ok, true);
  assert.equal(r.currentVersion, 1);
  assert.equal(r.latestVersion, 1);
  assert.deepEqual(r.pending, []);
});

test('validateLedger: an unknown/newer applied version is rejected', () => {
  const r = validateLedger(
    [v1(), { version: 2, name: '0002_later', checksum: 'aa', appliedAt: 1 }],
    new Map([[1, checksum1]]),
  );
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /newer than the latest declared version 1/);
  // A rejected ledger must still report the true latestVersion, not 0.
  assert.equal(r.latestVersion, 1);
});

test('validateLedger: duplicate versions are rejected', () => {
  const r = validateLedger([v1(), v1({ appliedAt: 2 })], new Map([[1, checksum1]]));
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /duplicate applied migration version 1/);
});

test('validateLedger: name drift is rejected', () => {
  const r = validateLedger([v1({ name: 'renamed' })], new Map([[1, checksum1]]));
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /name drift/);
});

test('validateLedger: checksum drift is rejected', () => {
  const r = validateLedger([v1({ checksum: 'deadbeef' })], new Map([[1, checksum1]]));
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /checksum drift/);
});

test('checksumMigration is deterministic lowercase sha-256 hex over the definition bytes', () => {
  const a = checksumMigration(SQLITE_SCHEMA);
  const b = checksumMigration(SQLITE_SCHEMA);
  assert.equal(a, b);
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.equal(a, a.toLowerCase());
  assert.notEqual(checksumMigration('different'), a);
});

test('DECLARED_MIGRATIONS starts at version 1 with name 0001_v1_baseline', () => {
  assert.equal(DECLARED_MIGRATIONS.length, 1);
  assert.equal(DECLARED_MIGRATIONS[0]!.version, 1);
  assert.equal(DECLARED_MIGRATIONS[0]!.name, '0001_v1_baseline');
});

// -- drift / fail-closed coverage (regression for the empty-ledger and
//    shape-drift gaps) --

const LEDGER_DDL = 'CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)';

test('adoption with a zero-row schema_migrations table and a foreign table fails closed', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ledger-empty-drift-'));
  try {
    const path = join(dir, 'drift.db');
    const db = new DatabaseSync(path);
    db.exec(`${LEDGER_DDL}; CREATE TABLE clients (client_id TEXT PRIMARY KEY); CREATE TABLE alientable (x INTEGER);`);
    db.close();
    await assert.rejects(statusSqlite(path), /foreign tables alientable/);
    await assert.rejects(migrateSqlite(new DatabaseSync(path)), /foreign tables alientable/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a v1-ledger DB with a NOT-NULL-stripped table fails the shape check on migrate', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ledger-shape-drift-'));
  try {
    const path = join(dir, 'shape.db');
    const db = new DatabaseSync(path);
    // Valid ledger row claiming v1, but clients drops `enabled`'s NOT NULL.
    db.exec(`${LEDGER_DDL}; INSERT INTO schema_migrations VALUES (1,'0001_v1_baseline','${checksum1}',1);
      CREATE TABLE clients (
        client_id TEXT PRIMARY KEY, client_secret_hash TEXT,
        redirect_uris TEXT NOT NULL, grant_types TEXT NOT NULL, scopes TEXT NOT NULL,
        enabled INTEGER
      );`);
    db.close();
    await assert.rejects(migrateSqlite(new DatabaseSync(path)), /schema drift: clients.enabled must be NOT NULL/);
    // The failed migration must not have advanced or mutated the ledger/schema.
    const verify = new DatabaseSync(path);
    assert.equal((verify.prepare('SELECT COUNT(*) AS n FROM schema_migrations').get() as { n: number }).n, 1);
    assert.equal((verify.prepare('PRAGMA table_info(clients)').all() as Array<{ name: string }>).map((c) => c.name).includes('enabled'), true);
    verify.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
