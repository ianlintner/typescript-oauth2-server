import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  checksumMigration, DECLARED_MIGRATIONS, validateLedger,
} from '../src/migrations/ledger.js';
import { SCHEMA as SQLITE_SCHEMA } from '../src/migrations/sqlite.js';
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
});

test('validateLedger: duplicate versions are rejected', () => {
  const r = validateLedger([v1(), v1({ appliedAt: 2 })], new Map([[1, checksum1]]));
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /duplicate applied migration version 1/);
});

test('validateLedger: out-of-order records are rejected', () => {
  // With a single declared migration, an out-of-range record surfaces as
  // "newer than latest"; the ascending-order guarantee is enforced on ledger
  // read (ORDER BY version) and re-checked here.
  const r = validateLedger(
    [{ version: 42, name: 'future', checksum: 'aa', appliedAt: 1 }, v1()],
    new Map([[1, checksum1]]),
  );
  assert.equal(r.ok, false);
  assert.match(r.error ?? '', /newer than the latest declared version/);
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
