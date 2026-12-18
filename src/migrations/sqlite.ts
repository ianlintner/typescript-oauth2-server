import { DatabaseSync } from 'node:sqlite';
import { existsSync } from 'node:fs';
import type {
  AppliedMigration, MigrationStatus, StorageMigrationModule,
} from './ledger.js';
import { checksumMigration, validateLedger } from './ledger.js';

/**
 * Immutable v1 baseline DDL. This is the checksum anchor for
 * `0001_v1_baseline`: any future schema change introduces a new migration
 * version and must never mutate this string.
 */
export const SCHEMA = `
CREATE TABLE IF NOT EXISTS clients (
  client_id TEXT PRIMARY KEY,
  client_secret_hash TEXT,
  redirect_uris TEXT NOT NULL,
  grant_types TEXT NOT NULL,
  scopes TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  registration TEXT,
  token_endpoint_auth_method TEXT,
  client_secret_key TEXT,
  jwks TEXT,
  jwks_uri TEXT,
  resources TEXT,
  allowed_actors TEXT,
  require_signed_request_object INTEGER,
  authorization_details_types TEXT,
  post_logout_redirect_uris TEXT,
  backchannel_logout_uri TEXT,
  backchannel_logout_session_required INTEGER,
  frontchannel_logout_uri TEXT,
  frontchannel_logout_session_required INTEGER,
  id_token_signed_response_alg TEXT,
  introspection_signed_response_alg TEXT,
  default_signing_alg TEXT,
  mtls TEXT
);
CREATE TABLE IF NOT EXISTS authorization_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(client_id),
  redirect_uri TEXT NOT NULL,
  subject TEXT NOT NULL,
  scope TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER,
  nonce TEXT,
  auth_time INTEGER,
  auth_time_required INTEGER,
  acr TEXT,
  authorization_details TEXT,
  sid TEXT,
  resources TEXT
);
CREATE TABLE IF NOT EXISTS access_tokens (
  jti TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  token_hash TEXT,
  acr TEXT,
  auth_time INTEGER,
  grant_id TEXT
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
  jti TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  family TEXT NOT NULL,
  parent_jti TEXT,
  consumed_at INTEGER,
  revoked_at INTEGER,
  revoked_by_replay_at INTEGER,
  acr TEXT,
  auth_time INTEGER,
  dpop_jkt TEXT,
  resource TEXT,
  authorization_details TEXT,
  sid TEXT
);
CREATE TABLE IF NOT EXISTS device_codes (
  device_code_hash TEXT PRIMARY KEY,
  user_code_hash TEXT NOT NULL UNIQUE,
  client_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  interval INTEGER NOT NULL,
  last_polled_at INTEGER,
  status TEXT NOT NULL,
  subject TEXT
);
CREATE TABLE IF NOT EXISTS par_requests (
  request_uri_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  params TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE TABLE IF NOT EXISTS dpop_proofs (
  key TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_windows (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_authorization_codes_expires ON authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_access_tokens_expires ON access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_client ON device_codes(client_id);
CREATE INDEX IF NOT EXISTS idx_par_requests_expires ON par_requests(expires_at);
CREATE INDEX IF NOT EXISTS idx_par_requests_client ON par_requests(client_id);
CREATE INDEX IF NOT EXISTS idx_dpop_proofs_expires ON dpop_proofs(expires_at);
CREATE INDEX IF NOT EXISTS idx_rate_windows_expires ON rate_windows(expires_at);
CREATE TABLE IF NOT EXISTS trusted_issuers (
  id TEXT PRIMARY KEY,
  issuer TEXT NOT NULL UNIQUE,
  jwks TEXT,
  jwks_uri TEXT,
  allowed_audiences TEXT NOT NULL,
  subject_mapping TEXT NOT NULL,
  allowed_client_ids TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);`;

// Closed set of user tables the v1 baseline owns; an unversioned DB adopts v1
// only when every table is in this set (zero foreign user tables), else reject.
const OAUTH2_TABLES = new Set([
  'clients', 'authorization_codes', 'access_tokens', 'refresh_tokens', 'device_codes',
  'par_requests', 'dpop_proofs', 'rate_windows', 'trusted_issuers',
]);

const LEDGER_TABLE_NAME = 'schema_migrations';
const EXPECTED_CHECKSUM_1 = checksumMigration(SCHEMA);

interface LedgerRow {
  version: number;
  name: string;
  checksum: string;
  applied_at: number;
}

function hasTable(db: DatabaseSync, name: string): boolean {
  return (db.prepare(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`).all(name) as Array<{ name: string }>).length > 0;
}

function readApplied(db: DatabaseSync): AppliedMigration[] {
  if (!hasTable(db, LEDGER_TABLE_NAME)) return [];
  const rows = db.prepare(`SELECT version, name, checksum, applied_at FROM ${LEDGER_TABLE_NAME} ORDER BY version`).all() as unknown as LedgerRow[];
  return rows.map((r) => ({ version: Number(r.version), name: r.name, checksum: r.checksum, appliedAt: Number(r.applied_at) }));
}

/** Non-`sqlite_%` user table names (unversioned-layout predicate). */
function userTables(db: DatabaseSync): string[] {
  return (db.prepare(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).all() as Array<{ name: string }>).map((r) => r.name);
}

interface ColumnSpec { name: string; type: string; notnull: boolean; pk: boolean; }
// Canonical v1 shape, parsed from the immutable SCHEMA so the DDL and the
// post-baseline shape check share a single source of truth.
const EXPECTED_TABLES: ReadonlyMap<string, readonly ColumnSpec[]> = parseTables(SCHEMA);

function parseTables(ddl: string): Map<string, ColumnSpec[]> {
  const tables = new Map<string, ColumnSpec[]>();
  let current: string | null = null;
  for (const line of ddl.split('\n')) {
    const t = /CREATE TABLE IF NOT EXISTS (\w+)/.exec(line);
    if (t) { current = t[1]!; tables.set(current, []); continue; }
    const c = /^  (\w+)\s+(.+?),?$/.exec(line);
    if (c && current) {
      const spec = c[2]!;
      tables.get(current)!.push({ name: c[1]!, type: spec.split(/\s/)[0]!, notnull: /\bNOT NULL\b/.test(spec), pk: /\bPRIMARY KEY\b/.test(spec) });
    }
  }
  return tables;
}

function tableColumns(db: DatabaseSync, table: string): Map<string, { notnull: number; pk: number }> {
  return new Map((db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string; notnull: number; pk: number }>)
    .map((c) => [c.name, { notnull: c.notnull, pk: c.pk }]));
}

/** Add missing nullable columns (legacy upgrade); NOT NULL/PK are verified not ADDed. */
function ensureColumns(db: DatabaseSync): void {
  for (const [table, expected] of EXPECTED_TABLES) {
    const actual = tableColumns(db, table);
    for (const col of expected) {
      if (!actual.has(col.name) && !col.notnull && !col.pk) {
        db.exec(`ALTER TABLE ${table} ADD COLUMN ${col.name} ${col.type}`);
      }
    }
  }
  // Dependent index: an older database has no grant_id when SCHEMA runs first.
  db.exec('CREATE INDEX IF NOT EXISTS idx_access_tokens_grant ON access_tokens(grant_id);');
}

/** Fail closed on drift: every SCHEMA column exists and keeps NOT NULL / PRIMARY KEY. */
function verifyShape(db: DatabaseSync): void {
  for (const [table, expected] of EXPECTED_TABLES) {
    const actual = tableColumns(db, table);
    for (const col of expected) {
      const have = actual.get(col.name);
      if (!have) throw new Error(`schema drift: ${table} is missing column ${col.name}`);
      if (col.pk && have.pk === 0) throw new Error(`schema drift: ${table}.${col.name} lost its PRIMARY KEY`);
      if (col.notnull && !col.pk && have.notnull === 0) throw new Error(`schema drift: ${table}.${col.name} must be NOT NULL`);
    }
  }
}

function buildStatus(applied: AppliedMigration[], storage: 'sqlite'): MigrationStatus {
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  // Surface drift/tampering instead of silently reporting a clean status.
  if (!validation.ok) throw new Error(validation.error);
  return {
    storage,
    currentVersion: validation.currentVersion,
    latestVersion: validation.latestVersion,
    applied: validation.applied,
    pending: validation.pending,
  };
}

/** Fail closed on any foreign (non-OAuth2, non-ledger) user table in an unversioned DB. */
function assertRecognizedSchema(db: DatabaseSync): void {
  const foreign = userTables(db).filter((t) => !OAUTH2_TABLES.has(t) && t !== LEDGER_TABLE_NAME);
  if (foreign.length > 0) throw new Error(`unrecognized SQLite schema: foreign tables ${foreign.join(', ')}`);
}

/** Apply the v1 migration inside one `BEGIN IMMEDIATE` transaction. */
function applyPending(db: DatabaseSync): MigrationStatus {
  const applied = readApplied(db);
  // Fail closed BEFORE any DDL: an empty ledger (unversioned OR a drifted
  // zero-row `schema_migrations` table) with a foreign user table can never be
  // adopted into the closed OAuth2 set.
  if (applied.length === 0) assertRecognizedSchema(db);

  if (!hasTable(db, LEDGER_TABLE_NAME)) {
    runBaseline(db);
    insertV1(db);
    return buildStatus(readApplied(db), 'sqlite');
  }

  // Existing ledger: validate first, then re-run the idempotent baseline
  // (restores an out-of-band-dropped legacy column); the ledger row inserts once.
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  if (!validation.ok) throw new Error(validation.error);
  runBaseline(db);
  if (validation.pending.includes(1)) insertV1(db);
  return buildStatus(readApplied(db), 'sqlite');
}

/** Idempotent baseline: SCHEMA + column upgrades + indexes, then a shape check. */
function runBaseline(db: DatabaseSync): void {
  db.exec(SCHEMA);
  ensureColumns(db);
  verifyShape(db);
}

function insertV1(db: DatabaseSync): void {
  db.exec(`CREATE TABLE IF NOT EXISTS ${LEDGER_TABLE_NAME} (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)`);
  db.prepare(`INSERT INTO ${LEDGER_TABLE_NAME} (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`)
    .run(1, '0001_v1_baseline', EXPECTED_CHECKSUM_1, Math.floor(Date.now() / 1000));
}

// Retry an atomic `BEGIN IMMEDIATE` on SQLITE_BUSY (exponential backoff, 15s cap).
async function withBusyRetry<T>(fn: () => T): Promise<T> {
  const deadline = Date.now() + 15_000;
  let backoff = 15;
  for (;;) {
    try {
      return fn();
    } catch (err) {
      if (!isBusyError(err)) throw err;
      if (Date.now() > deadline) throw err;
      await new Promise((resolve) => setTimeout(resolve, backoff));
      backoff = Math.min(backoff * 2, 250);
    }
  }
}

function isBusyError(err: unknown): boolean {
  return err instanceof Error && /SQLITE_BUSY|database is locked/i.test(err.message);
}

// Serialize schema adoption via `BEGIN IMMEDIATE` (SQLITE_BUSY retry); roll back
// and rethrow on error (caller closes the handle). Only the write-lock
// *acquisition* is retried: once BEGIN IMMEDIATE succeeds we own the lock, so a
// SQLITE_BUSY from the DDL body must propagate, not be replayed under backoff.
export async function migrateSqlite(db: DatabaseSync): Promise<MigrationStatus> {
  // busy_timeout must precede journal_mode so a fresh DB honours the timeout.
  await withBusyRetry(() => {
    db.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;');
  });

  await withBusyRetry(() => {
    db.exec('BEGIN IMMEDIATE');
  });
  try {
    const status = applyPending(db);
    db.exec('COMMIT');
    return status;
  } catch (err) {
    try { db.exec('ROLLBACK'); } catch { /* Preserve the original failure. */ }
    throw err;
  }
}

// Read-only, non-creating status: missing path -> empty-ledger status WITHOUT
// creating the file; existing path -> opened readOnly and closed in finally.
// Tampered/drifted ledger or foreign-table empty layout throws (fail closed).
export async function statusSqlite(dbOrPath: DatabaseSync | string): Promise<MigrationStatus> {
  if (typeof dbOrPath === 'string') {
    if (!existsSync(dbOrPath)) {
      return {
        storage: 'sqlite', currentVersion: 0, latestVersion: 1, applied: [], pending: [1],
      };
    }
    const db = new DatabaseSync(dbOrPath, { readOnly: true });
    try {
      return statusHandle(db);
    } finally {
      db.close();
    }
  }
  return statusHandle(dbOrPath);
}

function statusHandle(db: DatabaseSync): MigrationStatus {
  const applied = readApplied(db);
  // Fail closed: empty ledger (unversioned or drifted zero-row table) + foreign tables.
  if (applied.length === 0) assertRecognizedSchema(db);
  return buildStatus(applied, 'sqlite');
}

export const sqliteMigrationModule: StorageMigrationModule<DatabaseSync | string> = {
  async migrate(handle) {
    if (typeof handle === 'string') {
      const db = new DatabaseSync(handle);
      try {
        return await migrateSqlite(db);
      } finally {
        db.close();
      }
    }
    return migrateSqlite(handle);
  },
  status: statusSqlite,
};
