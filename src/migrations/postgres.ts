import type pg from 'pg';
import type { AppliedMigration, MigrationStatus, StorageMigrationModule } from './ledger.js';
import { checksumMigration, validateLedger } from './ledger.js';

/**
 * Immutable v1 baseline DDL for the document-table layout. This is the
 * checksum anchor for `0001_v1_baseline`; future schema changes introduce a new
 * migration version and must never mutate this string.
 */
export const SCHEMA = {
  TABLE: `CREATE TABLE IF NOT EXISTS oauth2_documents (
    namespace TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, data JSONB NOT NULL,
    PRIMARY KEY (namespace, kind, id))`,
  INDEXES: ['clientId', 'userCodeHash', 'family', 'grant'] as const,
};

const LEDGER_TABLE = 'oauth2_schema_migrations';
const EXPECTED_CHECKSUM_1 = checksumMigration(
  `${SCHEMA.TABLE};${SCHEMA.INDEXES.map((f) => `idx(${f})`).join(';')}`,
);

// Required columns an unversioned (legacy) `oauth2_documents` table must already
// carry before it can be adopted into v1.
const REQUIRED_COLUMNS = ['namespace', 'kind', 'id', 'data'] as const;

interface LedgerRow {
  version: number | string;
  name: string;
  checksum: string;
  applied_at: number | string;
}

function tableExists(client: pg.PoolClient, name: string): Promise<boolean> {
  return client
    .query<{ exists: boolean }>(
      `SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1) AS "exists"`,
      [name],
    )
    .then((r) => r.rows[0]?.exists ?? false);
}

async function readApplied(client: pg.PoolClient): Promise<AppliedMigration[]> {
  if (!(await tableExists(client, LEDGER_TABLE))) return [];
  const rows = (await client.query<LedgerRow>(
    `SELECT version, name, checksum, applied_at FROM ${LEDGER_TABLE} ORDER BY version`,
  )).rows;
  return rows.map((r) => ({
    version: Number(r.version),
    name: r.name,
    checksum: r.checksum,
    appliedAt: Number(r.applied_at),
  }));
}

function buildStatus(applied: AppliedMigration[]): MigrationStatus {
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  if (!validation.ok) throw new Error(validation.error);
  return {
    storage: 'postgres',
    currentVersion: validation.currentVersion,
    latestVersion: validation.latestVersion,
    applied: validation.applied,
    pending: validation.pending,
  };
}

/**
 * Unversioned-layout predicate: a live `oauth2_documents` with no ledger lifts
 * required columns from the catalog and fails closed unless the exact
 * `(namespace, kind, id, data)` set is present.
 */
async function verifyUnversionedColumns(client: pg.PoolClient): Promise<void> {
  const rows = (await client.query<{ column_name: string }>(
    `SELECT column_name FROM information_schema.columns
     WHERE table_schema = current_schema() AND table_name = 'oauth2_documents'`,
  )).rows;
  const actual = new Set(rows.map((r) => r.column_name));
  const missing = REQUIRED_COLUMNS.filter((c) => !actual.has(c));
  const extra = [...actual].filter(
    (c) => !(REQUIRED_COLUMNS as readonly string[]).includes(c),
  );
  if (missing.length > 0 || extra.length > 0) {
    throw new Error(
      `unrecognized unversioned postgres schema: oauth2_documents columns ${[...actual].sort().join(', ')}` +
      ` (expected exactly ${REQUIRED_COLUMNS.join(', ')})`,
    );
  }
}

/** Run the immutable baseline DDL (table + 4 expression indexes) + ledger insert. */
async function runBaseline(client: pg.PoolClient): Promise<void> {
  await client.query(SCHEMA.TABLE);
  for (const field of SCHEMA.INDEXES) {
    await client.query(
      `CREATE INDEX IF NOT EXISTS oauth2_documents_${field.toLowerCase()}_idx ON oauth2_documents (namespace, kind, (data->>'${field}'))`,
    );
  }
  await client.query(
    `CREATE TABLE IF NOT EXISTS ${LEDGER_TABLE} (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at BIGINT NOT NULL)`,
  );
  await client.query(
    `INSERT INTO ${LEDGER_TABLE} (version, name, checksum, applied_at) VALUES ($1, $2, $3, $4)`,
    [1, '0001_v1_baseline', EXPECTED_CHECKSUM_1, Math.floor(Date.now() / 1000)],
  );
}

async function applyPending(client: pg.PoolClient): Promise<MigrationStatus> {
  const applied = await readApplied(client);
  const ledgerPresent = applied.length > 0 || (await tableExists(client, LEDGER_TABLE));
  if (!ledgerPresent) {
    // Unversioned: adopt only a recognized (or absent) document table.
    if (await tableExists(client, 'oauth2_documents')) await verifyUnversionedColumns(client);
    await runBaseline(client);
    return buildStatus(await readApplied(client));
  }
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  if (!validation.ok) throw new Error(validation.error);
  if (validation.pending.includes(1)) {
    await runBaseline(client);
  }
  return buildStatus(await readApplied(client));
}

export async function migratePostgres(pool: pg.Pool): Promise<MigrationStatus> {
  const client = await pool.connect();
  let err: Error | null = null;
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL lock_timeout = '15s'`);
    // Transaction-scoped advisory lock distinct from the per-namespace request data lock.
    await client.query(`SELECT pg_advisory_xact_lock(hashtextextended('oauth2_schema_migrations', 0))`);
    const status = await applyPending(client);
    await client.query('COMMIT');
    return status;
  } catch (e) {
    err = e as Error;
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    // Discard a possibly-broken connection on failure; a plain release otherwise.
    client.release(err === null ? undefined : err);
  }
}

export async function statusPostgres(pool: pg.Pool): Promise<MigrationStatus> {
  const client = await pool.connect();
  try {
    if (!(await tableExists(client, LEDGER_TABLE))) {
      return { storage: 'postgres', currentVersion: 0, latestVersion: 1, applied: [], pending: [1] };
    }
    return buildStatus(await readApplied(client));
  } finally {
    client.release();
  }
}

export const postgresMigrationModule: StorageMigrationModule<pg.Pool> = {
  migrate: migratePostgres,
  status: statusPostgres,
};
