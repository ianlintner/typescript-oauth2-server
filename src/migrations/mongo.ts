import { createHash } from 'node:crypto';
import type { Db, MongoClient } from 'mongodb';
import type { AppliedMigration, MigrationStatus, StorageMigrationModule } from './ledger.js';
import { checksumMigration, validateLedger } from './ledger.js';

/**
 * Immutable v1 baseline index specifications for the document collection. This
 * is the checksum anchor for `0001_v1_baseline`; future schema changes introduce
 * a new migration version and must never mutate these specs.
 */
const DOCUMENTS_COLLECTION = 'oauth2_documents';
const LEDGER_COLLECTION = '_schema_migrations';
const LOCK_COLLECTION = '_schema_migration_lock';
const LOCK_ID = 'oauth2_v1_migration';
const LEASE_TTL_MS = 60_000;
const RETRY_BUDGET_MS = 15_000;
const REQUIRED_INDEXES = [
  { namespace: 1, kind: 1, id: 1 }, // unique
  { namespace: 1, kind: 1, 'data.clientId': 1 },
  { namespace: 1, kind: 1, 'data.userCodeHash': 1 },
  { namespace: 1, kind: 1, 'data.family': 1 },
  { namespace: 1, kind: 1, 'data.grant': 1 },
] as const;

const EXPECTED_CHECKSUM_1 = checksumMigration(JSON.stringify(REQUIRED_INDEXES));

type DocumentsRow = { _id: string; namespace: string; kind: string; id: string; data: unknown };

interface LedgerDoc {
  _id: number;
  version: number;
  name: string;
  checksum: string;
  applied_at: number;
}

interface LockDoc {
  _id: string;
  owner: string;
  acquiredAt: number;
  expiresAt: number;
}

/** Non-mutating replica-set probe: a standalone fails closed like the data store. */
async function helloSetName(db: Db): Promise<string | undefined> {
  return ((await db.admin().command({ hello: 1 })) as { setName?: string }).setName;
}

const collectionExists = async (db: Db, name: string): Promise<boolean> =>
  (await db.listCollections({ name }).toArray()).length > 0;

async function readApplied(db: Db): Promise<AppliedMigration[]> {
  if (!(await collectionExists(db, LEDGER_COLLECTION))) return [];
  const docs = await db.collection<LedgerDoc>(LEDGER_COLLECTION).find().sort({ version: 1 }).toArray();
  return docs.map((d) => ({ version: Number(d.version), name: d.name, checksum: d.checksum, appliedAt: Number(d.applied_at) }));
}

function buildStatus(applied: AppliedMigration[]): MigrationStatus {
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  if (!validation.ok) throw new Error(validation.error);
  return {
    storage: 'mongo', currentVersion: validation.currentVersion, latestVersion: validation.latestVersion,
    applied: validation.applied, pending: validation.pending,
  };
}

/** Verify the exact 5 index key specs before adopting an unversioned collection (fail-closed on extra indexes). */
async function verifyUnversionedIndexes(db: Db): Promise<void> {
  const specs = (await db.collection<DocumentsRow>(DOCUMENTS_COLLECTION).indexes())
    .filter((i) => i.name !== '_id_')
    .map((i) => JSON.stringify(i.key));
  const required = REQUIRED_INDEXES.map((i) => JSON.stringify(i));
  const missing = required.filter((s) => !specs.includes(s));
  const extra = specs.filter((s) => !required.includes(s));
  if (missing.length > 0 || extra.length > 0) {
    throw new Error(
      `unrecognized unversioned mongo schema: oauth2_documents index set ${specs.join(', ')}` +
      ` (expected exactly ${required.join(', ')})`,
    );
  }
}

/** Replay the 5 idempotent indexes then record the ledger; never claims cross-collection atomicity. */
async function runBaseline(db: Db): Promise<void> {
  const coll = db.collection<DocumentsRow>(DOCUMENTS_COLLECTION);
  await coll.createIndex({ namespace: 1, kind: 1, id: 1 }, { unique: true });
  for (const field of ['clientId', 'userCodeHash', 'family', 'grant']) {
    await coll.createIndex({ namespace: 1, kind: 1, [`data.${field}`]: 1 });
  }
  await db.collection<LedgerDoc>(LEDGER_COLLECTION).insertOne({ _id: 1, version: 1, name: '0001_v1_baseline', checksum: EXPECTED_CHECKSUM_1, applied_at: Math.floor(Date.now() / 1000) });
}

/** 60s lease TTL with 15s bounded retry; released by the caller in `finally`. */
async function acquireLease(db: Db): Promise<string> {
  const owner = createHash('sha256').update(`${process.pid}:${Date.now()}:${Math.random()}`).digest('hex');
  const lock = db.collection<LockDoc>(LOCK_COLLECTION);
  const deadline = Date.now() + RETRY_BUDGET_MS;
  for (;;) {
    const t = Date.now();
    // Reclaim an expired lease atomically. No upsert: a live lease must not be
    // clobbered, and an upsert rebuilds its insert doc from equality fields only,
    // dropping the `expiresAt` predicate and colliding on `_id`.
    const claimed = await lock.findOneAndUpdate(
      { _id: LOCK_ID, expiresAt: { $lte: t } },
      { $set: { owner, acquiredAt: t, expiresAt: t + LEASE_TTL_MS } },
      { returnDocument: 'after' },
    );
    if (claimed && claimed.owner === owner) return owner;
    // No expired lease: take the slot by insert; a concurrent winner makes this
    // throw E11000, which we retry until the lease expires.
    try {
      await lock.insertOne({ _id: LOCK_ID, owner, acquiredAt: t, expiresAt: t + LEASE_TTL_MS });
      return owner;
    } catch (err) {
      if (!isDuplicateKey(err)) throw err;
    }
    if (Date.now() > deadline) throw new Error(`timed out acquiring mongo migration lease after ${RETRY_BUDGET_MS}ms`);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
}

const isDuplicateKey = (err: unknown): boolean =>
  typeof err === 'object' && err !== null && (err as { code?: number }).code === 11000;

async function releaseLease(db: Db, owner: string): Promise<void> {
  // Best-effort; the lease is bounded by its TTL regardless.
  await db.collection<LockDoc>(LOCK_COLLECTION).deleteOne({ _id: LOCK_ID, owner }).catch(() => undefined);
}

async function applyPending(db: Db): Promise<MigrationStatus> {
  const applied = await readApplied(db);
  const ledgerPresent = applied.length > 0 || (await collectionExists(db, LEDGER_COLLECTION));
  if (!ledgerPresent) {
    // Unversioned: adopt only a recognized (or absent) documents collection.
    if (await collectionExists(db, DOCUMENTS_COLLECTION)) await verifyUnversionedIndexes(db);
    await runBaseline(db);
    return buildStatus(await readApplied(db));
  }
  const validation = validateLedger(applied, new Map([[1, EXPECTED_CHECKSUM_1]]));
  if (!validation.ok) throw new Error(validation.error);
  if (validation.pending.includes(1)) await runBaseline(db);
  return buildStatus(await readApplied(db));
}

export async function migrateMongo(handle: MongoClient | Db): Promise<MigrationStatus> {
  const db = resolveDb(handle);
  if (!(await helloSetName(db))) throw new Error('MongoDB replica set required for atomic transactions');
  const owner = await acquireLease(db);
  try {
    return await applyPending(db);
  } finally {
    await releaseLease(db, owner);
  }
}

export async function statusMongo(handle: MongoClient | Db): Promise<MigrationStatus> {
  const db = resolveDb(handle);
  // Read-only: checks the replica set without creating collections/indexes/locks.
  if (!(await helloSetName(db))) throw new Error('MongoDB replica set required for atomic transactions');
  if (!(await collectionExists(db, LEDGER_COLLECTION))) {
    return { storage: 'mongo', currentVersion: 0, latestVersion: 1, applied: [], pending: [1] };
  }
  return buildStatus(await readApplied(db));
}

function resolveDb(handle: MongoClient | Db): Db {
  // The store passes the already-selected `Db` (URI path or explicit database);
  // a bare `MongoClient` falls back to its default database.
  return 'databaseName' in handle ? handle : handle.db();
}

export const mongoMigrationModule: StorageMigrationModule<MongoClient | Db> = {
  migrate: migrateMongo, status: statusMongo,
};
