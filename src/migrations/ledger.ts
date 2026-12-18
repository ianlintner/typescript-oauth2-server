import { createHash } from 'node:crypto';

export type StorageKind = 'sqlite' | 'postgres' | 'mongo';

export interface AppliedMigration {
  version: number;
  name: string;
  checksum: string;
  appliedAt: number;
}

export interface MigrationStatus {
  storage: StorageKind;
  currentVersion: number;
  latestVersion: number;
  applied: AppliedMigration[];
  pending: number[];
}

export interface StorageMigrationModule<THandle> {
  migrate(handle: THandle): Promise<MigrationStatus>;
  status(handle: THandle): Promise<MigrationStatus>;
}

/** A forward-only migration declaration: name + version, definition stored per backend. */
export interface MigrationDeclaration {
  version: number;
  name: string;
}

/**
 * Ordered forward-only migration list. Index 0 is version 1; there are no down
 * migrations. Append new migrations at the end and never mutate an entry once
 * it has shipped: its name is pinned in every deployed ledger.
 */
export const DECLARED_MIGRATIONS: readonly MigrationDeclaration[] = [
  { version: 1, name: '0001_v1_baseline' },
];

/**
 * Deterministic SHA-256 over the exact immutable backend-specific UTF-8
 * migration definition bytes (the SQL DDL a backend ships for a version),
 * returned as lowercase hex.
 */
export function checksumMigration(definition: string): string {
  return createHash('sha256').update(definition, 'utf8').digest('hex');
}

export interface LedgerValidation {
  ok: boolean;
  error?: string;
  currentVersion: number;
  latestVersion: number;
  applied: AppliedMigration[];
  pending: number[];
}

/**
 * Verify applied ledger records against the declared forward-only migrations.
 *
 * Rejects, before any DDL runs:
 * - a version gap (a declared version with no applied record while a later one
 *   is applied),
 * - an applied version greater than the latest declared version (unknown/newer),
 * - duplicate or out-of-order applied records,
 * - `name` drift from the declaration,
 * - `checksum` drift from the backend's expected checksum (when supplied).
 *
 * `currentVersion` is 0 when the ledger is empty; `applied` is returned in
 * ascending version order and `pending` lists the not-yet-applied versions.
 */
export function validateLedger(
  applied: AppliedMigration[],
  expectedChecksums?: ReadonlyMap<number, string>,
): LedgerValidation {
  const latestVersion = DECLARED_MIGRATIONS.length === 0
    ? 0
    : DECLARED_MIGRATIONS[DECLARED_MIGRATIONS.length - 1]!.version;
  const declarations = new Map<number, MigrationDeclaration>(
    DECLARED_MIGRATIONS.map((m) => [m.version, m]),
  );

  const sorted = [...applied].sort((a, b) => a.version - b.version);
  const seen = new Set<number>();
  let prev = 0;
  for (const record of sorted) {
    if (seen.has(record.version)) {
      return fail(`duplicate applied migration version ${record.version}`);
    }
    seen.add(record.version);
    if (record.version <= prev) {
      return fail(`applied migration versions out of order at ${record.version}`);
    }
    prev = record.version;

    if (record.version > latestVersion) {
      return fail(
        `applied migration version ${record.version} is newer than the latest declared version ${latestVersion}`,
      );
    }
    const declaration = declarations.get(record.version);
    if (!declaration) {
      return fail(`unknown applied migration version ${record.version}`);
    }
    if (record.name !== declaration.name) {
      return fail(
        `migration ${record.version} name drift: expected ${JSON.stringify(declaration.name)}, got ${JSON.stringify(record.name)}`,
      );
    }
    const expected = expectedChecksums?.get(record.version);
    if (expected !== undefined && record.checksum !== expected) {
      return fail(`migration ${record.version} checksum drift (definition changed or ledger tampered with)`);
    }
  }

  const currentVersion = sorted.length === 0 ? 0 : sorted[sorted.length - 1]!.version;
  for (let v = 1; v < currentVersion; v++) {
    if (!seen.has(v)) {
      return fail(`version gap: migration ${v} is missing while ${currentVersion} is applied`);
    }
  }

  const pending = DECLARED_MIGRATIONS.filter((m) => !seen.has(m.version)).map((m) => m.version);

  return { ok: true, currentVersion, latestVersion, applied: sorted, pending };
}

function fail(error: string): LedgerValidation {
  return { ok: false, error, currentVersion: 0, latestVersion: 0, applied: [], pending: [] };
}
