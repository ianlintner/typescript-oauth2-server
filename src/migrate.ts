import { pathToFileURL } from 'node:url';
import type { MigrationStatus } from './migrations/ledger.js';

interface CliOptions {
  status: boolean;
  json: boolean;
}

/** Storage-only migration CLI: no signing credentials, database handle, or server config required. */
async function run(argv: string[], env: Record<string, string | undefined>): Promise<MigrationStatus> {
  const flags = new Set(argv);
  const unknown = argv.filter((a) => a !== '--status' && a !== '--json');
  if (unknown.length > 0) throw new Error(`unknown argument ${JSON.stringify(unknown[0])}`);
  const opts: CliOptions = { status: flags.has('--status'), json: flags.has('--json') };

  const kind = env.OAUTH2_STORAGE ?? 'sqlite';
  if (!['sqlite', 'postgres', 'mongo'].includes(kind)) {
    throw new Error('OAUTH2_STORAGE must be sqlite, postgres or mongo');
  }

  if (kind === 'sqlite') {
    const path = env.OAUTH2_DATABASE_PATH;
    if (!path || path === ':memory:') throw new Error('OAUTH2_DATABASE_PATH must name the database file to operate on');
    const { sqliteMigrationModule } = await import('./migrations/sqlite.js');
    return opts.status ? sqliteMigrationModule.status(path) : sqliteMigrationModule.migrate(path);
  }

  const url = env.OAUTH2_DATABASE_URL;
  if (!url) throw new Error('OAUTH2_DATABASE_URL is required');
  if (kind === 'postgres') {
    const { postgresMigrationModule } = await import('./migrations/postgres.js');
    const pg = (await import('pg')).default;
    const pool = new pg.Pool({ connectionString: url });
    let result: MigrationStatus;
    try {
      result = opts.status ? await postgresMigrationModule.status(pool) : await postgresMigrationModule.migrate(pool);
    } catch (err) {
      await pool.end().catch(() => undefined);
      throw redact(err, url);
    }
    await pool.end();
    return result;
  }

  const { mongoMigrationModule } = await import('./migrations/mongo.js');
  const { MongoClient } = await import('mongodb');
  const client = new MongoClient(url);
  try {
    await client.connect();
    const uriDatabase = decodeURIComponent(new URL(url).pathname.slice(1)) || 'oauth2';
    const database = client.db(uriDatabase);
    return opts.status ? mongoMigrationModule.status(database) : mongoMigrationModule.migrate(database);
  } catch (err) {
    throw redact(err, url);
  } finally {
    await client.close();
  }
}

/** Strip credentials/URLs from a thrown error so connection failures never leak them. */
function redact(err: unknown, url: string): Error {
  let message = err instanceof Error ? err.message : 'unknown error';
  const leaks: string[] = [url];
  try {
    const parsed = new URL(url);
    if (parsed.password) {
      leaks.push(parsed.password, `${parsed.username}:${parsed.password}@`);
    }
    // Redact the host:port tail as well so a connect error never echoes the endpoint.
    if (parsed.host) leaks.push(parsed.host);
  } catch { /* not a parseable URL; the raw string match above still applies */ }
  for (const leak of leaks) {
    if (leak) message = message.replaceAll(leak, '<redacted>');
  }
  return new Error(message);
}

/** `--json` prints the exact JSON status; default prints a one-line human summary. */
function format(status: MigrationStatus, json: boolean): string {
  if (!json) return `${status.storage} schema at version ${status.currentVersion} (pending: ${status.pending.join(',') || 'none'})`;
  return JSON.stringify({
    storage: status.storage,
    currentVersion: status.currentVersion,
    latestVersion: status.latestVersion,
    applied: status.applied.map((a) => ({ version: a.version, name: a.name, checksum: a.checksum, appliedAt: a.appliedAt })),
    pending: status.pending,
  });
}

async function main(argv: string[], env: Record<string, string | undefined>): Promise<void> {
  try {
    const status = await run(argv, env);
    process.stdout.write(`${format(status, argv.includes('--json'))}\n`);
  } catch (e) {
    process.stderr.write(`migrate failed: ${e instanceof Error ? e.message : 'unknown error'}\n`);
    process.exit(1);
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2), process.env);
}
