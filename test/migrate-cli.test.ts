import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { test } from 'node:test';

const exec = promisify(execFile);

interface CliResult { exitCode: number; stdout: string; stderr: string; }

async function runCli(args: string[], env: Record<string, string | undefined>): Promise<CliResult> {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^OAUTH2_(STORAGE|DATABASE|SIGNING_KEY|SESSION_SECRET|ISSUER)/.test(k)));
  const e = { ...clean, ...env };
  try {
    const { stdout, stderr } = await exec('pnpm', ['exec', 'tsx', 'src/migrate.ts', ...args], {
      cwd: process.cwd(), env: e, timeout: 30000,
    });
    return { exitCode: 0, stdout, stderr };
  } catch (error) {
    const f = error as Error & { code?: number; stdout?: string; stderr?: string };
    return { exitCode: typeof f.code === 'number' ? f.code : -1, stdout: f.stdout ?? '', stderr: f.stderr ?? '' };
  }
}

function tmpdb(): string {
  const dir = mkdtempSync(join(tmpdir(), 'migrate-cli-'));
  return join(dir, 'ledger.db');
}

test('CLI: status before migrate reports currentVersion 0 pending [1] without mutation', async () => {
  const path = tmpdb();
  try {
    const r = await runCli(['--status', '--json'], { OAUTH2_DATABASE_PATH: path });
    assert.equal(r.exitCode, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout.trim()), { storage: 'sqlite', currentVersion: 0, latestVersion: 1, applied: [], pending: [1] });
    assert.equal(existsSync(path), false);
    const after = await runCli([], { OAUTH2_DATABASE_PATH: path });
    assert.equal(after.exitCode, 0, after.stderr);
    assert.equal(existsSync(path), true);
    const status = JSON.parse((await runCli(['--status', '--json'], { OAUTH2_DATABASE_PATH: path })).stdout.trim()) as Record<string, unknown>;
    assert.equal(status.currentVersion, 1);
    assert.deepEqual(status.pending, []);
    assert.equal((status.applied as unknown[]).length, 1);
  } finally {
    rmSync(path, { force: true });
  }
});

test('CLI: missing SQLite path exits 0 with no file created', async () => {
  const path = tmpdb();
  try {
    const r = await runCli(['--status'], { OAUTH2_DATABASE_PATH: path });
    assert.equal(r.exitCode, 0, r.stderr);
    assert.equal(existsSync(path), false);
  } finally {
    rmSync(path, { force: true });
  }
});

test('CLI: :memory: is rejected with a non-zero exit', async () => {
  const r = await runCli([], { OAUTH2_DATABASE_PATH: ':memory:' });
  assert.notEqual(r.exitCode, 0);
  assert.match(r.stderr, /must name the database file/);
});

test('CLI: unset OAUTH2_STORAGE defaults to sqlite', async () => {
  const path = tmpdb();
  try {
    const r = await runCli(['--status', '--json'], { OAUTH2_DATABASE_PATH: path });
    assert.equal(r.exitCode, 0, r.stderr);
    assert.equal((JSON.parse(r.stdout.trim()) as Record<string, unknown>).storage, 'sqlite');
  } finally {
    rmSync(path, { force: true });
  }
});

test('CLI: --status does not mutate and works with zero signing credentials', async () => {
  const path = tmpdb();
  try {
    const r = await runCli(['--status'], { OAUTH2_DATABASE_PATH: path });
    assert.equal(r.exitCode, 0, r.stderr);
    assert.equal(existsSync(path), false);
  } finally {
    rmSync(path, { force: true });
  }
});

test('CLI: --json schema uses integer versions and appliedAt rows', async () => {
  const path = tmpdb();
  try {
    await runCli([], { OAUTH2_DATABASE_PATH: path });
    const out = JSON.parse((await runCli(['--json'], { OAUTH2_DATABASE_PATH: path })).stdout.trim());
    assert.deepEqual(Object.keys(out).sort(), ['applied', 'currentVersion', 'latestVersion', 'pending', 'storage']);
    assert.equal(typeof out.currentVersion, 'number');
    assert.equal(typeof out.latestVersion, 'number');
    assert.ok(Array.isArray(out.pending));
    assert.ok(Array.isArray(out.applied));
    const applied0 = out.applied[0];
    assert.deepEqual(Object.keys(applied0).sort(), ['appliedAt', 'checksum', 'name', 'version']);
    assert.equal(typeof applied0.version, 'number');
    assert.equal(typeof applied0.appliedAt, 'number');
    assert.match(applied0.checksum, /^[0-9a-f]{64}$/);
  } finally {
    rmSync(path, { force: true });
  }
});

test('CLI: unknown flags are rejected cleanly', async () => {
  const r = await runCli(['--bogus'], { OAUTH2_DATABASE_PATH: 'x.db' });
  assert.notEqual(r.exitCode, 0);
  assert.match(r.stderr, /unknown argument/);
});

test('CLI: invalid OAUTH2_STORAGE value is rejected', async () => {
  const r = await runCli(['--status'], { OAUTH2_STORAGE: 'oracle', OAUTH2_DATABASE_URL: 'x' });
  assert.notEqual(r.exitCode, 0);
  assert.match(r.stderr, /OAUTH2_STORAGE must be sqlite, postgres or mongo/);
});

test('CLI: postgres connection failure redacts the host endpoint', async () => {
  const secret = 'supersecret';
  const r = await runCli(['--status'], {
    OAUTH2_STORAGE: 'postgres',
    OAUTH2_DATABASE_URL: `postgres://user:${secret}@127.0.0.1:59999/nodb`,
  });
  assert.notEqual(r.exitCode, 0);
  // pg reports `connect ECONNREFUSED <host>:<port>`; the endpoint must be redacted.
  assert.doesNotMatch(r.stderr, /59999/);
  assert.doesNotMatch(r.stderr, /127\.0\.0\.1/);
  assert.match(r.stderr, /redacted/);
});
