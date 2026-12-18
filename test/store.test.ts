import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { ClientRecord, Store } from '../src/ports.js';
import { SqliteStore } from '../src/sqlite-store.js';

const client: ClientRecord = {
  clientId: 'c1',
  clientSecretHash: null,
  redirectUris: ['https://app.example/cb'],
  grantTypes: ['authorization_code'],
  scopes: ['openid'],
  enabled: true,
};
const code = {
  codeHash: 'h1',
  clientId: 'c1',
  redirectUri: 'https://app.example/cb',
  subject: 'u1',
  scope: 'openid',
  codeChallenge: 'chal',
  expiresAt: 2000,
  consumedAt: null,
  nonce: null,
  authTime: null,
};

async function withStore(fn: (s: Store) => Promise<void>) {
  const s = new SqliteStore(':memory:');
  await s.init();
  try {
    await fn(s);
  } finally {
    await s.close();
  }
}

test('client round trip and unknown client returns null', () =>
  withStore(async (s) => {
    assert.equal(await s.getClient('c1'), null);
    await s.saveClient(client);
    assert.deepEqual(await s.getClient('c1'), client);
  }));

test('new codes keep the session epoch independently from ID token disclosure', () =>
  withStore(async (s) => {
    await s.saveClient(client);
    await s.saveAuthorizationCode({ ...code, authTime: 0 });
    const stored = await s.consumeAuthorizationCode(code.codeHash, 1000);
    assert.equal(stored?.authTime, 0);
    assert.equal(stored?.authTimeRequired, false);
    assert.equal(stored?.acr, null);
  }));

test('authorization code is consumable exactly once', () =>
  withStore(async (s) => {
    await s.saveClient(client);
    await s.saveAuthorizationCode(code);
    const first = await s.consumeAuthorizationCode('h1', 1000);
    assert.equal(first?.clientId, 'c1');
    assert.equal(await s.consumeAuthorizationCode('h1', 1001), null);
  }));

test('expired and unknown codes are not consumable', () =>
  withStore(async (s) => {
    await s.saveClient(client);
    await s.saveAuthorizationCode(code);
    assert.equal(await s.consumeAuthorizationCode('h1', 2000), null);
    assert.equal(await s.consumeAuthorizationCode('nope', 1), null);
  }));

test('concurrent consumption yields a single winner', () =>
  withStore(async (s) => {
    await s.saveClient(client);
    await s.saveAuthorizationCode(code);
    const results = await Promise.all(Array.from({ length: 10 }, () => s.consumeAuthorizationCode('h1', 1000)));
    assert.equal(results.filter((r) => r !== null).length, 1);
  }));

test('code referencing unknown client is rejected by foreign key', () =>
  withStore(async (s) => {
    await assert.rejects(s.saveAuthorizationCode(code));
  }));

test('transaction commits on success', () =>
  withStore(async (s) => {
    await s.transaction(async (tx) => {
      await tx.saveClient(client);
    });
    assert.notEqual(await s.getClient('c1'), null);
  }));

test('transaction rolls back on error and rethrows', () =>
  withStore(async (s) => {
    await assert.rejects(
      s.transaction(async (tx) => {
        await tx.saveClient(client);
        throw new Error('boom');
      }),
      /boom/,
    );
    assert.equal(await s.getClient('c1'), null);
  }));

test('concurrent transactions are serialized, not interleaved', () =>
  withStore(async (s) => {
    const order: string[] = [];
    const slow = s.transaction(async (tx) => {
      order.push('a:start');
      await tx.saveClient(client);
      await new Promise((r) => setTimeout(r, 20));
      order.push('a:end');
    });
    const fast = s.transaction(async (tx) => {
      order.push('b:start');
      await tx.saveClient({ ...client, clientId: 'c2' });
      order.push('b:end');
    });
    await Promise.all([slow, fast]);
    assert.deepEqual(order, ['a:start', 'a:end', 'b:start', 'b:end']);
  }));

test('nested transaction is rejected', () =>
  withStore(async (s) => {
    await assert.rejects(
      s.transaction(async (tx) => {
        await tx.transaction(async () => {});
      }),
      /nested/i,
    );
  }));

test('data persists across close and reopen of a file database', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'oauth2-store-'));
  const path = join(dir, 'db.sqlite');
  try {
    const a = new SqliteStore(path);
    await a.init();
    await a.saveClient(client);
    await a.saveAuthorizationCode(code);
    await a.consumeAuthorizationCode('h1', 1000);
    await a.close();

    const b = new SqliteStore(path);
    await b.init();
    assert.deepEqual(await b.getClient('c1'), client);
    assert.equal(await b.consumeAuthorizationCode('h1', 1001), null, 'consumption survives restart');
    await b.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('healthcheck succeeds when open and fails after close', async () => {
  const s = new SqliteStore(':memory:');
  await s.init();
  await s.healthcheck();
  await s.close();
  await assert.rejects(s.healthcheck());
});

test('root-store writes made during an open transaction are not swallowed by its rollback', async () => {
  await withStore(async (s) => {
    await s.saveClient(client);
    await s.saveAuthorizationCode(code);
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const txDone = s
      .transaction(async (tx) => {
        await tx.saveClient({ ...client, clientId: 'tx-only' });
        await gate;
        throw new Error('abort');
      })
      .catch(() => undefined);
    const consumed = s.consumeAuthorizationCode('h1', 1000);
    release();
    await txDone;
    assert.ok(await consumed, 'consume succeeded');
    assert.equal(await s.getClient('tx-only'), null);
    assert.equal(await s.consumeAuthorizationCode('h1', 1001), null, 'consume survived the rollback');
  });
});

test('two processes can initialise the same fresh shared SQLite file concurrently', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'store-init-race-'));
  const path = join(dir, 'shared.sqlite');
  const root = process.cwd();
  // Start all children at once behind a barrier so they race the first
  // PRAGMA/SCHEMA writes on the same fresh file, then require every one to
  // succeed (a partial success hides SQLITE_BUSY in the other processes).
  const barrier = join(dir, 'go');
  const script = join(root, 'test/fixtures/sqlite-init-once.ts');
  const output: string[] = [];
  const children = Array.from({ length: 8 }, () => new Promise<number>((resolve) => {
    const child = spawn(process.execPath,
      ['node_modules/tsx/dist/cli.mjs', script, path, barrier],
      { cwd: root });
    let stderr = '';
    child.stderr.on('data', (chunk) => { stderr += String(chunk); });
    child.on('exit', (code) => { output.push(stderr); resolve(code ?? 1); });
  }));
  await new Promise((resolve) => setTimeout(resolve, 1200));
  writeFileSync(barrier, 'go');
  const codes = await Promise.all(children);
  assert.ok(codes.every((code) => code === 0),
    `concurrent init failed in ${codes.filter((c) => c !== 0).length}/8 processes: ${output.join('\n')}`);
});

test('a transaction handle cannot be used after the transaction ends', async () => {
  await withStore(async (s) => {
    let leaked!: Store;
    await s.transaction(async (tx) => {
      leaked = tx;
    });
    await assert.rejects(() => leaked.saveClient(client), /transaction/);
  });
});

test('an in-memory store does not create an init lock file in cwd', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'store-mem-lock-'));
  const cwd = process.cwd();
  try {
    process.chdir(dir);
    const s = new SqliteStore(':memory:');
    await s.init();
    await s.close();
    assert.equal(existsSync(join(dir, ':memory:.init.lock')), false, 'no lock file for :memory:');
  } finally {
    process.chdir(cwd);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a file-backed store without initLock does not create a lock file', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'store-file-nolock-'));
  const path = join(dir, 'db.sqlite');
  try {
    const s = new SqliteStore(path);
    await s.init();
    await s.close();
    assert.equal(existsSync(`${path}.init.lock`), false, 'no lock file without initLock');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a stale init lock is reclaimed within the deadline', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'store-stale-lock-'));
  const path = join(dir, 'db.sqlite');
  const lockPath = `${path}.init.lock`;
  try {
    // Simulate a process killed mid-init: a lock file older than the stale
    // threshold must not strand the next start.
    writeFileSync(lockPath, '');
    const old = new Date(Date.now() - 60_000);
    utimesSync(lockPath, old, old);
    const s = new SqliteStore(path, { initLock: true });
    await s.init();
    await s.close();
    assert.equal(existsSync(lockPath), false, 'stale lock removed after init');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('resource indicators round-trip: [] vs undefined, code/refresh arrays, legacy scalar', () =>
  withStore(async (s) => {
    await s.saveClient({ ...client, clientId: 'deny', resources: [] });
    await s.saveClient({ ...client, clientId: 'open', resources: undefined });
    assert.deepEqual((await s.getClient('deny'))?.resources, []);
    assert.equal((await s.getClient('open'))?.resources, undefined);
    assert.equal((await s.getClient('deny'))?.resources?.length, 0);

    await s.saveAuthorizationCode({ ...code, codeHash: 'res-code', clientId: 'deny',
      resources: ['https://a.example/', 'https://b.example/'] });
    assert.deepEqual((await s.consumeAuthorizationCode('res-code', 1000))?.resources,
      ['https://a.example/', 'https://b.example/']);

    const rt = { jti: 'res-rt', clientId: 'deny', subject: 'u1', scope: 'openid', expiresAt: 2000,
      family: 'g', parentJti: null, revokedAt: null, revokedByReplayAt: null,
      resources: ['https://a.example/', 'https://b.example/'], resource: 'https://a.example/' };
    await s.saveRefreshToken(rt);
    const stored = await s.getRefreshToken('res-rt', 1000);
    assert.deepEqual(stored?.resources, ['https://a.example/', 'https://b.example/']);
    assert.equal(stored?.resource, 'https://a.example/');

    const legacy = { ...rt, jti: 'legacy-rt', resources: undefined, resource: 'https://legacy.example/' };
    await s.saveRefreshToken(legacy);
    const normalized = await s.getRefreshToken('legacy-rt', 1000);
    assert.deepEqual(normalized?.resources, ['https://legacy.example/']);
    assert.equal(normalized?.resource, 'https://legacy.example/');
  }));
