// Test helper for cross-process SQLite init races.
// usage: tsx sqlite-init-once.ts <path> [barrier-file]
import { existsSync } from 'node:fs';
import { SqliteStore } from '../../src/sqlite-store.js';

const path = process.argv[2];
const barrier = process.argv[3];
if (!path) throw new Error('path required');
if (barrier) {
  const deadline = Date.now() + 10_000;
  while (!existsSync(barrier)) {
    if (Date.now() > deadline) throw new Error('init barrier timed out');
    await new Promise((resolve) => setTimeout(resolve, 2));
  }
}
const store = new SqliteStore(path, { initLock: true });
await store.init();
await store.close();
process.stdout.write('ok\n');
