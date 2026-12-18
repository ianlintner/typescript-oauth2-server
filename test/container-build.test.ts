import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

/** Static contract checks: no Docker, no built dist, no network. */
const file = (name: string): string => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const meta = JSON.parse(file('package.json')) as Record<string, unknown>;
const smoke = new URL('../scripts/container-smoke.mjs', import.meta.url).href;

test('Dockerfile: multi-stage, digest-pinned node:24 with amd64+arm64 index digest', () => {
  const text = file('Dockerfile');
  const stages = [...text.matchAll(/^FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/gim)];
  assert.ok(stages.length >= 2, 'must be multi-stage');
  assert.ok(stages.every((m) => m[1] === '${NODE_IMAGE}'), 'both stages share one pinned base');
  assert.match(text, /ARG NODE_IMAGE=node:24-bookworm-slim@sha256:[0-9a-f]{64}/);
  assert.match(text, /^FROM \$\{NODE_IMAGE\} AS (builder|runtime)$/m);
});

test('Dockerfile: non-root node user, writable data, production env, healthcheck and exec CMD', () => {
  const text = file('Dockerfile');
  for (const required of [
    /^USER\s+node\s*$/m, /RUN\s+.*(mkdir|chown).*\/app\/data/, /^WORKDIR\s+\/app\s*$/m,
    ...['NODE_ENV=production', 'OAUTH2_ENV=production', 'OAUTH2_HOST=0.0.0.0',
      'OAUTH2_PORT=8080', 'OAUTH2_DATABASE_PATH=/app/data/oauth2.db'].map((s) => new RegExp(s)),
    /^EXPOSE\s+8080\s*$/m, /^HEALTHCHECK\b[^\n]*http:\/\/127\.0\.0\.1:8080\/health/m,
    /^CMD\s+\["node",\s*"dist\/main\.js"\]\s*$/m,
  ]) assert.match(text, required);
});

test('Dockerfile: no dev dependencies in final stage and OCI labels present', () => {
  const text = file('Dockerfile');
  assert.match(text, /pnpm install --prod --frozen-lockfile/);
  for (const label of ['org.opencontainers.image.source', 'org.opencontainers.image.revision',
    'org.opencontainers.image.version', 'org.opencontainers.image.licenses']) assert.ok(text.includes(label), `missing ${label}`);
});

test('.dockerignore: deny-by-default allowlist excludes secrets, tests, dist and node_modules', () => {
  const lines = file('.dockerignore').split(/\r?\n/).filter((s) => s && !s.startsWith('#'));
  assert.equal(lines[0], '*');
  assert.deepEqual(lines.filter((s) => s.startsWith('!')), ['!package.json', '!pnpm-lock.yaml', '!tsconfig.json', '!tsconfig.build.json', '!LICENSE', '!src/', '!src/**']);
  for (const deny of ['.git', '.env*', '*.pem', '*.key', '*.jwk*', '*.pfx', '*.db*', 'test', '*.test.ts', '.contract', 'dist', 'node_modules']) assert.ok(lines.indexOf(`**/${deny}`) > lines.indexOf('!src/**'), deny);
});

test('tsconfig.build.json: emits dist from src only', () => {
  const cfg = JSON.parse(file('tsconfig.build.json')) as Record<string, unknown>;
  assert.equal(cfg.extends, './tsconfig.json');
  assert.deepEqual(cfg.compilerOptions, { noEmit: false, rootDir: 'src', outDir: 'dist', sourceMap: true });
  assert.deepEqual(cfg.include, ['src/**/*.ts']);
  assert.deepEqual(cfg.exclude, ['test/**/*.ts', 'src/**/*.test.ts']);
});

test('package.json: build/start:dist/migrate scripts added without disturbing baseline', () => {
  const s = meta.scripts as Record<string, string>;
  for (const [key, value] of Object.entries({
    build: 'tsc -p tsconfig.build.json', 'start:dist': 'node dist/main.js',
    migrate: 'tsx src/migrate.ts', 'migrate:dist': 'node dist/migrate.js',
    start: 'tsx src/main.ts', check: 'pnpm typecheck && pnpm lint && pnpm test',
  })) assert.equal(s[key], value, `script ${key}`);
  assert.equal(meta.private, true);
  assert.equal(meta.type, 'module');
  assert.equal(meta.packageManager, 'pnpm@10.29.3');
  assert.deepEqual(meta.engines, { node: '>=24' });
  assert.equal(meta.license, 'MIT');
  for (const key of ['version', 'description', 'repository', 'homepage', 'bugs', 'author']) assert.ok(meta[key], `missing ${key}`);
});

test('smoke harness: separates environment prefixes from key file suffixes', async () => {
  const { isSecretFile } = await import(smoke);
  for (const name of ['.env.local', 'key.PEM', 'test.key', 'signing.jwk.json', 'keys.p12', 'cert.pfx']) assert.ok(isSecretFile(name), name);
  for (const name of ['process.env.js', 'key.js', 'pem.js']) assert.ok(!isSecretFile(name), name);
});
test('smoke harness: standalone CLI uses cryptographic randomness', () => {
  const source = file('scripts/container-smoke.mjs');
  assert.doesNotMatch(source, /Math\.random/);
  assert.match(source, /randomBytes\(32\)\.toString\('hex'\)/);
  const dir = mkdtempSync(join(tmpdir(), 'clean-runner-'));
  try {
    const cli = join(dir, 'container-smoke.mjs');
    copyFileSync(new URL(smoke), cli);
    const result = spawnSync(process.execPath, [cli], { encoding: 'utf8' });
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /usage: .*<image-ref>/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
test('smoke harness: only a specific missing credential error counts as rejection', async () => {
  const { expectMissing } = await import(smoke);
  const key = 'OAUTH2_SIGNING_KEY_PEM', stderr = `startup failed: ${key} is required`;
  expectMissing(key, () => ({ status: 1, stderr }));
  assert.throws(() => expectMissing(key, () => ({ status: 0, stderr })));
  assert.throws(() => expectMissing(key, () => ({ status: 1, stderr: 'startup failed: unrelated' })));
});
test('smoke harness: bind mounts stay under a private temporary parent', async () => {
  const parent = mkdtempSync(join(tmpdir(), 'mountable-'));
  try {
    const { mountableDir } = await import(smoke);
    assert.equal(statSync(mountableDir(parent, 'data')).mode & 0o007, 0o007);
    assert.equal(statSync(mountableDir(parent, 'keys')).mode & 0o007, 0o005);
    assert.equal(statSync(parent).mode & 0o077, 0);
  } finally { rmSync(parent, { recursive: true, force: true }); }
});

test('CI: container job is separate and required job names preserved', () => {
  const ci = file('.github/workflows/ci.yml');
  for (const required of [/^  container:\s*$/m, /name: Checks \(typecheck, lint, test\)/,
    /name: Conformance \(oauth2-conformance core\)/, /docker build -t ts-oauth2-trel-smoke:local \./,
    /node scripts\/container-smoke\.mjs ts-oauth2-trel-smoke:local/]) assert.match(ci, required);
});
