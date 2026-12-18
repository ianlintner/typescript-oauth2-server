import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

/** Static contract checks: no Docker, no built dist, no network. */
const file = (name: string): string => readFileSync(new URL(`../${name}`, import.meta.url), 'utf8');
const pkg = (): Record<string, unknown> => JSON.parse(file('package.json')) as Record<string, unknown>;
const scripts = (): Record<string, string> => (pkg().scripts ?? {}) as Record<string, string>;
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
  const text = file('.dockerignore');
  assert.match(text, /^\*\s*$/m);
  const lines = text.split(/\r?\n/);
  for (const allowed of ['package.json', 'pnpm-lock.yaml', 'tsconfig.json', 'tsconfig.build.json', 'LICENSE', 'src/**']) assert.ok(lines.includes(`!${allowed}`), `missing ${allowed}`);
  for (const denied of ['.git', '.env', '*.db', 'test', 'dist', 'node_modules']) assert.ok(text.includes(denied), `must deny ${denied}`);
});

test('tsconfig.build.json: emits dist from src only', () => {
  const cfg = JSON.parse(file('tsconfig.build.json')) as {
    extends: string; compilerOptions: Record<string, unknown>; include: string[]; exclude: string[];
  };
  assert.equal(cfg.extends, './tsconfig.json');
  assert.deepEqual(cfg.compilerOptions, { noEmit: false, rootDir: 'src', outDir: 'dist', sourceMap: true });
  assert.deepEqual(cfg.include, ['src/**/*.ts']);
  assert.deepEqual(cfg.exclude, ['test/**/*.ts', 'src/**/*.test.ts']);
});

test('package.json: build/start:dist/migrate scripts added without disturbing baseline', () => {
  const s = scripts();
  const meta = pkg();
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
  assert.ok(typeof meta.version === 'string' && meta.version.length > 0);
  for (const key of ['description', 'repository', 'homepage', 'bugs', 'author']) assert.ok(meta[key] !== undefined, `missing ${key}`);
});

test('smoke harness: arguments, negative paths and importable helpers', async () => {
  const source = file('scripts/container-smoke.mjs');
  for (const pattern of [/process\.argv\[2\]/, /mkdtemp|tmpdir/, /'id', '-u'/, /--status/,
    /--json/, /dist\/migrate\.js/, /\/health/, /\/ready/, /\.well-known\/oauth-authorization-server/,
    /ML-DSA-65/, /ES384/, /OAUTH2_SIGNING_KEYS_FILE/]) assert.match(source, pattern);
  const mod = await import(smoke) as Record<string, unknown>;
  assert.equal(typeof mod.run, 'function');
  const run = mod.run as (args: string[]) => { status: number };
  assert.notEqual(run(['/bin/false']).status, 0, 'mocked runner reports non-zero exit');
  assert.equal(run(['/bin/true']).status, 0, 'mocked runner reports zero exit');
});

test('smoke harness: bind mounts are traversable/writable by non-root UID 1000', async () => {
  const parent = mkdtempSync(join(tmpdir(), 'mountable-'));
  try {
    const mod = await import(smoke) as Record<string, unknown>;
    const mountableDir = mod.mountableDir as (p: string, n: string) => string;
    assert.equal(typeof mountableDir, 'function');
    for (const name of ['data', 'keys']) {
      assert.equal(statSync(mountableDir(parent, name)).mode & 0o777, 0o777, `${name} mount dir is world writable`);
      assert.equal(statSync(parent).mode & 0o777, 0o777, 'parent tree is traversable');
    }
  } finally { rmSync(parent, { recursive: true, force: true }); }
  const source = file('scripts/container-smoke.mjs');
  assert.match(source, /mountableDir\(dir, 'data'\)/);
  assert.match(source, /mountableDir\(dir, 'keys'\)/);
});

test('CI: container job is separate and required job names preserved', () => {
  const ci = file('.github/workflows/ci.yml');
  for (const required of [/^  container:\s*$/m, /name: Checks \(typecheck, lint, test\)/,
    /name: Conformance \(oauth2-conformance core\)/, /docker build -t ts-oauth2-trel-smoke:local \./,
    /node scripts\/container-smoke\.mjs ts-oauth2-trel-smoke:local/]) assert.match(ci, required);
});
