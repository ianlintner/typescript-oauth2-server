/** End-to-end container smoke: non-root, migrations, fail-closed secrets, HTTP, restart, PQ keyring. */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { generateKeyPair, exportJWK } from 'jose';

const check = (ok, message) => { if (!ok) throw new Error(`FAIL: ${message}`); console.log(`ok - ${message}`); };
/** Run a command without shell interpolation; exported for static contract tests. */
export function run(argv, opts = {}) {
  const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: opts.timeout ?? 30000, ...opts });
  if (r.error) throw r.error;
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}
const docker = (args, opts) => {
  const r = run(['docker', ...args], opts);
  if (r.status !== 0) throw new Error(`docker ${args.join(' ')} exited ${r.status}: ${r.stdout}${r.stderr}`);
  return r.stdout.trim();
};
/** Include both streams so real exec/OOM failures are diagnosable. */
const execIn = (name, args) => {
  const r = run(['docker', 'exec', name, ...args], { timeout: 60000 });
  if (r.status !== 0) throw new Error(`docker exec ${args.join(' ')} exited ${r.status}: ${r.stdout}${r.stderr}`);
  return r.stdout.trim();
};
/** Bind mounts must be traversable/writable by image UID 1000 even when the CI runner is UID 1001. */
export function mountableDir(parent, name) {
  const path = join(parent, name);
  mkdirSync(path, { mode: 0o777 });
  chmodSync(path, 0o777); chmodSync(parent, 0o777);
  return path;
}
const status = (name) => JSON.parse(execIn(name, ['node', 'dist/migrate.js', '--status', '--json']));
async function httpJson(port, path) {
  const res = await fetch(`http://127.0.0.1:${port}${path}`);
  check(res.status === 200, `${path} returns HTTP 200`);
  const body = await res.json();
  check(body !== null && typeof body === 'object' && !Array.isArray(body), `${path} returns a JSON object`);
  return body;
}
async function waitHttp(port) {
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    try { if ((await fetch(`http://127.0.0.1:${port}/health`)).ok) return; } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('container did not become healthy');
}
function freePort() {
  const s = createServer();
  s.listen(0, '127.0.0.1');
  const port = s.address()?.port; s.close();
  return port ?? 20000 + Math.floor(Math.random() * 20000);
}
const pemFor = (curve) => generateKeyPairSync('ec', { namedCurve: curve }).privateKey.export({ type: 'pkcs8', format: 'pem' });

async function pqKeyring(dir) {
  writeFileSync(join(dir, 'es384.pem'), pemFor('secp384r1'));
  const { privateKey } = await generateKeyPair('ML-DSA-65', { extractable: true });
  writeFileSync(join(dir, 'mldsa65.json'), JSON.stringify({ ...await exportJWK(privateKey), alg: 'ML-DSA-65' }));
  writeFileSync(join(dir, 'keyring.json'), JSON.stringify({
    default_alg: 'ES384', legacy_default_alg: 'ES384',
    keys: [
      { kid: 'es384', alg: 'ES384', pem_path: '/keys/es384.pem' }, { kid: 'mldsa65', alg: 'ML-DSA-65', jwk_path: '/keys/mldsa65.json' },
    ],
  }));
}

export async function smoke(image) {
  check(!!image, 'image reference supplied as argv[2]');
  const dir = mkdtempSync(join(tmpdir(), 'ts-oauth2-smoke-'));
  chmodSync(dir, 0o777);
  const data = mountableDir(dir, 'data');
  const port = freePort();
  const issuer = `https://oauth.example.test:${port}`;
  const secret = `smoke-${Array.from({ length: 8 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, '0')).join('')}-9c4b7e21a6d8`;
  const pem = pemFor('prime256v1');
  const name = `ts-oauth2-smoke-${process.pid}`;
  const volume = ['-v', `${data}:/app/data`];
  const positive = [...volume, '-e', `OAUTH2_ISSUER=${issuer}`, '-e', `OAUTH2_SESSION_SECRET=${secret}`,
    '-e', 'OAUTH2_SIGNING_KEY_ID=smoke-es256', '-e', `OAUTH2_SIGNING_KEY_PEM=${pem}`,
    '-p', `127.0.0.1:${port}:8080`];
  const start = () => docker(['run', '-d', '--name', name, ...positive, image], { timeout: 120000 });
  const stop = () => { docker(['stop', name]); docker(['rm', name]); };
  try {
    start();
    check(docker(['exec', name, 'id', '-u']) === '1000', 'runtime user is non-root UID 1000');
    const listing = docker(['exec', name, 'ls', '-A', '/app']);
    for (const bad of ['tsx', 'typescript', 'eslint', '.git', '.env']) check(!listing.includes(bad), `/app contains no ${bad}`);
    check(status(name).storage === 'sqlite', 'migration --status --json works before startup');
    stop();

    const noSecret = run(['docker', 'run', '--rm', ...volume, '-e', `OAUTH2_ISSUER=${issuer}`,
      '-e', 'OAUTH2_SIGNING_KEY_ID=smoke-es256', '-e', `OAUTH2_SIGNING_KEY_PEM=${pem}`, image], { timeout: 60000 });
    check(noSecret.status !== 0, 'startup fails non-zero without OAUTH2_SESSION_SECRET');
    check(/SESSION_SECRET|startup failed/.test(noSecret.stderr), 'failure names the missing session secret');

    start();
    await waitHttp(port);
    check((await httpJson(port, '/health')).status === 'ok', '/health body reports status ok');
    check((await httpJson(port, '/ready')).status === 'ready', '/ready body reports status ready');
    check((await httpJson(port, '/.well-known/oauth-authorization-server')).issuer === issuer, 'discovery issuer is the https issuer');
    const jwks = await httpJson(port, '/.well-known/jwks.json');
    check(jwks.keys.some((k) => k.kid === 'smoke-es256'), 'JWKS publishes the signing key');
    check(status(name).currentVersion >= 1, 'migration ledger present after startup');
    check(existsSync(join(data, 'oauth2.db')) && readFileSync(join(data, 'oauth2.db')).length > 0, 'SQLite database persisted to mounted volume');
    stop();

    start();
    await waitHttp(port);
    check(JSON.stringify(await httpJson(port, '/.well-known/jwks.json')) === JSON.stringify(jwks), 'JWKS unchanged across restart');
    const ledger = status(name);
    check(ledger.currentVersion >= 1 && ledger.pending.length === 0, 'migration ledger persists with no pending migrations');
    stop();

    const keys = mountableDir(dir, 'keys');
    await pqKeyring(keys);
    const pqPort = freePort();
    const pqIssuer = `https://pq.example.test:${pqPort}`;
    docker(['run', '-d', '--name', name, ...volume, '-v', `${keys}:/keys:ro`,
      '-e', `OAUTH2_ISSUER=${pqIssuer}`, '-e', `OAUTH2_SESSION_SECRET=${secret}`,
      '-e', 'OAUTH2_SIGNING_KEYS_FILE=/keys/keyring.json',
      '-p', `127.0.0.1:${pqPort}:8080`, image], { timeout: 120000 });
    await waitHttp(pqPort);
    check((await httpJson(pqPort, '/ready')).status === 'ready', 'PQ keyring /ready returns 200 JSON');
    check((await httpJson(pqPort, '/.well-known/oauth-authorization-server')).issuer === pqIssuer, 'PQ keyring discovery returns 200 JSON');
    const pqJwks = await httpJson(pqPort, '/.well-known/jwks.json');
    check(pqJwks.keys.some((k) => k.alg === 'ML-DSA-65') && pqJwks.keys.some((k) => k.alg === 'ES384'), 'PQ+ES384 JWKS publishes both algorithms');
    console.log('container smoke: all checks passed');
  } finally {
    run(['docker', 'rm', '-f', name]);
  }
}

if (process.argv[1] !== undefined && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  if (!process.argv[2]) { console.error('usage: node scripts/container-smoke.mjs <image-ref>'); process.exit(2); }
  smoke(process.argv[2]).catch((e) => { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); });
}
