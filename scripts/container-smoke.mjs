/** End-to-end container smoke: non-root, migrations, fail-closed secrets, HTTP, restart, PQ keyring. */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, statSync, chmodSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, randomBytes } from 'node:crypto';

const check = (ok, message) => { if (!ok) throw new Error(`FAIL: ${message}`); console.log(`ok - ${message}`); };
/** Run a command without shell interpolation; exported for static contract tests. */
export function run(argv, opts = {}) {
  const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: opts.timeout ?? 30000, ...opts });
  if (r.error) throw r.error;
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}
const docker = (args, opts) => {
  const r = run(['docker', ...args], opts);
  if (r.status !== 0) throw new Error(`docker ${args[0]} exited ${r.status}: ${r.stderr}`);
  return r.stdout.trim();
};
export function isSecretFile(filename) {
  const name = filename.toLowerCase();
  return name.startsWith('.env') || ['.pem', '.key', '.jwk', '.jwk.json', '.jwks', '.jwks.json', '.p12', '.pfx'].some((ext) => name.endsWith(ext));
}
export function expectMissing(key, attempt) {
  const { status, stderr } = attempt();
  check(status === 1 && stderr.includes(`startup failed: ${key} is required`), `startup rejects missing ${key}`);
}
/** Bind mounts must be traversable/writable by image UID 1000 even when the CI runner is UID 1001. */
export function mountableDir(parent, name) {
  const path = join(parent, name);
  mkdirSync(path);
  // Docker mounts the child directly; keep the host parent private (0700).
  chmodSync(path, name === 'data' ? 0o777 : 0o755);
  return path;
}
const status = (...args) => JSON.parse(docker([...args, 'node', 'dist/migrate.js', '--status', '--json']));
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
const publishedPort = (name) => Number(docker(['port', name, '8080/tcp']).split(':').at(-1));
const pemFor = (curve) => generateKeyPairSync('ec', { namedCurve: curve }).privateKey.export({ type: 'pkcs8', format: 'pem' });

async function pqKeyring(dir) {
  writeFileSync(join(dir, 'es384.pem'), pemFor('secp384r1'));
  const { privateKey } = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']);
  writeFileSync(join(dir, 'mldsa65.json'), JSON.stringify(await crypto.subtle.exportKey('jwk', privateKey)));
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
  const data = mountableDir(dir, 'data');
  const issuer = 'https://oauth.example.test';
  const env = { ...process.env, OAUTH2_SESSION_SECRET: randomBytes(32).toString('hex'), OAUTH2_SIGNING_KEY_PEM: pemFor('prime256v1') };
  const name = `ts-oauth2-smoke-${randomBytes(8).toString('hex')}`;
  const volume = ['-v', `${data}:/app/data`];
  const signing = ['-e', 'OAUTH2_SIGNING_KEY_ID=smoke-es256', '-e', 'OAUTH2_SIGNING_KEY_PEM'];
  const session = ['-e', 'OAUTH2_SESSION_SECRET'];
  const start = (url, keys) => {
    docker(['run', '-d', '--name', name, ...volume, '-p', '127.0.0.1::8080',
      '-e', `OAUTH2_ISSUER=${url}`, ...session, ...keys, image], { env, timeout: 120000 });
    return publishedPort(name);
  };
  const stop = () => { docker(['stop', name]); docker(['rm', name]); };
  try {
    const before = status('run', '--rm', ...volume, image);
    check(before.storage === 'sqlite' && before.currentVersion === 0, 'empty migration ledger before startup');
    const attempt = (args) => run(['docker', 'run', '--rm', '--name', name, ...volume,
      '-e', `OAUTH2_ISSUER=${issuer}`, ...args, image], { env, timeout: 60000 });
    expectMissing('OAUTH2_SESSION_SECRET', () => attempt(signing));
    expectMissing('OAUTH2_SIGNING_KEY_PEM', () => attempt(session));

    let port = start(issuer, signing);
    await waitHttp(port);
    check(docker(['exec', name, 'id', '-u']) === '1000', 'runtime user is non-root UID 1000');
    const names = docker(['exec', name, 'find', '/app', '-printf', '%f\\n']).split('\n');
    for (const bad of ['tsx', 'typescript', 'eslint', '.git']) check(!names.includes(bad), `/app contains no ${bad}`);
    check(!names.some(isSecretFile), '/app contains no env or key files');
    check((await httpJson(port, '/health')).status === 'ok', '/health body reports status ok');
    check((await httpJson(port, '/ready')).status === 'ready', '/ready body reports status ready');
    check((await httpJson(port, '/.well-known/oauth-authorization-server')).issuer === issuer, 'discovery issuer is the https issuer');
    const jwks = await httpJson(port, '/.well-known/jwks.json');
    check(jwks.keys.some((k) => k.kid === 'smoke-es256'), 'JWKS publishes the signing key');
    const ledger = status('exec', name);
    check(ledger.currentVersion >= 1 && ledger.pending.length === 0, 'migration ledger current after startup');
    const db = join(data, 'oauth2.db'), file = statSync(db);
    check(file.size > 0, 'SQLite database persisted to mounted volume');
    stop();

    port = start(issuer, signing);
    await waitHttp(port);
    check(JSON.stringify(await httpJson(port, '/.well-known/jwks.json')) === JSON.stringify(jwks), 'JWKS unchanged across restart');
    check(statSync(db).ino === file.ino && JSON.stringify(status('exec', name)) === JSON.stringify(ledger), 'same database and ledger across restart');
    stop();

    if (!SubtleCrypto.supports?.('generateKey', 'ML-DSA-65')) return console.log('baseline passed; ML-DSA-65 unavailable');
    const keys = mountableDir(dir, 'keys');
    await pqKeyring(keys);
    const pqIssuer = 'https://pq.example.test';
    const pqPort = start(pqIssuer, ['-v', `${keys}:/keys:ro`, '-e', 'OAUTH2_SIGNING_KEYS_FILE=/keys/keyring.json']);
    await waitHttp(pqPort);
    check((await httpJson(pqPort, '/ready')).status === 'ready', 'PQ keyring /ready returns 200 JSON');
    check((await httpJson(pqPort, '/.well-known/oauth-authorization-server')).issuer === pqIssuer, 'PQ keyring discovery returns 200 JSON');
    const pqJwks = await httpJson(pqPort, '/.well-known/jwks.json');
    check(pqJwks.keys.some((k) => k.alg === 'ML-DSA-65') && pqJwks.keys.some((k) => k.alg === 'ES384'), 'PQ+ES384 JWKS publishes both algorithms');
    console.log('container smoke: all checks passed');
  } finally {
    run(['docker', 'rm', '-f', name]);
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  if (!process.argv[2]) { console.error('usage: node scripts/container-smoke.mjs <image-ref>'); process.exit(2); }
  smoke(process.argv[2]).catch((e) => { console.error(e instanceof Error ? e.message : String(e)); process.exit(1); });
}
