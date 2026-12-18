// Regression tests for scripts/conformance-run.sh's optional --sut-config
// passthrough. The script is exercised as a process against a stubbed runner so
// the test observes the arguments the real shell script would hand to the
// shared conformance runner, not an implementation detail of the script text.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';

const repo = process.cwd();

function runnerArgs(sutConfig?: string): { args: string[]; dir: string } {
  const dir = mkdtempSync(path.join(tmpdir(), 'sut-config-'));
  try {
    mkdirSync(path.join(dir, 'scripts'));
    for (const name of ['conformance-run.sh', 'free-port.mjs', 'mock-idp-origin.mjs']) {
      copyFileSync(path.join(repo, 'scripts', name), path.join(dir, 'scripts', name));
    }

    // The script refuses a contract checkout whose HEAD differs from the pin,
    // so build a throwaway git repo and pin its real HEAD in the manifest.
    const contract = path.join(dir, '.contract');
    mkdirSync(path.join(contract, 'examples'), { recursive: true });
    writeFileSync(path.join(contract, 'examples', 'seed.yaml'), 'clients: []\n');
    const git = (...args: string[]): string => {
      const result = spawnSync('git', args, { cwd: contract, encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
      return result.stdout.trim();
    };
    git('init', '-q');
    git('-c', 'user.name=Test', '-c', 'user.email=test@example.test', 'commit', '--allow-empty', '-qm', 'fixture');
    const sha = git('rev-parse', 'HEAD');
    writeFileSync(
      path.join(dir, 'conformance.yaml'),
      `implementation: ts-oauth2-server\ncontract: ${sha}\nprofiles: [core]\nendpoint: http://localhost:8080\ndeviations: []\n`,
    );

    // Stub only the two pnpm invocations the script makes: start a fake SUT
    // that prints the readiness line, then record the runner's argv.
    const bin = path.join(dir, 'bin');
    mkdirSync(bin);
    const stub = path.join(bin, 'pnpm');
    writeFileSync(stub, [
      '#!/usr/bin/env bash',
      'if [ "$1" = "start" ]; then',
      '  echo "listening on http://127.0.0.1:39999"',
      '  exec sleep 20',
      'fi',
      'printf \'%s\\n\' "$@" >> "$RUNNER_ARGS_FILE"',
      '',
    ].join('\n'));
    chmodSync(stub, 0o755);
    const argsFile = path.join(dir, 'runner-args.txt');
    const env: Record<string, string> = {
      ...process.env as Record<string, string>,
      PATH: `${bin}:${process.env.PATH}`,
      RUNNER_ARGS_FILE: argsFile,
    };
    if (sutConfig === undefined) delete env.CONFORMANCE_SUT_CONFIG;
    else env.CONFORMANCE_SUT_CONFIG = sutConfig;

    const run = spawnSync('bash', ['scripts/conformance-run.sh', 'build/report.json', '.contract'], {
      cwd: dir, env, encoding: 'utf8', timeout: 30_000,
    });
    assert.equal(run.status, 0, `${run.stderr}\n${run.stdout}`);
    return { args: readFileSync(argsFile, 'utf8').trim().split('\n'), dir };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('conformance-run.sh resolves CONFORMANCE_SUT_CONFIG to an absolute path for the runner', () => {
  const { args, dir } = runnerArgs('conformance/sut-config.operations.yaml');
  const index = args.indexOf('--sut-config');
  assert.notEqual(index, -1, args.join(' '));
  // The runner executes from .contract/runner, so a caller-relative path would
  // resolve inside the contract checkout and fail to open.
  assert.equal(args[index + 1], path.join(dir, 'conformance/sut-config.operations.yaml'));
  assert.match(args[index + 1] ?? '', /^\//);
});

test('resource step-up config reaches the runner via an absolute --sut-config path', () => {
  const relative = 'conformance/sut-config.resource.yaml';
  const { args, dir } = runnerArgs(relative);
  const index = args.indexOf('--sut-config');
  assert.notEqual(index, -1);
  assert.equal(args[index + 1], path.join(dir, relative));
  assert.deepEqual(parse(readFileSync(path.join(repo, relative), 'utf8')), {
    stepUpAcrLogin: { acrField: 'acr' }, stepUpProtectedResource: { path: '/conformance/protected' },
  });
});

test('conformance-run.sh leaves runner arguments unchanged when CONFORMANCE_SUT_CONFIG is unset', () => {
  const { args } = runnerArgs();
  assert.equal(args.includes('--sut-config'), false, args.join(' '));
  assert.deepEqual(args.slice(0, 5), ['--dir', args[1], 'exec', 'tsx', 'src/cli.ts']);
  assert.match(args[1] ?? '', /\.contract\/runner$/);
});

test('conformance-run.sh generates its throwaway session secret at runtime', () => {
  const script = readFileSync(path.join(repo, 'scripts', 'conformance-run.sh'), 'utf8');
  // A hardcoded high-entropy literal trips Semgrep's generic-secret rule even
  // though it is a test-only fixture; generate one per run instead.
  assert.doesNotMatch(script, /OAUTH2_SESSION_SECRET=[0-9a-f]{32,}/);
  assert.match(script, /session_secret="\$\(openssl rand -hex 32\)"/);
  assert.match(script, /"OAUTH2_SESSION_SECRET=\$session_secret"/);
});

