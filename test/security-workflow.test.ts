import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';

const workflow = parse(readFileSync(new URL('../.github/workflows/security.yml', import.meta.url), 'utf8'));
const job = workflow.jobs['pnpm-audit'];
const audit = job.steps.find((step: { name?: string }) => step.name === 'Audit production dependencies');

test('pnpm-audit is a blocking Bash step with pipefail', () => {
  for (const item of [job, ...job.steps]) assert.equal(item['continue-on-error'] ?? false, false);
  assert.equal(audit.shell, 'bash');
  assert.match(audit.run, /^set -euo pipefail$/m);
  assert.match(audit.run, /^pnpm audit --prod --json \| tee "\$GITHUB_STEP_SUMMARY"$/m);
});

test('the workflow preserves audit exit status and writes the summary even on failure', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'audit-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // Run the actual step with real tee, replacing only the network-dependent pnpm invocation.
  const fixture = `pnpm() {
    [[ "$*" == 'audit --prod --json' ]] || return 64
    printf '{"status":%s}\\n' "$AUDIT_STATUS"
    return "$AUDIT_STATUS"
  }`;
  for (const status of [0, 17]) {
    const summary = join(dir, `summary ${status}`);
    const result = spawnSync('bash', ['-c', `${fixture}\n${audit.run}`], {
      cwd: dir, encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', AUDIT_STATUS: String(status), GITHUB_STEP_SUMMARY: summary },
    });
    assert.ifError(result.error);
    assert.equal(result.status, status, result.stderr);
    assert.deepEqual(JSON.parse(readFileSync(summary, 'utf8')), { status });
  }
});
