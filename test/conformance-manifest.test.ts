// Regression tests for conformance.yaml: the owner-approved temporary RFC 8705
// deviations must stay narrowly scoped to the four promoted mTLS scenarios,
// and CI must gate the hardening and resource profiles without deviations.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { parse as parseYaml } from 'yaml';

const repo = process.cwd();
const manifestPath = path.join(repo, 'conformance.yaml');

const approved = [
  'RFC8705-3.1-cnf-x5t-binding',
  'RFC8705-3.3-discovery-cert-bound-tokens',
  'RFC8705-3-resource-cert-must-match',
  'RFC8705-2.1-tls-client-auth-subject-dn',
];

function manifest() {
  return parseYaml(readFileSync(manifestPath, 'utf8')) as {
    contract: string;
    profiles: string[];
    deviations: { requirement: string; profile?: string; reason: string }[];
  };
}

test('manifest pins the C-ALG contract revision', () => {
  assert.equal(manifest().contract, '4b1a34f275d768922e83772377b510d567cb264b');
});

test('manifest claims hardening with no MUST deviations', () => {
  const m = manifest();
  assert.ok(m.profiles.includes('hardening'), 'hardening must be a claimed profile');
  assert.ok(
    m.deviations.every((d) => d.profile !== 'hardening'),
    'hardening must not declare deviations (v1.0 bar: 100%, no MUST deviation)',
  );
});

test('manifest claims resource without deviations', () => {
  const m = manifest();
  assert.ok(m.profiles.includes('resource'), 'resource must be a claimed profile');
  assert.ok(
    m.deviations.every((d) => d.profile !== undefined && d.profile !== 'resource'),
    'no scoped or global deviation may apply to resource',
  );
});

function conformanceSteps() {
  const workflow = parseYaml(readFileSync(path.join(repo, '.github/workflows/ci.yml'), 'utf8')) as {
    jobs: {
      conformance: {
        name: string;
        steps: Array<{
          name?: string;
          uses?: string;
          if?: string;
          'continue-on-error'?: boolean;
          run?: string;
        }>;
      };
    };
  };
  const job = workflow.jobs.conformance;
  assert.ok(job, 'conformance job must exist');
  assert.equal(job.name, 'Conformance (oauth2-conformance core)');
  return job.steps;
}

test('required conformance job gates the hardening profile', () => {
  const step = conformanceSteps().find(
    (s) => s.name === 'Run the hardening profile against the TypeScript server',
  );
  assert.ok(step, 'hardening step must exist in the conformance job');
  // The step must be an enforced, non-skipped, non-optional shell step: it has
  // no `if:` guard, does not set continue-on-error, and asserts the pin/claim
  // boundary command. A step that is commented out, `if: false`, or
  // continue-on-error: true would not meet this and must fail the assertion.
  assert.equal(step.if, undefined, 'hardening step must not be conditionally skipped');
  // `continue-on-error` must be absent or the literal `false`; any other value
  // (including an expression that evaluates truthy, like `${{ true }}`) would
  // make the step non-blocking and must fail.
  assert.ok(
    step['continue-on-error'] === undefined || step['continue-on-error'] === false,
    'hardening step must be blocking (continue-on-error absent or false)',
  );
  assert.ok(step.run, 'hardening step must be a run step');

  // Compare executable (non-comment, non-`|| true`) command lines exactly, so a
  // step whose running command is commented out, suffixed with `|| true`, or
  // otherwise weakened no longer satisfies the assertion.
  const commands = step.run
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '')
    .filter((l) => !l.startsWith('#'));
  // Refuse a trailing `|| true` (or `|| { true; }`) that neuters the exit code.
  const runLines = commands.filter((l) => !/\|\|\s*(true|{\s*true\s*;\s*})\s*;?\s*$/.test(l));
  assert.ok(
    runLines.includes('CONFORMANCE_PROFILE=hardening scripts/conformance-run.sh build/conformance-report-hardening.json .contract'),
    'hardening step must run the hardening profile against the SUT',
  );
  assert.ok(
    runLines.includes('node scripts/check-conformance-report.mjs conformance.yaml build/conformance-report-hardening.json'),
    'hardening step must gate the hardening report through the deviation ratchet',
  );
});

test('required conformance job gates the resource profile', () => {
  const step = conformanceSteps().find(
    (s) => s.name === 'Run the resource profile against the TypeScript server',
  );
  assert.ok(step, 'resource step must exist in the conformance job');
  assert.equal(step.if, undefined, 'resource step must be unconditional');
  assert.equal(step['continue-on-error'], undefined, 'resource step must be blocking');
  assert.deepEqual(step.run?.trim().split('\n'), [
    'CONFORMANCE_PROFILE=resource scripts/conformance-run.sh build/conformance-report-resource.json .contract',
    'node scripts/check-conformance-report.mjs conformance.yaml build/conformance-report-resource.json',
  ]);
});

test('only the four owner-approved mTLS deviations are declared, scoped to sender-constrained', () => {
  const deviations = manifest().deviations;
  assert.deepEqual(deviations.map((d) => d.requirement).sort(), [...approved].sort());
  for (const d of deviations) {
    assert.equal(d.profile, 'sender-constrained', `${d.requirement} must stay profile-scoped`);
    assert.match(d.reason, /mTLS|tls_client_auth|certificate-bound/i);
    assert.match(d.reason, /Owner-approved temporary deviation/);
  }
});
