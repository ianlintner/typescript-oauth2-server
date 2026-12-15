import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const SHA = 'a'.repeat(40);

function gate(manifest: string, report: object, extraArgs: string[] = []) {
  const dir = mkdtempSync(join(tmpdir(), 'gate-'));
  writeFileSync(join(dir, 'm.yaml'), manifest);
  writeFileSync(join(dir, 'r.json'), JSON.stringify(report));
  return spawnSync(process.execPath, ['scripts/check-conformance-report.mjs', ...extraArgs, join(dir, 'm.yaml'), join(dir, 'r.json')], {
    encoding: 'utf8',
  });
}

const manifest = (extra: string) => `implementation: impl
contract: ${SHA}
profiles: [core, token-lifecycle]
deviations:
${extra}`;

const passing = (profile: string) => ({
  contract: SHA, implementation: 'impl', profile,
  results: [{ id: `${profile}.ok`, status: 'stable', outcome: 'pass', requirements: ['RFC-OK'] }],
});

const coreDeviation = `  - requirement: RFC6749-1-core-only
    reason: a core-only gap that token-lifecycle cannot exercise
    profile: core`;

test('a deviation scoped to another profile is not stale in this profile report', () => {
  const r = gate(manifest(coreDeviation), passing('token-lifecycle'));
  assert.equal(r.status, 0, r.stderr);
});

test('a profile-scoped deviation that no longer fails in its own profile is stale', () => {
  const r = gate(manifest(coreDeviation), passing('core'));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RFC6749-1-core-only no longer fails/);
});

test('a profile-scoped deviation does not excuse a failure in another profile', () => {
  const report = passing('token-lifecycle');
  report.results.push({ id: 'tl.bad', status: 'stable', outcome: 'fail', requirements: ['RFC6749-1-core-only'] });
  const r = gate(manifest(coreDeviation), report);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /tl\.bad/);
});

test('--drafts-only accepts a report whose only passing results are drafts', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'core',
    results: [
      { id: 'operations.persistence.draft', status: 'draft', outcome: 'pass', requirements: ['OPS-5.4'] },
      { id: 'operations.persistence.deferred', status: 'draft', outcome: 'deferred', requirements: ['OPS-5.5'] },
    ],
  };
  const r = gate(manifest(''), report, ['--drafts-only']);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /1 passed, 0 failed .*, 1 deferred/);
});

test('--drafts-only accepts drafts evidence from an unclaimed optional profile', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'alg-agility',
    results: [{ id: 'alg-agility.jwks.alg-matches-kty', status: 'draft', outcome: 'pass', requirements: ['ALG-JWKS'] }],
  };
  const r = gate(manifest(''), report, ['--drafts-only']);
  assert.equal(r.status, 0, r.stderr);
});

test('--drafts-only on an unclaimed profile still needs a passing draft', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'alg-agility',
    results: [{ id: 'alg-agility.x', status: 'draft', outcome: 'deferred', requirements: ['ALG-X'] }],
  };
  const r = gate(manifest(''), report, ['--drafts-only']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /no passing draft/);
});

test('a stable-mode report for an unclaimed profile is still rejected', () => {
  const r = gate(manifest(''), passing('alg-agility'));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /not a claimed profile/);
});

test('--drafts-only still fails on an undeclared stable failure', () => {
  const report = passing('core');
  report.results.push({ id: 'core.bad', status: 'stable', outcome: 'fail', requirements: ['RFC-BAD'] });
  const r = gate(manifest(''), report, ['--drafts-only']);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /core\.bad/);
});

test('an unscoped deviation keeps applying to every profile', () => {
  const unscoped = `  - requirement: RFC6749-1-any
    reason: an unscoped deviation applies to all profiles`;
  const r = gate(manifest(unscoped), passing('core'));
  assert.equal(r.status, 1);
  assert.match(r.stderr, /RFC6749-1-any no longer fails/);
});

// Regression for the hardening claim: only `stable` passes are evidence.
// The pinned hardening report passes 36 scenarios, but 14 of those are draft
// or reference-deviation; the CI gate must still reject a run with no stable
// evidence and any undeclared stable failure.
const hardeningManifest = (extra: string) => `implementation: impl
contract: ${SHA}
profiles: [hardening]
deviations:
${extra}`;

test('hardening passes from draft/reference-deviation scenarios are not gate evidence', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'hardening',
    results: [
      { id: 'hardening.jwt-bcp.audience-validated', status: 'draft', outcome: 'pass', requirements: ['RFC8725-3.9-audience-validated'] },
      { id: 'hardening.key-strength.rsa-3072-default', status: 'reference-deviation', outcome: 'pass', requirements: ['HARD-3072'] },
      { id: 'hardening.jwks.old-key-retired-after-grace', status: 'draft', outcome: 'deferred', requirements: ['HARD-ROT'] },
    ],
  };
  const r = gate(hardeningManifest(''), report);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /no passing stable scenario/);
});

test('an undeclared stable hardening failure fails the gate even when drafts pass', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'hardening',
    results: [
      { id: 'hardening.mixup.iss-on-success-query', status: 'stable', outcome: 'pass', requirements: ['RFC9207-2'] },
      { id: 'hardening.jwt-bcp.hs-secret-entropy', status: 'draft', outcome: 'pass', requirements: ['RFC8725-3.5'] },
      { id: 'hardening.mixup.iss-on-error-form-post', status: 'stable', outcome: 'fail', requirements: ['RFC9207-2-form-post'] },
    ],
  };
  const r = gate(hardeningManifest(''), report);
  assert.equal(r.status, 1);
  assert.match(r.stderr, /hardening\.mixup\.iss-on-error-form-post/);
});

test('hardening gate accepts stable passes alongside contract drafts and deferred scenarios', () => {
  const report = {
    contract: SHA, implementation: 'impl', profile: 'hardening',
    results: [
      { id: 'hardening.holes.referrer-policy-on-authorize-pages', status: 'stable', outcome: 'pass', requirements: ['HARD-HOLE'] },
      { id: 'hardening.jwt-bcp.audience-validated', status: 'draft', outcome: 'pass', requirements: ['RFC8725-3.9'] },
      { id: 'hardening.jwks.old-key-retired-after-grace', status: 'draft', outcome: 'deferred', requirements: ['HARD-ROT'] },
    ],
  };
  const r = gate(hardeningManifest(''), report);
  assert.equal(r.status, 0, r.stderr);
});
