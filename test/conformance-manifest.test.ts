// Regression tests for the owner-approved temporary RFC 8705 deviations in
// conformance.yaml. The ratchet must keep them narrowly scoped to the four
// promoted mTLS scenarios and must not let a later ticket widen them.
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
    deviations: { requirement: string; profile?: string; reason: string }[];
  };
}

test('manifest pins the C-ALG contract revision', () => {
  assert.equal(manifest().contract, '4b1a34f275d768922e83772377b510d567cb264b');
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
