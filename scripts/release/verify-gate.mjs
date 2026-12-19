import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { parseArgs } from 'node:util';

export const repo = 'ianlintner/typescript-oauth2-server';
const owner = 'ianlintner';
const hash = /^[0-9a-f]{40}$/;
const stable = /^1\.[0-9]+\.[0-9]+$/;
const pin = value => typeof value === 'string' && (stable.test(value) || hash.test(value));
export function validTag(tag, mode) {
  return typeof tag === 'string' && ((mode === 'rehearsal' && tag === 'v0.0.0-dryrun') ||
    /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-rc\.[1-9]\d*)?$/.test(tag));
}
function date(value) {
  return typeof value === 'string' && /^\d{4}-\d\d-\d\d$/.test(value) && Number.isFinite(Date.parse(value)) &&
    new Date(value).toISOString().slice(0, 10) === value;
}
function datedSection(text, version) {
  const headings = text.split(/\r?\n/).filter(line => /^##\s+/.test(line) &&
    line.replace(/^##\s+/, '').startsWith(`[${version}]`));
  const prefix = `## [${version}] - `;
  return headings.length === 1 && headings[0].startsWith(prefix) && date(headings[0].slice(prefix.length));
}

function utc(value) {
  return typeof value === 'string' && /^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/.test(value)
    && date(value.slice(0, 10)) ? Date.parse(value) : NaN;
}
function approved({ pulls, sha }) {
  // A squash commit is not the reviewed PR head. Require both links, never just an associated PR.
  const matches = pulls.filter(p => p.merge_commit_sha === sha && p.base.ref === 'main' && p.base.repo.full_name === repo);
  if (matches.length !== 1 || !hash.test(matches[0].head.sha)) return false;
  const [pr] = matches;
  const last = pr.reviews.filter(r => r.user.login === owner && r.state !== 'COMMENTED').at(-1);
  return last?.state === 'APPROVED' && last.commit_id === pr.head.sha && utc(last.submitted_at) <= utc(pr.merged_at);
}

const ci = '.github/workflows/ci.yml', security = '.github/workflows/security.yml';
const codeql = 'dynamic/github-code-scanning/codeql';
const sources = new Map([
  ['Checks (typecheck, lint, test)', ci], ['Conformance (oauth2-conformance core)', ci], ['container', ci],
  ['gitleaks', security], ['pnpm-audit', security], ['Analyze (javascript-typescript)', codeql],
]);
const success = item => item.status === 'completed' && item.conclusion === 'success';
function trusted({ workflows, runs, checks, sha }, name, now) {
  const jobs = checks.filter(j => j.name === name || (name === 'container' && j.name === 'Container (Node 24 image smoke)'));
  if (!jobs.length || jobs.some(j => j.head_sha !== sha || j.app?.slug !== 'github-actions' || j.app.id !== 15368 ||
      !validId(j.id) || !validId(j.check_suite?.id))) return false;
  const job = jobs.sort((a, b) => b.id - a.id)[0];
  const linked = runs.filter(r => r.check_suite_id === job.check_suite.id);
  if (linked.length !== 1 || !success(job) || jobs.slice(1).some(j => j.id === job.id ||
      !(utc(j.started_at) < utc(job.started_at)))) return false;
  const [run] = linked;
  if (!validId(run.workflow_id) || !validId(run.id) || !validId(run.run_attempt)) return false;
  for (const previous of jobs.slice(1)) {
    const older = runs.filter(r => r.check_suite_id === previous.check_suite.id);
    if (older.length !== 1 || older[0].workflow_id !== run.workflow_id) return false;
    // A second job in this suite must predate the current run attempt.
    if (older[0] === run && !(run.run_attempt > 1 && utc(previous.completed_at) < utc(run.run_started_at))) return false;
  }
  const path = sources.get(name) ?? run.path;
  const definitions = workflows.filter(w => w.path === path);
  if (![ci, security, codeql, '.github/workflows/scorecard.yml'].includes(path) || definitions.length !== 1 ||
      definitions[0].state !== 'active' || definitions[0].id !== run.workflow_id) return false;
  return run.path === path && run.head_sha === sha && run.head_branch === 'main' && run.head_repository.full_name === repo &&
    run.event === (path === codeql ? 'dynamic' : 'push') && success(run) &&
    runs.every(r => r === run || r.workflow_id !== run.workflow_id || r.id < run.id) &&
    job.details_url === `https://github.com/${repo}/actions/runs/${run.id}/job/${job.id}` &&
    utc(run.run_started_at) <= utc(job.started_at) && utc(job.started_at) <= utc(job.completed_at) && utc(job.completed_at) <= now;
}
function checkRules(data, now, required, errors) {
  required.push(...sources.keys());
  const rules = data.rules.filter(rule => rule.type === 'required_status_checks');
  if (!rules.length) errors.push('missing main protection');
  for (const rule of rules) {
    const items = rule.parameters.required_status_checks;
    if (!Array.isArray(items) || !items.length) throw Error();
    for (const { context, integration_id } of items) {
      if (typeof context !== 'string' || !context.trim() || (integration_id != null && integration_id !== 15368))
        errors.push('invalid required check or app');
      else if (!required.includes(context)) required.push(context);
    }
  }
  for (const name of required) if (!trusted(data, name, now)) errors.push(`missing or untrusted check: ${name}`);
}

const alertSources = ['dependabot', 'codeql', 'secret-scanning', 'scorecard', 'osv', 'semgrep'];
const exact = (obj, keys) => Object.keys(obj).sort().join(' ') === keys && Object.keys(obj).length === keys.split(' ').length;
const validId = id => Number.isSafeInteger(id) && id > 0;
function checkAlerts({ policy, alerts }, now, errors) {
  if (!exact(policy, 'dispositions expected_contract_pin schemaVersion') || policy.schemaVersion !== 1 ||
      !(policy.expected_contract_pin === null || pin(policy.expected_contract_pin)) ||
      !Array.isArray(policy.dispositions) || !Array.isArray(alerts)) {
    errors.push('invalid policy or alerts');
    return;
  }
  const allowed = new Set();
  for (const d of policy.dispositions) {
    const key = `${d.source} #${d.id}`;
    if (!exact(d, 'approved_at expires_at id owner rationale source status') || !alertSources.includes(d.source) ||
        !validId(d.id) || d.owner !== owner || !['accepted', 'false_positive', 'mitigated'].includes(d.status) ||
        typeof d.rationale !== 'string' || !d.rationale.trim() || allowed.has(key) ||
        !(utc(d.approved_at) <= now && now < utc(d.expires_at))) errors.push('invalid or expired disposition');
    else allowed.add(key);
  }
  for (const { source, id, severity, security } of alerts) {
    if (!validId(id) || !alertSources.includes(source) || !['error', 'warning', 'note', 'none'].includes(severity) ||
        ![null, 'critical', 'high', 'medium', 'moderate', 'low'].includes(security)) errors.push('unverifiable alert');
    else if ((severity === 'error' || ['critical', 'high'].includes(security)) && !allowed.has(`${source} #${id}`))
      errors.push(`${source} #${id}`);
  }
}

export function verify(data, now, expected) {
  const errors = [], requiredChecks = [];
  const mode = data?.mode === 'tag' ? 'tag' : 'rehearsal';
  const tag = validTag(data?.tag, mode) ? data.tag : '';
  const sha = typeof data?.sha === 'string' && hash.test(data.sha) ? data.sha : '';
  const version = tag.slice(1), image = `ghcr.io/${repo}:${version}`;
  try {
    if (!tag || !sha || mode !== data.mode || data.onMain !== true) errors.push('invalid candidate or main ancestry');
    if (data.releaseStatus !== 404) errors.push('release not proven absent');
    if (mode === 'tag') {
      if (data.actor !== owner || data.ref !== `refs/tags/${tag}` || data.eventSha !== sha || data.tagSha !== sha)
        errors.push('owner tag or commit mismatch');
    }
    if (version !== data.version || !datedSection(data.changelog, version)) errors.push('package or changelog mismatch');
    const contract = data.contract, target = expected === undefined ? data.policy.expected_contract_pin : expected;
    if (typeof contract !== 'string' || (expected !== undefined && !pin(expected)) ||
        !(mode === 'tag' ? stable.test(contract) || (hash.test(contract) && target === contract)
          : hash.test(contract) || /^\d+\.\d+\.\d+$/.test(contract))) errors.push('invalid contract pin');
    checkAlerts(data, now, errors);
    if (!approved(data)) errors.push('missing exact owner approval');
    checkRules(data, now, requiredChecks, errors);
  } catch { errors.push('incomplete evidence'); }
  return { ok: !errors.length, mode, version, tag, sha, image, requiredChecks, errors };
}

// Follow the BuildKit descriptor graph, not filenames or platform labels alone.
export function verifyLayout(root, read, sha) {
  function blob({ digest, size }) {
    assert(/^sha256:[0-9a-f]{64}$/.test(digest));
    const bytes = read(digest);
    assert.equal(bytes.length, size);
    assert.equal(`sha256:${createHash('sha256').update(bytes).digest('hex')}`, digest);
    return bytes;
  }
  const json = descriptor => JSON.parse(blob(descriptor));
  const index = json(root), result = {};
  assert(hash.test(sha) && index.schemaVersion === 2 && index.manifests.length === 4);
  for (const arch of ['amd64', 'arm64']) {
    const images = index.manifests.filter(m => m.platform.os === 'linux' && m.platform.architecture === arch);
    assert.equal(images.length, 1);
    const [{ digest }] = images, manifest = json(images[0]);
    assert(manifest.schemaVersion === 2 && manifest.layers.length > 0);
    manifest.layers.forEach(blob);
    const config = json(manifest.config), labels = config.config.Labels;
    assert(config.os === 'linux' && config.architecture === arch);
    assert.equal(labels['org.opencontainers.image.source'], `https://github.com/${repo}`);
    assert.equal(labels['org.opencontainers.image.revision'], sha);
    const refs = index.manifests.filter(m => m.platform.os === 'unknown' &&
      m.annotations?.['vnd.docker.reference.type'] === 'attestation-manifest' &&
      m.annotations['vnd.docker.reference.digest'] === digest);
    assert.equal(refs.length, 1);
    const attestation = json(refs[0]);
    assert(attestation.schemaVersion === 2 && (!attestation.subject || attestation.subject.digest === digest));
    const statements = attestation.layers.map(layer => {
      assert.equal(layer.mediaType, 'application/vnd.in-toto+json');
      const statement = json(layer);
      assert(['https://in-toto.io/Statement/v0.1', 'https://in-toto.io/Statement/v1'].includes(statement._type));
      assert(statement.subject.length && statement.subject.every(s => `sha256:${s.digest.sha256}` === digest));
      return statement;
    });
    function predicate(type) {
      const matching = statements.filter(s => s.predicateType === type);
      assert.equal(matching.length, 1);
      return matching[0].predicate;
    }
    const sbom = predicate('https://spdx.dev/Document'), provenance = predicate('https://slsa.dev/provenance/v1');
    assert(sbom.SPDXID === 'SPDXRef-DOCUMENT' && /^SPDX-2\.\d+$/.test(sbom.spdxVersion) &&
      Array.isArray(sbom.packages) && sbom.packages.length);
    assert(provenance.buildDefinition.buildType && provenance.runDetails.builder);
    result[arch] = { digest, sbom, provenance };
  }
  return result;
}
function inspectLayout(directory, digest, sha) {
  const { manifests } = JSON.parse(readFileSync(`${directory}/index.json`, 'utf8'));
  assert(manifests.length === 1 && manifests[0].digest === digest);
  const results = verifyLayout(manifests[0], d => readFileSync(`${directory}/blobs/sha256/${d.slice(7)}`), sha);
  mkdirSync('verified');
  console.log(`index=${digest}`);
  for (const [arch, result] of Object.entries(results)) {
    for (const key of ['sbom', 'provenance']) writeFileSync(`verified/${arch}.${key}.json`, JSON.stringify(result[key]));
    console.log(`${arch}=${result.digest}`);
  }
}

if (import.meta.main && process.argv[2] === '--oci') {
  inspectLayout(...process.argv.slice(3));
} else if (import.meta.main) {
  let report;
  try {
    const { values } = parseArgs({ options: { 'expected-contract': { type: 'string' } } });
    report = verify(JSON.parse(readFileSync(0, 'utf8')), Date.now(), values['expected-contract']);
  } catch {
    const { MODE, TAG, GITHUB_SHA } = process.env;
    report = verify({ mode: MODE, tag: TAG, sha: MODE === 'tag' ? GITHUB_SHA : '' }, Date.now());
    report.errors = ['missing or unreadable release evidence'];
  }
  console.log(JSON.stringify(report));
  process.exitCode = report.ok ? 0 : 1;
}
