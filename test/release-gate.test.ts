import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { parse } from 'yaml';

const gate = 'scripts/release/verify-gate.mjs';
const { verify } = await import(`../${gate}`);
const sha = 'a'.repeat(40), head = 'b'.repeat(40), owner = 'ianlintner';
const repo = `${owner}/typescript-oauth2-server`;
const now = Date.parse('2026-12-01T00:00:00Z'), time = '2025-11-01T00:00:00Z';
const paths = ['.github/workflows/ci.yml', '.github/workflows/security.yml', 'dynamic/github-code-scanning/codeql'];
function fixture(version = '1.0.0', at = time) {
  const workflows = paths.map((path, id) => ({ path, id: id+1, state: 'active' }));
  const runs = workflows.map(({ path, id }) => ({ path, workflow_id: id, id, check_suite_id: id,
    event: id === 3 ? 'dynamic' : 'push', head_sha: sha, head_branch: 'main', run_started_at: at,
    run_attempt: 1, head_repository: { full_name: repo }, status: 'completed', conclusion: 'success' }));
  const checks = ['Checks (typecheck, lint, test)', 'Conformance (oauth2-conformance core)',
    'Container (Node 24 image smoke)', 'gitleaks', 'pnpm-audit', 'Analyze (javascript-typescript)']
    .map((name, i) => {
      const suite = i < 3 ? 1 : i < 5 ? 2 : 3;
      return { name, id: i+10, check_suite: { id: suite }, app: { slug: 'github-actions', id: 15368 },
        head_sha: sha, status: 'completed', conclusion: 'success', started_at: at, completed_at: at,
        details_url: `https://github.com/${repo}/actions/runs/${suite}/job/${i+10}` };
    });
  return { mode: 'tag', tag: `v${version}`, ref: `refs/tags/v${version}`, actor: owner,
    sha, eventSha: sha, tagSha: sha, onMain: true, releaseStatus: 404, version,
    changelog: `## [${version}] - 2026-11-30`, contract: '1.2.0', workflows, runs, checks,
    rules: [{ type: 'required_status_checks', parameters: { required_status_checks: [
      { context: checks[0]!.name, integration_id: 15368 }] } }],
    pulls: [{ merged_at: at, base: { ref: 'main', repo: { full_name: repo } }, merge_commit_sha: sha,
      head: { sha: head }, reviews: [{ id: 4, user: { login: owner }, commit_id: head, state: 'APPROVED', submitted_at: at }] }],
    policy: { schemaVersion: 1, expected_contract_pin: null, dispositions: [] }, alerts: [] };
}
function cli(data: unknown, ...args: string[]) {
  const result = spawnSync(process.execPath, [gate, ...args], { input: JSON.stringify(data), encoding: 'utf8' });
  assert.ok(result.stdout, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.deepEqual(Object.keys(report).sort(), ['errors','image','mode','ok','requiredChecks','sha','tag','version']);
  assert.equal(result.status, report.ok ? 0 : 1);
  return report;
}

test('stable and rc tags, and pre-V-10 projected rehearsal', () => {
  for (const v of ['1.0.0', '0.2.1-rc.12']) {
    const report = cli(fixture(v));
    assert.deepEqual(report.errors, []);
    assert.equal(report.image, `ghcr.io/${repo}:${v}`);
  }
  const projected = { ...fixture('0.0.0-dryrun'), mode: 'rehearsal', tagSha: null, contract: head };
  assert.equal(cli(projected).ok, true);
  assert.equal(verify({ ...projected, version: 'wrong' }, now).ok, false);
  assert.equal(verify({ ...projected, changelog: '' }, now).ok, false);
});

test('failed collection still produces a redacted tag-mode report', () => {
  const result = spawnSync(process.execPath, [gate], { input: '', encoding: 'utf8',
    env: { MODE: 'tag', TAG: 'v1.0.0', GITHUB_SHA: sha, GITHUB_TOKEN: 'not-for-output' } });
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout);
  assert.deepEqual([report.mode, report.sha, report.ok], ['tag', sha, false]);
  assert.doesNotMatch(result.stdout + result.stderr, /not-for-output/);
});

test('tag metadata, pin, release and exact squash PR approval are mandatory', () => {
  const f = fixture(), pr = f.pulls[0]!, review = pr.reviews[0]!;
  for (const change of [{ ref: 'refs/heads/main' }, { actor: 'bot' }, { tagSha: null }, { tagSha: head },
    { eventSha: head }, { sha: head }, { onMain: false }, { releaseStatus: 200 }, { releaseStatus: 403 },
    { version: '1.0.1' }, { changelog: f.changelog+'\n## [1.0.0]' }, { changelog: '## [1.0.0] - 2026-02-30' },
    { contract: head }, { contract: 'v1.0.0' }, { contract: '2.0.0' }, { pulls: [] },
    { pulls: [{ ...pr, merge_commit_sha: head }] }, { pulls: [{ ...pr, reviews: [] }] },
    { pulls: [{ ...pr, reviews: [{ ...review, commit_id: sha }] }] },
    { pulls: [{ ...pr, reviews: [review, { ...review, state: 'CHANGES_REQUESTED' }] }] }])
    assert.equal(verify({ ...f, ...change }, now).ok, false, JSON.stringify(change));
  for (const v of ['01.0.1', '1.1.0-rc.0', '1.1.0-rc.01', '1.2.0+meta', '0.0.0-dryrun'])
    assert.equal(verify(fixture(v), now).ok, false, v);
  assert.equal(cli({ ...f, contract: sha }, '--expected-contract', sha).ok, true);
  assert.equal(verify({ ...f, contract: head, policy: { ...f.policy, expected_contract_pin: head } }, now).ok, true);
  assert.equal(verify({ ...f, mode: 'rehearsal', contract: 'v1.0.0' }, now).ok, false);
});

test('only latest successful trusted runs and matching jobs satisfy effective rules', () => {
  const f = fixture(), job = f.checks[0]!, run = f.runs[0]!;
  for (const change of [{ checks: f.checks.slice(1) }, { checks: [...f.checks, job] }, { rules: [] },
    { workflows: [] }, { runs: [...f.runs, { ...run, id: 9, conclusion: 'failure' }] },
    { checks: [...f.checks, { ...job, id: 77, conclusion: 'failure' }] }])
    assert.equal(verify({ ...f, ...change }, now).ok, false);
  for (const change of [{ app: { slug: 'bot', id: 15368 } }, { head_sha: head }, { conclusion: 'cancelled' },
    { conclusion: 'skipped' }, { status: 'queued' }, { details_url: 'https://example.com/' }, { started_at: '2001-01-01T00:00:00Z' }])
    assert.equal(verify({ ...f, checks: [{ ...job, ...change }, ...f.checks.slice(1)] }, now).ok, false);
  for (const change of [{ path: 'untrusted' }, { head_sha: head }, { status: 'queued' }, { event: 'pull_request' }])
    assert.equal(verify({ ...f, runs: [{ ...run, ...change }, ...f.runs.slice(1)] }, now).ok, false);
  const later = '2025-11-01T01:00:00Z';
  const duplicate = { ...job, id: 90, details_url: job.details_url.replace('/job/10', '/job/90'),
    started_at: later, completed_at: later };
  assert.equal(verify({ ...f, checks: [...f.checks, duplicate] }, now).ok, false, 'same-attempt duplicate');
  const noSuite = { ...f, checks: f.checks.map(j => ({ ...j, check_suite: {} })),
    runs: f.runs.map(r => ({ ...r, check_suite_id: undefined })) };
  assert.equal(verify(noSuite, now).ok, false);
  f.rules[0]!.parameters.required_status_checks.push({ context: 'extra', integration_id: 15368 });
  assert.equal(verify(f, now).ok, false);
  f.checks.push({ ...job, name: 'extra', id: 80, details_url: job.details_url.replace('/job/10', '/job/80') });
  assert.equal(verify(f, now).ok, true);
});

const ids = [25, 29, 32, 33];
const alerts = ids.map(id => ({ source: 'scorecard', id, severity: 'error', security: 'low' }));
const dispositions = ids.map(id => ({ source: 'scorecard', id, status: 'accepted', owner,
  approved_at: time, expires_at: '2099-01-01T00:00:00Z', rationale: 'test fixture only' }));
test('CLI exits 1 naming all four Scorecard errors until dispositioned; then 0', () => {
  for (const mode of ['tag', 'rehearsal']) {
    const data = { ...fixture(), mode, alerts };
    assert.deepEqual(cli(data).errors, ids.map(id => `scorecard #${id}`));
    assert.equal(cli({ ...data, policy: { ...data.policy, dispositions } }).ok, true);
    for (const security of ['high', 'critical'])
      assert.equal(verify({ ...data, alerts: [{ source: 'codeql', id: 12, severity: 'warning', security }] }, now).ok, false);
  }
});
test('closed policy, UTC bounds and exact source/id', () => {
  const f = fixture();
  for (const override of [{ extra: true }, { expected_contract_pin: 'v1.0.0' }, { schemaVersion: '1' }, { dispositions: {} }])
    assert.equal(verify({ ...f, policy: { ...f.policy, ...override } }, now).ok, false);
  for (const override of [{ extra: true }, { owner: 'bot' }, { expires_at: '2026-12-01T00:00:00Z' },
    { approved_at: '2026-02-30T00:00:00Z' }, { approved_at: '2098-01-01T00:00:00Z' }, { rationale: '' },
    { id: 0 }, { status: 'ignored' }, { source: 'other' }, { expires_at: '2099-01-01' }]) {
    const policy = { ...f.policy, dispositions: [{ ...dispositions[0], ...override }] };
    assert.equal(verify({ ...f, policy }, now).ok, false, JSON.stringify(override));
  }
  assert.equal(verify({ ...f, alerts, policy: { ...f.policy, dispositions: dispositions.slice(1) } }, now).ok, false);
});

test('checked-in policy carries no dispositions, so pending Scorecard alerts fail closed', () => {
  const policy = JSON.parse(readFileSync('.github/release-dispositions.json', 'utf8')) as
    { schemaVersion: number; expected_contract_pin: string | null; dispositions: unknown };
  // Risk acceptance is an owner decision recorded in a reviewed PR; no worker may accept an alert in Ian's name.
  assert.deepEqual(policy, { schemaVersion: 1, expected_contract_pin: null, dispositions: [] });
  for (const mode of ['tag', 'rehearsal']) {
    const data = { ...fixture(), mode, alerts };
    assert.deepEqual(verify(data, now).errors, ids.map(id => `scorecard #${id}`), mode);
    // Dispositions, unlike alerts, are never waived by severity or security level: any undispositioned alert blocks.
    for (const extra of [{ source: 'scorecard', id: 40, severity: 'warning', security: 'low' },
      { source: 'codeql', id: 12, severity: 'note', security: null }, { source: 'dependabot', id: 5, severity: 'none', security: 'low' }])
      assert.equal(verify({ ...data, alerts: [...alerts, extra] }, now).ok, false, JSON.stringify(extra));
  }
  // Synthetic fixtures only: a disposition is honoured inside its window and stops being honoured at the exact
  // boundary, and the pending Scorecard alerts clear without waiving any other blocking failure.
  const live = Date.parse('2026-12-26T17:00:00Z');
  for (const mode of ['tag', 'rehearsal']) {
    const data = { ...fixture('1.0.0', '2026-12-26T16:00:00Z'), mode, alerts,
      policy: { schemaVersion: 1, expected_contract_pin: null, dispositions } };
    assert.deepEqual(verify(data, live).errors, [], mode);
    assert.deepEqual(verify({ ...data, alerts: [...alerts, { source: 'scorecard', id: 40, severity: 'error', security: 'low' }] }, live).errors,
      ['scorecard #40'], 'undispositioned Scorecard alert still blocks');
    assert.deepEqual(verify({ ...data, alerts: [...alerts, { source: 'codeql', id: 12, severity: 'error', security: 'high' }] }, live).errors,
      ['codeql #12'], 'unrelated scanner alert is not waived by a Scorecard disposition');
    assert.ok(verify({ ...data, contract: 'v2.0.0' }, live).errors.includes('invalid contract pin'), 'contract pin failure still blocks');
    assert.ok(verify({ ...data, checks: data.checks.slice(1) }, live).errors.some((e: string) => e.startsWith('missing or untrusted check')),
      'trusted-check failure still blocks');
    assert.ok(verify({ ...data, pulls: [] }, live).errors.includes('missing exact owner approval'), 'missing owner approval still blocks');
    assert.ok(verify({ ...data, rules: [] }, live).errors.includes('missing main protection'), 'missing main protection still blocks');
    assert.ok(verify({ ...data, releaseStatus: 200 }, live).errors.includes('release not proven absent'), 'existing release still blocks');
    // Each disposition is honoured one millisecond before its own expiry and rejected from the exact boundary on,
    // independent of the other dispositions' windows. The window is per-record: only the record under test expires.
    for (const [index, id] of ids.entries()) {
      const at = Date.parse(dispositions[index]!.expires_at);
      const scoped = { ...data, alerts: [alerts[index]!], policy: { ...data.policy, dispositions: [dispositions[index]!] } };
      assert.equal(verify(scoped, at - 1).ok, true, `scorecard #${id} before expiry: ${JSON.stringify(verify(scoped, at - 1).errors)}`);
      const lapsed = verify(scoped, at);
      assert.equal(lapsed.ok, false, `scorecard #${id} at expiry`);
      assert.ok(lapsed.errors.includes(`scorecard #${id}`), `scorecard #${id} at expiry: ${JSON.stringify(lapsed.errors)}`);
      assert.equal(lapsed.errors.filter((e: string) => e === 'invalid or expired disposition').length, 1,
        `only scorecard #${id} lapses at ${new Date(at).toISOString()}: ${JSON.stringify(lapsed.errors)}`);
    }
  }
});

const collector = '../scripts/release/collect-evidence.mjs', api = `https://api.github.com/repos/${repo}/`;
test('read-only collection, explicit absence, and owner-only alert endpoints without secrets', async () => {
  const { collect } = await import(collector);
  const f = fixture(), calls: string[] = [];
  const envelope = (key: string, list: unknown[]) => ({ total_count: list.length, [key]: list });
  const responses = new Map<string, unknown>([
    [`commits/${sha}/check-runs`, envelope('check_runs', f.checks)], ['actions/workflows', envelope('workflows', f.workflows)],
    ['actions/runs', envelope('workflow_runs', f.runs)], ['rules/branches/main', f.rules], ['pulls', []],
    [`commits/${sha}/pulls`, [{ ...f.pulls[0], number: 2 }]], ['pulls/2/reviews', f.pulls[0]!.reviews],
    ['code-scanning/alerts', ids.map(number => ({ number, state: 'open', tool: { name: 'Scorecard' },
      rule: { severity: 'error', security_severity_level: 'low' } }))],
    ['dependabot/alerts', [{ number: 5, state: 'open', security_advisory: { severity: 'high' } }]],
    ['secret-scanning/alerts', [{ number: 6, state: 'open', secret: 'not-for-output' }]],
  ]);
  let status = 404;
  const get = async (url: URL) => {
    assert.ok(url.href.startsWith(api));
    const path = url.href.slice(api.length).split('?')[0]!;
    calls.push(path);
    if (path === 'releases/tags/v1.0.0') return Response.json({ message: 'Not Found' }, { status });
    assert.ok(responses.has(path), path);
    return Response.json(responses.get(path));
  };
  const evidence = await collect(sha, f.tag, false, get);
  assert.deepEqual(evidence.alerts, alerts);
  assert.equal(verify({ ...f, ...evidence, policy: { ...f.policy, dispositions } }, now).ok, true);
  assert.ok(!calls.some(path => /dependabot|secret-scanning|packages/.test(path)));
  const local = await collect(sha, f.tag, true, get);
  assert.equal(local.alerts.length, 6);
  assert.ok(!JSON.stringify(local).includes('not-for-output'));
  for (status of [200, 403]) await assert.rejects(collect(sha, f.tag, false, get));
  status = 404;
  responses.set('code-scanning/alerts', [{ state: 'open' }]);
  await assert.rejects(collect(sha, f.tag, false, get));
});
test('pagination follows only complete same-resource chains and reconciles totals', async () => {
  const { pages } = await import(collector);
  const page = (id: number, link = '') => Response.json({ total_count: 2, workflows: [{ id }] }, { headers: { link } });
  const next = `<${api}actions/workflows?per_page=100&page=2>; rel="next"`;
  const read = (get: (url: URL) => Promise<Response>) => pages('actions/workflows', 'workflows', get);
  assert.deepEqual(await read(async url => url.searchParams.get('page') === '2' ? page(2) : page(1, next)), [{ id: 1 }, { id: 2 }]);
  for (const link of ['', 'truncated', next.replace('next', 'last'), next.replace('api.github.com', 'evil.invalid'),
    next.replace('page=2', 'page=3'), next.replace('workflows', 'runs'), next])
    await assert.rejects(read(async () => page(1, link)));
  for (const status of [403, 404, 500]) await assert.rejects(read(async () => new Response(null, { status })));
  await assert.rejects(pages('pulls', undefined, async () => Response.json([], { headers: {
    link: `<${api}pulls?per_page=100&page=1>; rel="prev"` } })));
});

test('OCI layout requires both platforms, expected revision and digest-bound SPDX + SLSA', async () => {
  const { verifyLayout } = await import(`../${gate}`);
  const blobs = new Map<string, Buffer>();
  function store(value: unknown) {
    const bytes = Buffer.from(JSON.stringify(value));
    const digest = 'sha256:' + createHash('sha256').update(bytes).digest('hex');
    blobs.set(digest, bytes);
    return { digest, size: bytes.length };
  }
  function platform(architecture: string, fault?: 'mismatch' | 'empty') {
    const target = { os: 'linux', architecture };
    const config = store({ ...target, config: { Labels: { 'org.opencontainers.image.revision': sha,
      'org.opencontainers.image.source': `https://github.com/${repo}` } } });
    const image = { ...store({ schemaVersion: 2, config, layers: [store('layer')] }), platform: target };
    const sha256 = fault === 'mismatch' ? '0'.repeat(64) : image.digest.slice(7);
    const subject = fault === 'empty' ? [] : [{ name: '_', digest: { sha256 } }];
    const statement = (predicateType: string, predicate: unknown) => ({ mediaType: 'application/vnd.in-toto+json',
      ...store({ _type: 'https://in-toto.io/Statement/v1', subject, predicateType, predicate }) });
    const layers = [statement('https://spdx.dev/Document', { SPDXID: 'SPDXRef-DOCUMENT', spdxVersion: 'SPDX-2.3', packages: [{}] }),
      statement('https://slsa.dev/provenance/v1', { buildDefinition: { buildType: 'buildkit' }, runDetails: { builder: {} } })];
    return [image, { ...store({ schemaVersion: 2, layers }), platform: { os: 'unknown', architecture: 'unknown' },
      annotations: { 'vnd.docker.reference.digest': image.digest, 'vnd.docker.reference.type': 'attestation-manifest' } }];
  }
  const amd = platform('amd64'), arm = platform('arm64');
  const check = (manifests: unknown[], revision = sha) => verifyLayout(store({ schemaVersion: 2, manifests }),
    (digest: string) => blobs.get(digest), revision);
  assert.deepEqual(Object.keys(check([...amd, ...arm])), ['amd64', 'arm64']);
  assert.throws(() => check([...amd, ...platform('arm64', 'mismatch')]));
  assert.throws(() => check([...amd, ...platform('arm64', 'empty')]), assert.AssertionError);
  assert.throws(() => check([...amd, ...arm], head));
  assert.throws(() => check(amd));
  assert.throws(() => check([...amd, ...amd]));
  blobs.set(amd[0]!.digest, Buffer.from('{}'));
  assert.throws(() => check([...amd, ...arm]));
});
const workflow = () => parse(readFileSync('.github/workflows/release.yml', 'utf8'));
test('both jobs materialize only main history, never a dispatch-supplied checkout', t => {
  const jobs = workflow().jobs, steps = jobs['rehearsal-oci-build'].steps;
  assert.deepEqual(jobs['verify-gate'].steps.slice(0, 3), steps.slice(0, 3));
  const cwd = mkdtempSync(`${tmpdir()}/candidate-`);
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
  git('init', '-q', '-b', 'main');
  const commit = (msg: string) => {
    git('-c', 'user.name=fixture', '-c', 'user.email=test@example.invalid', 'commit', '-qm', msg, '--allow-empty');
    return git('rev-parse', 'HEAD');
  };
  const base = commit('base'), tip = commit('main');
  git('update-ref', 'refs/remotes/origin/main', tip);
  const outside = commit('not on main');
  const run = (ref: string) => spawnSync('bash', ['-e', '-c', steps[2].run], { cwd, env: { ...process.env,
    GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_SHA: tip, CANDIDATE_REF: ref, GITHUB_OUTPUT: `${cwd}/output` } }).status;
  for (const ref of [outside, 'refs/pull/1/head', 'HEAD~1', '']) assert.notEqual(run(ref), 0);
  assert.equal(run(base), 0);
  assert.equal(git('-C', 'candidate', 'rev-parse', 'HEAD'), base);
  git('worktree', 'remove', 'candidate');
  assert.equal(run('main'), 0);
  assert.equal(git('-C', 'candidate', 'rev-parse', 'HEAD'), tip);
});
test('dispatch cannot reach publish, rehearsal is independent and read only, action pins are immutable', () => {
  const w = workflow(), jobs = w.jobs, build = jobs['rehearsal-oci-build'], gateJob = jobs['verify-gate'];
  assert.deepEqual(w.permissions, {});
  assert.deepEqual(Object.keys(w.on).sort(), ['push', 'workflow_dispatch']);
  assert.deepEqual(w.on.push.tags, ['v*']);
  assert.deepEqual(Object.keys(w.on.workflow_dispatch.inputs).sort(), ['candidate_tag', 'dry_run', 'ref']);
  assert.equal(w.on.workflow_dispatch.inputs.dry_run.default, true);
  assert.deepEqual(Object.keys(jobs).sort(), ['publish', 'rehearsal-oci-build', 'verify-gate']);
  assert.deepEqual(build.permissions, { contents: 'read' });
  assert.deepEqual([build.needs, build.if], [undefined, "github.event_name == 'workflow_dispatch'"]);
  assert.deepEqual(gateJob.permissions, { contents: 'read', checks: 'read', actions: 'read', 'pull-requests': 'read', 'security-events': 'read' });
  for (const job of [build, gateJob]) {
    assert.equal(job.environment, undefined);
    assert.doesNotMatch(JSON.stringify(job), /--include-owner-alerts|login-action|attest@|docker push|gh release/);
  }
  assert.match(jobs.publish.if, /^github.event_name == 'push' && startsWith\(github.ref, 'refs\/tags\/v'\)/);
  assert.doesNotMatch(jobs.publish.if, /\|\|/);
  assert.equal(jobs.publish.environment, 'release');
  assert.deepEqual(jobs.publish.needs, ['verify-gate']);
  assert.deepEqual(jobs.publish.permissions, { contents: 'read', packages: 'write', 'id-token': 'write', attestations: 'write' });
  for (const job of [jobs.publish, build, gateJob])
    for (const step of job.steps) if (step.uses) {
      assert.match(step.uses, /@[a-f0-9]{40}$/);
      if (step.uses.startsWith('actions/checkout@')) assert.equal(step.with.ref, '${{ github.sha }}');
    }
});

for (const [job, tag] of Object.entries({
  'rehearsal-oci-build': `ghcr.io/${repo}:0.0.0-dryrun`,
  publish: '${{ env.IMAGE }}',
})) {
  test(`${job} names one local OCI image for BuildKit attestation subjects`, () => {
    const { steps, env } = workflow().jobs[job];
    if (job === 'publish') assert.equal(env.IMAGE, '${{ needs.verify-gate.outputs.image }}');
    const builds = steps.filter((s: { uses?: string }) => s.uses?.startsWith('docker/build-push-action@'));
    assert.equal(builds.length, 1);
    const inputs = builds[0].with;
    assert.equal(inputs.tags, tag);
    assert.equal(inputs.push, false);
    assert.equal(inputs.platforms, 'linux/amd64,linux/arm64');
    assert.equal(inputs.outputs, 'type=oci,tar=false,dest=${{ runner.temp }}/layout');
    assert.equal(inputs.provenance, 'mode=max,version=v1');
    assert.equal(inputs.sbom, true);
  });
}

test('real publication guard refuses an existing version and registry errors other than explicit absence', () => {
  const guard = workflow().jobs.publish.steps.find((s: { id?: string }) => s.id === 'absence').run;
  const image = `ghcr.io/${repo}:1.0.0`;
  const simulate = (status: number, message: string) => spawnSync('bash', ['-euo', 'pipefail', '-c',
    `docker() { [[ "$*" == "buildx imagetools inspect $IMAGE" ]] || exit 97; printf '%s\\n' "$MESSAGE" >&2; return ${status}; }\n${guard}`],
  { env: { IMAGE: image, MESSAGE: message } }).status;
  assert.equal(simulate(1, `ERROR: ${image}: not found`), 0);
  assert.notEqual(simulate(0, ''), 0);
  for (const error of ['ERROR: unauthorized', 'ERROR: proxy: not found']) assert.notEqual(simulate(1, error), 0);
});
