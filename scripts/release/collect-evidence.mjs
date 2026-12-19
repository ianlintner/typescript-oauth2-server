// Run from a full clone with frozen dependencies. Only the gate report is publishable.
import { execFileSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { parse } from 'yaml';
import { repo, validTag } from './verify-gate.mjs';

const root = `https://api.github.com/repos/${repo}/`;
function requireEvidence(condition) {
  if (!condition) throw Error('unverifiable GitHub evidence');
}
function links(header, request) {
  const result = new Map();
  if (!header) return result;
  for (const text of header.split(/,\s*/)) {
    const match = /^<([^>]+)>;\s*rel="(first|prev|next|last)"$/.exec(text);
    requireEvidence(match && !result.has(match[2]));
    const target = new URL(match[1]);
    const page = Number(target.searchParams.get('page'));
    requireEvidence(Number.isSafeInteger(page) && page > 0 && target.searchParams.getAll('page').length === 1);
    const expected = new URL(request);
    expected.searchParams.set('page', String(page));
    // GitHub canonicalizes repository names to immutable numeric IDs in Link headers.
    if (target.pathname.startsWith('/repositories/1412587344/'))
      expected.pathname = expected.pathname.replace(`/repos/${repo}/`, '/repositories/1412587344/');
    target.searchParams.sort();
    expected.searchParams.sort();
    requireEvidence(target.href === expected.href);
    result.set(match[2], page);
  }
  return result;
}
export async function pages(path, key, get) {
  const url = new URL(root + path), rows = [], seen = new Set();
  url.searchParams.set('per_page', '100');
  let total, last;
  for (let n = 1; ; n++) {
    url.searchParams.set('page', String(n));
    const response = await get(new URL(url));
    requireEvidence(response.status === 200);
    const body = await response.json(), items = key ? body[key] : body;
    requireEvidence(Array.isArray(items) && items.length <= 100 && (n === 1 || items.length));
    if (key) {
      total ??= body.total_count;
      requireEvidence(Number.isSafeInteger(total) && total === body.total_count);
    }
    for (const item of items) {
      requireEvidence(item && typeof item === 'object' && !Array.isArray(item));
      if (path !== 'rules/branches/main') {
        const id = item.id ?? item.number;
        requireEvidence(Number.isSafeInteger(id) && id > 0 && !seen.has(id));
        seen.add(id);
      } else requireEvidence(typeof item.type === 'string');
      rows.push(item);
    }
    // Reconstruct each request; never send credentials to a server-supplied URL.
    const rel = links(response.headers.get('link'), url);
    if (rel.has('prev')) requireEvidence(n > 1 && rel.get('prev') === n - 1);
    if (rel.has('first')) requireEvidence(n > 1 && rel.get('first') === 1);
    last ??= rel.get('last');
    if (last) requireEvidence(last >= n && (!rel.has('last') || rel.get('last') === last));
    if (!rel.has('next')) {
      requireEvidence((!last || last === n) && (key ? rows.length === total : items.length < 100 || last === n));
      return rows;
    }
    requireEvidence(rel.get('next') === n + 1 && items.length && (!last || n < last));
  }
}

export async function collect(sha, tag, includeOwner, get) {
  requireEvidence(/^[a-f0-9]{40}$/.test(sha) && validTag(tag, 'rehearsal'));
  const list = (path, key) => pages(path, key, get);
  const release = await get(new URL(`${root}releases/tags/${tag}`));
  requireEvidence(release.status === 404 && (await release.json()).message === 'Not Found');
  const rules = await list('rules/branches/main');
  const workflows = await list('actions/workflows', 'workflows');
  const runs = await list(`actions/runs?head_sha=${sha}`, 'workflow_runs');
  const checks = await list(`commits/${sha}/check-runs?filter=all`, 'check_runs');
  const open = await list('pulls?state=open');
  requireEvidence(open.every(p => p.state === 'open' && Number.isSafeInteger(p.number)));
  const pulls = [];
  for (const p of await list(`commits/${sha}/pulls`)) {
    requireEvidence(Number.isSafeInteger(p.number) && p.number > 0);
    if (p.merge_commit_sha !== sha || !p.merged_at) continue;
    requireEvidence(!open.some(o => o.number === p.number));
    const reviews = await list(`pulls/${p.number}/reviews`);
    pulls.push({ merged_at: p.merged_at, merge_commit_sha: p.merge_commit_sha, head: { sha: p.head.sha },
      base: { ref: p.base.ref, repo: { full_name: p.base.repo.full_name } },
      reviews: reviews.map(({ user, state, submitted_at, commit_id }) => ({ user: { login: user.login }, state, submitted_at, commit_id })) });
  }
  const alerts = [];
  for (const a of await list('code-scanning/alerts?state=open')) {
    const name = a.tool.name.toLowerCase();
    const source = name === 'osv-scanner' ? 'osv' : name;
    requireEvidence(a.state === 'open' && ['codeql', 'scorecard', 'semgrep', 'osv'].includes(source) &&
      typeof a.rule.severity === 'string' && Object.hasOwn(a.rule, 'security_severity_level'));
    alerts.push({ source, id: a.number, severity: a.rule.severity, security: a.rule.security_severity_level });
  }
  if (includeOwner) {
    for (const a of await list('dependabot/alerts?state=open')) {
      requireEvidence(a.state === 'open' && typeof a.security_advisory.severity === 'string');
      alerts.push({ source: 'dependabot', id: a.number, severity: 'none', security: a.security_advisory.severity });
    }
    for (const a of await list('secret-scanning/alerts?state=open')) {
      requireEvidence(a.state === 'open');
      alerts.push({ source: 'secret-scanning', id: a.number, severity: 'error', security: null });
    }
  }
  // Never forward PR bodies, job logs, annotations, commit messages or raw alerts.
  return { releaseStatus: release.status, rules, pulls, alerts,
    workflows: workflows.map(({ id, path, state }) => ({ id, path, state })),
    runs: runs.map(({ id, workflow_id, path, check_suite_id, event, head_sha, head_branch, head_repository,
      run_started_at, run_attempt, status, conclusion }) => ({ id, workflow_id, path, check_suite_id, event, head_sha,
      head_branch, head_repository: { full_name: head_repository.full_name }, run_started_at, run_attempt, status, conclusion })),
    checks: checks.map(({ name, id, check_suite, app, head_sha, status, conclusion, started_at, completed_at, details_url }) =>
      ({ name, id, check_suite: { id: check_suite.id }, app: { id: app.id, slug: app.slug }, head_sha, status, conclusion,
        started_at, completed_at, details_url })) };
}

async function main() {
  const env = process.env;
  const { values } = parseArgs({ options: { mode: { type: 'string' }, tag: { type: 'string' },
    'include-owner-alerts': { type: 'boolean', default: false } } });
  const { mode, tag } = values, local = values['include-owner-alerts'];
  requireEvidence(['rehearsal', 'tag'].includes(mode) && validTag(tag, mode) && !(local && env.GITHUB_ACTIONS));
  const git = (...args) => execFileSync('git', args, { cwd: env.CANDIDATE_DIR || '.', encoding: 'utf8', stdio: 'pipe' }).trimEnd();
  const sha = git('rev-parse', '--verify', 'HEAD^{commit}');
  const file = name => git('show', `${sha}:${name}`);
  git('merge-base', '--is-ancestor', sha, 'refs/remotes/origin/main');
  const tagSha = mode === 'tag' ? git('rev-parse', '--verify', `refs/tags/${tag}^{commit}`) : null;
  const token = local ? execFileSync('gh', ['auth', 'token', '--hostname', 'github.com'], { encoding: 'utf8', stdio: 'pipe' }).trim() : env.GITHUB_TOKEN;
  requireEvidence(token);
  const evidence = await collect(sha, tag, local, url => fetch(url, { redirect: 'error', signal: AbortSignal.timeout(30000),
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' } }));
  const projected = mode === 'rehearsal';
  const version = projected ? tag.slice(1) : JSON.parse(file('package.json')).version;
  const changelog = projected ? `## [${version}] - ${new Date().toISOString().slice(0, 10)}` : file('CHANGELOG.md');
  console.log(JSON.stringify({ ...evidence, mode, tag, sha, tagSha, onMain: true, version, changelog,
    actor: env.GITHUB_ACTOR, ref: env.GITHUB_REF, eventSha: env.GITHUB_SHA,
    policy: JSON.parse(file('.github/release-dispositions.json')), contract: parse(file('conformance.yaml')).contract }));
}
if (import.meta.main) main().catch(() => {
  console.error('Release evidence collection failed; check ref, permissions, pagination and release absence.');
  process.exitCode = 1;
});
