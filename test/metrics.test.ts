import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hashClientSecret } from '../src/client-auth.js';
import { Metrics } from '../src/metrics.js';
import { buildServer } from '../src/server.js';
import { SqliteStore } from '../src/sqlite-store.js';

test('metrics only expose fixed operation and status labels, never input paths or bearer secrets', () => {
  const m = new Metrics();
  m.observe('GET', '/oauth/token/secret-123', 401, 0.02);
  m.observe('POST', '/oauth/token', 200, 0.12);
  const output = m.render();
  assert.match(output, /oauth_http_requests_total\{operation="token",status="2xx"\} 1/);
  assert.match(output, /oauth_http_requests_total\{operation="other",status="4xx"\} 1/);
  assert.doesNotMatch(output, /secret-123|\/oauth\/token/);
});

test('opt-in metrics endpoint and trace callback expose only static operation names', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  const metrics = new Metrics();
  const spans: string[] = [];
  const server = buildServer({ store, metrics, trace: (name) => { spans.push(name); return () => undefined; },
    signer: { sign: async () => 'signed', publicJwks: async () => ({ keys: [] }), algs: () => ['ES256'], defaultAlg: 'ES256', legacyDefaultAlg: 'ES256' },
    clock: { now: () => 1000 }, random: { token: () => 'random' }, issuer: 'https://example.test' });
  try {
    await server.inject('/health?secret=hide-me');
    const res = await server.inject('/metrics');
    assert.equal(res.statusCode, 200);
    assert.match(res.body, /oauth_http_requests_total\{operation="health",status="2xx"\} 1/);
    assert.doesNotMatch(res.body, /hide-me/);
    assert.ok(spans.includes('oauth.http.health'));
  } finally { await server.close(); await store.close(); }
});

test('every Prometheus family is contiguous with its HELP/TYPE header and its own samples', () => {
  const m = new Metrics();
  m.observe('GET', '/health', 200, 0.02);
  m.observe('POST', '/oauth/token', 401, 0.04);
  const lines = m.render().trimEnd().split('\n');
  const familyNames = lines.filter((line) => line.startsWith('# TYPE ')).map((line) => line.split(' ')[2] ?? '');
  assert.ok(familyNames.includes('oauth_http_request_duration_seconds'), 'per-operation histogram lost its TYPE');

  const seen = new Set<string>();
  let current: string | undefined;
  for (const [i, line] of lines.entries()) {
    if (line.startsWith('# TYPE ')) {
      current = line.split(' ')[2] ?? '';
      assert.ok(lines[i - 1]?.startsWith(`# HELP ${current} `), `missing HELP immediately before TYPE ${current}`);
      assert.ok(!seen.has(current), `duplicate TYPE for ${current}`);
      seen.add(current);
      continue;
    }
    if (line.startsWith('#')) continue;
    assert.ok(current, `sample without a family header: ${line}`);
    const family = familyNames.find((name) => line.startsWith(name));
    assert.ok(family, `unrecognised sample metric: ${line}`);
    assert.equal(family, current, `sample ${line} appears under family ${current}, expected ${family}`);
  }
  for (const name of familyNames) {
    assert.ok(lines.some((line) => !line.startsWith('#') && line.startsWith(name)), `family ${name} has no samples`);
  }
});

test('aggregate Prometheus families are annotated and parseable from process start', () => {
  const output = new Metrics().render();
  for (const help of ['oauth_requests_total', 'oauth_requests_by_class_total', 'oauth_request_duration_seconds', 'oauth_failed_authentications_total']) {
    assert.match(output, new RegExp(`^# HELP ${help} \\S`, 'm'), `missing HELP for ${help}`);
  }
  for (const line of [
    '# TYPE oauth_requests_total counter',
    '# TYPE oauth_requests_by_class_total counter',
    '# TYPE oauth_request_duration_seconds histogram',
    '# TYPE oauth_failed_authentications_total counter',
    'oauth_requests_total 0',
    'oauth_requests_by_class_total{status_class="2xx"} 0',
    'oauth_request_duration_seconds_bucket{le="+Inf"} 0',
    'oauth_request_duration_seconds_count 0',
    'oauth_request_duration_seconds_sum 0',
    'oauth_failed_authentications_total 0',
  ]) assert.ok(output.split('\n').includes(line), `missing exposition line: ${line}`);
});

test('aggregate counters and the unlabeled duration histogram track observed requests', () => {
  const m = new Metrics();
  m.observe('GET', '/health', 200, 0.02);
  m.observe('POST', '/oauth/token', 401, 0.04);
  const output = m.render();
  assert.match(output, /^oauth_requests_total 2$/m);
  assert.match(output, /^oauth_requests_by_class_total\{status_class="2xx"\} 1$/m);
  assert.match(output, /^oauth_requests_by_class_total\{status_class="4xx"\} 1$/m);
  assert.match(output, /^oauth_request_duration_seconds_bucket\{le="\+Inf"\} 2$/m);
  assert.match(output, /^oauth_request_duration_seconds_count 2$/m);
  assert.match(output, /^oauth_request_duration_seconds_sum 0\.06/m);
});

test('failed authentication counter increments once per recorded failure, without labels', () => {
  const m = new Metrics();
  m.recordFailedAuthentication();
  m.recordFailedAuthentication();
  const output = m.render();
  assert.match(output, /^oauth_failed_authentications_total 2$/m);
  assert.doesNotMatch(output, /oauth_failed_authentications_total\{/);
});

test('invalid client and invalid grant responses on token, revoke and introspect increment the counter', async () => {
  const store = new SqliteStore(':memory:');
  await store.init();
  await store.saveClient({
    clientId: 'client-a', clientSecretHash: await hashClientSecret('test-only-secret'),
    redirectUris: [], grantTypes: ['client_credentials', 'refresh_token'], scopes: ['read'], enabled: true,
  });
  const metrics = new Metrics();
  const server = buildServer({
    store, metrics,
    signer: { sign: async () => 'signed', publicJwks: async () => ({ keys: [] }), algs: () => ['ES256'], defaultAlg: 'ES256', legacyDefaultAlg: 'ES256' },
    clock: { now: () => 1000 }, random: { token: () => 'random' }, issuer: 'https://example.test',
  });
  const form = (url: string, fields: Record<string, string>, headers: Record<string, string> = {}) =>
    server.inject({ method: 'POST', url, headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
      payload: new URLSearchParams(fields).toString() });
  try {
    const basicWrong = { authorization: `Basic ${Buffer.from('client-a:wrong').toString('base64')}` };
    const responses = [
      await form('/oauth/token', { grant_type: 'client_credentials', client_id: 'ghost', client_secret: 'bad', scope: 'read' }),
      await form('/oauth/token', { grant_type: 'client_credentials', scope: 'read' }, basicWrong),
      await form('/oauth/token', { grant_type: 'refresh_token', refresh_token: 'no-such-refresh' },
        { authorization: `Basic ${Buffer.from('client-a:test-only-secret').toString('base64')}` }),
      await form('/oauth/revoke', { token: 'x' }, basicWrong),
      await form('/oauth/introspect', { token: 'x' }, basicWrong),
    ];
    assert.deepEqual(responses.map((r) => r.json().error),
      ['invalid_client', 'invalid_client', 'invalid_grant', 'invalid_client', 'invalid_client']);
    await server.inject('/health');
    assert.match(metrics.render(), /^oauth_failed_authentications_total 5$/m);
  } finally {
    await server.close();
    await store.close();
  }
});
