import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { exportPKCS8, generateKeyPair } from 'jose';
import { buildConformanceControls } from '../src/sut/capabilities.js';
import { buildServer } from '../src/server.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { createJoseSigner } from '../src/signer.js';
import { systemClock, cryptoRandom } from '../src/runtime.js';

const schema = JSON.parse(readFileSync(new URL('./fixtures/sut-capabilities.schema.json', import.meta.url), 'utf8')) as {
  required: string[];
  properties: Record<string, { const?: number; type?: string; uniqueItems?: boolean; items?: { enum?: string[] } }>;
  allOf: Array<{ if: { properties: { capabilities: { contains: { const: string } } } }; then: { required: string[] }; else: { not: { required: string[] } } }>;
};

/** Validate the capabilities body against the copied contract schema (no network / no ajv). */
function assertValidCapabilities(body: unknown): void {
  assert.ok(typeof body === 'object' && body !== null && !Array.isArray(body), 'body must be an object');
  const obj = body as Record<string, unknown>;
  for (const key of schema.required) assert.ok(key in obj, `missing ${key}`);
  for (const key of Object.keys(obj)) assert.ok(key in schema.properties, `unexpected property ${key}`);
  assert.equal(obj.interface_version, schema.properties.interface_version?.const);
  const capabilities = obj.capabilities;
  assert.ok(Array.isArray(capabilities), 'capabilities must be an array');
  const allowed = schema.properties.capabilities?.items?.enum ?? [];
  assert.deepEqual(new Set(capabilities), new Set(capabilities as unknown[]), 'capabilities must be unique');
  for (const c of capabilities) assert.ok(allowed.includes(c), `unknown capability ${c}`);
  for (const rule of schema.allOf) {
    const advertised = (capabilities as unknown[]).includes(rule.if.properties.capabilities.contains.const);
    if (advertised) for (const key of rule.then.required) assert.ok(key in obj, `missing companion ${key}`);
    else for (const key of rule.else.not.required) assert.ok(!(key in obj), `unexpected companion ${key}`);
  }
}

async function app(opts: { conformance?: boolean; sharedStore?: { instances: string[] } } = {}) {
  const { privateKey } = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const controls = opts.conformance ? buildConformanceControls(opts.sharedStore) : undefined;
  const server = buildServer({ store, signer, clock: systemClock, random: cryptoRandom, issuer: 'http://localhost:8080',
    ...(controls ? { conformanceControls: controls } : {}) });
  return { server, store, controls };
}

test('conformance control routes are 404 outside conformance mode', async () => {
  const { server, store } = await app();
  for (const [method, url] of [
    ['GET', '/conformance/capabilities'],
    ['GET', '/conformance/protected'],
    ['POST', '/conformance/storage-fault'],
  ] as const) {
    const res = await server.inject({ method, url });
    assert.equal(res.statusCode, 404, `${method} ${url}`);
    assert.equal(res.json().error, 'invalid_request');
  }
  await server.close();
  await store.close();
});

test('GET /conformance/capabilities advertises only implemented capabilities and validates against the contract schema', async () => {
  const { server, store } = await app({ conformance: true });
  const res = await server.inject('/conformance/capabilities');
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['cache-control'], 'no-store');
  const body = res.json();
  assertValidCapabilities(body);
  assert.deepEqual(body.capabilities, ['storage-fault', 'provider-base-url-configurable']);
  assert.equal((await server.inject('/conformance/protected')).statusCode, 404);
  await server.close();
  await store.close();
});

test('step-up capabilities are independent opt-ins conforming to the schema', () => {
  for (const stepUpAcrLogin of [false, true]) for (const stepUpProtectedResource of [false, true]) {
    const controls = buildConformanceControls(undefined, { stepUpAcrLogin, stepUpProtectedResource });
    assertValidCapabilities(controls.capabilities);
    assert.equal(controls.capabilities.capabilities.includes('step-up-acr-login'), stepUpAcrLogin);
    assert.equal(controls.capabilities.capabilities.includes('step-up-protected-resource'), stepUpProtectedResource);
    assert.equal(controls.stepUpProtectedResource, stepUpProtectedResource);
  }
});

test('shared-store conformance advertises restart and multi-instance with instance origins', async () => {
  const { server, store } = await app({
    conformance: true,
    sharedStore: { instances: ['http://127.0.0.1:18083', 'http://127.0.0.1:18085'] },
  });
  const body = (await server.inject('/conformance/capabilities')).json();
  assertValidCapabilities(body);
  assert.ok(body.capabilities.includes('restart'));
  assert.ok(body.capabilities.includes('multi-instance'));
  assert.deepEqual(body.instances, ['http://127.0.0.1:18083', 'http://127.0.0.1:18085']);
  await server.close();
  await store.close();
});

test('storage-fault starts disabled and /ready is healthy by default', async () => {
  const { server, store, controls } = await app({ conformance: true });
  assert.equal(controls!.enabled, false);
  const res = await server.inject('/ready');
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json(), { status: 'ready', checks: { database: 'ok' } });
  await server.close();
  await store.close();
});

test('POST /conformance/storage-fault true makes /ready 503 while /health stays 200', async () => {
  const { server, store } = await app({ conformance: true });
  const on = await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: true } });
  assert.equal(on.statusCode, 200);
  assert.deepEqual(on.json(), { enabled: true });
  const ready = await server.inject('/ready');
  assert.equal(ready.statusCode, 503);
  assert.equal(ready.json().status, 'unavailable');
  assert.equal(ready.json().checks.database, 'unavailable');
  const health = await server.inject('/health');
  assert.equal(health.statusCode, 200);
  assert.equal(health.json().status, 'ok');
  await server.close();
  await store.close();
});

test('POST /conformance/storage-fault false restores /ready with the full healthy body', async () => {
  const { server, store, controls } = await app({ conformance: true });
  await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: true } });
  const off = await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: false } });
  assert.equal(off.statusCode, 200);
  assert.deepEqual(off.json(), { enabled: false });
  assert.equal(controls!.enabled, false);
  const ready = await server.inject('/ready');
  assert.equal(ready.statusCode, 200);
  assert.deepEqual(ready.json(), { status: 'ready', checks: { database: 'ok' } });
  await server.close();
  await store.close();
});

test('missing, non-boolean and malformed storage-fault input is 400 and changes nothing', async () => {
  const { server, store, controls } = await app({ conformance: true });
  const bad = [
    { name: 'empty body', options: {} },
    { name: 'missing enabled', options: { payload: {} } },
    { name: 'string true', options: { payload: { enabled: 'true' } } },
    { name: 'number 1', options: { payload: { enabled: 1 } } },
    { name: 'null', options: { payload: { enabled: null } } },
    { name: 'extra key', options: { payload: { enabled: true, extra: 1 } } },
    { name: 'malformed JSON', options: { payload: '{bad', headers: { 'content-type': 'application/json' } } },
    { name: 'wrong content type', options: { payload: 'enabled=true', headers: { 'content-type': 'text/plain' } } },
  ];
  for (const { name, options } of bad) {
    const res = await server.inject({ method: 'POST', url: '/conformance/storage-fault', ...options });
    assert.equal(res.statusCode, 400, `${name}: ${res.body}`);
    assert.equal(controls!.enabled, false, `${name} must not change the fault state`);
  }
  // Also verify no change from the enabled state.
  await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: true } });
  const res = await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: 'false' } });
  assert.equal(res.statusCode, 400);
  assert.equal(controls!.enabled, true);
  await server.close();
  await store.close();
});

test('storage-fault wraps the store healthcheck without mutating it', async () => {
  const { server, store } = await app({ conformance: true });
  await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: true } });
  await assert.doesNotReject(store.healthcheck());
  const on = await server.inject('/ready');
  assert.equal(on.statusCode, 503);
  await server.inject({ method: 'POST', url: '/conformance/storage-fault', payload: { enabled: false } });
  await assert.doesNotReject(store.healthcheck());
  await server.close();
  await store.close();
});
