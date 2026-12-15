import assert from 'node:assert/strict';
import { beforeEach, test } from 'node:test';
import { candidateKeys, clearJwksCache, fetchJwks, setJwksNetGuard, validateJwksUri } from '../src/jwks.js';
import { isPublicAddress } from '../src/net-guard.js';
import type { Jwks } from '../src/ports.js';

// Default for this file: names resolve to a public address (no real DNS).
setJwksNetGuard({ resolver: async () => [{ address: '203.0.113.10', family: 4 }] });

// Failed attempts are rate-limited per URI, so tests sharing a URL start from a clean cache.
beforeEach(() => clearJwksCache());

/** Run `fn` with a fetch spy; returns the number of fetch calls. */
async function withFetchSpy(body: string, fn: () => Promise<unknown>): Promise<{ calls: number; error?: unknown }> {
  const prev = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => { calls += 1; return new Response(body, { status: 200 }); }) as typeof fetch;
  try {
    await fn();
    return { calls };
  } catch (error) {
    return { calls, error };
  } finally {
    globalThis.fetch = prev;
    clearJwksCache();
  }
}

test('fetchJwks refuses a loopback literal without fetching', async () => {
  const r = await withFetchSpy('{"keys":[]}', () => fetchJwks('https://127.0.0.1:9443/jwks.json'));
  assert.ok(r.error);
  assert.equal(r.calls, 0);
});

test('fetchJwks refuses a name that resolves to a private address', async () => {
  setJwksNetGuard({ resolver: async () => [{ address: '10.0.0.7', family: 4 }] });
  try {
    const r = await withFetchSpy('{"keys":[]}', () => fetchJwks('https://idp.internal.example/jwks.json'));
    assert.ok(r.error);
    assert.equal(r.calls, 0);
  } finally {
    setJwksNetGuard({ resolver: async () => [{ address: '203.0.113.10', family: 4 }] });
  }
});

test('fetchJwks refuses when any resolved address is non-public', async () => {
  setJwksNetGuard({ resolver: async () => [{ address: '203.0.113.10', family: 4 }, { address: '::1', family: 6 }] });
  try {
    const r = await withFetchSpy('{"keys":[]}', () => fetchJwks('https://idp.mixed.example/jwks.json'));
    assert.ok(r.error);
    assert.equal(r.calls, 0);
  } finally {
    setJwksNetGuard({ resolver: async () => [{ address: '203.0.113.10', family: 4 }] });
  }
});

test('fetchJwks still fetches a public address', async () => {
  const r = await withFetchSpy('{"keys":[]}', () => fetchJwks('https://idp.example/jwks.json'));
  assert.equal(r.error, undefined);
  assert.equal(r.calls, 1);
});

test('a forced refresh is limited to one outbound fetch per URI per window', async () => {
  const r = await withFetchSpy('{"keys":[]}', async () => {
    await fetchJwks('https://idp.example/jwks.json');
    for (let i = 0; i < 5; i++) await fetchJwks('https://idp.example/jwks.json', true);
  });
  assert.equal(r.error, undefined);
  assert.equal(r.calls, 1); // initial fetch only: forced refreshes within the cooldown are served from cache
});

test('isPublicAddress classifies ranges', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '64:ff9b::a00:1', 'not-an-ip']) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
  for (const ip of ['8.8.8.8', '203.0.113.10', '172.32.0.1', '2606:4700:4700::1111', '::ffff:8.8.8.8']) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
});

test('validateJwksUri rejects non-public literals, including numeric forms', () => {
  for (const uri of ['https://127.0.0.1/j', 'https://[::1]/j', 'https://169.254.169.254/j', 'https://10.0.0.5/j', 'https://2130706433/j', 'https://0x7f.1/j', 'https://[::ffff:10.0.0.1]/j']) {
    assert.throws(() => validateJwksUri(uri), /non-public|valid URL/, uri);
  }
  assert.doesNotThrow(() => validateJwksUri('https://203.0.113.10/j'));
  assert.doesNotThrow(() => validateJwksUri('https://idp.example/j'));
});

test('candidateKeys skips null and non-object entries and still returns valid keys', () => {
  const jwks: Jwks = {
    keys: [
      { kty: 'EC', crv: 'P-256', x: 'a', y: 'b', kid: 'k1', alg: 'ES256' },
      null,
      'not-a-key',
      42,
      { kty: 'RSA', n: '..', e: 'AQAB', kid: 'r1', alg: 'RS256' },
    ],
  } as unknown as Jwks;
  // ES256 -> kty EC -> only the first key survives; null/non-objects are skipped.
  const out = candidateKeys(jwks, 'ES256', undefined);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.kid, 'k1');
  // RS256 -> kty RSA -> only the RSA key survives.
  assert.equal(candidateKeys(jwks, 'RS256', undefined).length, 1);
});

test('candidateKeys requires an algorithm-bound public AKP with verify usage', () => {
  const alg = 'ML-DSA-65';
  const key = { kty: 'AKP', alg, kid: 'pq', pub: Buffer.alloc(1952).toString('base64url'), key_ops: ['verify'] };
  const invalid = [
    { alg: undefined }, { alg: 'ML-DSA-44' }, { pub: undefined }, { pub: 'AA' }, { pub: `${key.pub}=` },
    { priv: 'private' }, { d: 'private' }, { key_ops: [] }, { key_ops: 'verify' }, { use: 'enc' }, { kid: 'other' },
  ].map((changes) => ({ ...key, ...changes }));
  const matches = candidateKeys({ keys: [...invalid, key] }, alg, 'pq');
  assert.equal(matches.length, 1);
  assert.equal(matches[0], key);
  for (const [name, kty] of [['RS256', 'RSA'], ['PS256', 'RSA'], ['ES256', 'EC']] as const) {
    assert.equal(candidateKeys({ keys: [{ kty }] }, name, undefined).length, 1);
  }
});

test('fetchJwks rejects a redirect rather than following it', async () => {
  const prev = globalThis.fetch;
  globalThis.fetch = (async () => new Response(null, { status: 302, headers: { location: 'http://evil.example/jwks.json' } })) as typeof fetch;
  try {
    await assert.rejects(fetchJwks('https://idp.example/jwks.json'), /redirected/);
  } finally {
    globalThis.fetch = prev;
  }
});

test('fetchJwks aborts the fetch on an early exit so the connection is released', async () => {
  const prev = globalThis.fetch;
  let captured: AbortSignal | undefined;
  globalThis.fetch = (async (_url: string, init?: RequestInit) => {
    captured = init?.signal ?? undefined;
    return new Response(null, { status: 302, headers: { location: 'http://evil.example/jwks.json' } });
  }) as typeof fetch;
  try {
    await assert.rejects(fetchJwks('https://idp.example/jwks.json'), /redirected/);
    // The cleanup must abort the controller (not just clear the timeout) so a
    // streaming/failed response's connection is released on every early exit.
    assert.equal(captured?.aborted, true);
  } finally {
    globalThis.fetch = prev;
  }
});

test('fetchJwks aborts as soon as the body exceeds 128 KiB', async () => {
  const prev = globalThis.fetch;
  // A chunked body without content-length that streams more than the cap.
  const big = new Uint8Array(129 * 1024).fill(0x41); // 129 KiB of 'A'
  globalThis.fetch = (async () => new Response(new ReadableStream({
    start(controller) {
      controller.enqueue(big);
      controller.close();
    },
  }), { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch;
  try {
    await assert.rejects(fetchJwks('https://idp.example/jwks.json'), /too large/);
  } finally {
    globalThis.fetch = prev;
  }
});

test('fetchJwks succeeds for a small valid document and strips null keys', async () => {
  const prev = globalThis.fetch;
  const body = JSON.stringify({ keys: [{ kty: 'EC', kid: 'k1' }, null, 'x'] });
  globalThis.fetch = (async () => new Response(body, { status: 200, headers: { 'content-type': 'application/json' } })) as typeof fetch;
  try {
    const jwks = await fetchJwks('https://idp.example/jwks.json');
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0]!.kid, 'k1');
  } finally {
    globalThis.fetch = prev;
  }
});