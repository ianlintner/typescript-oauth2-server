import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPair, exportPKCS8 } from 'jose';
import { hashClientSecret } from '../src/client-auth.js';
import {
  buildFrontchannelLogoutPage, escapeHtmlAttribute, type FrontchannelPageClient,
} from '../src/frontchannel-logout.js';
import type { Clock } from '../src/ports.js';
import { cryptoRandom } from '../src/runtime.js';
import { InMemorySessionParticipation } from '../src/session.js';
import { createJoseSigner } from '../src/signer.js';
import { SqliteStore } from '../src/sqlite-store.js';
import { buildServer } from '../src/server.js';

const ISSUER = 'http://localhost:8080';
const SID = 'sid-abc';
const NONCE = 'nonce-value-0123456789';
const FC_URI = 'http://127.0.0.1:8099/frontchannel-logout';
const IDLE_URI = 'http://127.0.0.1:8099/frontchannel-logout-idle';
const PLR = 'https://client.example/logged-out';

function client(uri: string | null, sessionRequired = true): FrontchannelPageClient {
  return { frontchannelLogoutUri: uri, frontchannelLogoutSessionRequired: sessionRequired };
}

const HTML_ENTITIES: Record<string, string> = {
  '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&#39;': "'",
};

function iframeSrcs(html: string): string[] {
  // Match the contract's frontchannel-capture helper: entity-decode the
  // attribute value once before parsing it as a URL. A single regex pass with
  // a lookup callback avoids chained replacements feeding '&' into each other
  // (CodeQL js/double-escaping) and preserves literal `&lt;`-style text.
  return [...html.matchAll(/<iframe\b[^>]*\bsrc\s*=\s*"([^"]*)"/gi)].map(
    (m) => m[1]!.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => HTML_ENTITIES[entity]!),
  );
}

// -- pure page builder -------------------------------------------------------

test('iframeSrcs decodes HTML entities exactly once (no double unescape)', () => {
  const html = '<iframe src="http://127.0.0.1:8099/fc?x=&amp;lt;tag&amp;gt;"></iframe>';
  assert.deepEqual(iframeSrcs(html), ['http://127.0.0.1:8099/fc?x=&lt;tag&gt;']);
});

test('buildFrontchannelLogoutPage renders one hidden iframe per client with iss and sid query params', () => {
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE,
    clients: [client(`${FC_URI}?existing=1`), client('https://rp.example/second-fc')],
  });
  const srcs = iframeSrcs(page.body);
  assert.equal(srcs.length, 2);
  const first = new URL(srcs[0]!);
  assert.equal(first.origin, 'http://127.0.0.1:8099');
  assert.equal(first.searchParams.get('existing'), '1');
  assert.equal(first.searchParams.get('iss'), ISSUER);
  assert.equal(first.searchParams.get('sid'), SID);
  assert.equal(new URL(srcs[1]!).searchParams.get('sid'), SID, 'the second session-required client also gets sid');
  assert.match(page.body, /<iframe[^>]*\bhidden\b[^>]*>/, 'iframes are hidden');
  assert.match(page.body, /sandbox="allow-scripts allow-same-origin"/);
  assert.match(page.contentSecurityPolicy, /frame-src http:\/\/127\.0\.0\.1:8099 https:\/\/rp\.example/);
  assert.match(page.contentSecurityPolicy, /default-src 'none'/);
  assert.match(page.contentSecurityPolicy, /base-uri 'none'/);
  assert.equal(page.cacheControl, 'no-store');
});

test('sid is only added when frontchannel_logout_session_required is true and a sid is known', () => {
  const notRequired = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE, clients: [client(FC_URI, false)],
  });
  assert.equal(new URL(iframeSrcs(notRequired.body)[0]!).searchParams.get('sid'), null);
  assert.equal(new URL(iframeSrcs(notRequired.body)[0]!).searchParams.get('iss'), ISSUER);

  const noSid = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: null, nonce: NONCE, clients: [client(FC_URI, true)],
  });
  assert.equal(new URL(iframeSrcs(noSid.body)[0]!).searchParams.get('sid'), null);
});

test('clients without a registered frontchannel_logout_uri are skipped', () => {
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE,
    clients: [client(null), client(undefined as unknown as string | null), client(FC_URI)],
  });
  assert.equal(iframeSrcs(page.body).length, 1);
  assert.match(iframeSrcs(page.body)[0]!, /^http:\/\/127\.0\.0\.1:8099\/frontchannel-logout/);
});

test('redirect_url_is_json_encoded_not_raw', () => {
  const evil = 'https://rp.example/done?x=</script><script>alert(1)</script>';
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE, clients: [client(FC_URI)], redirectTarget: evil,
  });
  assert.ok(page.body.includes('window.location.href'), 'redirect script present');
  const encoded = JSON.stringify(evil).replace(/</g, '\\u003C').replace(/\//g, '\\/');
  assert.ok(page.body.includes(encoded), `body must carry the JSON-escaped URL: ${encoded}`);
  assert.equal(page.body.includes(evil), false, 'raw redirect URL must never appear');
  assert.equal(page.body.includes('</script><script>'), false);
});

test('redirect_url_does_not_allow_script_breakout', () => {
  const evil = 'https://rp.example/done?x=</script><script>alert(1)</script>';
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE, clients: [client(FC_URI)], redirectTarget: evil,
  });
  assert.equal(page.body.split('</script>').length - 1, 1, 'exactly one closing script tag: our own');
  assert.equal(page.body.includes('<script>'), false, 'no raw opening tag from the redirect URL');
});

test('no redirect target means no redirect script at all', () => {
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE, clients: [client(FC_URI)],
  });
  assert.equal(page.body.includes('window.location.href'), false);
  assert.match(page.contentSecurityPolicy, /script-src 'nonce-/, 'nonce-scoped script-src even with no script');
});

test('the inline script carries the same nonce as the CSP header', () => {
  const page = buildFrontchannelLogoutPage({
    issuer: ISSUER, sid: SID, nonce: NONCE, clients: [client(FC_URI)], redirectTarget: PLR,
  });
  assert.ok(page.body.includes(`nonce="${NONCE}"`), 'script tag nonce matches');
  assert.ok(page.contentSecurityPolicy.includes(`'nonce-${NONCE}'`));
});

test('escapeHtmlAttribute neutralises attribute breakout characters', () => {
  assert.equal(
    escapeHtmlAttribute(`a"b<c>d&e'f`),
    'a&quot;b&lt;c&gt;d&amp;e&#39;f',
  );
});

// -- HTTP-level behaviour ----------------------------------------------------

async function setup() {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const signer = await createJoseSigner(await exportPKCS8(pair.privateKey), 'k1');
  const store = new SqliteStore(':memory:');
  await store.init();
  const secretHash = await hashClientSecret('test-only-secret');
  await store.saveClient({
    clientId: 'conf', clientSecretHash: secretHash, redirectUris: ['https://client.example/callback'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    postLogoutRedirectUris: [PLR],
    frontchannelLogoutUri: FC_URI, frontchannelLogoutSessionRequired: true,
  });
  await store.saveClient({
    clientId: 'idle', clientSecretHash: secretHash, redirectUris: ['https://idle.example/callback'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    frontchannelLogoutUri: IDLE_URI,
  });
  await store.saveClient({
    clientId: 'plain', clientSecretHash: secretHash, redirectUris: ['https://plain.example/callback'],
    grantTypes: ['authorization_code'], scopes: ['openid'], enabled: true,
    postLogoutRedirectUris: [PLR],
  });
  const clock: Clock = { now: () => 1_000_000 };
  const participation = new InMemorySessionParticipation();
  let ended = 0;
  const server = buildServer({
    store, signer, clock, random: cryptoRandom, issuer: ISSUER,
    authenticate: async () => 'alice',
    endSession: () => { ended += 1; },
    sessionId: () => SID,
    sessionParticipation: participation,
  });
  return {
    server, signer, participation, ended: () => ended,
    hint: () => signer.sign({ iss: ISSUER, sub: 'alice', aud: 'conf', sid: SID, iat: 1_000_000, exp: 2_000_000 }),
  };
}

type Sut = Awaited<ReturnType<typeof setup>>;

function logout(s: Sut, params: Record<string, string>) {
  return s.server.inject({ method: 'GET', url: `/oauth/logout?${new URLSearchParams(params)}` });
}

test('GET /oauth/logout renders front-channel iframes only for session participants', async () => {
  const s = await setup();
  s.participation.record(SID, 'conf');
  const res = await logout(s, { id_token_hint: await s.hint() });
  assert.equal(res.statusCode, 200);
  assert.match(res.headers['content-type'] as string, /text\/html/);
  assert.equal(res.headers['cache-control'], 'no-store');
  assert.ok(res.headers['content-security-policy']);
  const srcs = iframeSrcs(res.body);
  assert.equal(srcs.length, 1);
  const src = new URL(srcs[0]!);
  assert.equal(src.searchParams.get('iss'), ISSUER);
  assert.equal(src.searchParams.get('sid'), SID);
  assert.equal(res.body.includes(IDLE_URI), false, 'idle registered client must not get an iframe');
  assert.equal(s.ended(), 1);
});

test('discovery advertises both front-channel logout flags', async () => {
  const s = await setup();
  for (const path of ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server']) {
    const doc = (await s.server.inject({ method: 'GET', url: path })).json() as Record<string, unknown>;
    assert.equal(doc.end_session_endpoint, `${ISSUER}/oauth/logout`, path);
    assert.equal(doc.frontchannel_logout_supported, true, path);
    assert.equal(doc.frontchannel_logout_session_supported, true, path);
  }
});

test('an unregistered post_logout_redirect_uri is rejected before any front-channel page renders', async () => {
  const s = await setup();
  s.participation.record(SID, 'conf');
  const res = await logout(s, {
    id_token_hint: await s.hint(), post_logout_redirect_uri: `${PLR}/extra`, state: 's',
  });
  assert.equal(res.statusCode, 400);
  assert.equal((res.json() as { error?: string }).error, 'invalid_request');
  assert.equal(res.body.includes('<iframe'), false);
  assert.equal(s.ended(), 0, 'the session is untouched on a rejected redirect');
  assert.deepEqual(s.participation.clientsFor(SID), ['conf']);
});

test('a valid redirect is embedded safely in the 200 front-channel page, not a 302', async () => {
  const s = await setup();
  s.participation.record(SID, 'conf');
  const evil = 'https://client.example/logged-out?x=</script><script>alert(1)</script>';
  // Registration is exact-match, so use the registered URI with a benign extra
  // query parameter appended by the server (state) for the breakout assertion.
  const res = await logout(s, { id_token_hint: await s.hint(), post_logout_redirect_uri: evil, state: 's' });
  assert.equal(res.statusCode, 400, 'unregistered malicious redirect is rejected before render');
  assert.equal(res.body.includes('window.location.href'), false);

  const ok = await logout(s, { id_token_hint: await s.hint(), post_logout_redirect_uri: PLR, state: 's=1&state=evil' });
  assert.equal(ok.statusCode, 200);
  assert.ok(ok.body.includes('window.location.href'), 'redirect deferred until after iframes load');
  const target = new URL(`${PLR}?state=${encodeURIComponent('s=1&state=evil')}`).toString();
  assert.ok(ok.body.includes(JSON.stringify(target).replace(/</g, '\\u003C').replace(/\//g, '\\/')));
  assert.equal(ok.body.split('</script>').length - 1, 1);
});

test('with no front-channel participant the ticket-2 302/200 behaviour is unchanged', async () => {
  const s = await setup();
  s.participation.record(SID, 'plain');
  const redirect = await logout(s, { id_token_hint: await s.hint(), post_logout_redirect_uri: PLR, state: 'ok' });
  assert.equal(redirect.statusCode, 302);
  assert.equal(new URL(redirect.headers.location as string).searchParams.get('state'), 'ok');
  assert.equal(redirect.body.includes('<iframe'), false);

  const s2 = await setup();
  s2.participation.record(SID, 'plain');
  const plain = await logout(s2, { id_token_hint: await s2.hint() });
  assert.equal(plain.statusCode, 200);
  assert.match(plain.headers['content-type'] as string, /text\/plain/);
  assert.equal(plain.body, 'logged out');
});
