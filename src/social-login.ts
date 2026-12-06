/**
 * Social login: browser redirect, callback guards (T-06 ticket 4/6) and the
 * code exchange against the configured provider (ticket 5/6).
 *
 * Outbound calls are bounded: net-guard address checks, short timeouts, no
 * redirects and byte caps. Upstream bodies never reach the client. In
 * conformance mode the provider's origin must equal the runner-owned mock IdP
 * origin, so a stolen code can never be sent to a live provider.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { SocialProviders, SocialProviderConfig } from './config.js';
import type { Random } from './ports.js';
import { assertPublicHost } from './net-guard.js';

export const SOCIAL_STATE_COOKIE = 'oauth2_social_state';
/** Signed cookie holding the established application login session. */
export const SOCIAL_LOGIN_COOKIE = 'oauth2_login';
const COOKIE_TTL_SECONDS = 300;
const LOGIN_TTL_SECONDS = 3600;
const STATE_BYTES = 32;
const SIGNING_CONTEXT = 'oauth2-social-login-state-v1';
const LOGIN_SIGNING_CONTEXT = 'oauth2-login-session-v1';
const UPSTREAM_TIMEOUT_MS = 2000;
const UPSTREAM_MAX_BYTES = 64 * 1024;

interface StatePayload {
  p: string;
  s: string;
  v: string;
  e: number;
  r?: string;
}

interface LoginPayload {
  sub: string;
  p: string;
  e: number;
}

export interface SocialLoginOptions {
  providers: SocialProviders;
  secret: string;
  random: Random;
  /** Canonical issuer used to build the provider redirect_uri. */
  issuer: string;
  /** Injectable for tests; defaults to wall clock seconds. */
  now?: () => number;
  /** Optional per-route cap on social login requests (requests per 60s), applied by buildServer. */
  rateLimit?: { max: number; timeWindow: number };
  /**
   * Conformance-mode origin allow-list for outbound provider calls. When set,
   * every auth/token/userinfo URL must be on exactly this origin.
   */
  allowedProviderOrigin?: string | undefined;
  /** Test seam: upstream timeout in milliseconds. */
  timeoutMs?: number;
}

const fail = (reply: FastifyReply, status: number, error: string) =>
  reply.status(status).send({ error });

/** Own-property lookup only: URL names like __proto__ must not resolve to Object.prototype. */
const lookup = (providers: SocialProviders, name: string) =>
  Object.hasOwn(providers, name) ? providers[name] : undefined;

function sign(payload: string, key: Buffer): string {
  return createHmac('sha256', key).update(payload).digest('base64url');
}

function encode(payload: StatePayload, key: Buffer): string {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  return `${body}.${sign(body, key)}`;
}

function decode(raw: string | undefined, key: Buffer, now: number): StatePayload | null {
  if (typeof raw !== 'string') return null;
  const [body, mac, extra] = raw.split('.');
  if (!body || !mac || extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(body) || !/^[A-Za-z0-9_-]+$/.test(mac)) return null;
  const expected = Buffer.from(sign(body, key));
  const given = Buffer.from(mac);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (typeof parsed !== 'object' || parsed === null) return null;
  const { p, s, v, e, r } = parsed as Partial<StatePayload>;
  if (typeof p !== 'string' || typeof s !== 'string' || typeof v !== 'string' || typeof e !== 'number') return null;
  if (!Number.isSafeInteger(e) || e <= now) return null;
  if (r !== undefined && (typeof r !== 'string' || !isSafeReturnTo(r))) return null;
  return { p, s, v, e, ...(typeof r === 'string' ? { r } : {}) };
}

/**
 * Only a same-origin absolute path may follow login: one leading slash, no
 * second slash, no backslash (in any position), no scheme or authority.
 * This rejects `https://attacker.example/`, `//attacker.example`, `/\attacker`
 * and encoded variants that a browser or framework might normalise.
 */
export function isSafeReturnTo(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.startsWith('//') || raw.includes('\\')) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) return false;
  try {
    const url = new URL(raw, 'http://localhost');
    return url.origin === 'http://localhost' && url.pathname.startsWith('/') && !url.pathname.startsWith('//');
  } catch {
    return false;
  }
}

/** Normalise a caller-supplied return_to, falling back to the profile page. */
function returnTo(raw: unknown): string {
  return isSafeReturnTo(raw) ? raw : '/profile';
}

function cookieValue(header: string | undefined, name: string): string | undefined {
  if (typeof header !== 'string') return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

const clearCookie = (reply: FastifyReply, secure: boolean) =>
  reply.header('set-cookie', `${SOCIAL_STATE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}; Max-Age=0`);

/** Encode a signed login-session value. Never carries provider credentials. */
export function encodeLoginSession(sub: string, provider: string, secret: string, now: number): string {
  const key = createHmac('sha256', secret).update(LOGIN_SIGNING_CONTEXT).digest();
  const body = Buffer.from(JSON.stringify({ sub, p: provider, e: now + LOGIN_TTL_SECONDS } satisfies LoginPayload), 'utf8').toString('base64url');
  return `${body}.${sign(body, key)}`;
}

/** Decode and verify a login-session cookie; null when absent/expired/tampered. */
export function decodeLoginSession(raw: string | undefined, secret: string, now: number): LoginPayload | null {
  if (typeof raw !== 'string') return null;
  const key = createHmac('sha256', secret).update(LOGIN_SIGNING_CONTEXT).digest();
  const [body, mac, extra] = raw.split('.');
  if (!body || !mac || extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(body) || !/^[A-Za-z0-9_-]+$/.test(mac)) return null;
  const expected = Buffer.from(sign(body, key));
  const given = Buffer.from(mac);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
  if (typeof parsed !== 'object' || parsed === null) return null;
  const { sub, p, e } = parsed as Partial<LoginPayload>;
  if (typeof sub !== 'string' || sub === '' || typeof p !== 'string' || typeof e !== 'number') return null;
  if (!Number.isSafeInteger(e) || e <= now) return null;
  return { sub, p, e };
}

/** Opaque upstream failure: never expose a status, URL, body or token to the caller. */
class UpstreamError extends Error {
  constructor() { super('upstream social login failure'); }
}

/** Read a response with a byte cap; no redirects are followed by guardedFetch. */
async function readBounded(res: Response): Promise<string> {
  if (!res.body) throw new UpstreamError();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > UPSTREAM_MAX_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new UpstreamError();
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  return new TextDecoder().decode(bytes);
}

async function guardedFetch(url: URL, init: RequestInit, timeoutMs: number): Promise<Response> {
  await assertPublicHost(url.hostname);
  if (url.username !== '' || url.password !== '' || url.hash !== '' || !['https:', 'http:'].includes(url.protocol)) {
    throw new UpstreamError();
  }
  try {
    return await fetch(url, {
      ...init,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { accept: 'application/json', ...init.headers },
    });
  } catch {
    throw new UpstreamError();
  }
}

/** Ensure an endpoint is on the conformance mock origin when one is configured. */
function endpoint(raw: string | null, allowedOrigin: string | undefined): URL {
  if (raw === null) throw new UpstreamError();
  let url: URL;
  try { url = new URL(raw); } catch { throw new UpstreamError(); }
  if (allowedOrigin !== undefined && url.origin !== new URL(allowedOrigin).origin) throw new UpstreamError();
  return url;
}

interface ExchangeResult { sub: string }

/** Exchange the one-time code for a bearer and fetch verified claims. */
async function exchangeCode(
  config: SocialProviderConfig,
  code: string,
  verifier: string,
  callback: string,
  allowedOrigin: string | undefined,
  timeoutMs: number,
): Promise<ExchangeResult> {
  const tokenUrl = endpoint(config.tokenUrl, allowedOrigin);
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: callback,
    client_id: config.clientId ?? '',
    client_secret: config.clientSecret ?? '',
    code_verifier: verifier,
  });
  const tokenResponse = await guardedFetch(tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
  }, timeoutMs);
  if (!tokenResponse.ok) throw new UpstreamError();
  let tokenBody: unknown;
  try { tokenBody = JSON.parse(await readBounded(tokenResponse)); } catch { throw new UpstreamError(); }
  if (typeof tokenBody !== 'object' || tokenBody === null) throw new UpstreamError();
  const accessToken = (tokenBody as Record<string, unknown>).access_token;
  if (typeof accessToken !== 'string' || accessToken === '') throw new UpstreamError();

  const userinfoUrl = endpoint(config.userinfoUrl, allowedOrigin);
  const userinfoResponse = await guardedFetch(userinfoUrl, {
    method: 'GET', headers: { authorization: `Bearer ${accessToken}` },
  }, timeoutMs);
  if (!userinfoResponse.ok) throw new UpstreamError();
  let claims: unknown;
  try { claims = JSON.parse(await readBounded(userinfoResponse)); } catch { throw new UpstreamError(); }
  if (typeof claims !== 'object' || claims === null) throw new UpstreamError();
  const sub = (claims as Record<string, unknown>).sub;
  if (typeof sub !== 'string' || sub === '') throw new UpstreamError();
  return { sub };
}

/** Register GET /auth/login/:provider, GET /auth/callback/:provider and GET /profile. */
export function registerSocialLoginRoutes(app: FastifyInstance, options: SocialLoginOptions): void {
  const key = createHmac('sha256', options.secret).update(SIGNING_CONTEXT).digest();
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  // The cookie's expiry alone cannot prevent a caller from replaying a copied
  // value, so consumed states are also tracked process-locally until the
  // cookie TTL elapses. Every callback with a valid session consumes its state.
  const consumed = new Map<string, number>();
  const secure = new URL(options.issuer).protocol === 'https:';
  const cookieAttrs = `Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
  const routeOpts = options.rateLimit ? { config: { rateLimit: options.rateLimit } } : {};
  const timeoutMs = options.timeoutMs ?? UPSTREAM_TIMEOUT_MS;

  app.get('/auth/login/:provider', routeOpts, async (req, reply) => {
    const { provider } = req.params as { provider: string };
    const config = lookup(options.providers, provider);
    if (!config) return fail(reply, 400, 'invalid_request');
    if (!config.configured || !config.authorizeUrl || !config.clientId) return fail(reply, 400, 'provider_not_configured');

    const state = options.random.token(STATE_BYTES);
    const verifier = options.random.token(STATE_BYTES);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const query = req.query as { return_to?: unknown };
    const payload: StatePayload = {
      p: provider, s: state, v: verifier, e: now() + COOKIE_TTL_SECONDS, r: returnTo(query.return_to),
    };
    reply.header(
      'set-cookie',
      `${SOCIAL_STATE_COOKIE}=${encode(payload, key)}; ${cookieAttrs}; Max-Age=${COOKIE_TTL_SECONDS}`,
    );

    const target = new URL(config.authorizeUrl);
    target.searchParams.set('client_id', config.clientId);
    target.searchParams.set('response_type', 'code');
    // Preserve any path component in the issuer when building the callback URL.
    const callback = new URL(`auth/callback/${encodeURIComponent(provider)}`, `${options.issuer.replace(/\/$/, '')}/`);
    target.searchParams.set('redirect_uri', callback.toString());
    target.searchParams.set('scope', 'openid profile email');
    target.searchParams.set('state', state);
    target.searchParams.set('code_challenge', challenge);
    target.searchParams.set('code_challenge_method', 'S256');
    return reply.status(302).header('location', target.toString()).send();
  });

  app.get('/auth/callback/:provider', routeOpts, async (req, reply) => {
    const { provider } = req.params as { provider: string };
    // Provider support is checked first: an unsupported provider is invalid_request
    // regardless of the state or session presented.
    if (!lookup(options.providers, provider)) return fail(reply, 400, 'invalid_request');

    const payload = decode(cookieValue(req.headers.cookie, SOCIAL_STATE_COOKIE), key, now());
    const query = req.query as { code?: unknown; state?: unknown };
    const state = typeof query.state === 'string' ? query.state : null;

    // Single-use: any callback carrying a session clears the bound state, even
    // when a guard below rejects it. A copied cookie cannot resurrect it.
    if (payload) {
      clearCookie(reply, secure);
      const fingerprint = sign(payload.s, key);
      for (const [value, expires] of consumed) if (expires <= now()) consumed.delete(value);
      if (consumed.has(fingerprint)) return fail(reply, 403, 'access_denied');
      consumed.set(fingerprint, payload.e);
    }

    if (!payload) return fail(reply, 403, 'access_denied');
    if (state === null || state.length !== payload.s.length || !timingSafeEqual(Buffer.from(state), Buffer.from(payload.s))) {
      return fail(reply, 403, 'access_denied');
    }
    if (payload.p !== provider) return fail(reply, 400, 'invalid_request');
    const code = typeof query.code === 'string' ? query.code : '';
    if (code === '') return fail(reply, 400, 'invalid_request');

    const config = lookup(options.providers, provider)!;
    if (!config.configured || !config.tokenUrl || !config.userinfoUrl) return fail(reply, 400, 'provider_not_configured');
    const callback = new URL(`auth/callback/${encodeURIComponent(provider)}`, `${options.issuer.replace(/\/$/, '')}/`).toString();
    let identity: ExchangeResult;
    try {
      identity = await exchangeCode(config, code, payload.v, callback, options.allowedProviderOrigin, timeoutMs);
    } catch {
      // Upstream status/body/credentials are deliberately never surfaced.
      return fail(reply, 502, 'upstream_unavailable');
    }
    const subject = `${provider}:${identity.sub}`;
    const loginCookie = encodeLoginSession(subject, provider, options.secret, now());
    const destination = payload.r ?? '/profile';
    return reply
      .header('set-cookie', [`${SOCIAL_LOGIN_COOKIE}=${loginCookie}; ${cookieAttrs}; Max-Age=${LOGIN_TTL_SECONDS}`])
      .status(302)
      .header('location', destination)
      .send();
  });

  // Minimal application login surface: only an established social-login
  // session can read /profile; everyone else is sent back to the login page.
  app.get('/profile', async (req, reply) => {
    const session = decodeLoginSession(cookieValue(req.headers.cookie, SOCIAL_LOGIN_COOKIE), options.secret, now());
    if (!session) return reply.status(302).header('location', '/auth/login').send();
    return reply.status(200).send({ sub: session.sub, provider: session.p });
  });
}
