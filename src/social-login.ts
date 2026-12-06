/**
 * Social login initiation and callback guards (T-06 ticket 4/6).
 *
 * Only the browser-facing half of the dance lives here: the redirect to the
 * provider, the short-lived signed state cookie, and the callback checks that
 * must run before any code exchange. Ticket 5 replaces the documented 501
 * placeholder with the actual provider token/userinfo round trip.
 *
 * No outbound provider call is made from this module: authorize URLs are only
 * placed in a Location header and never followed by the server.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { SocialProviders } from './config.js';
import type { Random } from './ports.js';

export const SOCIAL_STATE_COOKIE = 'oauth2_social_state';
const COOKIE_TTL_SECONDS = 300;
const STATE_BYTES = 32;
const SIGNING_CONTEXT = 'oauth2-social-login-state-v1';

interface StatePayload {
  p: string;
  s: string;
  v: string;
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
  const { p, s, v, e } = parsed as Partial<StatePayload>;
  if (typeof p !== 'string' || typeof s !== 'string' || typeof v !== 'string' || typeof e !== 'number') return null;
  if (!Number.isSafeInteger(e) || e <= now) return null;
  return { p, s, v, e };
}

function cookieValue(header: string | undefined): string | undefined {
  if (typeof header !== 'string') return undefined;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === SOCIAL_STATE_COOKIE) return part.slice(eq + 1).trim();
  }
  return undefined;
}

const clearCookie = (reply: FastifyReply, secure: boolean) =>
  reply.header('set-cookie', `${SOCIAL_STATE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}; Max-Age=0`);

/** Register GET /auth/login/:provider and GET /auth/callback/:provider. */
export function registerSocialLoginRoutes(app: FastifyInstance, options: SocialLoginOptions): void {
  const key = createHmac('sha256', options.secret).update(SIGNING_CONTEXT).digest();
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  // The cookie's expiry alone cannot prevent a caller from replaying a copied
  // value, so consumed states are also tracked process-locally until the
  // cookie TTL elapses. Ticket 5 keeps this single-use rule in the store.
  const consumed = new Map<string, number>();
  const secure = new URL(options.issuer).protocol === 'https:';
  const cookieAttrs = `Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
  const routeOpts = options.rateLimit ? { config: { rateLimit: options.rateLimit } } : {};

  app.get('/auth/login/:provider', routeOpts, async (req, reply) => {
    const { provider } = req.params as { provider: string };
    const config = lookup(options.providers, provider);
    if (!config) return fail(reply, 400, 'invalid_request');
    if (!config.configured || !config.authorizeUrl || !config.clientId) return fail(reply, 400, 'provider_not_configured');

    const state = options.random.token(STATE_BYTES);
    const verifier = options.random.token(STATE_BYTES);
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const payload = encode({ p: provider, s: state, v: verifier, e: now() + COOKIE_TTL_SECONDS }, key);
    reply.header(
      'set-cookie',
      `${SOCIAL_STATE_COOKIE}=${payload}; ${cookieAttrs}; Max-Age=${COOKIE_TTL_SECONDS}`,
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

    const payload = decode(cookieValue(req.headers.cookie), key, now());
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

    // Checks above run before any exchange. Ticket 5 replaces this placeholder.
    return fail(reply, 501, 'not_implemented');
  });
}
