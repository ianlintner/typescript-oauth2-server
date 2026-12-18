import { randomBytes, timingSafeEqual } from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Clock } from '../ports.js';
import { createConsentDecider, MAX_AGE_REPLAY_MARKER, type UserClaims } from '../oauth.js';
import type { SeedClient, SeedUser } from './seed.js';

export type TestLoginResult = { ok: true; sessionId: string } | { ok: false; error: 'invalid_credentials' | 'invalid_acr' };

/** Process-local test-login session registry for conformance mode only. */
export interface TestLoginRegistry {
  /** Verify seeded credentials; returns a fresh session id on success, or null. */
  login(username: string, password: string): string | null;
  loginWithAcr(username: string, password: string, acr?: string): TestLoginResult;
  acrFor(sessionId: string | null): string | null;
  /** Look up the username bound to a session id, or null. */
  usernameFor(sessionId: string | null): string | null;
  /** Epoch seconds the session logged in, or null. */
  authTimeFor(sessionId: string | null): number | null;
  /** Drop a session (logout). */
  end(sessionId: string | null): void;
  /** Seeded profile claims for a username, or null. */
  claimsFor(username: string): UserClaims | null;
  /** Opaque OP session id for a cookie (never the cookie value itself). */
  sessionIdFor(sessionId: string | null): string | null;
}

/** Adapt a test registry to the OAuthDeps.sessionId hook. */
export function makeTestSessionId(registry: TestLoginRegistry) {
  return (req: FastifyRequest): string | null => registry.sessionIdFor(sessionFrom(req));
}

export const SESSION_COOKIE = 'oauth2_test_session';
// The contract's core scenarios hardcode `with.loginPath: /auth/login` (the
// Rust reference path, shared by the Python port). The runner has no flag to
// override it, so the SUT test-login must live at /auth/login to be drivable.
export const LOGIN_PATH = '/auth/login';
/** Short-lived cookie carrying the authorize request to replay after test login. */
export const LOGIN_RETURN_COOKIE = 'oauth2_test_return_to';
const RETURN_TO_MAX_LENGTH = 2048; // encoded; keeps the cookie well under 4 KB

function cookieValue(request: FastifyRequest, name: string): string | null {
  const header = request.headers.cookie;
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    if (part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

function isSafeAuthorizePath(pathname: string): boolean {
  // Only a same-origin relative /oauth/authorize URL may be replayed: no
  // protocol-relative URL, no redirect to another endpoint or host.
  return pathname === '/oauth/authorize';
}

/**
 * Remember the request that sent an unauthenticated browser to the test login.
 * One-shot prompts are removed so the replay does not loop. The numeric
 * max_age is also removed (a fresh session already satisfies it), but a marker
 * is kept so auth_time remains REQUIRED on the replayed ID token.
 */
export function rememberLoginRequest(request: FastifyRequest, reply: FastifyReply): void {
  const raw = request.raw.url;
  if (raw === undefined || !raw.startsWith('/') || raw.startsWith('//')) return;
  let url: URL;
  try {
    url = new URL(raw, 'http://localhost');
  } catch {
    return;
  }
  if (!isSafeAuthorizePath(url.pathname)) return;
  const maxAgeRequested = url.searchParams.has('max_age');
  url.searchParams.delete('prompt');
  url.searchParams.delete('max_age');
  if (maxAgeRequested) url.searchParams.set(MAX_AGE_REPLAY_MARKER, '1');
  const replay = `${url.pathname}${url.search}`;
  const encoded = Buffer.from(replay, 'utf8').toString('base64url');
  if (encoded.length > RETURN_TO_MAX_LENGTH) return;
  reply.header('set-cookie', `${LOGIN_RETURN_COOKIE}=${encoded}; Path=/; HttpOnly; SameSite=Lax; Max-Age=120`);
}

/** Read back the validated replay URL, or null if absent/invalid. */
function returnToFrom(request: FastifyRequest): string | null {
  const encoded = cookieValue(request, LOGIN_RETURN_COOKIE);
  if (encoded === null || encoded.length === 0 || encoded.length > RETURN_TO_MAX_LENGTH) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  let replay: string;
  try {
    replay = Buffer.from(encoded, 'base64url').toString('utf8');
  } catch {
    return null;
  }
  if (!replay.startsWith('/') || replay.startsWith('//')) return null;
  if (!isSafeAuthorizePath(replay.split('?', 1)[0] ?? '')) return null;
  return replay;
}

function secureEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Extract the test-session cookie from a request, or null. */
export function sessionFrom(request: FastifyRequest): string | null {
  const header = request.headers.cookie;
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq < 0) continue;
    const key = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (key === SESSION_COOKIE) return value === '' ? null : value;
  }
  return null;
}

/**
 * Build a process-local test registry from the seed's users. Credentials are
 * accepted only for seeded identities and only while this registry exists (it
 * is never constructed off conformance mode), so seeded passwords are dead in
 * normal operation.
 */
export function createTestRegistry(users: SeedUser[], clock: Clock): TestLoginRegistry {
  const byName = new Map<string, SeedUser>();
  const profiles = new Map<string, UserClaims>();
  const sessions = new Map<string, { username: string; at: number; sid: string; acr: string | null }>();
  for (const user of users) {
    byName.set(user.username, user);
    profiles.set(user.username, { preferred_username: user.username, ...(user.email !== undefined ? { email: user.email } : {}) });
  }

  function loginWithAcr(username: string, password: string, acr?: string): TestLoginResult {
    const user = byName.get(username);
    if (!user || !secureEqual(user.password, password)) return { ok: false, error: 'invalid_credentials' };
    if (acr !== undefined && !user.acrLevels?.includes(acr)) return { ok: false, error: 'invalid_acr' };
    const sessionId = randomBytes(32).toString('base64url');
    const sid = randomBytes(32).toString('base64url');
    sessions.set(sessionId, { username, at: clock.now(), sid, acr: acr ?? user.acrLevels?.[0] ?? null });
    return { ok: true, sessionId };
  }
  return {
    loginWithAcr,
    login(username, password) {
      const result = loginWithAcr(username, password);
      return result.ok ? result.sessionId : null;
    },
    acrFor(sessionId) {
      return sessionId === null ? null : sessions.get(sessionId)?.acr ?? null;
    },
    usernameFor(sessionId) {
      return sessionId === null ? null : sessions.get(sessionId)?.username ?? null;
    },
    authTimeFor(sessionId) {
      return sessionId === null ? null : sessions.get(sessionId)?.at ?? null;
    },
    end(sessionId) {
      if (sessionId !== null) sessions.delete(sessionId);
    },
    claimsFor(username) {
      return profiles.get(username) ?? null;
    },
    sessionIdFor(sessionId) {
      return sessionId === null ? null : sessions.get(sessionId)?.sid ?? null;
    },
  };
}

/** Resolve an authorized subject for the authorize endpoint from the session cookie. */
export function makeTestAuthenticate(registry: TestLoginRegistry) {
  return async (req: FastifyRequest): Promise<string | null> => registry.usernameFor(sessionFrom(req));
}

export function makeTestAcr(registry: TestLoginRegistry) {
  return (req: FastifyRequest): string | null => registry.acrFor(sessionFrom(req));
}

export function makeTestAuthTime(registry: TestLoginRegistry) {
  return (req: FastifyRequest): number | null => registry.authTimeFor(sessionFrom(req));
}

export function makeTestEndSession(registry: TestLoginRegistry) {
  return (req: FastifyRequest, reply: FastifyReply): void => {
    registry.end(sessionFrom(req));
    reply.header('set-cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
  };
}

/**
 * Consent for conformance mode only: a subject's seed may auto-approve a
 * client, in which case that client's full registered scope set is recorded as
 * approved. Scope-aware: narrower requests are covered, wider ones are denied.
 */
export function makeConsent(users: SeedUser[], clients: SeedClient[]) {
  const decider = createConsentDecider();
  const scopesById = new Map(clients.map((c) => [c.clientId, c.scopes]));
  for (const user of users) {
    for (const clientId of user.autoApproveClients) {
      const scopes = scopesById.get(clientId);
      if (scopes) decider.approve(user.username, clientId, scopes);
    }
  }
  return decider.consent;
}

/**
 * Register non-interactive test login routes. Only called in conformance mode;
 * with the mode off they never exist and test credentials are never accepted.
 *
 * - GET /auth/login is the unauthenticated authorize redirect target (a bearer of a
 *   valid session never sees it). It returns the canonical login step.
 * - POST /auth/login verifies seeded credentials, sets the session cookie, and
 *   redirects to the remembered authorize request (bare /oauth/authorize when
 *   none was captured) so the runner re-drives it. A refused login redirects
 *   to /auth/login?error=..., which the runner treats as a refusal rather than
 *   an authorization result.
 */
export function registerTestLoginRoutes(app: FastifyInstance, registry: TestLoginRegistry): void {
  // The urlencoded body parser is already installed by registerOAuthRoutes.
  app.get(LOGIN_PATH, async (_req, reply) => {
    return reply.type('text/html; charset=utf-8').send('<!doctype html><title>Sign in</title>');
  });

  app.post(LOGIN_PATH, async (req, reply) => {
    const form = req.body;
    if (!(form instanceof URLSearchParams)) {
      return reply.status(400).send('content-type must be application/x-www-form-urlencoded');
    }
    const acr = form.get('acr')?.trim() || undefined;
    const result = registry.loginWithAcr(form.get('username') ?? '', form.get('password') ?? '', acr);
    if (!result.ok) {
      return reply.status(302).header('location', `${LOGIN_PATH}?error=${result.error}`).send();
    }
    const { sessionId } = result;
    const replay = returnToFrom(req);
    const clearReturnTo = `${LOGIN_RETURN_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;
    reply.header('set-cookie', [`${SESSION_COOKIE}=${sessionId}; Path=/; HttpOnly; SameSite=Lax`, clearReturnTo]);
    return reply.status(302).header('location', replay ?? '/oauth/authorize').send();
  });
}
