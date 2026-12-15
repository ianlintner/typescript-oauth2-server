/**
 * OIDC Back-Channel Logout 1.0 delivery (T-LOGOUT ticket 4).
 *
 * Tokens are signed with the RP's fallback algorithm and carry the explicit
 * `typ: logout+jwt` (design D1), so RPs verify them against `jwks_uri`. Delivery
 * is best-effort: a failing, slow or unsafe receiver is logged/metric-counted
 * and never changes the RP-initiated logout response (design D6).
 *
 * Only clients in the ending session's participation set are notified (D2);
 * the caller supplies that set through {@link LogoutContext.clients}.
 */
import { LOOPBACK_HOSTS } from './redirect-uri.js';
import { assertPublicHost } from './net-guard.js';
import { clientFallbackAlg } from './oauth.js';
import type { Clock, Random, Signer, Store } from './ports.js';
import type { LogoutContext } from './session.js';

/** OIDC Back-Channel Logout 1.0 §2.4 `events` member. */
export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
/** OIDC Back-Channel Logout 1.0 §2.4 requires this explicit JWT `typ`. */
export const LOGOUT_TOKEN_TYP = 'logout+jwt';
/** Reference uses iat+120; keep logout tokens short-lived. */
const LOGOUT_TOKEN_TTL_SECONDS = 120;
const DEFAULT_DELIVERY_TIMEOUT_MS = 5_000;

export type LogoutTokenSender = (uri: string, logoutToken: string) => Promise<void>;
export type LogoutDeliveryFailure = (error: unknown, clientId: string) => void;

export interface LogoutTokenDeps {
  signer: Signer;
  clock: Clock;
  random: Random;
  issuer: string;
}

export interface LogoutTokenInput {
  /** The RP's `client_id`, used as the token's single `aud`. */
  audience: string;
  alg?: string | undefined;
  sub?: string | null;
  sid?: string | null;
}

/**
 * Build a signed logout token. A token without `sub` or `sid` would be
 * unusable for the RP (§2.4 requires at least one subject identifier), so
 * refuse to sign one rather than emit an invalid artifact.
 */
export async function buildLogoutToken(
  deps: LogoutTokenDeps,
  input: LogoutTokenInput,
): Promise<string> {
  const now = Math.floor(deps.clock.now());
  const claims: Record<string, unknown> = {
    iss: deps.issuer,
    aud: input.audience,
    iat: now,
    exp: now + LOGOUT_TOKEN_TTL_SECONDS,
    jti: deps.random.token(16),
    events: { [BACKCHANNEL_LOGOUT_EVENT]: {} },
  };
  if (input.sub) claims.sub = input.sub;
  // Sid is included whenever known. The spec requires it when
  // backchannel_logout_session_required=true and permits it otherwise (D1).
  if (input.sid) claims.sid = input.sid;
  if (claims.sub === undefined && claims.sid === undefined) {
    throw new Error('cannot build a logout token without sub or sid');
  }
  return deps.signer.sign(claims, { typ: LOGOUT_TOKEN_TYP, ...(input.alg === undefined ? {} : { alg: input.alg }) });
}

/**
 * POST a logout token as `application/x-www-form-urlencoded`. Redirects are
 * never followed, every request is bounded, and the receiver must pass the
 * shared egress guard. Plain http is limited to IP-literal loopback hosts,
 * matching the registration policy in {@link logoutUriError}; only conformance
 * mode relaxes the guard, and only for loopback.
 */
export async function formLogoutTokenPost(
  uri: string,
  logoutToken: string,
  opts: { timeoutMs?: number } = {},
): Promise<void> {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    throw new Error('back-channel logout endpoint not permitted');
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.hash !== ''
    || url.username !== '' || url.password !== '') {
    throw new Error('back-channel logout endpoint not permitted');
  }
  if (url.protocol === 'http:' && !LOOPBACK_HOSTS.has(url.hostname)) {
    throw new Error('back-channel logout endpoint not permitted');
  }
  try {
    await assertPublicHost(url.hostname);
  } catch {
    throw new Error('back-channel logout endpoint not permitted');
  }

  const timeoutMs = opts.timeoutMs ?? DEFAULT_DELIVERY_TIMEOUT_MS;
  let response: Response;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ logout_token: logoutToken }).toString(),
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    throw new Error(`logout delivery failed: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!response.ok) throw new Error(`logout delivery failed: HTTP ${response.status}`);
}

export interface BackchannelLogoutDeps extends LogoutTokenDeps {
  store: Pick<Store, 'getClient'>;
  /** Injectable HTTP sender; defaults to {@link formLogoutTokenPost}. */
  sender?: LogoutTokenSender;
  timeoutMs?: number;
  /** Failure sink; defaults to console.error. Never rejects the logout. */
  onFailure?: LogoutDeliveryFailure;
}

/**
 * Build the internal `onLogout` hook that fans a session's logout out to its
 * participating RPs. Each delivery is independent; failures are reported to
 * `onFailure` (where a host can count metrics) and swallowed.
 */
export function createBackchannelLogoutHandler(deps: BackchannelLogoutDeps) {
  const timeoutOptions = deps.timeoutMs === undefined ? {} : { timeoutMs: deps.timeoutMs };
  const send: LogoutTokenSender = deps.sender
    ?? ((uri, token) => formLogoutTokenPost(uri, token, timeoutOptions));
  const fail: LogoutDeliveryFailure = deps.onFailure
    ?? ((error, clientId) => console.error('back-channel logout delivery failed for %s', clientId, error));

  return async (ctx: LogoutContext): Promise<void> => {
    await Promise.all(ctx.clients.map(async (clientId) => {
      try {
        const client = await deps.store.getClient(clientId);
        if (!client?.enabled || !client.backchannelLogoutUri) return;
        const token = await buildLogoutToken(deps, {
          audience: clientId, sub: ctx.sub, sid: ctx.sid,
          alg: clientFallbackAlg(client, deps.signer),
        });
        await send(client.backchannelLogoutUri, token);
      } catch (error) {
        // The failure sink is diagnostics only: even a broken sink must never
        // turn a best-effort delivery into a failed logout response.
        try {
          fail(error, clientId);
        } catch {
          // Deliberately swallowed.
        }
      }
    }));
  };
}
