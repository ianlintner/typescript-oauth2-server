import rateLimit from '@fastify/rate-limit';
import Fastify, { type FastifyInstance, type FastifyReply } from 'fastify';
import { OAuthError, errorResponse } from './errors.js';
import { registerOAuthRoutes, verifyConformanceAccessToken, type OAuthDeps } from './oauth.js';
import type { SessionParticipation } from './session.js';
import { registerExtensionRoutes, type RegistrationPolicy } from './device-grant.js';
import { registerAdminTrustedIssuerRoutes } from './admin-trusted-issuers.js';
import type { MtlsConfig } from './mtls.js';
import type { Clock, Random, Signer, Store } from './ports.js';
import { Metrics, ROUTES } from './metrics.js';
import type { ConformanceControls } from './sut/capabilities.js';
import { registerConformanceRoutes } from './sut/capabilities.js';
import { registerSocialLoginRoutes } from './social-login.js';
import type { SocialProviders } from './config.js';
import { parseAcrValuesSupported } from './protected-resource.js';

export interface ConformanceReadiness {
  seedApplied: boolean;
  clients: number;
  users: number;
  signingKeyIds: string[];
}

export interface Deps {
  store: Store;
  signer: Signer;
  clock: Clock;
  random: Random;
  issuer: string;
  authenticate?: OAuthDeps['authenticate'] | undefined;
  loginPath?: string | undefined;
  rememberLoginRequest?: OAuthDeps['rememberLoginRequest'] | undefined;
  consent?: OAuthDeps['consent'] | undefined;
  /** Decision policy for device approval; same shape as `consent`. */
  deviceConsent?: OAuthDeps['consent'] | undefined;
  /** Key for signing device-verification anti-forgery values. */
  deviceApprovalKey?: Buffer | string | undefined;
  authTime?: OAuthDeps['authTime'] | undefined;
  acr?: OAuthDeps['acr'] | undefined;
  userClaims?: OAuthDeps['userClaims'] | undefined;
  endSession?: OAuthDeps['endSession'] | undefined;
  /**
   * Opaque identifier of the end-user's OP session, used as the `sid` claim in
   * ID tokens. Must not be the session cookie value itself (D5); absent when
   * the host has no session concept.
   */
  sessionId?: OAuthDeps['sessionId'] | undefined;
  /** Relying parties that received ID tokens for each session (D2). */
  sessionParticipation?: SessionParticipation | undefined;
  /** Single internal hook for back-/front-channel notification (tickets 4/5 consume it). */
  onLogout?: OAuthDeps['onLogout'];
  refreshTokenTtl?: number | undefined;
  /** Invalid-client rate limit (RFC 9700 §4.2); defaults to 10 failures / 300s per client. */
  clientAuthLimit?: OAuthDeps['clientAuthLimit'];
  /**
   * Per-source request bound on /oauth/introspect, /oauth/userinfo and /oauth/logout,
   * in requests per 60s.
   * `false` disables it; a positive integer overrides the default (300). Enforced by
   * @fastify/rate-limit; also configurable in the shipped server via OAUTH2_RATE_LIMIT.
   */
  rateLimit?: boolean | number | undefined;
  /** RFC 9449 §8 server-provided DPoP nonces; absent disables them. */
  dpopNonce?: OAuthDeps['dpopNonce'] | undefined;
  /** Server key-encryption key for sealed client HMAC secrets (client_secret_jwt). */
  hmacKey?: OAuthDeps['hmacKey'] | undefined;
  authorizationDetailsTypesSupported?: OAuthDeps['authorizationDetailsTypesSupported'] | undefined;
  /** RFC 9728 §3.1 path-insertion registry, supplied only by the conformance bootstrap. */
  protectedResources?: OAuthDeps['protectedResources'] | undefined;
  requireSignedRequestObject?: OAuthDeps['requireSignedRequestObject'] | undefined;
  /** Whether RFC 7591 dynamic client registration is enabled. Defaults off. */
  dynamicRegistration?: boolean | undefined;
  /** Allow-lists (grant types, scopes, redirect schemes) and optional initial access token for registration. */
  registrationPolicy?: RegistrationPolicy | undefined;
  /** Metrics endpoint is opt-in and should only be bound to a trusted interface. */
  metrics?: Metrics | undefined;
  /**
   * Conformance-only readiness detail. Set only by the guarded conformance
   * bootstrap after seeding; never populated in production. Contains counts
   * and signing-key ids, never key material or client/user data.
   */
  conformance?: ConformanceReadiness | undefined;
  /**
   * Conformance-only control surface (capability advertisement and storage
   * fault injection). Set exclusively by the guarded conformance bootstrap;
   * absent in production so the fault cannot be enabled there.
   */
  conformanceControls?: ConformanceControls | undefined;
  /**
   * Shared secret authorizing the admin trusted-issuer routes. Fail-closed:
   * leave unset and the admin routes are not registered.
   */
  adminToken?: string | undefined;
  /** RFC 8693 act-chain depth limit (levels); defaults to 4. */
  maxDelegationDepth?: number | undefined;
  /** Per-client-address request budget for /oauth/token (all grants, incl. token exchange). Defaults to 120 per 60s. */
  tokenRateLimit?: { max: number; windowSeconds: number } | undefined;
  /**
   * Proxies whose X-Forwarded-For is trusted (Fastify `trustProxy`: IP/CIDR list string, or boolean).
   * Unset = forwarding headers are ignored and the peer address keys the rate limiter.
   */
  trustProxy?: boolean | string | undefined;
  /** RFC 8705 trusted-proxy mTLS; absent means mTLS auth and bound tokens are disabled. */
  mtls?: MtlsConfig | undefined;
  /** ACR values advertised in discovery; invalid values fail closed at startup. */
  acrValuesSupported?: readonly string[] | undefined;
  /** Span boundary with fixed, secret-free names; caller controls exporter and sampling. */
  trace?: ((name: string) => () => void) | undefined;
  /** Known social providers and the secret used to sign their one-time state cookie. */
  socialProviders?: SocialProviders | undefined;
  socialStateSecret?: string | undefined;
  /** Conformance mode: only this origin may receive outbound provider calls. */
  socialProviderOrigin?: string | undefined;
  /** Test seam for outbound provider timeouts. */
  socialTimeoutMs?: number | undefined;
  /** Bounds on failed client authentication and anonymous record creation. Defaults apply; `false` disables. */
  throttle?: OAuthDeps['throttle'] | undefined;
  /** Maximum request body in bytes (default 64 KiB; Fastify's own default is 1 MiB). */
  bodyLimit?: number | undefined;
}

const DEFAULT_BODY_LIMIT = 64 * 1024;

export function buildServer(deps: Deps): FastifyInstance {
  // Fail closed before any listener or route is created: invalid ACR values
  // are a configuration error, not a runtime discovery surprise.
  parseAcrValuesSupported(deps.acrValuesSupported);
  // Forwarding headers are only honored when the operator names the trusted proxy hop(s).
  const app = Fastify({
    http: { maxHeaderSize: 32768 },
    logger: false,
    bodyLimit: deps.bodyLimit ?? DEFAULT_BODY_LIMIT,
    ...(deps.trustProxy !== undefined ? { trustProxy: deps.trustProxy } : {}),
  });

  if (deps.metrics || deps.trace) {
    const starts = new WeakMap<object, { time: number; finish: (() => void) | undefined }>();
    app.addHook('onRequest', (req, _reply, done) => {
      const operation = ROUTES[req.routeOptions.url ?? ''] ?? 'other';
      starts.set(req, { time: performance.now(), finish: deps.trace?.(`oauth.http.${operation}`) });
      done();
    });
    app.addHook('onResponse', (req, reply, done) => {
      const start = starts.get(req);
      if (start) {
        deps.metrics?.observe(req.method, req.routeOptions.url ?? '', reply.statusCode, (performance.now() - start.time) / 1000);
        start.finish?.();
      }
      done();
    });
  }

  if (deps.metrics) {
    const failureRoutes = new Set(['/oauth/token', '/oauth/revoke', '/oauth/introspect']);
    app.addHook('onSend', (request, reply, payload, done) => {
      if (failureRoutes.has(request.routeOptions.url ?? '') && reply.statusCode >= 400) {
        try {
          const body = JSON.parse(typeof payload === 'string' ? payload : String(payload));
          if (body?.error === 'invalid_client' || body?.error === 'invalid_grant') deps.metrics!.recordFailedAuthentication();
        } catch {
          // Non-JSON payloads cannot be OAuth-shaped failures.
        }
      }
      done(null, payload);
    });
  }

  app.addHook('onRequest', async (_req, reply) => {
    if (reply.getHeader('cache-control') === undefined) reply.header('cache-control', 'no-store');
    if (reply.getHeader('x-content-type-options') === undefined) reply.header('x-content-type-options', 'nosniff');
    reply.removeHeader('x-powered-by');
  });

  app.addHook('onSend', async (req, reply, payload) => {
    const contentType = reply.getHeader('content-type');
    if (typeof contentType === 'string' && contentType.toLowerCase().startsWith('text/html')) {
      if (reply.getHeader('x-frame-options') === undefined) reply.header('x-frame-options', 'DENY');
      // Authorization codes, tokens and their error responses must never leak via
      // the Referer header (RFC 9700 §4.2.4/§4.12); every auth page inherits this.
      if (reply.getHeader('referrer-policy') === undefined) reply.header('referrer-policy', 'no-referrer');
      const existing = reply.getHeader('content-security-policy');
      if (typeof existing !== 'string' || !existing.includes('frame-ancestors')) {
        const policy = "frame-ancestors 'none'";
        reply.header('content-security-policy', typeof existing === 'string' ? `${existing}; ${policy}` : policy);
      }
    }
    return payload;
  });

  const fail = (reply: FastifyReply, err: unknown, status?: number) => {
    const r = errorResponse(err);
    return reply.status(status ?? r.status).headers(r.headers).send(r.body);
  };

  app.setNotFoundHandler((_req, reply) => fail(reply, new OAuthError('invalid_request', 'unknown endpoint'), 404));

  app.setErrorHandler((err: unknown, _req, reply) => {
    const code = (err as { statusCode?: number }).statusCode;
    if (code === 429) {
      const wait = (err as { retryAfter?: number }).retryAfter;
      if (wait) reply.header('retry-after', String(wait));
      return fail(reply, new OAuthError('temporarily_unavailable', 'too many requests'), 429);
    }
    if (typeof code === 'number' && code >= 400 && code < 500) {
      return fail(reply, new OAuthError('invalid_request', 'malformed request'), code);
    }
    return fail(reply, err);
  });

  app.get('/health', async (_req, reply) => {
    try {
      await deps.store.healthcheck();
      return {
        status: 'ok',
        service: 'oauth2-server',
        timestamp: new Date(deps.clock.now() * 1000).toISOString(),
      };
    } catch {
      return reply.status(503).send({ status: 'unavailable' });
    }
  });

  app.get('/ready', async (_req, reply) => {
    const body: Record<string, unknown> = { status: 'ready', checks: { database: 'ok' } };
    if (deps.conformance) {
      body.conformance = {
        seed_applied: deps.conformance.seedApplied,
        clients: deps.conformance.clients,
        users: deps.conformance.users,
        signing_key_ids: deps.conformance.signingKeyIds,
      };
    }
    try {
      await (deps.conformanceControls?.readinessHealthcheck(deps.store) ?? deps.store.healthcheck());
      return body;
    } catch {
      return reply.status(503).send({ status: 'unavailable', checks: { database: 'unavailable' } });
    }
  });

  app.get('/events/health', async () => ({ enabled: false, plugins: [] }));

  // /conformance/* controls exist only when the guarded bootstrap supplies them.
  const controls = deps.conformanceControls;
  if (controls) registerConformanceRoutes(app, controls, controls.stepUpProtectedResource === true ? {
    issuer: deps.issuer, clock: deps.clock, verifyToken: token => verifyConformanceAccessToken(deps, token),
  } : undefined);

  if (deps.metrics) app.get('/metrics', async (_req, reply) => reply.type('text/plain; version=0.0.4').send(deps.metrics!.render()));

  // All four bounded routes are enforced by @fastify/rate-limit. OAUTH2_RATE_LIMIT controls the
  // introspection/userinfo/logout budget; tokenRateLimit controls /oauth/token. Both are keyed by client address.
  const boundedMax = typeof deps.rateLimit === 'number' ? deps.rateLimit : 300;
  const bounded = deps.rateLimit === false
    ? false
    : { rateLimit: { max: boundedMax, timeWindow: 60_000 } };

  const limit = deps.tokenRateLimit ?? { max: 120, windowSeconds: 60 };
  void app.register(rateLimit, {
    global: false,
    errorResponseBuilder: (_req, ctx) => Object.assign(new Error('rate limited'), { statusCode: 429, retryAfter: Math.ceil(ctx.ttl / 1000) }),
  });
  // after(): routes must be added once the plugin's onRoute hook is live, in the same (unscoped) context.
  // `deps` is passed as OAuthDeps as-is, so protectedResources is forwarded unconditionally.
  app.after(() => registerOAuthRoutes(app, deps, {
    token: { rateLimit: { max: limit.max, timeWindow: limit.windowSeconds * 1000 } },
    bounded,
  }));

  registerExtensionRoutes(app, {
    store: deps.store,
    signer: deps.signer,
    random: deps.random,
    clock: deps.clock,
    issuer: deps.issuer,
    hmacKey: deps.hmacKey,
    authenticate: deps.authenticate,
    deviceConsent: deps.deviceConsent,
    deviceApprovalKey: deps.deviceApprovalKey,
    dynamicRegistration: deps.dynamicRegistration,
    throttle: deps.throttle,
    registrationPolicy: deps.registrationPolicy,
    authorizationDetailsTypesSupported: deps.authorizationDetailsTypesSupported,
  });

  registerAdminTrustedIssuerRoutes(app, {
    store: deps.store,
    random: deps.random,
    clock: deps.clock,
    adminToken: deps.adminToken,
  });

  if (deps.socialProviders && deps.socialStateSecret) {
    app.after(() => registerSocialLoginRoutes(app, {
      providers: deps.socialProviders!,
      secret: deps.socialStateSecret!,
      random: deps.random,
      issuer: deps.issuer,
      ...(deps.socialProviderOrigin !== undefined ? { allowedProviderOrigin: deps.socialProviderOrigin } : {}),
      ...(deps.socialTimeoutMs !== undefined ? { timeoutMs: deps.socialTimeoutMs } : {}),
      ...(deps.rateLimit === false ? {} : {
        // Share the bounded-route budget: cookies are free to mint, so the
        // consumed-state map must not be growable without a cap.
        rateLimit: { max: boundedMax, timeWindow: 60_000 },
      }),
    }));
  }

  return app;
}
