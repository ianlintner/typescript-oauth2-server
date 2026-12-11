import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.js';
import { deriveDpopNonceKey } from './dpop.js';
import { deriveClientHmacKey } from './client-auth.js';
import { cryptoRandom, systemClock } from './runtime.js';
import { buildServer, type ConformanceReadiness } from './server.js';
import { createJoseSigner, createKeyringSigner } from './signer.js';
import { SqliteStore } from './sqlite-store.js';
import { PostgresStore } from './postgres-store.js';
import { MongoStore } from './mongo-store.js';
import { Metrics } from './metrics.js';
import { startSweeper, type Sweeper } from './sweep.js';
import type { Store } from './ports.js';
import type { ConsentHook } from './oauth.js';
import { assertSafeForConformance, conformanceModeFromEnv, sharedConformanceStore } from './sut/mode.js';
import { buildConformanceControls } from './sut/capabilities.js';
import { applySeed, assertProvisionable, loadSeed } from './sut/seed.js';
import { createTestRegistry, LOGIN_PATH, makeConsent, makeTestAuthenticate, makeTestAuthTime, makeTestEndSession, makeTestSessionId, registerTestLoginRoutes, rememberLoginRequest } from './sut/routes.js';
import { createBackchannelLogoutHandler } from './backchannel-logout.js';
import { setNetGuard } from './net-guard.js';
import { InMemorySessionParticipation } from './session.js';

export interface RunningServer {
  address: string;
  close(): Promise<void>;
}

/**
 * Validate config, then open the signer and storage, then (optionally) apply
 * the conformance seed. Conformance mode is opt-in and fail-closed: any guard
 * failure, unreadable/invalid seed, or seed this server cannot provision aborts
 * startup before the process listens, so the seed is applied atomically and
 * completely — or not at all — before readiness.
 */
export async function startServer(env: Record<string, string | undefined>): Promise<RunningServer> {
  const config = loadConfig(env);
  const signer = config.signingKeys
    ? await createKeyringSigner(config.signingKeys, config.defaultSigningAlg)
    : await createJoseSigner(config.signingKeyPem, config.signingKeyId);
  const mode = conformanceModeFromEnv(env);
  const sharedStore = mode.enabled && sharedConformanceStore(env, config);
  const store: Store = config.storage === 'postgres'
    ? new PostgresStore(config.databaseUrl!)
    : config.storage === 'mongo' ? new MongoStore(config.databaseUrl!)
      : new SqliteStore(config.databasePath, { initLock: sharedStore });
  await store.init();

  const instances = env.OAUTH2_CONFORMANCE_INSTANCES?.split(',').map((s) => s.trim()).filter(Boolean);
  let registry: ReturnType<typeof createTestRegistry> | undefined;
  let consent: ConsentHook | undefined;
  let conformance: ConformanceReadiness | undefined;
  // Process-local and built only inside the guarded conformance branch; a
  // production bootstrap has no handle to the storage-fault toggle.
  const conformanceControls = mode.enabled
    ? buildConformanceControls(sharedStore ? { instances: instances ?? [] } : undefined)
    : undefined;
  if (mode.enabled) {
    assertSafeForConformance(env, config);
    // Conformance is loopback-only and fail-closed; allow the contract's
    // 127.0.0.1 JWKS/back-channel receivers without opening private ranges.
    setNetGuard({ allowLoopback: true });
    const seed = await loadSeed(mode.seedPath!);
    assertProvisionable(seed, { issuer: config.issuer, signingKeyId: config.signingKeyId });
    await applySeed(seed, store, deriveClientHmacKey(config.sessionSecret), { idempotent: sharedStore });
    registry = createTestRegistry(seed.users, systemClock);
    consent = makeConsent(seed.users, seed.clients);
    // Only the guarded conformance bootstrap publishes this detail. It carries
    // counts and key ids, never secrets, and disappears entirely outside mode.
    conformance = {
      seedApplied: true,
      clients: seed.clients.length,
      users: seed.users.length,
      // The published JWKS always contains the active config key; the seed may
      // declare additional key ids. Deduplicate, never emit key material.
      signingKeyIds: [...new Set([config.signingKeyId, ...seed.signingKeys.map((key) => key.kid)])],
    };
  }
  const sessionParticipation = registry ? new InMemorySessionParticipation() : undefined;
  const backchannelLogout = sessionParticipation
    ? createBackchannelLogoutHandler({
      store, signer, clock: systemClock, random: cryptoRandom, issuer: config.issuer,
    })
    : undefined;

  const server = buildServer({
    store,
    signer,
    clock: systemClock,
    random: cryptoRandom,
    issuer: config.issuer,
    // The operations conformance profile scrapes /metrics; conformance mode is
    // guarded and loopback-only, so it never exposes this on a public interface.
    metrics: mode.enabled || config.metricsEnabled ? new Metrics() : undefined,
    conformance,
    conformanceControls,
    adminToken: config.adminToken,
    clientAuthLimit: config.clientAuthLimit,
    socialProviders: config.socialProviders,
    socialStateSecret: config.sessionSecret,
    // In conformance mode every provider endpoint is pinned to the runner's
    // loopback mock IdP; only that origin may receive an outbound code or token.
    ...(mode.enabled && config.socialProviders.google?.authorizeUrl
      ? { socialProviderOrigin: new URL(config.socialProviders.google.authorizeUrl).origin }
      : {}),
    maxDelegationDepth: config.maxDelegationDepth,
    trustProxy: config.trustedProxies,
    dpopNonce: config.dpopNonce === 'required' ? { key: deriveDpopNonceKey(config.sessionSecret), required: true } : undefined,
    hmacKey: deriveClientHmacKey(config.sessionSecret),
    rateLimit: config.rateLimit === 'off' ? false : config.rateLimit === 'on' ? undefined : config.rateLimit,
    mtls: config.mtls,
    authenticate: registry ? makeTestAuthenticate(registry) : undefined,
    loginPath: registry ? LOGIN_PATH : undefined,
    rememberLoginRequest: registry ? rememberLoginRequest : undefined,
    consent,
    authTime: registry ? makeTestAuthTime(registry) : undefined,
    userClaims: registry ? (sub) => registry!.claimsFor(sub) : undefined,
    endSession: registry ? makeTestEndSession(registry) : undefined,
    sessionId: registry ? makeTestSessionId(registry) : undefined,
    sessionParticipation,
    onLogout: backchannelLogout,
    // Conformance mode is loopback-only with an in-memory store, so every scenario shares one source
    // address; per-source limits would lock later scenarios out after the runner's repeated-failure cases.
    throttle: mode.enabled ? false : undefined,
  });
  if (registry) registerTestLoginRoutes(server, registry);

  const sweeper = startSweeper(store, systemClock, config.sweepIntervalSeconds, () => {
    process.stderr.write('expired-record sweep failed\n');
  });
  return listen(server, store, config, sweeper);
}

async function listen(
  server: import('fastify').FastifyInstance,
  store: Store,
  config: { host: string; port: number },
  sweeper: Sweeper,
): Promise<RunningServer> {
  try {
    const address = await server.listen({ host: config.host, port: config.port });
    return {
      address,
      close: async () => {
        await server.close();
        await sweeper.stop();
        await store.close();
      },
    };
  } catch (err) {
    await sweeper.stop();
    await store.close();
    throw err;
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  startServer(process.env).then(
    (s) => process.stdout.write(`listening on ${s.address}\n`),
    (e: unknown) => {
      process.stderr.write(`startup failed: ${e instanceof Error ? e.message : 'unknown error'}\n`);
      process.exit(1);
    },
  );
}
