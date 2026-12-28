import { pathToFileURL } from 'node:url';
import { loadConfig } from './config.js';
import { deriveDpopNonceKey } from './dpop.js';
import { deriveClientHmacKey } from './client-auth.js';
import { cryptoRandom, systemClock } from './runtime.js';
import { buildServer, type ConformanceReadiness, type Deps } from './server.js';
import { createJoseSigner, createKeyringSigner } from './signer.js';
import { SqliteStore } from './sqlite-store.js';
import { PostgresStore } from './postgres-store.js';
import { MongoStore } from './mongo-store.js';
import { Metrics } from './metrics.js';
import { startSweeper, type Sweeper } from './sweep.js';
import type { Store } from './ports.js';
import { createConsentDecider, type AuthorizationDetailsPolicy, type ConsentHook, type OAuthDeps } from './oauth.js';
import { assertSafeForConformance, conformanceModeFromEnv, sharedConformanceStore } from './sut/mode.js';
import { buildConformanceControls } from './sut/capabilities.js';
import { applySeed, assertSeedClientAlgs, loadSeed } from './sut/seed.js';
import { buildConformanceSigningPlan, generateConformanceKeyMaterial, rsaKeyBitsFromEnv } from './conformance/signing.js';
import { createTestRegistry, LOGIN_PATH, makeTestAcr, makeTestAuthenticate, makeTestAuthTime, makeTestEndSession, makeTestSessionId, registerTestLoginRoutes, rememberLoginRequest } from './sut/routes.js';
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
  const mode = conformanceModeFromEnv(env);
  // Conformance keys are generated from the seed, so guard the mode and load
  // (and fully validate) the seed BEFORE any key material is generated.
  if (mode.enabled) assertSafeForConformance(env, config);
  const seed = mode.enabled ? await loadSeed(mode.seedPath!) : undefined;
  const plan = seed ? await buildConformanceSigningPlan(seed, {
    ...config,
    legacyDefaultSigningAlg: config.signingKeys ? config.legacyDefaultSigningAlg : undefined,
  }, env) : undefined;
  const sharedStore = mode.enabled && sharedConformanceStore(env, config);
  // §7.14: rotation is in-process conformance state (D-TALG-4: keys are only
  // generated in conformance mode). Shared-store runs span processes that
  // cannot agree on a rotated key, so they never get it.
  const rotation = plan && !sharedStore
    ? { clock: systemClock, generateKey: (alg: string) => generateConformanceKeyMaterial(alg, rsaKeyBitsFromEnv(env)) }
    : undefined;
  const signer = plan
    ? await createKeyringSigner(plan.entries, plan.defaultAlg, rotation, plan.legacyDefaultAlg)
    : config.signingKeys
      ? await createKeyringSigner(config.signingKeys, config.defaultSigningAlg, undefined, config.legacyDefaultSigningAlg)
      : await createJoseSigner(config.signingKeyPem, config.signingKeyId);
  // D-TALG-5: a seed that pins an algorithm absent from the live keyring is a
  // startup error, not a silent fallback to the server default.
  if (seed) assertSeedClientAlgs(seed, signer);
  const store: Store = config.storage === 'postgres'
    ? new PostgresStore(config.databaseUrl!)
    : config.storage === 'mongo' ? new MongoStore(config.databaseUrl!)
      : new SqliteStore(config.databasePath, { initLock: sharedStore });
  await store.init();

  const instances = env.OAUTH2_CONFORMANCE_INSTANCES?.split(',').map((s) => s.trim()).filter(Boolean);
  let registry: ReturnType<typeof createTestRegistry> | undefined;
  let consent: ConsentHook | undefined;
  let authorizationDetailsPolicy: AuthorizationDetailsPolicy | undefined;
  let conformance: ConformanceReadiness | undefined;
  // Never registered outside conformance: the wildcard discovery route then
  // holds an empty lookup map and answers 404 for every path.
  let protectedResources: Deps['protectedResources'];
  // Process-local and built only inside the guarded conformance branch; a
  // production bootstrap has no handle to the storage-fault toggle.
  const conformanceControls = mode.enabled
    ? buildConformanceControls(sharedStore ? { instances: instances ?? [] } : undefined, {
      ...(signer.rotate ? { rotateSigningKey: signer.rotate.bind(signer) } : {}),
      // §7.15: startup already refused any seed it could not fully provision
      // (signing keys, per-client algs), so a seed with signing keys is complete.
      algAgility: (seed?.signingKeys.length ?? 0) > 0,
      stepUpAcrLogin: true, stepUpProtectedResource: true,
    })
    : undefined;
  if (mode.enabled && seed) {
    // Conformance is loopback-only and fail-closed; allow the contract's
    // 127.0.0.1 JWKS/back-channel receivers without opening private ranges.
    setNetGuard({ allowLoopback: true });
    await applySeed(seed, store, deriveClientHmacKey(config.sessionSecret), { idempotent: sharedStore });
    registry = createTestRegistry(seed.users, systemClock);
    protectedResources = seed.protectedResources;
    const d = createConsentDecider();
    for (const u of seed.users) for (const c of u.autoApproveClients) {
      const scopes = seed.clients.find((x) => x.clientId === c)?.scopes;
      if (scopes) d.approve(u.username, c, scopes);
    }
    consent = d.consent;
    // Conformance only (B-D4): approve allowlisted `openid` details for seeded clients; production is fail-closed.
    const openidOnly = (x: readonly unknown[]) => x.length > 0 && x.every((z) => (z as { type?: unknown }).type === 'openid');
    authorizationDetailsPolicy = {
      authorize: (s, c, x) => openidOnly(x) && seed.users.some((u) => u.username === s && u.autoApproveClients.includes(c)),
      clientCredentials: (c, x) => openidOnly(x) && seed.clients.some((y) => y.clientId === c && y.grantTypes.includes('client_credentials')),
    };
    // Only the guarded conformance bootstrap publishes this detail. It carries
    // counts and key ids, never secrets, and disappears entirely outside mode.
    // The ids come from the signer's published JWKS: what the keyring can
    // actually issue, not a paper plan derived from env + seed.
    const published = await signer.publicJwks();
    conformance = {
      seedApplied: true,
      clients: seed.clients.length,
      users: seed.users.length,
      signingKeyIds: published.keys.map((key) => String(key.kid)),
    };
  }
  const sessionParticipation = registry ? new InMemorySessionParticipation() : undefined;
  const backchannelLogout = sessionParticipation
    ? createBackchannelLogoutHandler({
      store, signer, clock: systemClock, random: cryptoRandom, issuer: config.issuer,
    })
    : undefined;

  // Conformance mode is the only bootstrap that enables dynamic registration and
  // a test login: let a self-registered client finish authorize -> code -> token.
  // Carried on deps as-is (buildServer forwards it); `Deps` does not declare it, so widen the type.
  const serverDeps: Deps & Pick<OAuthDeps, 'autoApproveRegisteredClients' | 'authorizationDetailsPolicy'> = {
    autoApproveRegisteredClients: registry !== undefined,
    store,
    signer,
    clock: systemClock,
    random: cryptoRandom,
    issuer: config.issuer,
    acrValuesSupported: config.acrValuesSupported,
    authorizationDetailsTypesSupported: mode.enabled ? ['openid'] : undefined,
    dynamicRegistration: mode.enabled,
    protectedResources,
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
    authorizationDetailsPolicy,
    authTime: registry ? makeTestAuthTime(registry) : undefined,
    acr: registry ? makeTestAcr(registry) : undefined,
    userClaims: registry ? (sub) => registry!.claimsFor(sub) : undefined,
    endSession: registry ? makeTestEndSession(registry) : undefined,
    sessionId: registry ? makeTestSessionId(registry) : undefined,
    sessionParticipation,
    onLogout: backchannelLogout,
    // Conformance mode is loopback-only with an in-memory store, so every scenario shares one source
    // address; per-source limits would lock later scenarios out after the runner's repeated-failure cases.
    throttle: mode.enabled ? false : undefined,
  };
  const server = buildServer(serverDeps);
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
