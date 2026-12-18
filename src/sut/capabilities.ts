import type { FastifyInstance, FastifyReply } from 'fastify';
import type { AccessTokenRecord, Clock, Store } from '../ports.js';

export interface SharedConformanceStoreControls {
  /** Origins of the SUT processes sharing one disposable store. */
  readonly instances: string[];
}

/** Rotation callback (see `Signer.rotate`); present only when the keyring can generate keys. */
export type RotateSigningKey = (alg: string, graceSeconds: number) => Promise<{ newKid: string; previousKid: string }>;

export interface ConformanceControlOptions {
  /** Enables `POST /conformance/rotate-signing-key` and advertises `key-rotation` (§7.14). */
  rotateSigningKey?: RotateSigningKey;
  /** Advertise `alg-agility` (§7.15): the seed's signing keys and per-client algs are fully provisioned. */
  algAgility?: boolean;
  stepUpAcrLogin?: boolean;
  stepUpProtectedResource?: boolean;
}

export interface ConformanceControls {
  readonly stepUpProtectedResource: boolean;
  /** Per-algorithm rotation; undefined when `key-rotation` is not advertised. */
  readonly rotateSigningKey?: RotateSigningKey;
  /** Process-local storage-fault flag. Never persisted; resets on restart. */
  readonly enabled: boolean;
  /** Advertised capability body (contract schemas/sut-capabilities.schema.json). */
  readonly capabilities: { interface_version: 2; capabilities: string[] };
  /** Storage healthcheck used by /ready: fails while the fault is enabled. */
  readinessHealthcheck(store: Store): Promise<void>;
  /** Replace the fault flag; returns the value actually applied. */
  setEnabled(enabled: boolean): boolean;
}

/**
 * Build the process-local conformance control surface. Callers must only pass
 * this to buildServer from the guarded conformance bootstrap: production code
 * paths never construct it, so the fault can never be enabled outside mode.
 */
export function buildConformanceControls(
  sharedStore?: SharedConformanceStoreControls,
  options: ConformanceControlOptions = {},
): ConformanceControls {
  let enabled = false;
  const capabilities = ['storage-fault', 'provider-base-url-configurable'];
  if (sharedStore) capabilities.push('restart', 'multi-instance');
  // §7.14/§7.15: advertise only what this process can actually honour.
  if (options.rotateSigningKey) capabilities.push('key-rotation');
  if (options.algAgility) capabilities.push('alg-agility');
  if (options.stepUpAcrLogin === true) capabilities.push('step-up-acr-login');
  if (options.stepUpProtectedResource === true) capabilities.push('step-up-protected-resource');
  return {
    stepUpProtectedResource: options.stepUpProtectedResource === true,
    ...(options.rotateSigningKey ? { rotateSigningKey: options.rotateSigningKey } : {}),
    get enabled() { return enabled; },
    capabilities: {
      interface_version: 2 as const,
      capabilities,
      ...(sharedStore ? { instances: [...sharedStore.instances] } : {}),
    },
    async readinessHealthcheck(store: Store) {
      await store.healthcheck();
      if (enabled) throw new Error('conformance storage fault: storage healthcheck is unavailable');
    },
    setEnabled(value: boolean) {
      enabled = value;
      return enabled;
    },
  };
}

export interface StepUpProtectedContext {
  readonly issuer: string;
  readonly clock: Clock;
  verifyToken(token: string): Promise<{ stored: AccessTokenRecord; payload: Record<string, unknown> } | null>;
}

/** Register the /conformance/* control routes. Only called in conformance mode. */
export function registerConformanceRoutes(app: FastifyInstance, controls: ConformanceControls, stepUp?: StepUpProtectedContext): void {
  app.get('/conformance/capabilities', async () => controls.capabilities);

  if (controls.stepUpProtectedResource && stepUp) {
    const metadata = `resource_metadata="${stepUp.issuer}/.well-known/oauth-protected-resource"`;
    app.get('/conformance/protected', async (req, reply) => {
      const query = req.query as Record<string, string | string[] | undefined>;
      const invalid = (error_description: string) => reply.status(400).send({ error: 'invalid_request', error_description });
      if (Array.isArray(query.acr) || Array.isArray(query.max_age)) return invalid('duplicate query parameter');
      const requiredAcr = query.acr || undefined;
      // These values will be quoted in a response header. Reject unsafe characters before reflection.
      if (requiredAcr && !/^[\x21\x23-\x5B\x5D-\x7E]{1,256}$/.test(requiredAcr)) return invalid('invalid acr parameter');
      if (query.max_age && !/^\d+$/.test(query.max_age)) return invalid('max_age must be a non-negative integer');
      const requiredMaxAge = query.max_age ? query.max_age.replace(/^0+(?=\d)/, '') : undefined;

      const bearer = /^Bearer +(.+)$/i.exec(req.headers.authorization ?? '')?.[1];
      const verified = bearer ? await stepUp.verifyToken(bearer) : null;
      if (!verified) {
        const error = bearer ? 'error="invalid_token", ' : '';
        return reply.status(401).header('www-authenticate', `Bearer ${error}${metadata}`).send({ error: 'invalid_token' });
      }
      const { stored, payload } = verified;
      const acr = stored.acr ?? (typeof payload.acr === 'string' ? payload.acr : null);
      const authTime = stored.authTime ?? (typeof payload.auth_time === 'number' ? payload.auth_time : null);
      const acrUnmet = requiredAcr !== undefined && acr !== requiredAcr;
      const ageUnmet = requiredMaxAge !== undefined && (authTime === null || stepUp.clock.now() - authTime > Number(requiredMaxAge));
      if (acrUnmet || ageUnmet) {
        const error = 'insufficient_user_authentication';
        const description = 'step-up authentication required';
        const params = [`error="${error}"`, `error_description="${description}"`];
        if (requiredAcr) params.push(`acr_values="${requiredAcr}"`);
        if (requiredMaxAge !== undefined) params.push(`max_age="${requiredMaxAge}"`);
        params.push(metadata);
        return reply.status(401).header('www-authenticate', `Bearer ${params.join(', ')}`)
          .send({ error, error_description: description });
      }
      return reply.send({ sub: stored.subject, acr, auth_time: authTime });
    });
  }

  app.post('/conformance/storage-fault', async (req, reply: FastifyReply) => {
    const body = req.body;
    if (typeof body !== 'object' || body === null || Array.isArray(body)) {
      return badRequest(reply);
    }
    const value = (body as Record<string, unknown>).enabled;
    if (typeof value !== 'boolean' || Object.keys(body as object).length !== 1) {
      return badRequest(reply);
    }
    return reply.status(200).send({ enabled: controls.setEnabled(value) });
  });

  const rotate = controls.rotateSigningKey;
  if (rotate) {
    // §7.14. Exactly {alg, grace_seconds}; anything else is 400 and changes nothing.
    app.post('/conformance/rotate-signing-key', async (req, reply: FastifyReply) => {
      const body = req.body;
      if (typeof body !== 'object' || body === null || Array.isArray(body)) return invalidRotation(reply);
      const { alg, grace_seconds: grace } = body as Record<string, unknown>;
      if (
        Object.keys(body as object).length !== 2
        || typeof alg !== 'string' || alg === ''
        || typeof grace !== 'number' || !Number.isInteger(grace)
        || grace < 0 || grace > MAX_GRACE_SECONDS
      ) {
        return invalidRotation(reply);
      }
      try {
        const { newKid, previousKid } = await rotate(alg, grace);
        return reply.status(200).send({ new_kid: newKid, previous_kid: previousKid });
      } catch {
        // An alg with no current key: nothing was changed.
        return invalidRotation(reply);
      }
    });
  }
}

const MAX_GRACE_SECONDS = 31536000;

function invalidRotation(reply: FastifyReply) {
  return reply.status(400).send({
    error: 'invalid_request',
    error_description: 'alg must name a configured signing algorithm and grace_seconds an integer from 0 to 31536000',
  });
}

function badRequest(reply: FastifyReply) {
  return reply.status(400).send({ error: 'invalid_request', error_description: 'enabled must be a boolean' });
}
