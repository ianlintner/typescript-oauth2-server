import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Store } from '../ports.js';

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
}

export interface ConformanceControls {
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
  return {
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

/** Register the /conformance/* control routes. Only called in conformance mode. */
export function registerConformanceRoutes(app: FastifyInstance, controls: ConformanceControls): void {
  app.get('/conformance/capabilities', async () => controls.capabilities);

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
