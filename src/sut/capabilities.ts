import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Store } from '../ports.js';

export interface SharedConformanceStoreControls {
  /** Origins of the SUT processes sharing one disposable store. */
  readonly instances: string[];
}

export interface ConformanceControls {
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
export function buildConformanceControls(sharedStore?: SharedConformanceStoreControls): ConformanceControls {
  let enabled = false;
  const capabilities = ['storage-fault', 'provider-base-url-configurable'];
  if (sharedStore) capabilities.push('restart', 'multi-instance');
  return {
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
}

function badRequest(reply: FastifyReply) {
  return reply.status(400).send({ error: 'invalid_request', error_description: 'enabled must be a boolean' });
}
