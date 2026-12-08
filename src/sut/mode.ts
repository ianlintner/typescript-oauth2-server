import { realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { ConfigError, type Config } from '../config.js';

export interface ConformanceMode {
  enabled: boolean;
  seedPath?: string;
}

/**
 * Decide whether conformance mode is on, from an env lookup. Returns the seed
 * path when on. An ambiguous OAUTH2_CONFORMANCE_MODE value or a missing seed
 * path is an error (fail closed). A seed path without the mode switch is
 * ignored: with the mode off nothing is exposed.
 */
export function conformanceModeFromEnv(env: Record<string, string | undefined>): ConformanceMode {
  const mode = env.OAUTH2_CONFORMANCE_MODE?.trim().toLowerCase();
  let enabled: boolean;
  switch (mode) {
    case undefined:
    case '':
    case '0':
    case 'false':
      enabled = false;
      break;
    case '1':
    case 'true':
      enabled = true;
      break;
    default:
      throw new ConfigError(
        `OAUTH2_CONFORMANCE_MODE=${JSON.stringify(mode)} is not a recognized value; use 1 to enable or unset it`,
      );
  }
  if (!enabled) return { enabled: false };
  const seedPath = env.OAUTH2_CONFORMANCE_SEED?.trim();
  if (!seedPath) throw new ConfigError('OAUTH2_CONFORMANCE_MODE=1 requires OAUTH2_CONFORMANCE_SEED to point at a seed file');
  return { enabled: true, seedPath };
}

const PROFILE_ENV_VARS = ['OAUTH2_ENV', 'OAUTH2_ENVIRONMENT', 'OAUTH2_PROFILE', 'APP_ENV', 'ENVIRONMENT', 'RUST_ENV', 'NODE_ENV'];

const NON_PRODUCTION_ENV_NAMES = ['test', 'testing', 'conformance', 'dev', 'development', 'local', 'ci'];

function inMemorySqlite(path: string): boolean {
  return path === ':memory:';
}

function isLoopback(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

/**
 * Resolve symlinks in the existing part of a path so a link inside the temp
 * directory cannot point at a durable store outside it. Missing trailing
 * components (the SQLite file is created on open) are appended afterwards.
 */
function resolveExisting(target: string): string {
  const absolute = isAbsolute(target) ? target : resolve(target);
  let existing = absolute;
  const tail: string[] = [];
  for (;;) {
    try {
      return join(realpathSync(existing), ...tail.reverse());
    } catch {
      const parent = dirname(existing);
      if (parent === existing) return absolute;
      tail.push(existing.slice(parent.length + 1));
      existing = parent;
    }
  }
}

function insideOsTemp(path: string): boolean {
  const tmp = realpathSync(tmpdir());
  const resolved = resolveExisting(path);
  const rel = relative(tmp, resolved);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

/**
 * True when the operator explicitly opted into the disposable shared store:
 * the store must be SQLite, the opt-in flag exactly `1`, and the database file
 * must live inside the OS temp directory. The flag never legalizes a network
 * store or a durable path outside temp; a non-loopback bind is refused
 * separately by the guard.
 */
export function sharedConformanceStore(env: Record<string, string | undefined>, config: Config): boolean {
  if (env.OAUTH2_CONFORMANCE_SHARED_STORE?.trim() !== '1') return false;
  return config.storage === 'sqlite' && !inMemorySqlite(config.databasePath) && insideOsTemp(config.databasePath);
}

/**
 * Abort-worthy reasons conformance mode must not run with this configuration.
 * Throws ConfigError (never warns and continues) when a profile variable names
 * anything other than a known non-production environment, the database is not
 * process-local in-memory SQLite (unless the explicit disposable-shared-store
 * opt-in applies), or the bind address is not loopback. The
 * profile allowlist is an allowlist so an unknown name fails closed.
 */
export function assertSafeForConformance(env: Record<string, string | undefined>, config: Config): void {
  for (const varName of PROFILE_ENV_VARS) {
    const value = env[varName];
    if (value === undefined) continue;
    const name = value.trim().toLowerCase();
    if (name !== '' && !NON_PRODUCTION_ENV_NAMES.includes(name)) {
      throw new ConfigError(
        `conformance mode refused: ${varName}=${JSON.stringify(value)} is not a known non-production ` +
          `environment (allowed: ${NON_PRODUCTION_ENV_NAMES.join(', ')})`,
      );
    }
  }
  if (config.storage === 'sqlite' && !inMemorySqlite(config.databasePath) && env.OAUTH2_CONFORMANCE_SHARED_STORE?.trim() === '1') {
    if (!insideOsTemp(config.databasePath)) {
      throw new ConfigError(
        'conformance mode refused: the disposable shared SQLite store must be inside the OS temp directory so seeded test credentials can never persist in a shared or production store',
      );
    }
  } else if (config.storage !== 'sqlite' || !inMemorySqlite(config.databasePath)) {
    throw new ConfigError(
      'conformance mode refused: it requires an in-memory database (or an explicitly opted-in disposable SQLite file inside the OS temp directory) so seeded test credentials are never persisted to a shared or production store',
    );
  }
  if (!isLoopback(config.host)) {
    throw new ConfigError('conformance mode refused: it requires a loopback bind address so test endpoints are never exposed on a shared interface');
  }
}
