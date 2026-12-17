import { URL } from 'node:url';
import { OAuthError } from './errors.js';
import type { ClientRecord } from './ports.js';

/** RFC 8707 §2: a resource indicator is an absolute URI without a fragment. */
export function isValidResourceUri(value: string): boolean {
  if (value.length < 1 || value.length > 2048) return false;
  if (/\s/.test(value) || value.includes('#')) return false;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(value)) return false;
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  const afterScheme = value.slice(parsed.protocol.length);
  if (afterScheme.startsWith('//')) return parsed.host !== '';
  return afterScheme !== '' && /[^:]/.test(afterScheme);
}

/** Maximum distinct resource indicators accepted on one request (defensive bound). */
export const MAX_RESOURCES = 16;

const invalidTarget = (message: string): never => {
  throw new OAuthError('invalid_target', message);
};

/**
 * RFC 8707 `resource` parameters: repeated values are allowed here only, evicted
 * duplicates preserve first-seen order, and an empty value is never silently ignored.
 */
export function extractResources(params: URLSearchParams): string[] {
  const raw = params.getAll('resource');
  if (raw.length === 0) return [];
  const out: string[] = [];
  for (const value of raw) {
    if (value === '') invalidTarget('resource must be a non-empty URI');
    if (!isValidResourceUri(value)) invalidTarget('resource must be an absolute URI without a fragment');
    if (!out.includes(value)) out.push(value);
  }
  if (out.length > MAX_RESOURCES) invalidTarget(`at most ${MAX_RESOURCES} resource indicators are allowed`);
  return out;
}

/** Merge target URIs (RFC 8693 `resource` + `audience`) with one shared bound. */
export function extractTargets(params: URLSearchParams, ...names: string[]): string[] {
  const out: string[] = [];
  for (const name of names) {
    for (const value of params.getAll(name)) {
      if (value === '') invalidTarget(`${name} must be a non-empty URI`);
      if (!isValidResourceUri(value)) invalidTarget(`${name} must be an absolute URI without a fragment`);
      if (!out.includes(value)) out.push(value);
    }
  }
  if (out.length > MAX_RESOURCES) invalidTarget(`at most ${MAX_RESOURCES} target URIs are allowed`);
  return out;
}

/**
 * D-T11-1 Option A: `undefined`/`null` means the RFC 8707 §2 open-URI default;
 * an explicit array (including `[]`) is a strict allow-list.
 */
export function checkResources(client: ClientRecord, resources: readonly string[]): void {
  if (Array.isArray(client.resources)) {
    for (const r of resources) {
      if (!client.resources.includes(r)) invalidTarget('resource is not permitted for this client');
    }
  }
}

/** Every requested resource must have been authorized earlier (order-independent). */
export function isSubset(requested: readonly string[], authorized: readonly string[]): boolean {
  return requested.every((r) => authorized.includes(r));
}

/** Canonical resource list of a stored grant, tolerating legacy scalar `resource`. */
export function normalizeStoredResources(record: {
  resources?: string[] | null | undefined;
  resource?: string | null | undefined;
}): string[] {
  if (Array.isArray(record.resources)) return [...new Set(record.resources)];
  return record.resource ? [record.resource] : [];
}

/** RFC 8707: a single resource is a JSON string `aud`; many are an array. */
export function audienceFor(resources: readonly string[] | null | undefined, fallback: string): string | string[] {
  if (!resources || resources.length === 0) return fallback;
  return resources.length === 1 ? (resources[0] ?? fallback) : [...resources];
}
