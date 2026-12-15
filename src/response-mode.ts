import type { FastifyReply } from 'fastify';
import { OAuthError } from './errors.js';

/** Repeated response_mode values are rejected, like every other authorization parameter. */
function singleMode(params: URLSearchParams): string | undefined {
  const values = params.getAll('response_mode');
  if (values.length > 1) throw new OAuthError('invalid_request', 'duplicate parameter: response_mode');
  return values[0] === undefined || values[0] === '' ? undefined : values[0];
}

/** RFC 9207 §2 / OIDC Form Post Response Mode: the front-channel delivery modes we support. */
export const RESPONSE_MODES = ['query', 'fragment', 'form_post'] as const;
export type ResponseMode = typeof RESPONSE_MODES[number];

/**
 * Resolve response_mode from the effective authorization parameters. A JAR/PAR
 * request object replaces the query parameters before this call, so its claim
 * wins over a query value (RFC 9101 §6.3, RFC 9126 §4). An unknown mode is a
 * direct invalid_request: we cannot redirect until we know how to redirect.
 */
export function resolveResponseMode(params: URLSearchParams): ResponseMode {
  const raw = singleMode(params);
  if (raw === undefined) return 'query';
  if (!(RESPONSE_MODES as readonly string[]).includes(raw)) {
    throw new OAuthError('invalid_request', `unsupported response_mode: ${raw}`);
  }
  return raw as ResponseMode;
}

/** Escape every HTML attribute value: state and error descriptions are untrusted. */
function escapeHtmlAttribute(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[ch]!);
}

function formPostBody(redirectUri: string, params: Record<string, string | undefined>): string {
  const inputs = Object.entries(params)
    .filter(([, value]) => value !== undefined)
    .map(([name, value]) => `<input type="hidden" name="${escapeHtmlAttribute(name)}" value="${escapeHtmlAttribute(value!)}">`)
    .join('\n');
  // The server's onSend hook supplies frame-ancestors 'none' and
  // X-Frame-Options: DENY; it does not restrict inline scripts here, so the
  // inline submit works. A manual submit button is the noscript fallback.
  return '<!doctype html><html><head><meta charset="utf-8"><title>Redirecting</title></head>' +
    `<body><form method="post" action="${escapeHtmlAttribute(redirectUri)}">${inputs}` +
    '<noscript><p>Continue to the client.</p><button type="submit">Continue</button></noscript>' +
    '</form><script>document.forms[0].submit();</script></body></html>';
}

/**
 * The single delivery point for every authorization response (success and
 * redirectable error). The issuer is always the configured one, never a
 * request parameter. RFC 9207 §2 requires `iss` in every mode, including errors.
 */
export function deliverAuthorizationResponse(
  reply: FastifyReply,
  redirectUri: string,
  params: Record<string, string | undefined>,
  mode: ResponseMode,
  issuer: string,
): FastifyReply {
  const values = { ...params, iss: issuer };
  if (mode === 'form_post') {
    return reply.status(200)
      .header('content-type', 'text/html; charset=utf-8')
      .header('cache-control', 'no-store')
      .header('referrer-policy', 'no-referrer')
      .send(formPostBody(redirectUri, values));
  }
  const url = new URL(redirectUri);
  const target = mode === 'query' ? url.searchParams : new URLSearchParams();
  for (const [key, value] of Object.entries(values)) if (value !== undefined) target.set(key, value);
  if (mode === 'fragment') url.hash = target.toString();
  // Keep the code/error out of Referer headers and caches (RFC 9700 §4.2.4/§4.12).
  return reply.status(302).header('location', url.toString())
    .header('referrer-policy', 'no-referrer').header('cache-control', 'no-store').send();
}
