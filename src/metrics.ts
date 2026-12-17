export const ROUTES: Record<string, string> = {
  '/oauth/token': 'token', '/oauth/authorize': 'authorize', '/oauth/revoke': 'revoke',
  '/oauth/introspect': 'introspect', '/oauth/userinfo': 'userinfo', '/oauth/logout': 'logout',
  '/oauth/device_authorization': 'device', '/oauth/device': 'device', '/oauth/device/verify': 'device',
  '/oauth/par': 'par', '/connect/register': 'registration', '/connect/register/:client_id': 'registration',
  '/health': 'health', '/ready': 'ready', '/events/health': 'events', '/metrics': 'metrics',
  '/auth/login/:provider': 'social-login', '/auth/callback/:provider': 'social-login',
  '/.well-known/jwks.json': 'discovery', '/.well-known/oauth-authorization-server': 'discovery',
  '/.well-known/oauth-protected-resource': 'discovery', '/.well-known/oauth-protected-resource/*': 'discovery',
  '/.well-known/openid-configuration': 'discovery',
};
const BUCKETS = [0.01, 0.05, 0.1, 0.5, 1, 5];
const CLASSES = ['1xx', '2xx', '3xx', '4xx', '5xx', 'other'];
const seconds = (value: number): string => value.toFixed(6).replace(/0+$/, '').replace(/\.$/, '');

/** Process-local Prometheus exposition; only static route names and status classes are labels. */
export class Metrics {
  private readonly counts = new Map<string, number>();
  private readonly durations = new Map<string, number[]>();
  private readonly byClass = new Map<string, number>();
  private requests = 0;
  private durationCount = 0;
  private durationSum = 0;
  private failedAuthentications = 0;

  observe(_method: string, route: string, status: number, elapsed: number): void {
    const operation = ROUTES[route] ?? 'other';
    const klass = status >= 100 && status <= 599 ? `${Math.floor(status / 100)}xx` : 'other';
    const label = `operation="${operation}",status="${klass}"`;
    this.counts.set(label, (this.counts.get(label) ?? 0) + 1);
    this.requests += 1;
    this.byClass.set(klass, (this.byClass.get(klass) ?? 0) + 1);
    this.durationCount += 1;
    this.durationSum += elapsed;
    const buckets = this.durations.get(operation) ?? BUCKETS.map(() => 0);
    BUCKETS.forEach((bound, i) => { if (elapsed <= bound) buckets[i] = (buckets[i] ?? 0) + 1; });
    this.durations.set(operation, buckets);
  }

  /** Count every rejected client authentication or failed grant on token/revoke/introspect. */
  recordFailedAuthentication(): void {
    this.failedAuthentications += 1;
  }

  render(): string {
    const lines = [
      '# HELP oauth_http_requests_total Requests handled by the OAuth2 server, by static operation and status class.',
      '# TYPE oauth_http_requests_total counter',
    ];
    for (const [label, count] of this.counts) lines.push(`oauth_http_requests_total{${label}} ${count}`);
    lines.push(
      '# HELP oauth_http_request_duration_seconds Request duration in seconds, by static operation.',
      '# TYPE oauth_http_request_duration_seconds histogram',
    );
    for (const [operation, buckets] of this.durations) {
      BUCKETS.forEach((bound, i) => lines.push(`oauth_http_request_duration_seconds_bucket{operation="${operation}",le="${bound}"} ${buckets[i]}`));
      lines.push(`oauth_http_request_duration_seconds_bucket{operation="${operation}",le="+Inf"} ${this.total(operation)}`);
      lines.push(`oauth_http_request_duration_seconds_count{operation="${operation}"} ${this.total(operation)}`);
    }

    lines.push(
      '# HELP oauth_requests_total Total HTTP requests handled by the OAuth2 server.',
      '# TYPE oauth_requests_total counter',
      `oauth_requests_total ${this.requests}`,
      '# HELP oauth_requests_by_class_total HTTP requests handled by the OAuth2 server, by status class.',
      '# TYPE oauth_requests_by_class_total counter',
    );
    for (const klass of CLASSES) lines.push(`oauth_requests_by_class_total{status_class="${klass}"} ${this.byClass.get(klass) ?? 0}`);
    lines.push(
      '# HELP oauth_request_duration_seconds Request duration in seconds.',
      '# TYPE oauth_request_duration_seconds histogram',
    );
    BUCKETS.forEach((bound, i) => {
      let count = 0;
      for (const buckets of this.durations.values()) count += buckets[i] ?? 0;
      lines.push(`oauth_request_duration_seconds_bucket{le="${bound}"} ${count}`);
    });
    lines.push(
      `oauth_request_duration_seconds_bucket{le="+Inf"} ${this.durationCount}`,
      `oauth_request_duration_seconds_count ${this.durationCount}`,
      `oauth_request_duration_seconds_sum ${seconds(this.durationSum)}`,
      '# HELP oauth_failed_authentications_total Rejected client authentications and failed grants on token, revoke and introspect.',
      '# TYPE oauth_failed_authentications_total counter',
      `oauth_failed_authentications_total ${this.failedAuthentications}`,
    );
    return `${lines.join('\n')}\n`;
  }

  private total(operation: string): number {
    let n = 0;
    for (const [label, count] of this.counts) if (label.startsWith(`operation="${operation}",`)) n += count;
    return n;
  }
}
