# Transactional storage and telemetry

Select `OAUTH2_STORAGE=sqlite|postgres|mongo` (SQLite is the default). Set `OAUTH2_DATABASE_URL` to a PostgreSQL or MongoDB connection string for network backends; do not log or commit that value. Keep signing-key persistence and backups managed separately. PostgreSQL initializes `oauth2_documents` and uses a transaction-scoped advisory lock per namespace; MongoDB requires a replica set (including a single-node test replica set) and retries write conflicts on a shared transactional guard. Standalone MongoDB is refused. Each store enforces single-use code, PAR, device and DPoP claims and refresh-family replay revocation within a database transaction, including across server processes. Root operations also run transactionally. A transaction callback can be retried by the MongoDB driver: do not perform external side effects in it. The generic document-backed adapters scan token families and client-issued records, so profile real workloads before treating them as high-throughput replacements for SQLite.

For local parity tests, start disposable PostgreSQL and MongoDB replica-set instances and run `TEST_POSTGRES_URL=... TEST_MONGO_URL=... bash scripts/test-adapters.sh`. CI provisions both and executes the same real-database tests, including restart, rollback and competing consumers. The SUT conformance seed is intentionally restricted to in-memory SQLite and refuses a network store. A separate opt-in shared-store conformance mode (`OAUTH2_CONFORMANCE_SHARED_STORE=1`) additionally allows a file-backed SQLite database **only** when the path is inside the OS temp directory and the bind is loopback, so two SUT processes can share one disposable store for the §7.4 restart and §7.5 multi-instance persistence drafts; every other non-memory store (network stores included) is still refused. The temp-directory check resolves against `os.tmpdir()` (which honours `TMPDIR`), so the guard is only as strong as the operator's own environment: it is a fail-closed *default* against accidental durable/network stores, not a boundary against a deliberately misconfigured `TMPDIR`.

`OAUTH2_METRICS_ENABLED=1` exposes `GET /metrics` only when `OAUTH2_HOST` is loopback; guarded conformance mode also enables it locally so the operations profile can scrape it. The Prometheus text exposition declares `# HELP`/`# TYPE` for every family and always emits zero-valued samples, so the first scrape parses. The original per-operation families stay (`oauth_http_requests_total{operation,status}`, `oauth_http_request_duration_seconds_{bucket,count}{operation,le}`). The aggregate families are `oauth_requests_total`, `oauth_requests_by_class_total{status_class}` (one `1xx`/`2xx`/`3xx`/`4xx`/`5xx`/`other` series), the unlabeled histogram `oauth_request_duration_seconds_{bucket,count,sum}` (including `le="+Inf"`), and `oauth_failed_authentications_total`, incremented for each `invalid_client`/`invalid_grant` response on `/oauth/token`, `/oauth/revoke` and `/oauth/introspect`. Labels are static: no client IDs, arbitrary paths, tokens or usernames. Put an authenticated proxy in front of metrics if exporting remotely. Applications embedding `buildServer` can supply an optional `trace(name)` callback that returns a span-ending function; names are fixed `oauth.http.<operation>` values with no dynamic attributes. Neither an exporter nor a tracing backend is bundled. Counters reset on process restart.

`GET /health` reports `status`, `service` and ISO `timestamp`, or 503 when storage is unhealthy. `GET /ready` returns `{status:'ready',checks:{database:'ok'}}` (503 with `checks.database:'unavailable'` when the healthcheck fails). Conformance mode alone adds a `conformance` object with `seed_applied`, seeded client/user counts and signing-key **ids** only — never key material; outside conformance mode the field is absent. `GET /events/health` reports `{enabled:false,plugins:[]}`: this server has no event ingest. All three probes are unauthenticated and `cache-control: no-store`.

Conformance mode (loopback bind, in-memory SQLite, guarded seed) additionally exposes two process-local control routes:

- `GET /conformance/capabilities` returns `200` `{interface_version: 2, capabilities: [...]}`, validated against the shared contract's `schemas/sut-capabilities.schema.json`. Only implemented, tested capabilities are advertised. The base set is `['storage-fault', 'provider-base-url-configurable']`; in shared-store conformance mode (`OAUTH2_CONFORMANCE_SHARED_STORE=1`) it additionally advertises `restart` and `multi-instance`, which the §7.4/§7.5 persistence drafts exercise. With conformance mode off the route is `404`, like all `/conformance/*` paths.
- `POST /conformance/storage-fault` accepts exactly `{"enabled": true|false}` and answers `200` `{"enabled": <bool>}`. Missing, non-boolean or malformed input gets `400` and changes nothing. Default is `false`. While enabled, `GET /ready` answers `503` with `{status:'unavailable', checks:{database:'unavailable'}}` (no `checks.database: ok`) and `GET /health` stays `200`, so harness readiness polling still works. The toggle wraps the store health check — it never mutates or closes the store — and is process-local, resetting on restart. Production bootstraps never construct the control surface, so the fault cannot be enabled outside conformance mode.

## Social login (login redirect and callback guards)

`GET /auth/login/:provider` starts a social login for the six known providers
(`google`, `microsoft`, `github`, `azure`, `okta`, `auth0`). A provider is
configured only when **both** `OAUTH2_<PROVIDER>_CLIENT_ID` and
`OAUTH2_<PROVIDER>_CLIENT_SECRET` are non-empty. `okta` and `auth0` additionally
require `OAUTH2_OKTA_DOMAIN` / `OAUTH2_AUTH0_DOMAIN` — a bare host name such as
`tenant.okta.com`, from which the authorize URL is built. Without a valid
domain these two are always unconfigured, so no browser is sent to a tenant
this deployment does not control. A known but unconfigured provider answers `400 {"error":"provider_not_configured"}`, an unknown one
`400 {"error":"invalid_request"}`. Configured providers get a `302` to their
public authorize endpoint with `client_id`, `response_type=code`,
`redirect_uri=<issuer>/auth/callback/<provider>`, `scope`, a fresh 256-bit
`state` and an S256 PKCE challenge. `Set-Cookie` carries a signed, HttpOnly,
SameSite=Lax cookie (`oauth2_social_state`, five-minute TTL, plus `Secure` when
the issuer is https) binding `{provider, state, verifier}`. The cookie signature
uses the session secret (`OAUTH2_SESSION_SECRET`); tampered or expired cookies
are rejected. `redirect_uri` preserves any path component in the issuer. Both
social routes share the `OAUTH2_RATE_LIMIT` budget (300 requests/60s by default)
to bound the process-local consumed-state set.

`GET /auth/callback/:provider` checks, in order and before any code exchange:
unsupported provider → `400 invalid_request`; missing/tampered session or
missing/mismatched `state` → `403 access_denied`; provider different from the
session's → `400 invalid_request`; state replay → `403 access_denied`. Errors
are JSON and never echo the code or state. The state is single-use: every
callback with a valid session clears it (client cookie plus process-local
consumed-state marker).

After those guards the callback POSTs a form `authorization_code` exchange to
the provider's token URL (`client_id`, `client_secret`, `redirect_uri`,
`code_verifier`) and GETs its userinfo endpoint with the synthetic bearer.
Both calls use `net-guard` address checks, a 2 s timeout, no redirect following and a 64 KiB response cap. Any upstream failure collapses to `502 {"error":"upstream_unavailable"}`
with no upstream status, body, token or credential echoed. A success establishes
a signed one-hour login cookie (`oauth2_login`) for the stable local subject
`<provider>:<sub>` and redirects to `/profile`. `GET /profile` answers `200` with
`{sub, provider}` for that session, otherwise `302 /auth/login`.

`return_to` on the login route accepts only a same-origin relative path: one
leading `/`, no second slash, no backslash, no scheme. Anything else (`https://attacker.example/`,
`//attacker.example`, `/\attacker.example`) falls back to `/profile`. The value
is carried inside the signed state cookie. This behaviour is implemented even
though the contract's `post-login-redirect-validated` remains a draft.

Endpoint configuration uses three explicit per-provider variables:
`OAUTH2_<PROVIDER>_AUTH_URL`, `OAUTH2_<PROVIDER>_TOKEN_URL` and
`OAUTH2_<PROVIDER>_USERINFO_URL`. They default to the provider's real endpoints
(Google, Microsoft, Azure, GitHub, Okta/Auth0 tenant URLs). All three must be
`https` URLs; loopback `http` is allowed only when `OAUTH2_CONFORMANCE_MODE=1`
and is required to have an explicit port. In conformance mode outbound provider
calls are additionally restricted to the origin of the configured google
authorize URL — the runner-owned mock IdP at `http://127.0.0.1:8098` — so no
live provider is contacted. Conformance runs point all three google endpoints at
that origin with placeholder credentials only.

Real-provider integrations are intentionally untested: conformance uses
placeholder Google credentials only and follows a redirect solely to the
runner-owned mock IdP. `callback-success-with-mock-idp` now reports `pass`;
`post-login-redirect-validated` stays deferred pending an owner decision.

The `operations` profile is claimed against contract `c10e6d1` (`c10e6d15c9d3f5fd666d847365a3d97c7cb0c463`). CI runs that profile with `conformance/sut-config.operations.yaml`; after ticket 4/6 the manifest declares no deviations. The runtime guards and all six stable social-login scenarios pass. The ratchet remains: an undeclared stable failure fails CI, and a re-passing deviation must be deleted in the same PR.

The nine §7.4/§7.5 persistence drafts run under the opt-in shared-store mode via `scripts/conformance-persistence-run.sh` (two SUT processes on one disposable temp-dir SQLite file, with a restart command), gated by `scripts/check-conformance-report.mjs --drafts-only`. Six pass; three stay `deferred`:

- `refresh-rotation-across-replicas` is a contract-side draft defect: its `old-token-rejected-on-b` step re-presents an already-consumed refresh token and expects a 400, then expects the rotated successor to still be accepted — but RFC 9700 §4.14.2 (and the Rust reference) treat re-use of a consumed refresh token as replay and revoke the whole family, so the two expectations are mutually incompatible. The sibling `refresh-reuse-revokes-family-across-replicas` draft encodes the correct family-revocation behavior and passes. This is not an implementation deviation; the SUT and the Rust reference agree.
- `dpop-replay-across-replicas` and `dpop-replay-survives-restart` pin the DPoP proof `htu` to the per-instance origin (`http://127.0.0.1:18083` / `:18085`), but this SUT validates `htu` against the configured issuer (`http://localhost:8080`, fixed by the seed), so the proof's `htu` never matches and the positive control is rejected 400. The Rust reference resolves this with a separate per-instance public base URL (`OAUTH2_SERVER_PUBLIC_BASE_URL`) that drives the `htu` check independently of the issuer identifier; this SUT has no such surface yet, and adding one is a medium-size parity change tracked as a follow-up rather than a small draft-revealed bug. The issuer-based `htu` check is the established, CI-passing behaviour for the stable `sender-constrained` profile, whose scenarios pin `htu` to the issuer.

## Request throttling and expired-record cleanup

Failed client authentication on the token, revocation and introspection endpoints is counted per client id and per source address in fixed windows (default 60 s; 20 failures per registered client id, 10 per source). Device-authorization and pushed-authorization-request creation is limited per source (30 per window) and by caps on unexpired records (1,000 per client, 10,000 overall). A limited request receives `429` with `Retry-After`. Counters are stored in the configured store, so processes sharing a store share the limits. The source is the socket address (`req.ip`); forwarding headers are not read, so behind a proxy configure Fastify's `trustProxy` deliberately. `buildServer({ throttle })` overrides the limits, or `throttle: false` disables them. `bodyLimit` defaults to 64 KiB. Request throttling is turned off when the server runs in conformance mode (`OAUTH2_CONFORMANCE_MODE=1`), which is already restricted to a loopback bind and an in-memory store; the conformance runner sends all scenarios from one address and includes repeated-failure cases.

Expired authorization codes, tokens, device codes, pushed requests, DPoP proofs and counter windows are removed by a sweep at start-up and every `OAUTH2_SWEEP_INTERVAL_SECONDS` (default 300; `0` disables). `Store.sweepExpired(now)` is idempotent and can be called from a scheduler instead. Lookups by client, user code and refresh-token family use indexes on all three backends.

`OAUTH2_ADMIN_TOKEN` enables the trusted-issuer admin routes and is a single shared secret. It is checked for length (32+ characters) and placeholder or well-known values in every environment, not only production. Outside production, a non-loopback `OAUTH2_HOST` together with an admin token is refused at startup; set `OAUTH2_ALLOW_ADMIN_ON_NON_LOOPBACK=1` only when the process sits behind a trusted proxy. Operators using a shorter development token must rotate it.

## Container deployment

The multi-stage [`Dockerfile`](../Dockerfile) compiles against Node 24 and
runs only compiled `dist/` plus production dependencies. The runtime image ends
with `USER node` (UID 1000), so bind-mounted paths must be writable by that
user. Mount a writable volume at `/app/data` and keep
`OAUTH2_DATABASE_PATH=/app/data/oauth2.db` (the image default) for SQLite;
network stores use `OAUTH2_DATABASE_URL` instead. The image sets
`NODE_ENV=production`, `OAUTH2_ENV=production`, `OAUTH2_HOST=0.0.0.0` and
`OAUTH2_PORT=8080`; keep the production environment when overriding any of
these.

Never bake signing keys, session secrets, admin tokens or provider credentials
into an image or a layer: supply `OAUTH2_SIGNING_KEYS_FILE` (or the legacy
`OAUTH2_SIGNING_KEY_PEM`/`OAUTH2_SIGNING_KEY_ID` pair),
`OAUTH2_SESSION_SECRET`, `OAUTH2_ADMIN_TOKEN` and provider secrets at runtime
via mounted files or secret injection. The production issuer must be HTTPS and
a persistent database path is required for SQLite. Key files referenced by the
keyring must be readable by UID 1000; the JWKS publishes public material only.

Probes: `GET /health` (503 when storage is unhealthy) and `GET /ready`
(`{status:'ready',checks:{database:'ok'}}`, or 503 with
`checks.database:'unavailable'`). Point orchestrator liveness at `/health` and
readiness at `/ready`; the image's Docker `HEALTHCHECK` uses `/health`. The
conformance-only `/conformance/*` control routes are never registered in a
production bootstrap. See [SECURITY.md](../SECURITY.md) for the support policy
and [release.md](release.md) for tag and artifact verification.

## Versioned migrations and upgrades

Schemas are versioned and forward-only on SQLite, PostgreSQL and MongoDB.
Before upgrading, **back up the database and the signing keys**, then stop the
old processes (or arrange a maintenance window) so no writer races the
migration. Deploy a binary that is compatible with that backup; restoring a
backup into a newer, incompatible binary is not supported.

Inspect status without any signing secrets (the CLI is storage-only and does
not boot the OAuth server):

```sh
OAUTH2_DATABASE_PATH=/app/data/oauth2.db pnpm migrate --status --json
OAUTH2_DATABASE_URL=postgres://... OAUTH2_STORAGE=postgres pnpm migrate --status --json
OAUTH2_DATABASE_URL=mongodb://... OAUTH2_STORAGE=mongo pnpm migrate --status --json
```

Apply migrations with `pnpm migrate` (source tree) or `pnpm migrate:dist`
(compiled `dist/migrate.js`, as used in the container), optionally with
`--json` for a machine-readable status:

```sh
OAUTH2_DATABASE_PATH=/app/data/oauth2.db pnpm migrate --json
OAUTH2_DATABASE_PATH=/app/data/oauth2.db node dist/migrate.js --status --json
```

The CLI prints `storage`, `currentVersion` and the `pending` migration list;
`--status` is read-only and `--json` controls formatting. No
`OAUTH2_SESSION_SECRET`, signing key or `OAUTH2_ISSUER` is read by this path.
For postgres/mongo the connection URL is redacted from any error message.

The ledger fails closed: a downgrade (a schema version newer than the running
binary understands), a checksum drift in an already-applied migration, or an
unrecognized schema is refused rather than silently skipped or rewritten.
Never hand-edit the ledger or delete migration records to force an upgrade;
restore the backup and use a compatible binary instead. Applied migrations are
never rolled back by this CLI.

## Refresh-token digest cutover (storage format `rt1`)

**Breaking change.** Refresh tokens are bearer credentials. They are no longer stored: the store identifier (`jti`) and `parentJti` hold `rt1.` + a domain-separated SHA-256 digest (base64url) of the value given to the client. `family` is a separate grant identifier shared by every token of one grant (the authorization-code hash, or a fresh id for a device grant); it is not a digest of any refresh token. Every lookup, rotation, replay check and revocation hashes the presented value first. The digest is a non-recoverable verifier. Nothing here changes client-secret handling, and signing keys are untouched.

**What invalidates.** Rows written by earlier builds are keyed by the raw token. They can never match a lookup in this build, so every previously issued refresh token stops working and affected users/clients must re-authorize (session reset). Newly issued tokens keep the same wire format, rotation, replay-detection, DPoP-binding and revocation behavior. There is no legacy fallback.

**Already-issued stateless tokens.** Access tokens and ID tokens are signed JWTs and are not part of this change. They stay valid until their own `exp` (access tokens: 1 hour, `ACCESS_TOKEN_TTL_SECONDS`) unless individually revoked by `jti`; the cutover does not and cannot recall them. If an earlier compromise of refresh values is suspected, rotate the signing key separately.

**Operator procedure** (nothing runs on server startup; the server never deletes data by itself):
1. Back up the database. Stop all server processes that share it, or accept that sessions reset as soon as the new build is deployed.
2. Deploy this build. Legacy rows are inert from this moment.
3. Dry run: `OAUTH2_STORAGE=... OAUTH2_DATABASE_PATH=... pnpm refresh-cutover` (or `OAUTH2_DATABASE_URL` for postgres/mongo). It prints `{"format":"rt1.sha256","legacyFound":N,"purged":0,"applied":false}` and changes nothing.
4. Apply: re-run with `--apply` to delete the legacy rows (those whose identifier lacks the `rt1.` prefix). Digest-format rows are never touched. It is idempotent.

**Rollback.** Redeploying the previous build restores the raw-identifier lookup, but it cannot read `rt1.` rows: sessions issued after the cutover are invalid under the old build, and users re-authorize again. Legacy rows deleted with `--apply` are gone; do not restore them from backup to the rollback target unless you accept that those old credentials become valid again. To keep old credentials invalid across a rollback, leave them purged, or revoke/purge after restoring. Do not keep a plaintext copy of the refresh values to enable downgrade.
