# TypeScript OAuth2 Server

A TypeScript port of the [Rust OAuth2 server](https://github.com/ianlintner/rust-oauth2-server), developed against shared protocol and conformance expectations.

This repository is pre-1.0 and in release-candidate readiness: conformance claims,
migrations, container runtime and release gates are implemented and CI-checked.
It is still **pre-1.0** until Ian tags `v1.0.0`; no tagged release or published
artifact exists yet. See [SECURITY.md](SECURITY.md) for support policy and
[docs/release.md](docs/release.md) for the owner-tag release process.

The Rust implementation is the behavioral reference; differences and intentionally deferred features are recorded explicitly in the conformance manifest.

## Conformance claims

`conformance.yaml` pins contract `4b1a34f275d768922e83772377b510d567cb264b` and claims these profiles, each gated in the required `Conformance (oauth2-conformance core)` CI job:

| Profile | Claimed | CI step |
|---|---|---|
| core | yes | profile step in `.github/workflows/ci.yml` |
| token-lifecycle | yes | profile step in `.github/workflows/ci.yml` |
| oidc-basic | yes | profile step in `.github/workflows/ci.yml` |
| extended-grants | yes | profile step in `.github/workflows/ci.yml` |
| sender-constrained | yes | profile step in `.github/workflows/ci.yml` |
| operations | yes | profile step in `.github/workflows/ci.yml` |
| hardening | yes (pin `4b1a34f`) | `Run the hardening profile against the TypeScript server` |
| resource | yes (pin `4b1a34f`) | `Run the resource profile against the TypeScript server` |

All eight claims are recorded in `conformance.yaml` at pin `4b1a34f`.

At the pinned contract the hardening run executes 41 scenarios: all 22 `stable`
scenarios pass with zero undeclared stable failures, 14 `draft` /
`reference-deviation` scenarios also pass, and 5 contract drafts are deferred.
This is a claim about **all currently stable scenarios**, not full RFC coverage:
`.contract/docs/hardening-coverage.md` notes 8 MUST/MUST NOT requirements with
no stable scenario yet (10/18 MUST coverage, below the 90% v1.0 target). Those
gaps are contract-side promotions tracked by the contract lane, not ratchet
deviations here. Five scenarios stay *deferred contract drafts*, not
deviations: four key-rotation drafts (the four `hardening.jwks.*` rotation
scenarios) and `hardening.jwt-bcp.cross-jwt-confusion`:

- The four key-rotation drafts each begin with a
  `use: rotate-signing-key` step, but the hardening CI step passes no
  `CONFORMANCE_SUT_CONFIG`, so the runner's `rotate-signing-key` helper throws
  `rotate-signing-key: no endpoint configured` before it sends any request and
  the scenario defers. Configuring the helper is contract-lane work
  (C-V1-PROMOTE-C), not a missing endpoint: the SUT advertises `key-rotation`
  and serves `POST /conformance/rotate-signing-key`
  (`src/sut/capabilities.ts`) when a keyring signing plan is available.
- `hardening.jwt-bcp.cross-jwt-confusion` defers because its first step asks
  `client-a` for a `client_credentials` grant, but the pinned seed grants
  `client-a` only `authorization_code` + `refresh_token`, so the request is
  rejected (400) and no `access_token` is captured for the substitution step.
  Even with the grant enabled, `authenticateByAssertion` rejects a substituted
  token whose `iss` differs from the requesting client before any client lookup
  or key verification (`src/oauth.ts`), so the draft's substitution never
  reaches the key/type check the scenario's `note` describes; the issuer
  mismatch is caught first. Enabling the seed/grant so the draft actually
  exercises token substitution is contract-lane work.

The declared deviations are four owner-approved temporary RFC 8705 mTLS gaps
scoped to `sender-constrained` (Ian, 2026-12-10): no `cnf.x5t#S256`
certificate-bound token issuance (`RFC8705-3.1-cnf-x5t-binding`), no advertised
`tls_client_certificate_bound_access_tokens` metadata
(`RFC8705-3.3-discovery-cert-bound-tokens`), no presented-client-cert matching
on the resource (`RFC8705-3-resource-cert-must-match`), and no
`tls_client_auth` subject-DN client authentication
(`RFC8705-2.1-tls-client-auth-subject-dn`). All four are tracked as future mTLS
parity work; each must be deleted from `conformance.yaml` in the PR that
implements it.

The conformance matrix in `src/conformance/matrix.ts` lists every route-method registered by the Rust reference (94 route entries; commit and route table pinned in `src/conformance/rust-routes.ts`), each with a status, milestone and Rust references. It is a route inventory, not evidence of protocol parity: three entries are now marked `passing` (`/oauth/device/verify`, and `GET`/`DELETE /connect/register/{client_id}`) because the TypeScript server serves them and its own tests exercise them; every other entry is `planned`, `deferred` or `deviation`. Rust test files listed per route only mention the path. Admin, eventing, Swagger and static mounts are recorded as deferred/unscheduled.

The harness checks each server against `fixture.expect` (status, declared response headers, and declared top-level claims), then compares those selected contract fields between servers. It does **not** compare entire normalized response bodies during fixture execution: incidental headers and undeclared claims are ignored. Header names are case insensitive. Only named token and timestamp fields with valid primitive types are normalized. Client-controlled state/nonce, OAuth errors, malformed token/time values, and all other strings remain exact. Redirects are not followed automatically, and interpolated paths cannot leave either configured server origin.

Fixtures can supply an ordered `setup` array. Each step has `request`, `expect`, and optional `bind`, mapping variable names to top-level string claims from its raw JSON response, for example `"bind": { "code": "code" }`. Subsequent request paths, query values, form values, and header values can reference `{{code}}`. Bindings are isolated per server and per run; all setup contracts must pass before dependent steps execute. Missing bindings or malformed fixtures fail explicitly. This minimal mechanism does not yet capture redirect query parameters or manage login sessions/cookies.

The four live PKCE, redirect, and code-replay fixtures are deferred until real authorization/client setup exists. The CLI reports them as DEFERRED and does not dispatch their requests. Replay harness tests use deterministic mocks to obtain a code, exchange it successfully, replay that same code, and check revocation of the prior token through introspection. These tests validate the harness only. Fixture/matrix statuses stay planned or deferred (with the existing documented Rust stub deviation); a matching run does not promote a status or establish protocol conformance.

## Social login (redirect and callback guards, ticket 4/6)

`GET /auth/login/:provider` and `GET /auth/callback/:provider` cover the six
providers `google`, `microsoft`, `github`, `azure`, `okta` and `auth0`. A provider
is enabled by setting both `OAUTH2_<PROVIDER>_CLIENT_ID` and
`OAUTH2_<PROVIDER>_CLIENT_SECRET`; `okta` and `auth0` also need their tenant
host in `OAUTH2_OKTA_DOMAIN` / `OAUTH2_AUTH0_DOMAIN` (a bare hostname, no
scheme). A known but unconfigured provider answers `provider_not_configured`. Login redirects with a signed, single-use state
cookie; the callback validates provider, session/state, replay and provider
binding before any code exchange, then performs a guarded `authorization_code`
exchange and userinfo lookup (2 s timeout, no redirects, net-guard address
checks). Upstream failures collapse to `502 upstream_unavailable` without
echoing provider status, body or credentials; success sets a signed one-hour
`oauth2_login` cookie for `<provider>:<sub>` and redirects to `/profile`.
Any upstream failure is intentionally indistinguishable to the caller.
The `get-auth-callback-provider` entry in the route inventory at
`src/conformance/matrix.ts` still carries a stale note describing the former
501 response; the live handler behavior above is what the server implements.
Correcting that manifest note is a source change outside this docs-only card.
Environment details and error rules are in [docs/operations.md](docs/operations.md);
the conformance harness supplies placeholder Google credentials only, never
contacting a provider. The existing
`/auth/login` conformance test-login route is unchanged.

## Server skeleton and authorization-code/PKCE slice

`src/main.ts` boots a Fastify shell serving `GET /health` (503 when storage is unreachable). `src/oauth.ts` adds the authorization-code grant: `GET /oauth/authorize`, `POST /oauth/par`, `POST /oauth/token`, `/oauth/device_authorization` and `GET`/`POST /oauth/device/verify`, `/oauth/introspect`, `/oauth/revoke`, `/oauth/userinfo`, `/oauth/logout`, discovery (`/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration`, `/.well-known/jwks.json`) and `/connect/register` dynamic registration. Authorization requests use S256 PKCE (required), exact redirect URI match, `state` and `iss` on redirect responses, duplicate-parameter rejection, atomic one-time code redemption, and confidential (scrypt-hashed secret, Basic or form) plus public client authentication. No implicit or password grant exists. Resource-owner login and the consent UI are supplied by the embedder. Both `authenticate` and `consent` are injected hooks on `buildServer`, and `GET /oauth/authorize` fails closed with `access_denied` when either is absent, so this is not a deployable authorization server on its own. The consent hook has the signature `(subject, clientId, request) => boolean`, where `request` is `{ scope: string[]; prompt: string[]; fresh: boolean }`. `request.scope` is the validated requested scope set; the embedder must approve every requested scope, and must treat a wider request as a new decision. `request.prompt` carries the parsed OIDC prompt values and `request.fresh` is true for `prompt=consent`, which requires obtaining a new decision instead of reusing a cached approval. `prompt=none` with no decision returns `consent_required`. No hook means no grant, including when `authenticate` is configured. The `createConsentDecider` helper records approved scopes per subject/client (`approve`, `decisionsFor`) and enforces subset and re-prompt rules; `consentAll` is a test-only hook that approves every request. Migration from the former two-argument hook: add the third `request` parameter and scope-check the recorded decision; a missing hook now denies instead of granting.

Pushed authorization requests (`POST /oauth/par`) must be self-contained: `response_type=code`, a registered `redirect_uri` and an S256 `code_challenge` are required at push time. When `GET /oauth/authorize` is called with a `request_uri`, only that `request_uri` and `client_id` are read from the query string; any other query parameters (including `state` and `scope`) are ignored, per RFC 9126 §4.

Device verification (`GET`/`POST /oauth/device/verify`) is an authenticated, single-use flow: the GET page renders the pending client and scope and issues a short-lived `csrf` field that every POST must echo alongside `user_code` and `action`. Embedders that replace the built-in verification page must obtain the field from a GET of that endpoint first; direct POSTs without it are rejected with 403. The single-use state is held in process memory, so GET and POST for one approval must reach the same server instance; `deviceApprovalKey` signs values but does not share state across instances. The optional `deviceConsent` hook has the authorization consent signature `(subject, clientId, request) => boolean`; returning false records `access_denied` for the device. Stores without `getDeviceCodeByUserCode` still support approval, but the page cannot display client or scope for them.

Behavior is verified by in-process tests (`test/oauth-flow.test.ts`, `test/client-auth.test.ts`). The cross-language fixtures above remain deferred because the harness cannot yet bind a code from a redirect `Location`; matrix statuses are unchanged.

`prompt=login` and `max_age` are enforced strictly (OIDC Core 3.1.2.1): every `prompt=login` clears the injected `authenticate` subject, and a session older than `max_age` or of unknown age is stale. There is no grace window for a subject authenticated moments earlier. Embedders that do not configure `loginPath` therefore receive `access_denied` for those requests — the `authenticate` hook has no way to signal "freshly authenticated for this request", and interactive login UI remains out of scope. When `max_age` was requested, `auth_time` is carried through code redemption into the ID token, including after the conformance-only test-login replay.

- `src/config.ts`: environment validation that fails closed. `OAUTH2_ENV`, `OAUTH2_ISSUER`, `OAUTH2_SESSION_SECRET` (32+ chars) and a signing-key configuration are required. Use either the keyring file `OAUTH2_SIGNING_KEYS_FILE` (with `default_alg`, optional `legacy_default_alg`, and `keys[]` carrying `pem_path` for classical PKCS#8 keys or `jwk_path` for ML-DSA private AKP JWKs) **or** the legacy single-key pair `OAUTH2_SIGNING_KEY_PEM` (PKCS#8 ES256) plus `OAUTH2_SIGNING_KEY_ID`; setting both is a startup error. `src/main.ts:54-58` selects the keyring signer when either a seed signing plan or configured keyring exists, otherwise the legacy ES256 signer; JWKS and discovery derive from the active keyring. Production additionally requires an https issuer, a non-placeholder secret, and, with SQLite, a persistent `OAUTH2_DATABASE_PATH` (a memory path is refused); `OAUTH2_STORAGE=postgres|mongo` takes `OAUTH2_DATABASE_URL`. Error messages never echo secret values. `OAUTH2_ADMIN_TOKEN` is optional; when unset the `/admin/trusted-issuers` routes are not registered. When set, in every environment it must be at least 32 characters and must not look like a placeholder or well-known value (for example one starting with `admin`, `token`, `test` or `dev`). It is a single shared secret protecting trusted-issuer registration. Outside production, setting it with a non-loopback `OAUTH2_HOST` is refused unless `OAUTH2_ALLOW_ADMIN_ON_NON_LOOPBACK=1` (only behind a trusted proxy).
- `src/errors.ts`: typed OAuth errors mapped once to RFC 6749 status, headers and JSON; server errors are opaque.
- `src/ports.ts`: clock, random, signer and store interfaces. `src/sqlite-store.ts` is the SQLite adapter (`node:sqlite`) with serialized transactions and atomic one-time authorization-code consumption; `src/signer.ts` provides the `jose` signer, including the legacy ES256 single-key path and the algorithm-agile keyring (classical + ML-DSA).

Run with `pnpm start` after exporting the variables above. Outside conformance mode signing keys are supplied by the operator and are not generated by the server. In guarded conformance mode only, the seed's `signingKeys[]` entries are provisioned as ephemeral in-memory keys (one current key per alg), never written to disk or logged.

## Conformance seed signing keys (D-TALG-4)

When a conformance seed carries `signingKeys`, each entry's `alg` gets one generated current key with its seeded `kid`:

- `RS*` / `PS*` use `OAUTH2_RSA_KEY_BITS` (default `3072`; `4096` permitted; any other value is a startup error). `ES*` uses the matching curve; `EdDSA` uses Ed25519.
- The seed wins per alg: when it seeds ES256, the configured ES256 key is not published. A configured key whose alg is not seeded stays in the keyring under its configured kid. The server default alg stays the configured key's alg.
- The JWKS, discovery (`id_token_signing_alg_values_supported`, `access_token_signing_alg_values_supported`) and `/ready` `conformance.signing_key_ids` all derive from the resulting keyring.
- `HS*` and unknown seed algs fail startup (no silent drop). Per-client `id_token_signed_response_alg` / `introspection_signed_response_alg` are not yet honored: `parseClient` in `src/sut/seed.ts` refuses a seed carrying them rather than silently ignoring them.
- Seeded signing keys and the shared-store conformance mode (`OAUTH2_CONFORMANCE_SHARED_STORE=1`, used by the restart/multi-instance drafts) are mutually exclusive: each process would generate a different private key under the same seeded kid, breaking cross-instance and post-restart token verification. Startup fails closed before keys are generated; shared-store runs must use configured stable signing keys instead.


## Algorithm-agile signing keyring

`OAUTH2_SIGNING_KEYS_FILE` is an alternative to the legacy single-key variables. Exactly one of the two forms must be configured; setting both is a startup error. The file is JSON:

```json
{
  "default_alg": "ML-DSA-65",
  "legacy_default_alg": "ES256",
  "keys": [
    { "kid": "es256-1", "alg": "ES256", "pem_path": "/etc/oauth2/es256.pkcs8.pem" },
    { "kid": "es384-1", "alg": "ES384", "pem_path": "/etc/oauth2/es384.pkcs8.pem" },
    { "kid": "pq-1", "alg": "ML-DSA-65", "jwk_path": "/etc/oauth2/ml-dsa-65.jwk" }
  ]
}
```

- Use `pem_path` for a PKCS#8 private-key PEM (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA`/Ed25519). Use `jwk_path` instead for a private `AKP` JWK (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). ML-DSA requires Node >= 24 with OpenSSL 3.5+ and WebCrypto ML-DSA support. The JWKS publishes public material only.
- Any ML-DSA key requires a classical fallback key: `ES384` or RSA >= 3072 bits. `ES256`, `ES512` and `EdDSA` alone do not satisfy this policy. `ML-DSA-44` is opt-in only, never a `default_alg`.
- For an `ML-DSA-65` or `ML-DSA-87` default, set `legacy_default_alg` to a configured classical algorithm. In this example, `ES384` satisfies the fallback policy while `ES256` preserves existing clients. Dynamic registration saves that legacy choice even if the configuration later changes. See [client signing rules](docs/signing-algorithms.md).
- Startup rejects an unknown alg, empty or duplicate `kid`, duplicate alg, a `default_alg` with no key, an unreadable PEM, a key whose type/curve does not match its alg, and RSA signing keys under 3072 bits (RS*/PS*).
- With the legacy `OAUTH2_SIGNING_KEY_PEM` + `OAUTH2_SIGNING_KEY_ID` form the server keeps its single ES256 key, default algorithm and existing JWKS byte-for-byte. New tokens accept the `alg` sign option only when that algorithm is configured; no unconfigured algorithm is ever substituted.

## Token typing and resource indicators

- Access tokens are JWTs with JOSE header `typ: at+jwt` (RFC 9068 §2.1); ID tokens keep `typ: JWT`. Resource servers that validate access tokens statelessly should require `typ` to be `at+jwt` (compare case-insensitively, per RFC 8725 §3.11). The discovery document lists `access_token_signing_alg_values_supported`. This server's own userinfo, introspection and revocation endpoints accept only `at+jwt` tokens, and `id_token_hint` at `/oauth/logout` accepts only ID tokens. Access tokens issued before this change carry `typ: JWT` and are no longer accepted by those endpoints.
- `resource` (RFC 8707) is accepted at the authorization endpoint (code flow) and at the token endpoint on every grant. `ClientRecord.resources` is the per-client allow-list of resource identifiers: `undefined`/`null` means the RFC 8707 §2 open-URI default (any valid absolute URI is accepted), while an explicit array (including `[]`, which denies every resource) is a strict allow-list. A value outside an explicit list is refused with `invalid_target` before a code or refresh token is consumed or a token is stored. When one `resource` is accepted, the access token's `aud` is exactly that resource; when several are accepted (repeatable at the authorization and token endpoints), `aud` is a deduplicated array in first-seen order. Without `resource`, `aud` remains the client id. A refresh token keeps the resources of the grant it came from: a refresh request may repeat or narrow them (subset) but never widen or add one; a resource not authorized at `/oauth/authorize` is refused. The allow-list is re-checked on every refresh, so removing a resource from a client stops its existing refresh tokens from issuing tokens for it. `/oauth/userinfo` only accepts access tokens whose `aud` is the client id (issued without `resource`). `/oauth/logout` rejects access tokens, including ones issued before typed access tokens, as `id_token_hint`.

Refresh tokens rotate on every use. Presenting a refresh token that was already used (consumed) while it is still within its lifetime revokes every token in its family, however many rotations have happened since, so a client that retries a refresh after a timeout must re-authorize (RFC 9700 §4.14.2). An expired token is rejected at lookup, before replay handling, so presenting an expired ancestor does not revoke a still-live descendant. Rotation consumes the presented token and issues its successors in one store transaction, so a replay racing a rotation is serialized against it: the family is revoked and no usable token is left in it.

Every access and refresh token records the grant it descends from. Revoking a refresh token at `/oauth/revoke`, presenting an already-used refresh token, or presenting an already-used authorization code also revokes the access tokens and refresh tokens of that same grant, so `/oauth/userinfo` and introspection stop accepting them immediately. Tokens from other grants (other devices or sessions) and tokens issued before grants were recorded are not affected.

### Client authentication method

`authenticateClient` honours the registered `token_endpoint_auth_method` on every endpoint that authenticates a client: `client_secret_basic` accepts only the Basic header, `client_secret_post` accepts only a body secret, `none` accepts only `client_id`, and `private_key_jwt` requires a signed assertion. Clients written directly to the store without a registered method keep accepting Basic or body secrets; a client without a secret hash is treated as a public client. A method mismatch produces the same opaque `invalid_client` response as any other authentication failure. `POST /oauth/introspect` additionally rejects public clients, because it discloses token metadata: a caller that proved no credential cannot use it. `POST /oauth/revoke` still allows public clients to revoke their own tokens (RFC 7009 §2.1) and returns no data.

### Dynamic client registration policy

Embedders that pass `dynamicRegistration: true` to `buildServer` can also pass a `registrationPolicy`. Every value a registrant supplies must appear on the matching allow-list, otherwise `POST` and `PUT /connect/register` return `invalid_client_metadata` or `invalid_redirect_uri`:

- `allowedGrantTypes` (default `authorization_code`, `refresh_token`). `client_credentials`, the device grant and `urn:ietf:params:oauth:grant-type:jwt-bearer` are opt-in.
- `allowedScopes` (default `openid`, `profile`, `email`).
- `allowedRedirectSchemes` (default `https`). Plain `http` is accepted only for `127.0.0.1` and `[::1]`; custom app schemes are opt-in; credentials in the URI are always refused.
- `initialAccessToken`: when set, `POST /connect/register` requires it as a Bearer token. Reading, updating and deleting a client continue to use that client's registration access token.

Embedders that enabled registration without a policy now get these defaults; list any previously accepted grant types, scopes or schemes explicitly to keep them.

## End-session and userinfo checks

`GET /oauth/logout` requires an `id_token_hint`. A request without one is refused with `400 invalid_request` and does not call `endSession`. The hint must be an ID token issued by this server: access tokens (which carry a `client_id` claim) are rejected, every audience must name an existing enabled client, and expired hints remain acceptable. The route has no session-subject hook, so the hint's `sub` is not compared with a current session; embedders that need per-session confirmation must add that separately. `GET /oauth/userinfo` re-reads the issuing client on every request and refuses tokens whose client is missing or disabled with the existing `401 invalid_token`.

`GET /oauth/userinfo` and `GET /oauth/logout` are limited to 300 requests per 60 s per client address with `@fastify/rate-limit` (429 `temporarily_unavailable` + `Retry-After`). `OAUTH2_RATE_LIMIT=off` disables the bound and a positive integer changes the max; library embedders can set `Deps.rateLimit` to the same values. The client address is the TCP peer unless `OAUTH2_TRUSTED_PROXIES` names the reverse-proxy hops whose `X-Forwarded-For` should be trusted. Limits are per-process, not shared across replicas.

## Token exchange (RFC 8693)

`grant_type=urn:ietf:params:oauth:grant-type:token-exchange` is advertised in discovery and available to confidential clients registered with that grant type.

- **Subject/actor tokens.** `subject_token_type` and `actor_token_type` may be `urn:ietf:params:oauth:token-type:access_token` or `...:jwt`. Only access tokens this server issued are accepted, and each must still be on record, unrevoked and unexpired. Refresh tokens, ID tokens, SAML and foreign-issuer tokens are `invalid_request`. A subject or actor token bound to a DPoP key (`cnf.jkt`) can only be exchanged with a matching proof at the endpoint.
- **Rate limiting.** `POST /oauth/token` is limited to 120 requests per 60 s per client address (429 `temporarily_unavailable` + `Retry-After`). The address is the TCP peer unless `OAUTH2_TRUSTED_PROXIES` (comma-separated proxy IPs/CIDRs, never `/0`) names the reverse proxy hop(s) whose `X-Forwarded-For` should be believed; forwarding headers from any other peer are ignored.
- **Result.** The issued token belongs to the exchanging client, keeps the subject's `sub`, and is narrowed in scope (requested ⊆ subject ⊆ client registration), audience (`resource`/`audience` must be within the subject token's audience; an audience-unrestricted subject accepts no target, since no resource registry exists in this port: `invalid_target`) and lifetime (never beyond the subject's `exp`). `issued_token_type` echoes `requested_token_type` (default access_token). `authorization_details` is not supported.
- **Delegation.** An `actor_token` (which must have been issued to the exchanging client) is recorded as the `act` claim (`{sub, iss, sub_profile}`, nested over any existing chain) only when the subject token's `may_act` names that actor, or the subject's client lists the exchanging client in its `allowedActors` registration. Without an actor, exchanging a token issued to another client requires that client's `allowedActors`. Chain depth is limited by `OAUTH2_MAX_DELEGATION_DEPTH` (default 4, range 1-32).
- **Errors.** Invalid or policy-unacceptable subject/actor tokens, depth overruns and missing parameters are `invalid_request` (RFC 8693 §2.2.2); scope overruns are `invalid_scope`; unfulfillable targets are `invalid_target`.
- **`allowedActors`** is operator-provisioned (conformance seed key `allowed_actors`, or the store directly); dynamic registration never sets it.

## Remote key retrieval

Trusted-issuer `jwks_uri` documents are fetched only from public addresses. A literal non-public address is rejected at registration, and every hostname is resolved at fetch time and refused if any resolved address is loopback, private, link-local, carrier-grade NAT, multicast, reserved or unspecified. Forced refreshes (used when a key rotates) are limited to one per URI every 10 seconds; within that window the cached document is used. Tests that serve keys from a local listener use the `setJwksNetGuard` test seam (`src/jwks.ts`); it is not configurable from the environment.

## Public compatibility boundaries

There is **no public TypeScript library API** in `src/`: internal modules,
interfaces and hooks may change without notice. The supported boundaries are:

- Wire and discovery surfaces: OAuth/OIDC endpoints, the JWKS, authorization
  server metadata, and RFC 9728 protected resource metadata (root and
  path-inserted), together with `WWW-Authenticate` challenges.
- Environment configuration: the documented `OAUTH2_*` variables and their
  fail-closed validation rules.
- Conformance seed interface: the schema accepted by `conformance/sut-config.*`
  and the `src/conformance` seed parser.
- `migrate` CLI: `pnpm migrate` / `pnpm migrate:dist` with `--status` and
  `--json`, and its JSON status output.
- Storage compatibility: forward-only across the versioned SQLite, PostgreSQL
  and MongoDB schemas; downgrades and incompatible schemas are refused.

Operational details are in [docs/operations.md](docs/operations.md); support
and release policy are in [SECURITY.md](SECURITY.md) and
[docs/release.md](docs/release.md).
