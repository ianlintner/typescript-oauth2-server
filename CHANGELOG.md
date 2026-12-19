# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project does not yet publish releases. No version numbers or tags appear here;
the first release will be cut through the project's release process.

## [Unreleased]

### Added

- Fastify-based OAuth 2.0 / OpenID Connect authorization server skeleton with
  validated configuration, typed errors, and storage ports.
- Authorization Code + PKCE flow (S256 required), client credentials,
  refresh-token rotation with replay detection, device grant (RFC 8628),
  Pushed Authorization Requests (RFC 9126), and Dynamic Client Registration
  (RFC 7591).
- Token lifecycle: revocation (RFC 7009), introspection (RFC 7662), discovery
  (`/.well-known/oauth-authorization-server`, `/openid-configuration`,
  `/jwks.json`), UserInfo, and scope-aware consent.
- JWT client authentication: `private_key_jwt` and `client_secret_jwt`
  (RFC 7523), plus a trusted-issuer JWT-bearer grant.
- DPoP proof validation, `cnf.jkt` binding, server-provided nonces, and a
  replay store (RFC 9449).
- JAR request objects (RFC 9101) and RAR `authorization_details` (RFC 9396).
- Token exchange with `act` delegation chains (RFC 8693).
- Mutual-TLS client authentication and certificate-bound tokens (RFC 8705).
- OIDC `basic` profile: nonce/`auth_time`, `prompt`/`max_age`, scope-gated
  UserInfo, and front- and back-channel logout (RP-initiated, session `sid`,
  RP participation tracking).
- Signer keyring with per-algorithm signing keys, per-client ID-token and
  RFC 9701 JWT introspection signing algorithms, signing-key rotation, and
  JWKS/discovery derived from the keyring.
- Social login (Google/Microsoft/GitHub/Azure/Okta/Auth0) redirect and
  callback guards with a round-trippable mock IdP.
- Transactional PostgreSQL and MongoDB storage adapters with telemetry;
  refresh-token identifiers stored as digests.
- Runtime guards: `/ready`, Prometheus metrics, failed-auth counter,
  `/events/health`, and request throttling with expired-record cleanup.
- Conformance mode (`OAUTH2_CONFORMANCE_MODE`), seeded storage and signing
  keys, a shared-store harness (restart + multi-instance), storage-fault
  injection, and a black-box conformance runner integrated into CI.
- Claimed the `hardening` profile at contract `4b1a34f` in `conformance.yaml`,
  with a gated CI step in the required conformance job (all 22 currently stable
  scenarios pass, no undeclared stable failures or MUST deviations; 14 draft /
  reference-deviation scenarios also pass, 5 contract drafts deferred — not
  full RFC coverage).
- Post-quantum signing (`T-PQ`): `ML-DSA-65` / `ML-DSA-87` keys in the
  `OAUTH2_SIGNING_KEYS_FILE` keyring (private `AKP` JWK entries) with a required
  classical fallback (`ES384` or RSA >= 3072 bits); JWKS publishes public
  material only. `ML-DSA-44` is opt-in and never a default.
- RFC 9728 protected resource metadata at the root
  `/.well-known/oauth-protected-resource` and path-inserted locations, with
  `WWW-Authenticate` challenges carrying the resource metadata URL and scope.
- RFC 8707 resource indicators with multi-resource `aud` (deduplicated array in
  first-seen order), per-client allow-lists, subset-only refresh narrowing, and
  `invalid_target` before a code or refresh token is consumed.
- RFC 9701 default scope for the `client_credentials` grant and step-up
  capabilities per RFC 9470, with `acr` / `auth_time` propagated through code
  redemption into issued ID tokens (`T-11`).
- Versioned, forward-only SQLite, PostgreSQL and MongoDB migrations with a
  migration ledger, plus the storage-only `migrate` CLI (`pnpm migrate`,
  `pnpm migrate:dist`) supporting `--status` and `--json` without any signing
  secrets (`T-REL.1a` / `T-REL.1b`).
- Compiled Node 24 production runtime and a non-root multi-stage container
  image, with a `container` CI smoke job (`T-REL.2`).
- Owner-tag release workflow with a split, write-free read-only rehearsal gate
  (`T-REL.4`); see [docs/release.md](docs/release.md).

### Changed

- The conformance manifest claims all eight profiles at pin `4b1a34f`, with
  four owner-approved, dated RFC 8705 mTLS deviations in `sender-constrained`.
- Social login callbacks now perform the guarded code exchange and userinfo
  lookup, establish a signed one-hour login cookie and redirect to `/profile`.
  The callback handler in `src/social-login.ts` returns `502
  upstream_unavailable` for upstream failures; it no longer returns
  `501 not_implemented`. The conformance route inventory in
  `src/conformance/matrix.ts` still carries a stale note for
  `get-auth-callback-provider` describing the old 501 behavior; that manifest
  entry is outside this docs-only change and is tracked for a source follow-up.

### Security

- Constant-time client-secret comparison; admin credentials and signing keys
  fail closed with strict, placeholder-rejecting validation.
- Hardened RFC 9700 handling: invalid-client rate limiting, redirect
  (`Referrer-Policy`) headers, and hardened device-verification steps.
- Token digests for refresh-token identifiers (breaking cutover), atomic
  one-time code/refresh consumption, and cascade revocation of related
  tokens.
- `jwks_uri` fetch safety, restricted dynamic-registration metadata, and
  sender-constrained tokens reinforced across token, DPoP and mTLS paths.
- CodeQL `#18` / `#17` / `#13` remediations and a fail-closed `pnpm-audit` job
  that blocks merges on vulnerable dependencies (`T-REL.3`).
- Migration commands refuse downgrades, checksum drift and unrecognized
  schemas instead of guessing at incompatible storage state.
