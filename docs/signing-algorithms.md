# Signing algorithms and key rotation

## Algorithms

The issuer keyring (`src/signer.ts`) can hold one current key per algorithm
from `RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA` (EdDSA is
Ed25519). `none` and `HS*` are never used for issuer signing. RSA signing keys
below 3072 bits are rejected. The server default stays `ES256`; an operator
changes it only by configuring a keyring (`OAUTH2_SIGNING_KEYS_FILE`).

## Conformance-mode per-algorithm rotation

`POST /conformance/rotate-signing-key` (contract section 7.14, capability
`key-rotation`) exists only in conformance mode and is 404 otherwise.

- Body `{"alg": "<JWS alg>", "grace_seconds": N}`, `0 <= N <= 31536000`.
  Anything else (missing or extra members, wrong types, an alg with no current
  key) is `400` and changes nothing.
- `200 {"new_kid", "previous_kid"}` and nothing else. No key material.
- The new key (generated in process; RSA at `OAUTH2_RSA_KEY_BITS`, default
  3072) becomes current for that alg immediately. The previous public key stays
  in the JWKS until `grace_seconds` have elapsed on the wall clock, then
  disappears. Every other alg's current key and kid are untouched.
- State is in process only. Shared-store conformance runs (restart,
  multi-instance) do not advertise `key-rotation` because separate processes
  could not agree on a rotated key.
- The JWKS keyset (`/.well-known/jwks.json`) is served
  `cache-control: private, max-age=60, must-revalidate`. Because rotation switches
  the current key immediately rather than publishing the new key ahead of time,
  a `private` directive excludes shared CDN/proxy caches from ever storing the
  response (even while HTTP-fresh, per RFC 9111 §3), while the short `max-age`
  and `must-revalidate` bound staleness in any single relying party's own cache
  to at most 60 seconds. `public` is deliberately omitted so a relying party
  refetching after an unknown kid cannot be served the old keyset from a shared
  cache.
- `alg-agility` (section 7.15) is advertised only when the seed provisioned
  signing keys; startup already fails closed when it cannot provision every
  seeded key or per-client algorithm.

There is deliberately no production rotation API here (tracked with the admin
API work), and no `test-clock` capability.

## Recorded spec deviations (owner approval required)

These two deviations follow from keeping the server default at ES256 and not
adding an RS256 key by default (decision D-TALG-5, contract R5). They are
recorded here for the owner to approve; they are **not** declared in
`conformance.yaml` `deviations:` because the scenarios that exercise them are
not stable yet.

### (a) RS256 is not advertised unless an RS256 key is configured

- OpenID Connect Discovery 1.0 section 3 (`id_token_signing_alg_values_supported`):
  "The algorithm `RS256` MUST be included."
- OpenID Connect Core 1.0 section 15.1: "OPs MUST support signing ID Tokens
  with the RSA SHA-256 algorithm (an `alg` value of `RS256`), unless the OP
  only supports returning ID Tokens from the Token Endpoint (as is the case for
  the Authorization Code Flow) and only allows Clients to register specifying
  `none` as the requested ID Token signing algorithm."

Behavior here: `id_token_signing_alg_values_supported` is derived from the
keyring, so `RS256` appears only when an RS256 key is configured. The default
ES256-only deployment does not list it.

### (b) An omitted `id_token_signed_response_alg` defaults to the server default

- OpenID Connect Dynamic Client Registration 1.0 section 2
  (`id_token_signed_response_alg`): "The default, if omitted, is `RS256`."

Behavior here: an omitted value means the server default algorithm (ES256
unless a keyring says otherwise), so already-registered clients keep their
algorithm and nothing is silently switched. A value that is not a configured
keyring alg (including `none`, `HS*` and unknown values) is rejected at
registration with `invalid_client_metadata` (RFC 7591 section 3.2.2), never
substituted.
