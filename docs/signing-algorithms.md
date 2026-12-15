# Signing algorithms and key rotation

## Algorithms

The issuer keyring (`src/signer.ts`) can hold one current key per algorithm
from `RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES384 ES512 EdDSA` (Ed25519)
and `ML-DSA-44 ML-DSA-65 ML-DSA-87`. The single-key configuration stays on
`ES256`. `none`, `HS*` and RSA keys below 3072 bits are not supported.

In `OAUTH2_SIGNING_KEYS_FILE`, use `pem_path` for classical PKCS#8 keys and
`jwk_path` for ML-DSA private JWKs (`kty: AKP`, matching `alg`, `pub` and
`priv`). The public JWKS includes `AKP` keys with `pub`, never `priv` or `d`.
ML-DSA requires Node >= 24 with OpenSSL 3.5+ and WebCrypto ML-DSA support.
Startup checks that each ML-DSA key can sign and verify.

Any keyring containing ML-DSA must also include `ES384` or RSA >= 3072 bits.
`ES256`, `ES512` and `EdDSA` alone do not satisfy this fallback policy.
`default_alg` selects a configured key for signing without an explicit algorithm.
`ML-DSA-44` is opt-in only. For an `ML-DSA-65` or `ML-DSA-87` default,
`legacy_default_alg` must explicitly name a configured classical algorithm.
With a classical default, omitting `legacy_default_alg` uses `default_alg`.

## Which algorithm does a client receive?

The client fallback is its stored `defaultSigningAlg`, or the signer's
`legacyDefaultAlg` (resolved from `legacy_default_alg`) if absent. The SQLite
upgrade leaves `default_signing_alg` NULL on existing rows. Set the legacy
algorithm to the previous default, e.g. `ES256`, and keep that key configured:
these rows follow the current legacy setting until given a stored choice.

- ID tokens and JWT introspection responses use the respective client's
  explicit pin if present, otherwise its fallback. For introspection the
  client is the authenticated caller, not the owner of the token being checked.
- JWT access tokens (including token exchange) and back-channel logout tokens
  use the client fallback, not either response pin. Neither has its own
  registration parameter (D-ALG-2). To use ML-DSA for these tokens, provision
  the client's internal `defaultSigningAlg` with a configured ML-DSA algorithm.
- If the selected algorithm loses its signing key, issuance and signed
  introspection fail with HTTP 500 `server_error`, not a substitute algorithm.
  Back-channel delivery fails for that RP without failing RP-initiated logout.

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

### (b) Omitted signing metadata uses the client fallback (D-TALG-5)

- OpenID Connect Dynamic Client Registration 1.0 section 2
  (`id_token_signed_response_alg`): "The default, if omitted, is `RS256`."

`POST /connect/register` saves the current classical `legacyDefaultAlg` as
an internal snapshot. `GET` does not expose it and `PUT` cannot change it.
Omitting `id_token_signed_response_alg` or `introspection_signed_response_alg`
at registration uses that snapshot, not an implicit `RS256` or a new ML-DSA
server default. Changing `legacy_default_alg` later does not change the snapshot.
Explicit pins, including ML-DSA, must be configured in the keyring. Unconfigured
algorithms, `none`, `HS*` and unknown values are rejected at registration with
`invalid_client_metadata` (RFC 7591 section 3.2.2).

## TLS 1.3 and HTTP header budgets

Configure hybrid key exchange where TLS terminates (the reverse proxy or TLS
listener). Prefer `X25519MLKEM768` by default; `SecP384r1MLKEM1024` is a
higher-security option where both peers support it. Token signing does not
configure TLS, and the conformance contract does not test TLS negotiation.

In a compact `ML-DSA-65` JWS the signature alone takes about 4.45 KB, before
the protected header and claims. Check both per-field and total limits at
each proxy, allowing room for `Authorization`, cookies and other headers.
Fastify sets a defensive `http.maxHeaderSize: 32768` byte ceiling; it cannot
raise upstream limits. For tighter budgets, consider opt-in `ML-DSA-44` or
keep a classical client fallback for access tokens and pin ML-DSA explicitly
with `id_token_signed_response_alg`. Pairing ML-DSA ID tokens with opaque
access tokens requires an external implementation; this server issues JWTs.
