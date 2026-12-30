export interface Clock {
  /** Current time in whole seconds since the Unix epoch. */
  now(): number;
}

export interface Random {
  /** URL-safe random string with at least `bytes` bytes of entropy. */
  token(bytes: number): string;
}

export interface Jwks {
  keys: Array<Record<string, unknown>>;
}

export interface SignOptions {
  /** JOSE protected-header `typ`. Defaults to `JWT` so existing tokens are unchanged. */
  typ?: string;
  /**
   * JOSE signature algorithm (D-TALG-1). Defaults to the signer's `defaultAlg`.
   * An algorithm with no configured current key throws; no substitution is made.
   */
  alg?: string;
}

export interface Signer {
  /**
   * Sign `claims` as a JWS. `options.typ` sets the JOSE `typ` header (default `JWT`);
   * `options.alg` selects the signing key and header `alg` (default `defaultAlg`).
   */
  sign(claims: Record<string, unknown>, options?: SignOptions): Promise<string>;
  /** One public JWK per configured key, each carrying `kid`, `alg`, `use: 'sig'`. */
  publicJwks(): Promise<Jwks>;
  /** Algorithms with a current key in the keyring. */
  algs(): readonly string[];
  /** Algorithm used when `sign` receives no explicit `alg`. */
  readonly defaultAlg: string;
  /** Classical algorithm for existing clients without an algorithm pin. */
  readonly legacyDefaultAlg: string;
  /**
   * Per-algorithm rotation (conformance only; absent on production signers).
   * Makes a newly generated key current for `alg` immediately and keeps the
   * previous public key published for `graceSeconds`. Other algs are untouched.
   * Rejects when `alg` has no current key.
   */
  rotate?(alg: string, graceSeconds: number): Promise<{ newKid: string; previousKid: string }>;
}

export interface ClientRecord {
  clientId: string;
  clientSecretHash: string | null;
  redirectUris: string[];
  grantTypes: string[];
  scopes: string[];
  enabled: boolean;
  /** Registered authentication method; absent means secret-based (or none when clientSecretHash is null). */
  tokenEndpointAuthMethod?: string | null | undefined;
  /**
   * AES-256-GCM sealed symmetric secret for `client_secret_jwt` (RFC 7523 §2.2).
   * Bound to client_id as AAD and encrypted under a server-derived key; a database
   * copy alone cannot be used to sign assertions. Never log the decrypted value.
   */
  clientSecretKey?: string | null | undefined;
  /** Inline public JWKS for `private_key_jwt` (RFC 7523 §2.2). */
  jwks?: Jwks | null | undefined;
  /** Registered jwks_uri; stored only. Remote JWKS fetching is not implemented, so it is never used to verify. */
  jwksUri?: string | null | undefined;
  /**
   * RFC 8707 resource indicators (D-T11-1 Option A). `undefined`/`null` grants the
   * RFC 8707 §2 open-URI default; an explicit array (including `[]`) is a strict
   * allow-list, so `[]` denies every `resource` request.
   */
  resources?: string[] | null | undefined;
  /**
   * RFC 8693 delegation allow-list: client_ids permitted to exchange tokens issued to this client
   * or to act for its subjects. Operator-provisioned only; never settable via dynamic registration.
   */
  allowedActors?: string[] | undefined;
  /** RFC 9101: when true, authorization requests must carry a signed request object. */
  requireSignedRequestObject?: boolean | undefined;
  /** RFC 9396: authorization_details types this client may request; absent means none. */
  authorizationDetailsTypesSupported?: string[] | undefined;
  /** RFC 8705 settings for `tls_client_auth` and certificate-bound tokens. */
  mtls?: ClientMtls | null | undefined;
  /** Present only for clients created through RFC 7591 dynamic registration. */
  registration?: ClientRegistration | null | undefined;
  /**
   * OIDC logout registration metadata (RP-Initiated Logout §2, Back-Channel §2.2,
   * Front-Channel §2). Every field is optional; absent means none/false.
   */
  postLogoutRedirectUris?: string[] | undefined;
  backchannelLogoutUri?: string | null | undefined;
  backchannelLogoutSessionRequired?: boolean | undefined;
  frontchannelLogoutUri?: string | null | undefined;
  frontchannelLogoutSessionRequired?: boolean | undefined;
  /** Internal signing snapshot. Older records without one use the signer's legacy default. */
  defaultSigningAlg?: string | null | undefined;
  /** OIDC Registration 1.0 §2: overrides the client fallback for ID tokens only. */
  idTokenSignedResponseAlg?: string | null | undefined;
  /** RFC 9701 §6: overrides the client fallback for JWT introspection responses only. */
  introspectionSignedResponseAlg?: string | null | undefined;
}

export interface ClientMtls {
  /** `tls_client_auth`: expected certificate subject DN (RFC 4514 string). Exactly one of subjectDn/sanDns. */
  subjectDn?: string | undefined;
  /** `tls_client_auth`: expected dNSName subjectAltName. */
  sanDns?: string | undefined;
  /** `tls_client_certificate_bound_access_tokens` (RFC 8705 §3.4): bind every token to the presented certificate. */
  boundTokens?: boolean | undefined;
}

/** RFC 7591/7592 state. The registration access token is stored only as a SHA-256 hash. */
export interface ClientRegistration {
  tokenHash: string;
  issuedAt: number;
  /** Echoed client metadata (client_name, token_endpoint_auth_method, ...). */
  metadata: Record<string, unknown>;
}

export type DeviceCodeStatus = 'pending' | 'approved' | 'denied' | 'consumed';

/** RFC 7523 §2.1 trusted external issuer whose signed assertions may be exchanged for a token. */
export interface TrustedIssuerRecord {
  /** Unique id (opaque; admin delete key, mirrors the reference's UUID id). */
  id: string;
  /** Issuer URL (`iss` claim value). Unique. */
  issuer: string;
  /** Inline public JWKS used to verify assertions (alternative to jwksUri). */
  jwks?: Jwks | null | undefined;
  /** JWKS endpoint fetched to verify assertions (alternative to inline jwks). https-only. */
  jwksUri?: string | null | undefined;
  /** Audiences this issuer's tokens may target, in addition to our issuer/token endpoint. */
  allowedAudiences: string[];
  /** Which claim maps to the local subject: `sub` (default) or `email`. */
  subjectMapping: 'sub' | 'email';
  /** Client ids allowed to use this issuer. Empty means any. */
  allowedClientIds: string[];
  enabled: boolean;
  createdAt: number;
  updatedAt: number;
}

/** RFC 8628 device authorization. Codes are stored only as SHA-256 hashes. */
export interface DeviceCodeRecord {
  deviceCodeHash: string;
  userCodeHash: string;
  clientId: string;
  scope: string;
  expiresAt: number;
  /** Minimum seconds between polls; raised by 5 on each slow_down (RFC 8628 §3.5). */
  interval: number;
  lastPolledAt: number | null;
  status: DeviceCodeStatus;
  subject: string | null;
}

/** RFC 9126 pushed authorization request, bound to the pushing client. */
export interface ParRecord {
  requestUriHash: string;
  clientId: string;
  params: Record<string, string>;
  expiresAt: number;
  consumedAt: number | null;
}

export interface AuthorizationCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  /** Authenticated resource owner the code was issued for. */
  subject: string;
  scope: string;
  codeChallenge: string;
  expiresAt: number;
  consumedAt: number | null;
  /** OIDC nonce, set from the authorize request. */
  nonce: string | null;
  /** Original session authentication time, independent of ID token disclosure. */
  authTime: number | null;
  authTimeRequired?: boolean | undefined;
  acr?: string | null | undefined;
  /** Opaque OP session identifier (T-LOGOUT D5); absent when the code was issued without a session. */
  sid?: string | null | undefined;
  /** RFC 9396 authorization_details granted at authorization time (JSON value). */
  authorizationDetails?: unknown[] | null | undefined;
  /** RFC 8707 resource indicators bound at authorization time (D-T11-1). */
  resources?: string[] | null | undefined;
}

export interface AccessTokenRecord {
  acr?: string | null | undefined;
  authTime?: number | null | undefined;
  jti: string;
  clientId: string;
  subject: string;
  scope: string;
  expiresAt: number;
  revokedAt: number | null;
  /** JWT token hash for lookup. Null for opaque tokens. */
  tokenHash: string | null;
  /** Identifier of the authorization grant this token descends from. Absent/null for tokens issued before grants were recorded. */
  grant?: string | null;
}

export interface RefreshTokenRecord {
  acr?: string | null | undefined;
  authTime?: number | null | undefined;
  jti: string;
  clientId: string;
  subject: string;
  scope: string;
  expiresAt: number;
  family: string;
  /** Previous refresh-token jti this token replaced, or null for initial issuance. */
  parentJti: string | null;
  /** Optional on initial write (new tokens start unconsumed); lookup returns {@link StoredRefreshTokenRecord} with an explicit `consumedAt`. */
  consumedAt?: number | null;
  /** Set when a rotated-but-unused refresh is found reused (replay attack). */
  revokedByReplayAt: number | null;
  /** Simple revocation (not replay). */
  revokedAt: number | null;
  /** RFC 9449 JWK thumbprint the token is bound to; absent/null when unbound. */
  dpopJkt?: string | null;
  /** RFC 8707 resource the access tokens issued from this token are addressed to; legacy scalar form. */
  resource?: string | null;
  /** RFC 8707 resource indicators bound to this grant; canonical array form. */
  resources?: string[] | null | undefined;
  /** OP session identifier inherited from the authorization code (T-LOGOUT D5). */
  sid?: string | null | undefined;
  /** RFC 9396 authorization_details granted at authorization time (JSON value). */
  authorizationDetails?: unknown[] | null | undefined;
}

/**
 * Refresh token record returned by {@link Store.getRefreshToken}.
 * Requires an explicit consumption state (`null` while active/unconsumed, epoch
 * seconds once rotated out) so callers can distinguish active tokens from
 * rotated-out tokens retained for replay detection.
 */
export interface StoredRefreshTokenRecord extends RefreshTokenRecord {
  /** Epoch seconds when rotated out, or null while active/unconsumed. */
  consumedAt: number | null;
}

/** State of a fixed-window counter: hits so far and the epoch second the window ends. */
export interface WindowCount {
  count: number;
  resetAt: number;
}

export interface Store {
  init(): Promise<void>;
  close(): Promise<void>;
  healthcheck(): Promise<void>;

  saveClient(client: ClientRecord): Promise<void>;
  getClient(clientId: string): Promise<ClientRecord | null>;
  /** Delete a client and everything issued to it. Returns false if unknown. */
  deleteClient(clientId: string): Promise<boolean>;

  /** Upsert a trusted issuer, keyed by `issuer`. */
  saveTrustedIssuer(record: TrustedIssuerRecord): Promise<void>;
  /** Look up an enabled or disabled trusted issuer by its `issuer` value. */
  getTrustedIssuer(issuer: string): Promise<TrustedIssuerRecord | null>;
  /** List all trusted issuers (admin). */
  listTrustedIssuers(): Promise<TrustedIssuerRecord[]>;
  /** Delete a trusted issuer by id. Returns false if unknown. */
  deleteTrustedIssuer(id: string): Promise<boolean>;

  saveDeviceCode(record: DeviceCodeRecord): Promise<void>;
  getDeviceCode(deviceCodeHash: string): Promise<DeviceCodeRecord | null>;
  /** Look up a pending record by its user-code hash, for the verification UI. Optional for existing embedders. */
  getDeviceCodeByUserCode?(userCodeHash: string): Promise<DeviceCodeRecord | null>;
  /** Record a poll attempt and the (possibly increased) interval. */
  recordDevicePoll(deviceCodeHash: string, now: number, interval: number): Promise<void>;
  /** Atomically decide a pending, unexpired code. False if unknown, expired or already decided. */
  resolveDeviceCode(userCodeHash: string, status: 'approved' | 'denied', subject: string, now: number): Promise<boolean>;
  /** Atomically consume an approved, unexpired code (one-time). */
  consumeDeviceCode(deviceCodeHash: string, now: number): Promise<DeviceCodeRecord | null>;

  savePar(record: ParRecord): Promise<void>;
  /** Read a pushed request without consuming. Null if unknown or expired. */
  getPar(requestUriHash: string, now: number): Promise<ParRecord | null>;
  /** Atomically consume an unexpired pushed request bound to `clientId` (one-time). */
  consumePar(requestUriHash: string, clientId: string, now: number): Promise<ParRecord | null>;

  saveAuthorizationCode(code: AuthorizationCodeRecord): Promise<void>;
  /**
   * Atomically mark an unexpired, unconsumed code as consumed and return it.
   * Returns null if unknown, expired or already consumed (replay).
   */
  consumeAuthorizationCode(codeHash: string, now: number): Promise<AuthorizationCodeRecord | null>;

  /** Save a newly issued access token. */
  saveAccessToken(token: AccessTokenRecord): Promise<void>;
  /** Look up a non-revoked, non-expired access token by jti. */
  getAccessToken(jti: string, now: number): Promise<AccessTokenRecord | null>;
  /** Mark an access token revoked (no-op for unknown). */
  revokeAccessToken(jti: string, now: number): Promise<boolean>;

  /** Save a newly issued refresh token. */
  saveRefreshToken(token: RefreshTokenRecord): Promise<void>;
  /**
   * Look up a refresh token by jti (without consuming). Returns null if
   * unknown, expired, revoked, or revoked by replay. Rotated-out tokens remain
   * visible for replay detection with a non-null `consumedAt`.
   */
  getRefreshToken(jti: string, now: number): Promise<StoredRefreshTokenRecord | null>;
  /**
   * Atomically consume and rotate a refresh token: mark the presented token
   * consumed, check for replay (already-consumed within the same family),
   * and return the consumed record. Returns null if unknown or expired.
   */
  consumeRefreshToken(jti: string, now: number): Promise<RefreshTokenRecord | null>;
  /** Mark a refresh token revoked (no-op for unknown). */
  revokeRefreshToken(jti: string, now: number): Promise<boolean>;
  /**
   * Revoke every live access token and refresh token of one grant. A refresh
   * token's `family` is its grant identifier. Tokens without a recorded grant
   * are never affected. When `clientId` is given only that client's tokens are
   * revoked. Returns the number of refresh tokens revoked. Run it inside the
   * same transaction as the event that triggers it.
   */
  revokeGrant(grant: string, now: number, clientId?: string): Promise<number>;
  /**
   * Cutover support (operator-initiated only, never called on startup): count
   * refresh-token rows whose identifier is not in the current digest format
   * (`rt1.` prefix). Such rows are already inert for protocol lookups.
   */
  countLegacyRefreshTokens(): Promise<number>;
  /** Cutover support: delete every refresh-token row not in the digest format. Returns rows deleted. */
  purgeLegacyRefreshTokens(): Promise<number>;

  /**
   * Atomically record a DPoP proof identifier (RFC 9449 §11.1). Returns true
   * if `key` was unseen (and is now recorded until `expiresAt`), false if it
   * was already recorded and still live (replay). Entries with
   * expiresAt <= now are purged. Must be safe across processes sharing the store.
   */
  consumeDpopJti(key: string, expiresAt: number, now: number): Promise<boolean>;

  /**
   * Atomically add one hit to the fixed-window counter `key`. A missing or expired
   * window starts a new one of `windowSeconds`. Shared by every process using the store.
   */
  recordWindowHit(key: string, windowSeconds: number, now: number): Promise<WindowCount>;
  /** Current counter for `key`, or null when it has no live window. Does not modify state. */
  peekWindow(key: string, now: number): Promise<WindowCount | null>;
  /** Number of unexpired pushed requests / device codes, optionally restricted to one client. */
  countLiveRecords(kind: 'par' | 'device', now: number, clientId?: string): Promise<number>;
  /**
   * Remove every record whose expiry is at or before `now` (codes, tokens, device codes,
   * pushed requests, DPoP proofs, counter windows). Idempotent; returns the number removed.
   */
  sweepExpired(now: number): Promise<number>;

  /** Run `fn` atomically; commits on resolve, rolls back and rethrows on reject. Not reentrant. */
  transaction<T>(fn: (tx: Store) => Promise<T>): Promise<T>;
}
