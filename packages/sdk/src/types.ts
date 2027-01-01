/** Environment mode for error verbosity in middleware responses. */
export type SdkEnvironment = 'development' | 'production';

/**
 * SDK configuration options for Rakomi client.
 */
export interface RakomiConfig {
  /** API key (must start with `ca_live_` or `ca_test_`) */
  apiKey: string;
  /** Base URL for the Rakomi API (defaults to https://api.rakomi.com). */
  baseUrl?: string;
  /**
   * The issuer your tokens are issued by — the exact `iss` value `verifyToken()` requires, shown
   * for each environment in the dashboard. Its signing keys are read from the `jwks_uri` in this
   * issuer's discovery document, so a token signed by any other issuer's key is rejected.
   * Required by `verifyToken()` and `middleware()`: there is no default, and without it they answer
   * `config/missing_issuer`. Clients used only for the management API can omit it.
   */
  issuer?: string;
  /**
   * The audience (`aud`) `verifyToken()` and `middleware()` require, matched exactly. Unset, they
   * accept Rakomi platform user-flow access tokens (the platform audience). Set it to
   * the resource identifier of your own API when your tokens are issued for it (RFC 8707, RFC 9068
   * §4): a token minted for another audience, the platform one included, is then refused with
   * `token/invalid_audience`.
   */
  audience?: string;
  /**
   * Override where `verifyToken()` fetches the JWKS document from (defaults to the `jwks_uri` in
   * the issuer's discovery document). Rare in production (e.g. a JWKS reverse-proxy). The expected
   * `iss` is unaffected.
   */
  jwksUrl?: string;
  /** Clock tolerance in seconds for JWT expiry checks (default: 30, max: 120; a non-finite value uses the default) */
  clockTolerance?: number;
  /** `'development'` makes the middleware return verbose errors; default `'production'`. Never inferred from the request `Host` header. */
  environment?: SdkEnvironment;
  /** Webhook signing secret from Rakomi dashboard (per-tenant) */
  webhookSecret?: string;
  /** Webhook timestamp tolerance in seconds (default: 300, max: 600; a non-finite value uses the default) */
  webhookTolerance?: number;
  /** OAuth client ID (required for exchangeCode/refreshToken) */
  clientId?: string;
  /** OAuth client secret (required for exchangeCode/refreshToken) */
  clientSecret?: string;
  /**
   * Time limit in milliseconds of each request `exchangeCode`, `refreshToken`,
   * `refreshAgentToken` and `rotateRefreshKey` send to the token endpoint, unless the call sets its
   * own `timeoutMs`. Default: 10 000 for the code exchange, 6 000 for a refresh.
   */
  timeoutMs?: number;
  /** The `fetch` those token-endpoint requests use, unless the call sets its own. Default: the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}

/**
 * How a request to the token endpoint is sent. A request that gets no complete answer within
 * `timeoutMs` (connection, response and body) is aborted and reported as `oauth/network_error`.
 * A refresh that timed out is retried once at once, like any refresh whose answer was lost; when that
 * does not settle it, and for a key rotation, which is never retried, it is `auth/refresh_outcome_unknown`.
 */
export interface TokenEndpointRequestOptions {
  /**
   * Time limit of one request in milliseconds. Default: 10 000 for the code exchange, 6 000 for a
   * refresh (short enough for its one retry to reach the server while the lost answer is still kept).
   */
  timeoutMs?: number;
  /**
   * Ends the call at once with `oauth/network_error` (a refresh already sent: `auth/refresh_outcome_unknown`); nothing is
   * retried. A token request already sent goes on in the background under its own time limit, and tokens it still brings
   * that no other call waits for are revoked. A runtime frozen once the call returns, such as a serverless function, may
   * stop that; those tokens then stay valid until they expire. After `auth/refresh_outcome_unknown` never send that
   * refresh token again: the server may have used it up, and the user may have to sign in again.
   */
  signal?: AbortSignal;
  /** The `fetch` to send it with (a proxy agent, instrumentation, tests). Default: the global `fetch`. */
  fetch?: typeof globalThis.fetch;
}

/**
 * Session metadata — computed from JWT claims after successful verifyToken.
 * Provides session lifecycle information for building session-aware UIs.
 *
 * isExpiringSoon uses effectiveExpiresIn = min(token.expiresIn, maxLifetimeRemaining)
 * to match React SDK formula and prevent Next.js SSR hydration mismatch.
 *
 * Clock skew note: expiresAt/isExpiringSoon are computed from exp - now. If the verifying
 * server's clock differs from the signing server, values may be slightly off. React SDK is
 * immune — it uses expires_in from the token response body (relative, clock-skew free).
 */
export interface SessionMetadata {
  /** ISO 8601: when the access token expires (from JWT exp claim). Auto-refresh handles this. */
  expiresAt: string;
  /**
   * ISO 8601: absolute session end. Present only when tenant has a custom max lifetime policy.
   * Unlike expiresAt, this CANNOT be auto-refreshed — the user WILL be signed out.
   */
  maxLifetimeExpiresAt?: string;
  /**
   * True when the session will effectively expire in less than 300 seconds.
   * Computed as min(token.expiresIn, maxLifetimeRemainingSeconds) < 300.
   * Hardcoded 300s for server-side (React SDK configurable via expiringThresholdMinutes).
   */
  isExpiringSoon: boolean;
}

/**
 * Token metadata — computed from JWT claims after successful verifyToken().
 *
 * expiresIn is subject to clock skew between the signing server and verifying server.
 * Use for approximate remaining time in server-side rendering (e.g., prefill caches).
 * For client-side use, prefer the React SDK's expiresInSeconds which is clock-skew immune.
 */
export interface TokenMetadata {
  /** Remaining seconds until the access token expires. Clamped to 0 (never negative). */
  expiresIn: number;
}

/**
 * A single org membership entry from the org_memberships JWT claim.
 * An entry of unexpected shape is dropped from the array, never returned malformed.
 * `membership_public_metadata` accepts `null` as an explicit "no metadata" state, distinct from the
 * field being absent — mirroring `org_id`/`org_role`'s own null-acceptance below.
 * Not to be confused with `@rakomi/sdk-core`'s `OrgMembership` — a separate, structurally
 * different type used by that package's own session/context surface.
 */
export interface OrgMembership {
  org_id: string;
  org_slug: string;
  org_role: string;
  membership_public_metadata?: Record<string, unknown> | null;
}

/**
 * Fields every verified access token has, user and M2M alike (camelCase surface of the JWT claims:
 * tenant_id→tenantId, rkm_env→environment, scope→scopes).
 */
export interface TokenPayloadBase {
  tenantId: string;
  iss: string;
  aud: string;
  exp: number;
  iat: number;
  jti: string;
  /**
 * Authentication Method Reference (RFC 8176). e.g. ['pwd'], ['pwd', 'otp', 'mfa']
 * A claim of unexpected shape is treated as absent, never returned malformed.
 */
  amr?: string[];
  /**
 * Authentication Context Class Reference (OIDC Core). 'aal1' = single-factor, 'aal2' = multi-factor.
 * 'eidas_high' when the user authenticated via an EU Digital Identity Wallet.
 * A claim of unexpected shape is treated as absent, never returned malformed.
 */
  acr?: string;
  /** EU member-state issuer of the verified credential (EUDI Wallet login). */
  credential_issuer?: string;
  /** VERIFIED eIDAS level of assurance from the credential ('low'|'substantial'|'high'). */
  assurance_level?: 'low' | 'substantial' | 'high';
  /** Unix timestamp of initial authentication. Stays constant across token refreshes (RFC 9470). */
  authTime?: number;
  /**
 * RBAC role keys assigned to the user (immutable slugs, e.g. ['editor', 'moderator']).
 * Never absent — an empty array when no roles are assigned or the claim is of unexpected shape,
 * never returned malformed.
 */
  roles: string[];
  /**
 * Deduplicated, sorted permission strings from all assigned roles (e.g. ['posts:read', 'posts:write']).
 * Never absent — an empty array when no permissions apply or the claim is of unexpected shape,
 * never returned malformed.
 */
  permissions: string[];
  /** Environment slug from the rkm_env JWT claim ('live', 'test' or a named environment). Every verified token has one. */
  environment: string;
  /** Granted scopes as array, from the `scope` claim. Use `auth.scopes?.includes('api:read')` for M2M permission checks. */
  scopes?: string[];
}

/**
 * A verified token of an end-user (`isM2M` absent): user-flow, agent (RFC 8693 token exchange) and
 * guest tokens. `userId` is the `sub` claim, the human the token speaks for.
 */
export interface UserTokenPayload extends TokenPayloadBase {
  /** Absent on user tokens; `true` only on {@link M2MTokenPayload}. */
  isM2M?: false;
  /** The `sub` claim: the end-user. On an agent token it is still the human, never the agent. */
  userId: string;
  /**
   * The OAuth client the token was issued to: the `client_id` claim (RFC 9068 §2.2), or `azp` when
   * `client_id` is absent. A token whose `client_id` and `azp` differ is refused
   * (`token/client_id_conflict`).
   */
  clientId?: string;
  /** User email. Absent for guest tokens (see `isAnonymous`) until the account is claimed. */
  email?: string;
  /** Session ID (the `sid` claim). */
  sessionId?: string;
  /** True when user authenticated with a second factor (TOTP or recovery code). Omitted if false. */
  mfaVerified?: boolean;
  /** ISO 8601 timestamp of the MFA verification. Preserved across token refreshes. */
  mfaVerifiedAt?: string;
  /**
 * Custom public metadata from the public_metadata JWT claim.
 * Present only when non-empty and under 1 KB.
 * WARNING: Do not use for authorization decisions — informational only.
 * A claim of unexpected shape is treated as absent, never returned malformed.
 */
  publicMetadata?: Record<string, unknown>;
  /**
 * GDPR Art. 8 minor flag from the `is_minor` JWT claim.
 * ADVISORY ONLY — a derived snapshot HINT, NOT an authorization signal. Enforce minor-protection
 * rules server-side (re-derive from the source age signal). Present only when the platform has
 * computed it (bi-state true/false); ABSENT when minor protection is off or not yet computed — so
 * `undefined` is distinct from `false`. The date of birth is NEVER present in the token.
 */
  isMinor?: boolean;
  /**
   * `true` for a guest token minted by an anonymous sign-in (`is_anonymous` claim). Such a token has
   * no `email` until the account is claimed. Absent for every other token; only the boolean `true`
   * is mapped, any other claim value is ignored.
   */
  isAnonymous?: true;
  /** Session lifecycle metadata. Present on every token `verifyToken()` returns for a user. */
  session?: SessionMetadata;
  /** Token metadata. Present on every token `verifyToken()` returns for a user. */
  token?: TokenMetadata;
  /**
 * BaaS subscription claim. Present only for end-users with an active BaaS subscription.
 * A claim missing any required field, or of unexpected shape, is treated as absent in its
 * entirety, never returned malformed or partially populated.
 */
  subscription?: {
    plan_id: string;
    plan_name: string;
    status: string;
    current_period_end: string | null;
  };
  /**
 * Active organization context, from the `org` scope. A non-empty string when the caller has an
 * active organization. ABSENT in every other case — the `org` scope was not granted, the user has
 * no organization, or the membership payload was too large to embed — so absence is not a reliable
 * signal for any single one of those. `null` is accepted for forward-compatibility but is not
 * currently emitted.
 * A claim of unexpected shape is treated as absent, never returned malformed.
 */
  org_id?: string | null;
  /**
 * Caller's role in the active organization. `null` means an active org with no role resolved —
 * distinct from the field being absent.
 * A claim of unexpected shape is treated as absent, never returned malformed.
 */
  org_role?: string | null;
  /**
 * All org memberships for this user. Present only when the serialized list fits the token's
 * claim-size budget; absent when it does not, so an absent list does not mean "no memberships".
 * An individual entry of unexpected shape is dropped from the array; the array itself is treated
 * as absent when it is not an array at all — never returned malformed.
 */
  org_memberships?: OrgMembership[];
  /**
   * True when this is an agent token issued via the RFC 8693 token-exchange
   * grant. The token represents an AI agent acting on behalf of the human
   * `sub` user — `userId`/`email` still identify the human; `agent` carries
   * the acting client's identity. Reliable marker for "agent-mediated action"
   * audit / authorization decisions.
   */
  isAgentToken?: boolean;
  /**
 * agent identity present iff `isAgentToken === true`. Derived
 * from the `act.sub` claim (the agent client's `client_id`) plus the
 * narrowed `scope` claim.
 */
  agent?: {
    /** Agent client's `client_id` (registered in dashboard as `clientType: 'agent'`). */
    clientId: string;
    /** Narrowed scope set granted to this agent token (subset of original user scopes). */
    scopes: string[];
  };
}

/**
 * A verified machine-to-machine token (`m2m` claim `true`: `client_credentials`, or a federation
 * token exchange). It speaks for an OAuth client, not a user (RFC 9068 §5), so it has `clientId` and
 * no `userId`, email, session or organization fields. Authorize it from `clientId` and `scopes`.
 */
export interface M2MTokenPayload extends TokenPayloadBase {
  /** Reliable marker of an M2M token — do not rely on the absence of `sessionId`. */
  isM2M: true;
  /** The OAuth client the token was issued to: the `client_id` claim, or `azp` when `client_id` is absent. */
  clientId: string;
}

/**
 * Decoded access token with camelCase surface: a {@link UserTokenPayload} or an
 * {@link M2MTokenPayload}, told apart by `isM2M`. Narrow before reading user fields:
 * `if (auth.isM2M) { auth.clientId } else { auth.userId }`.
 */
export type TokenPayload = UserTokenPayload | M2MTokenPayload;

/**
 * Enriched SDK error with actionable developer guidance.
 */
export interface SdkError {
  code: string;
  message: string;
  suggestion: string;
  docs_url: string;
  fix_command?: string;
  /**
   * The server's per-request correlation id (same id the API logs and returns via
   * `X-Request-Id`), when the failed call's response body carried one — present on any error
   * built from an actual HTTP response (see `internal/request-id.ts`); absent for purely local
   * errors (a network failure, a malformed response with no parseable body, config validation).
   */
  request_id?: string;
  /**
   * HTTP status of the response the error was built from, when the server answered. Set on
   * token-endpoint errors, so a caller can tell a server outage (5xx) from a rejected grant (4xx).
   */
  status?: number;
  /**
   * Seconds the server asked the caller to wait (`Retry-After`, RFC 9110 §10.2.3), when it sent one.
   * Set on `oauth/temporarily_unavailable`.
   */
  retry_after_seconds?: number;
  /**
   * Machine-readable detail for errors that have one. Branch on these stable values, never on
   * `message`, whose wording may change. Today: `token/invalid_dpop_proof` carries
   * `details.reason` (a {@link DpopProofRejectionReason}).
   */
  details?: SdkErrorDetails;
}

/** Machine-readable detail of an {@link SdkError}. */
export interface SdkErrorDetails {
  /** Stable rejection reason code, e.g. `htu_mismatch` for `token/invalid_dpop_proof`. */
  reason?: string;
}

/**
 * Result type — verifyToken() and verifyWebhook() NEVER throw, always return this.
 */
export type VerifyResult<T = TokenPayload> =
  | { ok: true; data: T }
  | { ok: false; error: SdkError };

/**
 * Options shared by both `verifyRakomiToken()` verification modes.
 *
 * `issuer` is required: the issuer of the environment whose tokens you accept
 * (there is no default). `jwksUrl` defaults to the `jwks_uri` of that issuer's
 * discovery document. Both are validated fail-closed as https: URLs before any
 * network fetch.
 */
export interface VerifyRakomiTokenBaseOptions {
  /**
   * Expected `iss` claim, matched exactly: the issuer of the environment whose tokens you accept.
   * Required, no default — a missing value returns `config/missing_issuer`. Must be an https: URL.
   */
  issuer: string;
  /**
   * Full URL of the JWKS document used to verify signatures. Default: the `jwks_uri` named in the
   * issuer's discovery document. Must be an https: URL — this is the key-trust anchor, never
   * derive it from a request.
   */
  jwksUrl?: string;
  /**
   * Clock skew tolerance in seconds. Default 30, clamped to [0, 120].
   * Raising it widens the acceptance window for just-expired tokens.
   */
  clockTolerance?: number;
  /**
   * Pin the token's client id (either mode): its `client_id` claim, or `azp` when `client_id` is
   * absent. A token naming no client is REJECTED when this pin is set — fail-closed, never
   * fail-open. A token whose `client_id` and `azp` differ is refused with `token/client_id_conflict`
   * whether or not a pin is set.
   */
  requiredClientId?: string;
  /**
   * Request context for DPoP-bound tokens (`cnf.jkt`). A token carrying `cnf.jkt` is rejected
   * with `token/invalid_dpop_proof` unless this is present and the proof verifies. Ignored for
   * tokens without `cnf`. See {@link DpopVerifyOptions}.
   */
  dpop?: DpopVerifyOptions;
}

/**
 * Mode A — audience-bound verification (RFC 8707 resource-bound tokens):
 * the token's `aud` must equal `audience` exactly (literal string equality,
 * no URL normalization). The strongest replay defense — prefer it whenever
 * your clients can send resource-bound tokens. A multi-tenant resource
 * sharing one audience should additionally pin `requiredTenantId`.
 */
export interface VerifyRakomiTokenAudienceOptions extends VerifyRakomiTokenBaseOptions {
  /** Your resource identifier — compared byte-for-byte against the token `aud`. */
  audience: string;
  /** Optional tenant pin on top of the audience binding (multi-tenant resources). */
  requiredTenantId?: string;
}

/**
 * Mode B — platform-audience verification with a mandatory tenant pin:
 * used when clients send default platform-audience tokens. `requiredTenantId`
 * is REQUIRED — accepting a platform-audience token without a tenant pin
 * would accept tokens issued to any application (cross-app replay).
 */
export interface VerifyRakomiTokenTenantPinOptions extends VerifyRakomiTokenBaseOptions {
  /**
   * Absent in Mode B. NOTE: `{ audience: undefined, requiredTenantId }`
   * (e.g. an unset env var) deliberately verifies as Mode B — verify at boot
   * that an `audience` sourced from configuration is actually present.
   */
  audience?: undefined;
  /** The tenant this resource server serves — compared against the token's `tenant_id` claim. */
  requiredTenantId: string;
}

/**
 * Options for `verifyRakomiToken()` — a discriminated union so the insecure
 * configuration (neither `audience` nor `requiredTenantId`) is
 * unrepresentable at the type level; JS callers get the equivalent runtime
 * config error. Unknown extra keys are ignored at runtime (forward-compatible
 * additive options).
 */
export type VerifyRakomiTokenOptions =
  | VerifyRakomiTokenAudienceOptions
  | VerifyRakomiTokenTenantPinOptions;

/**
 * Inputs for `buildProtectedResourceMetadata()` — caller-supplied boot-time
 * constants, never request-derived values.
 */
export interface ProtectedResourceMetadataOptions {
  /** Canonical resource identifier (https: URL, no fragment). */
  resource: string;
  /**
   * Authorization servers trusted by this resource — the issuer of each environment whose tokens it
   * accepts (the exact `iss` those tokens carry). Required: there is no default, because a client that
   * checks the authorization response `iss` (RFC 9207) rejects any other value.
   */
  authorizationServers: readonly string[];
  /** Scope values this resource understands (emitted only when provided). */
  scopesSupported?: readonly string[];
  /** How bearer tokens are accepted (RFC 6750). Default: `['header']`. */
  bearerMethodsSupported?: ReadonlyArray<'header' | 'body' | 'query'>;
  /** Human-readable display name for consent UIs (emitted only when provided). */
  resourceName?: string;
}

/**
 * RFC 9728 §2 protected resource metadata document (the deliberately minimal
 * field set — see the IANA OAuth Protected Resource Metadata registry for
 * other registered fields).
 */
export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  scopes_supported?: string[];
  bearer_methods_supported: string[];
  resource_name?: string;
}

/**
 * OIDC Back-Channel Logout 1.0 §2.4 Logout Token claims, after `verifyLogoutToken()` has verified
 * the signature and every §2.6 validation step this SDK can decide on its own. `sub`/`sid` are each
 * optional on the wire, but at least one is always present here — a token missing both fails
 * verification (§2.6 step 5) before this shape is ever returned.
 */
export interface LogoutTokenPayload {
  iss: string;
  aud: string;
  iat: number;
  exp: number;
  jti: string;
  /** Always contains the member `http://schemas.openid.net/event/backchannel-logout` (§2.4). */
  events: Record<string, unknown>;
  /** The affected user's id, when the OP included one. */
  sub?: string;
  /**
   * The session identifier the OP is asking you to end. Use it to look up your own session
   * record — never as a credential or a value you authenticate a request with.
   */
  sid?: string;
}

/**
 * Options for `verifyLogoutToken()`. `issuer` is required (no default) and `jwksUrl` defaults to
 * the issuer's `jwks_uri`, with the same https-only validation as `verifyRakomiToken()`.
 */
export interface VerifyLogoutTokenOptions {
  /**
   * Expected `iss` claim, matched exactly: the issuer of your OpenID Provider environment. Required,
   * no default — a missing value returns `config/missing_issuer`. Must be an https: URL.
   */
  issuer: string;
  /**
   * Full URL of the JWKS document used to verify the signature. Default: the `jwks_uri` named in
   * the issuer's discovery document. Must be an https: URL.
   */
  jwksUrl?: string;
  /** Clock skew tolerance in seconds. Default 30, clamped to [0, 120]. */
  clockTolerance?: number;
  /**
   * Your OAuth `client_id` — the Logout Token's `aud` claim MUST equal this exactly
   * (OIDC Back-Channel Logout 1.0 §2.6 step 4, literal string equality). REQUIRED: accepting a
   * Logout Token without checking `aud` would let one RP's logout event be replayed against
   * another RP sharing the same OP.
   */
  audience: string;
  /**
   * When provided, the token's `sid` claim MUST equal this exactly (§2.6 step 11) — the RP-side
   * check you make when you already know which local session this event should end.
   */
  expectedSid?: string;
  /** When provided, the token's `sub` claim MUST equal this exactly (§2.6 step 10). */
  expectedSub?: string;
}

/**
 * RFC 6750 §3.1 challenge error codes emittable by a resource server.
 * `invalid_request` is deliberately excluded: a 400 response does not carry
 * this challenge (see `buildChallenge()`).
 */
export type ChallengeErrorCode = 'invalid_token' | 'insufficient_scope';

/** Inputs for `buildChallenge()` — caller-supplied constants. */
export interface ChallengeOptions {
  /** Absolute https: URL where YOUR protected resource metadata is served. */
  resourceMetadataUrl: string;
  /** Space-separated scope values to advertise (RFC 6749 §3.3 scope-token characters only). */
  scope?: string;
  /** Omit when no token was presented (RFC 6750 §3.1: error codes only accompany a presented token). */
  error?: ChallengeErrorCode;
}

/**
 * Webhook event payload delivered by Rakomi — the JSON body, as sent.
 */
export interface WebhookEvent {
  /** Delivery id of this event for this endpoint. */
  id: string;
  /** Event type (dot.lowercase, e.g. `user.created`) — the Standard Webhooks `type` member. */
  type: string;
  /**
   * The same value as `type`, under its earlier name. Present while the platform still sends it; read
   * `type`.
   */
  event?: string;
  /** Event severity */
  severity: 'critical' | 'warning' | 'info';
  /** ISO 8601 timestamp */
  timestamp: string;
  /** Tenant id */
  tenant_id: string;
  /** Event-specific data */
  data: Record<string, unknown>;
  /** Language and country context of the event */
  locale: {
    event_language: string;
    tenant_country: string | null;
    user_country: string | null;
  };
  /** Envelope metadata */
  meta: {
    api_version: string;
    /** Present only on a delivery replayed from the audit log. */
    replay?: {
      original_event_at: string;
      replayed_at: string;
      source: 'audit_log';
    };
  };
}

/**
 * `data` of an `oauth.ciba.request_created` webhook event: a CIBA request waits for the user's decision, so your own
 * app can show the prompt. Pass `request_handle` as `token` to `GET /v1/users/me/ciba/request` and as `url_token` to
 * `POST /v1/users/me/ciba/decision`, with the bearer of the user the request is for. The handle decides nothing on its
 * own: any other caller gets 404. Optional members are omitted when absent, never `null`.
 *
 * @public — additive-only after the first public release.
 */
export interface CibaRequestCreatedWebhookData {
  /** The request handle (the same one the consent e-mail links carry). */
  request_handle: string;
  /** The end user asked to approve. */
  user_id: string;
  /** The OAuth client that started the request. */
  client_id: string;
  /** The client's display name. */
  client_name: string;
  /** Present when the client is an agent. */
  agent_client_id?: string;
  /** The requested scopes. */
  scopes: string[];
  /** The client's `binding_message`, verbatim: show it to the user. */
  binding_message: string;
  /** The language the client wrote `binding_message` in, when it said so. */
  binding_message_locale?: string;
  /** The RFC 8707 resource an approval would bind, when the request names one: show it to the user. */
  resource?: string;
  /** When the request expires (ISO 8601). */
  expires_at: string;
}

/**
 * Webhook headers sent with each delivery (Standard Webhooks + Rakomi supplementary).
 * Accepts both exact header names and raw Express headers (lowercased).
 */
export type WebhookHeaders =
  | {
      'webhook-id': string;
      'webhook-signature': string;
      'webhook-timestamp': string;
      'x-rakomi-delivery-id'?: string;
      'x-rakomi-event'?: string;
      'x-rakomi-attempt'?: string;
    }
  | Record<string, string | string[] | undefined>;

/**
 * Verified webhook data returned on successful verification.
 */
export interface WebhookVerifyData<T = WebhookEvent> {
  /**
 * Standard Webhooks `webhook-id` header — the stable message identity, constant across all retry
 * attempts of a delivery. This is the canonical at-least-once **dedup key** for idempotent
 * processing. Surfaced for BOTH the tenant and publisher transports; always
 * present since `webhook-id` is a required header.
 */
  webhookId: string;
  /**
   * Per-delivery id from `X-Rakomi-Delivery-Id` (falls back to `webhook-id` when absent). Stable
   * across retries of a delivery row but NOT across a reconcile re-enqueue — use for diagnostics /
   * logging, NOT as the primary idempotency key (prefer {@link webhookId}).
   */
  deliveryId: string;
  timestamp: number;
  payload: T;
}

/**
 * Publisher webhook event types (transport-eligible + best-effort publisher-scoped).
 * The three audit-only / NOT-webhook-delivered types
 * (`publisher.subprocessor_added`/`_removed`, `compliance.pack_exported`) are deliberately
 * EXCLUDED — a receiver never gets them over the transport.
 *
 * @public — additive-only after the first public release (a removed/renamed member is a MAJOR bump).
 */
export type PublisherEventType =
  | 'app.installed'
  | 'app.uninstalled'
  | 'app.install.scope_bump'
  | 'app.install.receipts_revoked'
  | 'publisher.created'
  | 'publisher.domain_verified'
  | 'publisher.dpa_accepted'
  | 'app.created'
  | 'app.version_published'
  | 'app.state_changed'
  | 'publisher.review_requested'
  | 'publisher.review_denied'
  | 'publisher.review_stale'
  | 'publisher.verified'
  | 'publisher.deverified'
  | 'publisher.subscription_activated'
  | 'publisher.subscription_lapsed'
  | 'app.version_pending_review'
  | 'app.pending_version_approved'
  | 'app.pending_version_rejected';

/**
 * Open-set publisher event type: the known-literal union widened with the base string so a delivery
 * carrying a `type` an older SDK has never heard of still verifies and is well-typed (forward-compat
 * on the event-catalog axis). `(string & {})` keeps literal autocomplete while accepting unknown strings.
 *
 * @public — additive-only after the first public release.
 */
export type PublisherWebhookEventType = PublisherEventType | (string & {});

/**
 * The flat publisher-webhook delivery body (the parsed JSON the receiver gets on the wire). Only
 * `publisher_id` + `correlation_id` are always present; the install-scoped fields appear on
 * install-scoped events. Unknown/additional fields are TOLERATED (forward-compat on the payload axis)
 * the verifier authenticates the bytes, then exposes the parsed object without rejecting extra keys.
 * Contains NO end-user PII (operational references / counts only grounding).
 *
 * @public — additive-only after the first public release.
 */
export interface PublisherWebhookEvent {
  /** Publisher that owns the app / endpoint (resolved server-side, never caller input). */
  publisher_id: string;
  /** Stable cross-table forensic join key (v4) — preserved across reconcile re-enqueue. */
  correlation_id: string;
  /** install-scoped events only. */
  installation_id?: string;
  app_id?: string;
  app_version_id?: string;
  /** Who/what drove the action (`tenant_admin` | `system_drain` | `system_expiry`). */
  actor_axis?: string;
  /** `app.install.scope_bump` only — the install-state transition. */
  install_state_from?: string;
  install_state_to?: string;
  /** `app.install.receipts_revoked` only. */
  revoked_count?: number;
  already_revoked_count?: number;
  /** Forward-compat: additive sender-side fields are tolerated, never rejected. */
  [key: string]: unknown;
}

/**
 * Verified publisher-webhook data returned by `verifyPublisherWebhook` on success. Extends the
 * generic verify shape with `eventType` (from the `X-Rakomi-Event` header — the exhaustive
 * `switch (data.eventType)` discriminant) and narrows `payload` to {@link PublisherWebhookEvent}.
 *
 * @public — additive-only after the first public release.
 */
export interface PublisherWebhookVerifyData {
  /** Stable Standard Webhooks message id — the at-least-once dedup key. */
  webhookId: string;
  /** Per-delivery id (diagnostics/logging) — prefer {@link webhookId} for dedup. */
  deliveryId: string;
  /** Event type from the `X-Rakomi-Event` header (open set). */
  eventType: PublisherWebhookEventType;
  /** Unix seconds from `webhook-timestamp`. */
  timestamp: number;
  /** The flat, verified delivery body. */
  payload: PublisherWebhookEvent;
}

/**
 * Options for Express-compatible middleware.
 */
export interface MiddlewareOptions {
  onError?: (error: SdkError, req: unknown, res: unknown) => void;
  /**
   * DPoP settings for DPoP-bound tokens (`cnf.jkt`, RFC 9449). The middleware always enforces
   * the binding: it reads `Authorization: DPoP <token>` and the `DPoP` header and checks the
   * proof against the request method and URL. A DPoP-bound token sent as `Bearer` is rejected.
   * Without `dpop.origin`, every `Authorization: DPoP` request is rejected
   * (`origin_not_configured`); Bearer tokens without `cnf` need no DPoP settings.
   */
  dpop?: MiddlewareDpopOptions;
}

/** DPoP settings for `RakomiClient.middleware()`. */
export interface MiddlewareDpopOptions {
  /**
   * Public origin of this resource server (for example `https://api.example.com`), used to
   * build the URL a proof's `htu` is compared against: `origin` + the request path
   * (RFC 9449 §4.3). Add a path prefix only if a proxy strips it before the request reaches your
   * app. Must be an absolute `http:` or `https:` URL with no credentials, query or fragment;
   * any other value throws `RakomiError` (`config/invalid_option`) when the middleware is built.
   *
   * **Required to accept DPoP-bound tokens.** Without it the middleware rejects every
   * `Authorization: DPoP` request with `token/invalid_dpop_proof` (`origin_not_configured`).
   * The URL is never built from the `Host` or `X-Forwarded-Host` header: the client chooses
   * those, so a proof made for another server could otherwise match.
   */
  origin?: string;
  /**
   * Replay hook for the proof's `jti` — see {@link DpopVerifyOptions.onJti}. When omitted, the
   * middleware keeps its own in-memory store, which covers one process: a proof is accepted once
   * per middleware instance. Run more than one instance? Pass a hook backed by a shared store
   * (an atomic set-if-absent with a TTL), or a proof can be replayed against another instance
   * within its 60-second `iat` window. The in-memory store holds at most 100,000 unexpired proofs,
   * 10,000 of them for one DPoP key; past either limit it refuses the request with `503` and
   * `Retry-After`, as for any unavailable store, so one client cannot crowd out the others. A proof
   * is held until its `iat` plus 85 seconds, so one key whose clock is right is refused past about
   * 117 requests per second to one instance; a client that sends more from one key needs its own
   * `onJti`.
   */
  onJti?: DpopJtiHook;
}

/**
 * Replay hook for DPoP proofs. Called once per proof that passed every other check. Return
 * `true` if this `jti` has NOT been seen before for this `jkt` (and record it until
 * `expiresAt`, unix seconds); return `false` to reject the request as a replay. A throw or a
 * rejected promise is your store being unavailable, not a verdict on the proof: verification fails with
 * `token/invalid_dpop_proof` and reason `replay_check_unavailable`, and `middleware()` answers `503` with
 * `Retry-After` and no `WWW-Authenticate` challenge, so the client keeps its token and DPoP key and retries.
 * The `jti` is client-chosen text of 16 to 128 characters with no character-set rule (RFC 9449
 * §4.2): treat it as an opaque key, or store a hash of it.
 */
export type DpopJtiHook = (
  jti: string,
  info: { jkt: string; iat: number; expiresAt: number },
) => boolean | Promise<boolean>;

/**
 * The request context needed to verify a DPoP-bound access token (RFC 9449 §4.3, §7.1).
 *
 * The SDK checks: exactly one proof; `typ` is `dpop+jwt`; the proof is signed with ES256
 * (P-256) or EdDSA (Ed25519) by the public key in its `jwk` header (no `kid`, no private key
 * members); `htm` equals `method`; `htu` equals `url` without query or fragment; `ath` is the
 * SHA-256 hash of the access token; `iat` is recent; the key's RFC 7638 thumbprint equals the
 * token's `cnf.jkt`.
 *
 * The SDK keeps no state, so it cannot tell whether a proof was already used. Without
 * `onJti`, preventing proof replay (same token, same method and URL, within the `iat`
 * window) is your application's responsibility.
 */
export interface DpopVerifyOptions {
  /** Value of the request's `DPoP` header. Multiple values are rejected. */
  proof: string | readonly string[] | undefined | null;
  /** HTTP method of the request, e.g. `GET` (compared case-sensitively with `htm`). */
  method: string;
  /** Absolute URL of the request as the client addressed it (query and fragment are ignored). */
  url: string;
  /** Optional replay hook — see {@link DpopJtiHook}. */
  onJti?: DpopJtiHook;
}

/** Per-call options for `RakomiClient.verifyToken()`. */
export interface VerifyTokenOptions {
  /**
   * Request context for DPoP-bound tokens. A token carrying `cnf.jkt` is rejected with
   * `token/invalid_dpop_proof` unless this is present and the proof verifies. Ignored for
   * tokens without `cnf`.
   */
  dpop?: DpopVerifyOptions;
}

/**
 * The `details.reason` of a `token/invalid_dpop_proof` error. These values are stable; the same
 * reason also appears in `message`, but read it from `details.reason` — message wording may change.
 */
export type DpopProofRejectionReason =
  | 'proof_required'
  | 'scheme_downgrade'
  | 'scheme_mismatch'
  | 'request_context_missing'
  | 'origin_not_configured'
  | 'unsupported_confirmation'
  | 'malformed'
  | 'multi_header'
  | 'typ_rejected'
  | 'crit_rejected'
  | 'alg_rejected'
  | 'private_jwk_params'
  | 'signature_invalid'
  | 'htm_mismatch'
  | 'htu_mismatch'
  | 'iat_window'
  | 'jti_invalid'
  | 'ath_missing'
  | 'ath_mismatch'
  | 'jkt_mismatch'
  | 'jti_replay'
  | 'replay_check_unavailable';

import type { DpopSession } from './dpop-session.js';

/** PKCE challenge pair for OAuth authorization code flow. */
export interface PkceChallenge {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
}

/** Options for building an OAuth authorize URL. */
export interface AuthorizeUrlOptions {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  scope?: string | string[];
  /**
   * The `authorization_endpoint` of the issuer's discovery document, from
   * {@link resolveAuthorizationEndpoint}. Required.
   */
  authorizationEndpoint: string;
  /**
   * Ask the human for a background-agent grant: adds `offline_access` to the scope and sends
   * `prompt=consent`, so the hosted consent screen asks for this decision on its own. Only a
   * confidential agent client of a tenant whose policy allows it receives a grant; otherwise the
   * authorization server ignores the request and the flow goes on with no grant. Check the
   * token response: a grant exists only if a refresh token came back.
   */
  offlineAccess?: boolean;
  /**
   * Authentication Context Class References to request (`acr_values`), e.g. `['aal2']` to ask for
   * a second factor. An array is sent space-separated; empty values are not sent. The values the
   * issuer accepts are in its discovery document's `acr_values_supported`.
   */
  acrValues?: string | readonly string[] | null;
  /**
   * OpenID Connect `prompt`, e.g. `'login'` to make the user authenticate again. With
   * `offlineAccess`, `consent` is added to it. `none` with any other value, or with
   * `offlineAccess`, throws `oauth/invalid_request` (OpenID Connect Core §3.1.2.1). `null` is not
   * sent.
   */
  prompt?: string | null;
  /**
   * `max_age` in seconds since the user last authenticated. Rakomi treats `0` like
   * `prompt=login`: the user must sign in during this request; a recent session no longer counts.
   * Must be a non-negative integer; any other value throws `oauth/invalid_request`. This helper
   * does not verify tokens: pass the same `maxAge` with the `nonce` to `exchangeCode`, which then
   * checks the ID token's `auth_time`. `null` is not sent.
   */
  maxAge?: number | null;
  /**
   * OpenID Connect `nonce` (OIDC Core §3.1.2.1), e.g. from {@link generateNonce}: store it with the
   * sign-in, like `state`, and pass it to `exchangeCode`, which then refuses an ID token that does not
   * carry it back. Needs the `openid` scope; an empty value, or one without `openid`, throws
   * `oauth/invalid_request`.
   */
  nonce?: string;
  /**
   * RFC 8707 resource indicator: the API the access token is for, or a list of them (each is sent as
   * its own `resource` parameter, in its canonical form). Without it the token is for the default
   * audience. The token's `aud` is the exact string sent, so the SDK sends the canonical form
   * (lower-case host, port 443 and trailing slashes dropped, dot-segments removed) and the token
   * carries that. `verifyToken()` takes the canonical form as `audience`, not the raw value: get it
   * from `canonicalResourceIndicator(resource)`. A value that is not an absolute `https` URI without a
   * fragment, query or user information, one with a character outside printable ASCII or over 2048
   * bytes (an IDN host is sent in its `xn--` form), one these SDKs cannot yet canonicalize exactly, or
   * an empty list, throws `oauth/invalid_request`. Send the same value to `exchangeCode`. Rakomi issues
   * a token for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
}

/** Token response from OAuth token endpoint. */
export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  scope?: string;
  /**
   * The ID token, when the authorization request asked for the `openid` scope. `exchangeCode` with a
   * `nonce` has verified it; otherwise verify it with {@link verifyIdToken} before you trust a claim.
   */
  id_token?: string;
}

/**
 * Result of a successful in-band DPoP refresh-key ROTATION ({@link rotateRefreshKey}).
 * Extends {@link OAuthTokenResponse} with the {@link rotated} discriminant so the
 * caller can tell whether the key actually re-bound.
 *
 * **Why a discriminant and not a bare success/error:** the rotation request
 * is, on the wire, a `grant_type=refresh_token` POST — on a one-time-use refresh
 * token server (the Rakomi contract) EVERY 200 consumes the presented token and
 * issues a fresh one in the body, *whether or not the server applied the rotation*.
 * A rotation-unaware server therefore returns a perfectly good refreshed session
 * that simply did NOT re-key.
 * The SDK MUST surface that body, never discard it — discarding it leaves the caller
 * holding the now-consumed (dead) token, and the next refresh trips server
 * refresh-reuse detection → nuclear logout (the exact backward-safety property
 * the dual-header design exists to provide for a rotation-unaware server).
 *
 * @public — additive-only after the first public release.
 */
export interface RotationTokenResponse extends OAuthTokenResponse {
  /**
   * Whether the server actually re-bound the session to the NEW key.
   *
   * - `true` — the server confirmed the rotation (a 200 whose access-token `cnf.jkt`
   *   equals the new key's thumbprint); the SDK has atomically swapped its active
   *   prover to the new key. Persist these tokens; the new key is now bound.
   * - `false` — the refresh SUCCEEDED and these are fresh, live tokens, but the key
   *   was NOT rotated (a rotation-unaware server, or a transport that
   *   stripped the `DPoP-Rotate` header). The OLD key is still bound (no half-swap).
   *   **You MUST persist the returned `refresh_token`** — the one you presented was
   *   consumed (one-time-use) and is now dead; the old key remains live. Re-attempt
   *   the rotation later if you still need to re-key.
   */
  rotated: boolean;
}

/** Options for exchanging an authorization code for tokens. */
export interface OAuthExchangeOptions extends TokenEndpointRequestOptions {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId?: string;
  /** Required for confidential clients. Omit for public clients (PKCE is sole proof). */
  clientSecret?: string;
  baseUrl?: string;
  /**
   * Opt a session into RFC 9449 DPoP sender-constraint. When
   * provided, `exchangeCode` attaches a DPoP proof so the server binds the
   * session's `dpop_jkt` to this handle's keypair at issuance — the precondition
   * that makes the FIRST refresh of a bound session succeed. Pass the SAME
   * {@link DpopSession} to every subsequent `refreshToken` for this session.
   * Omit for a Bearer session.
   */
  dpop?: DpopSession;
  /**
   * The `nonce` the authorization request sent. With it, the code exchange requires an ID token and
   * verifies it ({@link verifyIdToken}: signature, `iss`, `aud`, `exp`, and its `nonce` equal to this
   * one); a missing or failing ID token is an error, and the refresh and access tokens the response
   * carried are revoked at the issuer's `revocation_endpoint` first (waiting 2 seconds at most).
   * Needs `issuer`.
   */
  nonce?: string;
  /** The `maxAge` the authorization request sent; with `nonce`, the ID token's `auth_time` must satisfy it. */
  maxAge?: number;
  /**
   * When your app started the authorization request (built its authorize URL), in epoch seconds:
   * `Math.floor(Date.now() / 1000)` taken then and kept with the pending request. Required with
   * `maxAge`: the ID token's `auth_time` is counted from it, not from the time of the code exchange.
   */
  authorizationRequestedAt?: number;
  /**
   * The issuer of your environment, exactly (the `iss` its tokens carry, https). Required: the code
   * is sent to the `token_endpoint` of this issuer's discovery document (fetched from `baseUrl` for a
   * platform issuer), and with `nonce` the ID token must name it. `RakomiClient` fills it from its
   * `issuer` config.
   */
  issuer?: string;
  /** JWKS URL for the ID token signature. Default: the `jwks_uri` of the issuer's discovery document. */
  jwksUrl?: string;
  /**
   * RFC 8707 resource indicator: the API the access token is for, or a list of them (each is sent as
   * its own `resource` parameter, in its canonical form). A value `canonicalResourceIndicator` refuses,
   * or an empty list, is refused with `oauth/invalid_request` before anything is sent. Rakomi issues a
   * token for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
}

/**
 * Options for {@link revokeToken}: RFC 7009 revocation of one token at the `revocation_endpoint` of
 * the issuer's discovery document. `timeoutMs` bounds the revocation request (default 10 000),
 * `signal` cancels it and the discovery read before it, `fetch` sends it.
 */
export interface OAuthRevokeOptions extends TokenEndpointRequestOptions {
  /** The refresh token or access token to revoke. */
  token: string;
  /**
   * What `token` is (RFC 7009 §2.1): `'refresh_token'` (default) or `'access_token'`. Only a hint:
   * the server still finds a token of the other type.
   */
  tokenTypeHint?: 'refresh_token' | 'access_token';
  clientId?: string;
  /** Confidential clients: sent in the request body (RFC 6749 §2.3.1). Omit for a public client (client_id only). */
  clientSecret?: string;
  /**
   * The issuer of your environment, exactly (the `iss` its tokens carry). Required: the token is sent
   * to the `revocation_endpoint` of this issuer's discovery document (fetched from `baseUrl` for a
   * platform issuer), which must be on the origin the document was read from. `RakomiClient` fills it
   * from its `issuer` config.
   */
  issuer?: string;
  /** Where a platform issuer's discovery document is read from. Default: the Rakomi API host. */
  baseUrl?: string;
}

/** Options for {@link verifyIdToken}. */
export interface VerifyIdTokenOptions {
  /** Expected `iss`, matched exactly: the issuer of your environment. Required, https. */
  issuer: string;
  /** Your OAuth `client_id`: the ID token's `aud` must contain it, and `azp`, when present, equal it. */
  clientId: string;
  /** The `nonce` your authorization request sent; the ID token's `nonce` claim must equal it. */
  nonce: string;
  /** The `maxAge` your authorization request sent, if any; `auth_time` must then satisfy it. */
  maxAge?: number;
  /**
   * When your app started the authorization request (built its authorize URL), in epoch seconds:
   * `Math.floor(Date.now() / 1000)` taken then and kept with the pending request. Required with
   * `maxAge`: `auth_time` is counted from it (a sign-in may be at most `maxAge` plus 60 seconds
   * older), not from the time of this call.
   */
  authorizationRequestedAt?: number;
  /** JWKS URL. Default: the `jwks_uri` of the issuer's discovery document. Must be https. */
  jwksUrl?: string;
  /** Clock skew tolerance for `exp` and `iat`, in seconds. Default 30, clamped to [0, 120]. */
  clockTolerance?: number;
}

/** The claims of an ID token that passed {@link verifyIdToken}. */
export interface IdTokenPayload {
  iss: string;
  sub: string;
  /** Your `client_id`. */
  aud: string;
  exp: number;
  iat: number;
  nonce: string;
  auth_time?: number;
  acr?: string;
  amr?: string[];
  azp?: string;
  sid?: string;
  [claim: string]: unknown;
}

/** Options for refreshing an OAuth token. */
export interface OAuthRefreshOptions extends TokenEndpointRequestOptions {
  refreshToken: string;
  clientId?: string;
  /** Required for confidential clients. Omit for public clients (PKCE is sole proof). */
  clientSecret?: string;
  baseUrl?: string;
  /**
   * The issuer of your environment, exactly (the `iss` its tokens carry, https). Required: the
   * token endpoint is the `token_endpoint` of this issuer's discovery document (fetched from
   * `baseUrl` for a platform issuer), and nothing is sent without it. `RakomiClient` fills it from
   * its `issuer` config.
   */
  issuer?: string;
  /**
   * Narrow the scope on refresh (RFC 6749 §6). Honoured for a background-agent grant, where it may
   * narrow and never widen; a session refresh keeps its scopes and ignores it.
   */
  scope?: string | string[];
  /**
   * RFC 8707 resource indicator: the API the access token is for, or a list of them (each is sent as
   * its own `resource` parameter, in its canonical form). A value `canonicalResourceIndicator` refuses,
   * or an empty list, is refused with `oauth/invalid_request` before anything is sent. Rakomi issues a
   * token for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
  /**
   * The same {@link DpopSession} that was passed to `exchangeCode` for this
   * session. A DPoP proof is attached on refresh IFF the server has confirmed
   * the session is bound (`token_type === "DPoP"`); a Bearer session attaches
   * no proof even when a session is supplied (follow the server's signal, not
   * the SDK's capability). Omit for a Bearer session.
   */
  dpop?: DpopSession;
}

/** Options for {@link clientCredentials}. */
export interface ClientCredentialsOptions extends TokenEndpointRequestOptions {
  /** Defaults to the client's own `clientId` when called on `RakomiClient`. */
  clientId?: string;
  /** Required: the client authenticates with its secret (RFC 6749 §4.4). */
  clientSecret?: string;
  baseUrl?: string;
  /** The issuer of your environment, exactly; its discovery document names the token endpoint. Required. */
  issuer?: string;
  /** Space-delimited or array scopes. Without it the client's default scopes apply. */
  scope?: string | string[];
  /**
   * RFC 8707 resource indicator: the API the access token is for, or a list of them (each is sent as
   * its own `resource` parameter, in its canonical form). A value `canonicalResourceIndicator` refuses,
   * or an empty list, is refused with `oauth/invalid_request` before anything is sent. Rakomi issues a
   * token for one resource: a request that names more than one is refused by the server.
   */
  resource?: string | readonly string[];
}

/** Options for renewing a background-agent grant with {@link RakomiClient.refreshAgentToken}. */
export interface AgentTokenRefreshOptions extends TokenEndpointRequestOptions {
  /**
   * The grant's current refresh token. It is single-use: the response carries its successor, and
   * the caller MUST store that one before doing anything else.
   */
  refreshToken: string;
  /** Narrow the scope (never widen). Defaults to the scope the grant holds. */
  scope?: string | string[];
  clientId?: string;
  /** The agent client's secret. Required: a background-agent grant belongs to a confidential client. */
  clientSecret?: string;
  baseUrl?: string;
  /**
   * The issuer of your environment, exactly (the `iss` its tokens carry, https). Required: the
   * token endpoint is the `token_endpoint` of this issuer's discovery document (fetched from
   * `baseUrl` for a platform issuer), and nothing is sent without it. `RakomiClient` fills it from
   * its `issuer` config.
   */
  issuer?: string;
  /**
   * The {@link DpopSession} passed to `exchangeCode` when the grant was approved. A grant whose code
   * exchange was DPoP-bound is bound to that key (RFC 9449 §5): every renewal then needs a proof from
   * it, and the SDK attaches one IFF the server has confirmed the binding (`token_type === "DPoP"`).
   * Omit for a bearer grant.
   */
  dpop?: DpopSession;
}

/** Result of a successful {@link RakomiClient.refreshAgentToken}. */
export interface AgentTokenRefreshResult {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  /**
   * The rotated refresh token. The one you presented is now consumed; storing this one is not
   * optional. Presenting a consumed token ends the grant and every session of the human.
   */
  refreshToken: string;
  scope: string;
}

/**
 * Options for an in-band DPoP refresh-key ROTATION
 * Distinct from {@link
 * OAuthRefreshOptions} BY API SHAPE: rotation is a dedicated, explicit ceremony
 * ({@link rotateRefreshKey}) — never a flag on an ordinary refresh — so a
 * `DPoP-Rotate` header is structurally impossible to attach speculatively
 * `dpop` is REQUIRED and MUST be a server-confirmed bound session: you
 * cannot re-key a session whose current key the server has not bound.
 */
export interface OAuthRotateOptions extends TokenEndpointRequestOptions {
  refreshToken: string;
  clientId?: string;
  /** Required for confidential clients. Omit for public clients (PKCE is sole proof). */
  clientSecret?: string;
  baseUrl?: string;
  /**
   * The issuer of your environment, exactly (the `iss` its tokens carry, https). Required: the
   * token endpoint is the `token_endpoint` of this issuer's discovery document (fetched from
   * `baseUrl` for a platform issuer), and nothing is sent without it. `RakomiClient` fills it from
   * its `issuer` config.
   */
  issuer?: string;
  /**
   * The bound {@link DpopSession} whose key is being rotated. The SDK builds an
   * OLD-key proof (this session's current prover, proving the right to rotate)
   * AND a NEW-key proof (a fresh ephemeral keypair) and co-presents them on one
   * refresh request; the active prover is swapped to the new key ONLY after the
   * server confirms a `cnf.jkt`-matched 200.
   */
  dpop: DpopSession;
}

/** Options for {@link buildEndSessionUrl} (OpenID Connect RP-Initiated Logout 1.0 §2). */
export interface EndSessionUrlOptions {
  /** The `end_session_endpoint` of the issuer's discovery document. */
  endSessionEndpoint: string;
  clientId: string;
  /** The ID token the user signed in with, sent as `id_token_hint` in the URL: do not log the URL. */
  idTokenHint?: string;
  /** Where the issuer returns the browser; it must be registered for the client. */
  postLogoutRedirectUri?: string;
  /** An opaque value the issuer returns on `postLogoutRedirectUri`; needs it. */
  state?: string;
}
