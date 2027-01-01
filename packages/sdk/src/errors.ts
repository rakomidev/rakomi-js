import type { DpopProofRejectionReason, SdkError } from './types.js';

const DOCS_BASE = 'https://docs.rakomi.dev/sdk/errors';

/**
 * Error class thrown by Rakomi constructor for configuration errors.
 * Extends Error so `instanceof Error` works and stack traces are available.
 */
export class RakomiError extends Error {
  readonly code: string;
  readonly suggestion: string;
  readonly docs_url: string;
  readonly fix_command?: string;

  constructor(sdkError: SdkError) {
    super(sdkError.message);
    this.name = 'RakomiError';
    this.code = sdkError.code;
    this.suggestion = sdkError.suggestion;
    this.docs_url = sdkError.docs_url;
    this.fix_command = sdkError.fix_command;
  }
}

function createError(
  code: string,
  message: string,
  suggestion: string,
  fix_command?: string,
): SdkError {
  return {
    code,
    message,
    suggestion,
    docs_url: `${DOCS_BASE}#${code.replace('/', '-')}`,
    fix_command,
  };
}

export const ERROR_CODES = {
  TOKEN_REVOKED: 'token/revoked',
  TOKEN_EXPIRED: 'token/expired',
  TOKEN_INVALID_SIGNATURE: 'token/invalid_signature',
  TOKEN_MALFORMED: 'token/malformed',
  TOKEN_INVALID_TYPE: 'token/invalid_type',
  TOKEN_INVALID_ALGORITHM: 'token/invalid_algorithm',
  TOKEN_MISSING_CLAIMS: 'token/missing_claims',
  TOKEN_INVALID_ISSUER: 'token/invalid_issuer',
  TOKEN_INVALID_AUDIENCE: 'token/invalid_audience',
  TOKEN_NOT_YET_VALID: 'token/not_yet_valid',
  TOKEN_TENANT_MISMATCH: 'token/tenant_mismatch',
  TOKEN_CLIENT_MISMATCH: 'token/client_mismatch',
  TOKEN_CLIENT_ID_CONFLICT: 'token/client_id_conflict',
  TOKEN_INVALID_DPOP_PROOF: 'token/invalid_dpop_proof',
  CONFIG_MISSING_PIN: 'config/missing_pin',
  CONFIG_MISSING_ISSUER: 'config/missing_issuer',
  CONFIG_INVALID_URL: 'config/invalid_url',
  CONFIG_INVALID_OPTION: 'config/invalid_option',
  CONFIG_INVALID_RESOURCE: 'config/invalid_resource',
  CONFIG_INVALID_CHALLENGE_PARAM: 'config/invalid_challenge_param',
  AUTH_ENVIRONMENT_MISMATCH: 'auth/environment_mismatch',
  AUTH_DPOP_PROVER_UNAVAILABLE: 'auth/dpop_prover_unavailable',
  AUTH_INVALID_DPOP_PROOF: 'auth/invalid_dpop_proof',
  AUTH_INVALID_REFRESH_TOKEN: 'auth/invalid_refresh_token',
  AUTH_DPOP_ROTATION_NOOP: 'auth/dpop_rotation_noop',
  AUTH_DPOP_ROTATION_DID_NOT_TAKE: 'auth/dpop_rotation_did_not_take',
  AUTH_REFRESH_SUPERSEDED_BY_ROTATION: 'auth/refresh_superseded_by_rotation',
  AUTH_REFRESH_OUTCOME_UNKNOWN: 'auth/refresh_outcome_unknown',
  OAUTH_TEMPORARILY_UNAVAILABLE: 'oauth/temporarily_unavailable',
  OAUTH_UNSUPPORTED_TOKEN_TYPE: 'oauth/unsupported_token_type',
  JWKS_FETCH_FAILED: 'jwks/fetch_failed',
  JWKS_NO_MATCHING_KEY: 'jwks/no_matching_key',
  JWKS_INVALID_RESPONSE: 'jwks/invalid_response',
  WEBHOOK_TIMESTAMP_TOO_OLD: 'webhook/timestamp_too_old',
  WEBHOOK_TIMESTAMP_TOO_NEW: 'webhook/timestamp_too_new',
  WEBHOOK_INVALID_SIGNATURE: 'webhook/invalid_signature',
  WEBHOOK_INVALID_SECRET: 'webhook/invalid_secret',
  WEBHOOK_MISSING_HEADER: 'webhook/missing_header',
  WEBHOOK_INVALID_BODY: 'webhook/invalid_body',
  OAUTH_DISCOVERY_UNAVAILABLE: 'oauth/discovery_unavailable',
  OAUTH_DISCOVERY_UNTRUSTED: 'oauth/discovery_untrusted',
  OAUTH_ENDPOINT_MISSING: 'oauth/endpoint_missing',
  LOGOUT_TOKEN_MISSING_CLAIMS: 'logout_token/missing_claims',
  LOGOUT_TOKEN_MISSING_SUBJECT: 'logout_token/missing_subject',
  LOGOUT_TOKEN_INVALID_EVENTS: 'logout_token/invalid_events',
  LOGOUT_TOKEN_NONCE_PRESENT: 'logout_token/nonce_present',
  LOGOUT_TOKEN_SESSION_MISMATCH: 'logout_token/session_mismatch',
  ID_TOKEN_MISSING: 'id_token/missing',
  ID_TOKEN_NONCE_MISMATCH: 'id_token/nonce_mismatch',
  ID_TOKEN_AZP_MISMATCH: 'id_token/azp_mismatch',
  ID_TOKEN_AUTH_TIME_REFUSED: 'id_token/auth_time_refused',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];

export const TOKEN_REVOKED = () =>
  createError(
    'token/revoked',
    'Token was issued before emergency revocation',
    'Re-authenticate the user. All sessions were invalidated by platform operator.',
  );

export const TOKEN_EXPIRED = () =>
  createError(
    'token/expired',
    'Token has expired',
    'Request a new access token via refresh token endpoint',
  );

export const TOKEN_INVALID_SIGNATURE = () =>
  createError(
    'token/invalid_signature',
    'Token signature verification failed',
    'Ensure the token was issued by Rakomi and has not been tampered with',
  );

export const TOKEN_MALFORMED = () =>
  createError(
    'token/malformed',
    'Token is not a valid JWT format',
    'Ensure you are passing a complete JWT string (header.payload.signature)',
  );

export const TOKEN_INVALID_TYPE = () =>
  createError(
    'token/invalid_type',
    'Token is not an access token (JWT header typ must be at+jwt)',
    'Pass the access token (RFC 9068 typ at+jwt), not an ID token, logout token or any other JWT',
  );

export const TOKEN_INVALID_ALGORITHM = () =>
  createError(
    'token/invalid_algorithm',
    'Unsupported algorithm. Allowed: RS256, PS256, ES256 — and it must match the signing key',
    "The token header alg must equal the alg published for its key. Always rejected: 'none', HS256, HS384, HS512",
  );

export const TOKEN_MISSING_CLAIMS = () =>
  createError(
    'token/missing_claims',
    'Required claims missing (sub, tenant_id, email, sid, iss, aud, exp, iat, jti)',
    'Ensure the token was issued by Rakomi login/refresh endpoints',
  );

export const TOKEN_INVALID_ISSUER = () =>
  createError(
    'token/invalid_issuer',
    'Token issuer mismatch',
    'The token iss must equal the configured issuer exactly — the issuer of the environment whose tokens you accept. Verify you are using the correct environment',
  );

export const TOKEN_INVALID_AUDIENCE = () =>
  createError(
    'token/invalid_audience',
    'Token audience mismatch',
    'Ensure the token was issued for this Rakomi deployment. Tokens from other Rakomi instances cannot be reused here.',
  );

export const TOKEN_NOT_YET_VALID = () =>
  createError(
    'token/not_yet_valid',
    'Token nbf (not before) or iat (issued at) is in the future',
    'Check system clock synchronization or increase clockTolerance in SDK config',
    'new Rakomi({ apiKey: "...", clockTolerance: 60 })',
  );

/**
 * Resource-server tenant pin mismatch: the token is a validly signed Rakomi
 * token, but its `tenant_id` claim does not match `requiredTenantId` (or the
 * claim is absent while a pin is set). Distinct from `token/malformed` so a
 * resource server can tell "another tenant's token" apart from garbage input.
 */
export const TOKEN_TENANT_MISMATCH = () =>
  createError(
    'token/tenant_mismatch',
    'Token tenant_id does not match the required tenant pin',
    'The token belongs to a different tenant (or carries no tenant claim). Verify requiredTenantId matches the tenant this resource server serves.',
  );

/**
 * Resource-server client pin mismatch: the token's client id (its `client_id` claim, or `azp`
 * when `client_id` is absent) does not match `requiredClientId`, or the token names no client.
 */
export const TOKEN_CLIENT_MISMATCH = () =>
  createError(
    'token/client_mismatch',
    'Token client id does not match the required client pin',
    'The token was issued to a different OAuth client (its client_id, or azp when client_id is absent), or names no client. Verify requiredClientId.',
  );

/**
 * The token names two different OAuth clients: its `client_id` claim (RFC 9068 §2.2) and its `azp`
 * claim (OIDC Core §2) differ. Rakomi never issues such a token, so it is refused whatever the pins.
 */
export const TOKEN_CLIENT_ID_CONFLICT = () =>
  createError(
    'token/client_id_conflict',
    'Token client_id and azp name different clients',
    'A Rakomi access token names one client: client_id and azp, when both are present, are equal. Do not accept this token; check where it was issued.',
  );

/**
 * A DPoP-bound access token (`cnf.jkt`, RFC 9449) was presented without a DPoP proof that
 * verifies for this request and this key — or sent with the `Bearer` scheme. The stable
 * `reason` (see `DpopProofRejectionReason`) is in `details.reason`; `message` repeats it for
 * humans and is not a contract.
 */
export const TOKEN_INVALID_DPOP_PROOF = (
  reason: DpopProofRejectionReason,
): SdkError & { details: { reason: DpopProofRejectionReason } } => ({
  ...createError(
    'token/invalid_dpop_proof',
    `DPoP proof check failed: ${reason}`,
    reason === 'origin_not_configured'
      ? 'Server configuration: this middleware has no dpop.origin, so it cannot know the URL a DPoP proof must name. Pass your public origin: middleware({ dpop: { origin: "https://api.example.com" } }).'
      : 'This token is bound to a DPoP key. Send it as "Authorization: DPoP <token>" with a fresh "DPoP" proof header signed by that key for this exact method and URL, and pass the proof, method and URL to the verifier.',
  ),
  details: { reason },
});

export const AUTH_ENVIRONMENT_MISMATCH = () =>
  createError(
    'auth/environment_mismatch',
    'Token environment does not match SDK environment, or the token names no environment. A test token cannot be verified with a live API key (and vice versa).',
    'Ensure the API key and token are from the same environment (both live or both test), and that the token was issued after the environment claim became required.',
  );

/**
 * Client-side: this SDK/platform could not produce a DPoP proof here (no native
 * prover, or the signer threw / returned falsy). NOT a security event — the SDK
 * deliberately refused to send an empty/malformed `DPoP` header rather than
 * silently downgrade to Bearer. App action: report a bug / re-login.
 */
export const AUTH_DPOP_PROVER_UNAVAILABLE = (detail?: string) =>
  createError(
    'auth/dpop_prover_unavailable',
    detail || 'No DPoP prover is available to sign the refresh proof on this platform',
    'Report this as a bug or re-authenticate the user. The SDK refused to send a malformed or empty DPoP proof — it did NOT silently downgrade to Bearer.',
  );

/**
 * Server rejected the DPoP proof on the refresh request (signature / `htu` /
 * `htm` / replayed `jti` / cold-start key mismatch). App action: re-attach a
 * fresh proof, check device clock skew, or re-authenticate to re-bind the key.
 */
export const AUTH_INVALID_DPOP_PROOF = (detail?: string) =>
  createError(
    'auth/invalid_dpop_proof',
    detail || 'The server rejected the DPoP proof on the refresh request',
    'Re-attach a fresh proof and check device clock skew. After an app/process restart the in-memory key is lost — re-authenticate to re-bind a fresh session key.',
  );

/**
 * The refresh token itself is invalid, expired, or has been revoked (the
 * genuine end-of-session class — RFC 6749 `invalid_grant` on the refresh
 * operation). App action: start a full re-authentication (login) flow.
 */
export const AUTH_INVALID_REFRESH_TOKEN = (detail?: string) =>
  createError(
    'auth/invalid_refresh_token',
    detail || 'The refresh token is invalid, expired, or has been revoked',
    'The session has ended. Start a full re-authentication (login) flow.',
  );

/**
 * The refresh outcome is unknown: the token endpoint answered a 5xx other than 503 and 521–523 —
 * after which the server may already have rotated the refresh token — or no response arrived, and
 * the SDK's one immediate retry did not settle it (another 5xx, a 503, a 429, a network failure), or
 * the first failure arrived too late for a retry to be safe; or it answered with a success the SDK
 * cannot use, after which the refresh token is used up. `status` is the first 5xx; it is absent
 * otherwise. A key rotation is never retried.
 * App action: end the session and start a full re-authentication (login) flow. Do NOT present
 * this refresh token again, now or later — if the server did rotate it, a later use is a reuse,
 * and a reuse revokes every session of the user.
 */
export const AUTH_REFRESH_OUTCOME_UNKNOWN = (trigger: number | 'network' | 'cancelled' | 'unusable'): SdkError => {
  const suggestion =
    'The session may already have been rotated. Do not send this refresh token again — start a full re-authentication (login) flow.';
  if (trigger === 'cancelled') {
    return createError(
      'auth/refresh_outcome_unknown',
      'The request was cancelled when it may already have been sent: the token endpoint may have rotated the refresh token',
      suggestion,
    );
  }
  if (trigger === 'unusable') {
    return createError(
      'auth/refresh_outcome_unknown',
      'The token endpoint answered with a success the SDK cannot use: the refresh token is used up',
      suggestion,
    );
  }
  if (trigger === 'network') {
    return createError(
      'auth/refresh_outcome_unknown',
      'No response arrived from the token endpoint and a retry did not settle the refresh',
      suggestion,
    );
  }
  return {
    ...createError('auth/refresh_outcome_unknown', `The token endpoint answered HTTP ${trigger} and a retry did not settle the refresh`, suggestion),
    status: trigger,
  };
};

/**
 * Client-side rotation bug: the SDK attempted to rotate to a key the server
 * already has bound (server `400 invalid_request` reason `rotation_noop`). NOT a
 * security event and NO re-login — the session is unchanged. A fresh keypair
 * makes this practically unreachable from the SDK; it surfaces only if a caller
 * forces the new key to equal the old. App action: drop the rotation, keep using
 * the current session.
 */
export const AUTH_DPOP_ROTATION_NOOP = (detail?: string) =>
  createError(
    'auth/dpop_rotation_noop',
    detail || 'Rotation to the currently-bound key is a no-op',
    'Do not rotate to the current key. The session binding is unchanged — keep using the existing session.',
  );

/**
 * The rotation did not take AND no usable refreshed token was obtained. This is the
 * FAILURE arm — distinct from the common rotation-unaware-server case where the
 * refresh itself succeeds (that returns `{ ok: true, data: { ...tokens, rotated: false } }` — a
 * {@link RotationTokenResponse} the caller MUST persist). This error fires
 * only when there is nothing to persist:
 *   - a rotation that lost the token-keyed gate to a concurrent ordinary refresh of
 *     the same one-time-use token (fail-SAFE, NO network call, OLD key still bound);
 *   - the unreachable-by-construction local pre-swap invariant refusing a swap the
 *     server DID confirm (a new-key-bound token the SDK has no prover for).
 * The OLD key is STILL bound (never a half-swap). App action: retry the rotation, or
 * re-authenticate if it keeps not taking.
 */
export const AUTH_DPOP_ROTATION_DID_NOT_TAKE = (detail?: string) =>
  createError(
    'auth/dpop_rotation_did_not_take',
    detail || 'The server did not apply the key rotation (the old key is still bound)',
    'The rotation did not take — the old key is still bound (no half-swap). Retry the rotation, or re-authenticate if it keeps failing.',
  );

/**
 * A refresh and a key-rotation were attempted concurrently on the SAME
 * refresh_token. The server one-time-uses + rotates the refresh token on
 * every success, so the two operations can never both spend the same token value
 * without tripping server refresh-reuse detection (which revokes ALL session
 * tokens). The SDK serializes every refresh_token-consuming operation through one
 * token-keyed choke point: a key rotation already owns this token, so THIS
 * ordinary refresh was NOT sent (fail-SAFE — no network call, no double-spend).
 * The session/binding are unchanged. App action: use the rotation's result (it
 * also delivers fresh tokens), or retry the refresh with the rotated
 * refresh_token once the rotation settles.
 */
export const AUTH_REFRESH_SUPERSEDED_BY_ROTATION = (detail?: string) =>
  createError(
    'auth/refresh_superseded_by_rotation',
    detail || 'A concurrent key rotation is consuming this refresh token; the refresh was not sent',
    'A key rotation is consuming this refresh token. Use the rotation result, or retry the refresh with the rotated refresh token after the rotation settles.',
  );

export const JWKS_FETCH_FAILED = (detail?: string) =>
  createError(
    'jwks/fetch_failed',
    `Failed to fetch JWKS${detail ? `: ${detail}` : ''}`,
    'Check network connectivity and that the issuer is correct — keys are read from the jwks_uri in its discovery document',
    'curl https://api.rakomi.com/.well-known/openid-configuration',
  );

export const JWKS_NO_MATCHING_KEY = () =>
  createError(
    'jwks/no_matching_key',
    'No key in JWKS matches token kid',
    'The signing key may have been rotated. This is transient during key rotation — retry in a few seconds',
  );

export const JWKS_INVALID_RESPONSE = () =>
  createError(
    'jwks/invalid_response',
    'JWKS response is not a valid JSON Web Key Set',
    'Ensure baseUrl points to a valid Rakomi instance',
  );

export const WEBHOOK_TIMESTAMP_TOO_OLD = (tolerance: number) =>
  createError(
    'webhook/timestamp_too_old',
    `Webhook timestamp is too old — exceeds ${tolerance}s tolerance`,
    'Ensure your server clock is synchronized. The webhook may be a replay attack',
  );

export const WEBHOOK_TIMESTAMP_TOO_NEW = (tolerance: number) =>
  createError(
    'webhook/timestamp_too_new',
    `Webhook timestamp is too far in the future — exceeds ${tolerance}s tolerance`,
    'Check your server clock synchronization. Clock drift detected',
  );

/** @deprecated Use WEBHOOK_TIMESTAMP_TOO_OLD or WEBHOOK_TIMESTAMP_TOO_NEW */
export const WEBHOOK_TIMESTAMP_EXPIRED = () =>
  createError(
    'webhook/timestamp_expired',
    'Webhook timestamp is outside tolerance window',
    'Ensure your server clock is synchronized',
  );

export const WEBHOOK_INVALID_SIGNATURE = () =>
  createError(
    'webhook/invalid_signature',
    'Webhook HMAC signature verification failed. Are you passing the raw request body? Use express.raw() or request.text(), not parsed JSON.',
    'Verify the webhook secret matches the one in your Rakomi dashboard',
  );

export const WEBHOOK_INVALID_SECRET = () =>
  createError(
    'webhook/invalid_secret',
    'Webhook signing secret is invalid or corrupted — key must decode to exactly 32 bytes',
    'Re-copy the signing secret from the Rakomi dashboard or rotate the key',
  );

export const WEBHOOK_MISSING_HEADER = () =>
  createError(
    'webhook/missing_header',
    'Required webhook headers missing (webhook-signature, webhook-timestamp, webhook-id)',
    'Ensure you are passing the raw request headers to verifyWebhook()',
  );

export const WEBHOOK_INVALID_BODY = () =>
  createError(
    'webhook/invalid_body',
    'Webhook body is not valid JSON',
    'Use express.raw() or express.text() middleware to preserve the raw body for webhook routes',
  );

export const LOGOUT_TOKEN_MISSING_CLAIMS = () =>
  createError(
    'logout_token/missing_claims',
    'Required Logout Token claims missing (iss, aud, iat, exp, jti)',
    'Ensure the token was delivered by Rakomi to your backchannel_logout_uri, unmodified',
  );

export const LOGOUT_TOKEN_MISSING_SUBJECT = () =>
  createError(
    'logout_token/missing_subject',
    'Logout Token carries neither a sub nor a sid claim',
    'A valid Logout Token has at least one (OIDC Back-Channel Logout 1.0 §2.4/§2.6 step 5) — reject the request with HTTP 400',
  );

export const LOGOUT_TOKEN_INVALID_EVENTS = () =>
  createError(
    'logout_token/invalid_events',
    'Logout Token is missing the required events claim member (http://schemas.openid.net/event/backchannel-logout)',
    'This is not a valid Back-Channel Logout token (OIDC Back-Channel Logout 1.0 §2.4/§2.6 step 6) — reject the request with HTTP 400',
  );

export const LOGOUT_TOKEN_NONCE_PRESENT = () =>
  createError(
    'logout_token/nonce_present',
    'Logout Token carries a nonce claim, which OIDC Back-Channel Logout 1.0 §2.4/§2.6 step 7 forbids',
    'Reject the token — a nonce here signals a forged or misissued Logout Token. Return HTTP 400',
  );

export const LOGOUT_TOKEN_SESSION_MISMATCH = (detail?: string) =>
  createError(
    'logout_token/session_mismatch',
    `Logout Token does not match the expected session${detail ? `: ${detail}` : ''}`,
    'Verify expectedSid/expectedSub matches the session you intend to end, or drop the pin and resolve the session by sub/sid lookup yourself',
  );

export const CONFIG_MISSING_API_KEY = () =>
  createError(
    'config/missing_api_key',
    'apiKey is required',
    'Pass your API key when creating the client',
    'new Rakomi({ apiKey: "ca_live_xxx" })',
  );

export const CONFIG_INVALID_BASE_URL = () =>
  createError(
    'config/invalid_base_url',
    'baseUrl must be a valid HTTPS URL',
    'Use a full URL including protocol, e.g., https://api.rakomi.com',
  );

export const CONFIG_MISSING_WEBHOOK_SECRET = () =>
  createError(
    'config/missing_webhook_secret',
    'webhookSecret is required for webhook verification',
    'Pass your webhook signing key in config',
    'new Rakomi({ apiKey: "...", webhookSecret: "whsec_xxx" })',
  );

/**
 * `verifyRakomiToken()` was called with neither `audience` nor
 * `requiredTenantId`. Accepting a platform-audience token with no tenant pin
 * would let any Rakomi-issued token from ANY app pass verification here
 * (cross-app token replay) — the insecure configuration is unrepresentable
 * by default instead.
 */
export const CONFIG_MISSING_PIN = () =>
  createError(
    'config/missing_pin',
    'verifyRakomiToken requires audience (resource-bound tokens) or requiredTenantId (platform-audience tokens)',
    'Pass audience: "<your resource identifier>" when your clients send resource-bound tokens, or requiredTenantId: "<your tenant id>" otherwise. Verifying with neither would accept tokens issued to any application.',
    'verifyRakomiToken(token, { requiredTenantId: "tenant_..." })',
  );

/**
 * A token was presented for verification, but no `issuer` is configured. There is no default
 * issuer: the expected `iss` is the issuer of the environment whose tokens you accept, and only
 * you know it. Returned before any network fetch.
 */
export const CONFIG_MISSING_ISSUER = () =>
  createError(
    'config/missing_issuer',
    'issuer is required: tokens are verified against it and its discovery document names the endpoints the SDK calls',
    'Pass the issuer of the environment whose tokens you accept: the exact iss value its tokens carry, shown for each environment in the dashboard.',
    'new RakomiClient({ apiKey: "akm_live_xxx", issuer: "https://api.rakomi.com/t/tn_..." })',
  );

/**
 * A URL option failed fail-closed validation (must parse as an https: URL).
 * Returned BEFORE any network fetch — the JWKS URL is the key-trust anchor,
 * so a malformed or non-https value must never reach the fetch layer.
 */
export const CONFIG_INVALID_URL = (option: 'jwksUrl' | 'issuer') =>
  createError(
    'config/invalid_url',
    `${option} must be a valid HTTPS URL`,
    'Use a full https:// URL. Overriding jwksUrl or issuer points token verification at a different trust anchor — only do this for values Rakomi documents.',
  );

/**
 * A posture-determining string option (`audience`, `requiredTenantId`,
 * `requiredClientId`) was PROVIDED but is empty, whitespace-only, or not a
 * string. A set-but-empty value (e.g. an empty environment variable) is a
 * malformed assertion, not a deliberate non-assertion: treating it as absent
 * would silently change the verification mode, and using it verbatim would
 * select a mode against an impossible value. Loud config error instead.
 */
export const CONFIG_INVALID_OPTION = (option: 'audience' | 'requiredTenantId' | 'requiredClientId' | 'clientId' | 'nonce') =>
  createError(
    'config/invalid_option',
    `${option} must be a non-empty string when provided`,
    'Pass a real value, or omit the option entirely. An empty value usually means an unset or empty environment variable — verify configuration at boot.',
  );

/**
 * `middleware({ dpop: { origin } })` received a value that is not an absolute http(s) URL, or one
 * with credentials, a query or a fragment. Thrown as `RakomiError` when the middleware is built.
 */
export const CONFIG_INVALID_DPOP_ORIGIN = () =>
  createError(
    'config/invalid_option',
    'dpop.origin must be an absolute http(s) URL with no credentials, query or fragment',
    'Pass the public origin clients call, e.g. "https://api.example.com" (add a path prefix only if a proxy strips it before the request reaches your app).',
  );

/**
 * `buildProtectedResourceMetadata()` received an invalid input (thrown as
 * `RakomiError` at build/boot time — a malformed discovery document must
 * never be served).
 */
export const CONFIG_INVALID_RESOURCE = (detail?: string) =>
  createError(
    'config/invalid_resource',
    detail || 'resource must be an https: URL without a fragment',
    'Use your canonical resource identifier, e.g. https://api.example.com/mcp — https scheme, no #fragment.',
  );

/**
 * `buildChallenge()` received an invalid parameter (thrown as `RakomiError`
 * on first use — a WWW-Authenticate value must never carry control
 * characters or illegal scope tokens).
 */
export const CONFIG_INVALID_CHALLENGE_PARAM = (detail?: string) =>
  createError(
    'config/invalid_challenge_param',
    detail || 'Invalid WWW-Authenticate challenge parameter',
    'Challenge parameters must be constants: no control characters, scope limited to RFC 6749 scope-token characters.',
  );

export const OAUTH_INVALID_GRANT = (detail?: string) =>
  createError(
    'oauth/invalid_grant',
    detail || 'Authorization code is invalid, expired, or already used',
    'Request a new authorization code. Codes expire after 10 minutes and can only be used once',
  );

export const OAUTH_INVALID_CLIENT = (detail?: string) =>
  createError(
    'oauth/invalid_client',
    detail || 'Client authentication failed — invalid client_id or client_secret',
    'Verify your OAuth client credentials in the Rakomi dashboard',
  );

export const OAUTH_INVALID_REQUEST = (detail?: string) =>
  createError(
    'oauth/invalid_request',
    detail || 'Invalid or missing request parameters',
    'Check that all required parameters are provided and correctly formatted',
  );

export const OAUTH_UNSUPPORTED_GRANT_TYPE = (detail?: string) =>
  createError(
    'oauth/unsupported_grant_type',
    detail || 'The grant type is not supported',
    'Use grant_type=authorization_code or grant_type=refresh_token',
  );

/**
 * RFC 7009 §2.2.1: the revocation endpoint cannot revoke this token. Rakomi answers so for a
 * client's own access token that names no user session (`client_credentials`, an agent's token-exchange
 * token): it stays valid until its `exp`.
 */
export const OAUTH_UNSUPPORTED_TOKEN_TYPE = (detail?: string) =>
  createError(
    'oauth/unsupported_token_type',
    detail || 'The revocation endpoint cannot revoke this type of token',
    'Nothing to retry: the token stays valid until it expires. Keep such tokens short-lived and discard them when done',
  );

/**
 * The token endpoint answered 5xx, 429 or 408: a transient condition, not a rejected grant. The
 * grant, refresh token or device code is still good — retry with backoff, waiting at least
 * `retry_after_seconds` when the server sent `Retry-After`. Never treat it as a sign-out.
 */
export const OAUTH_TEMPORARILY_UNAVAILABLE = (status: number, retryAfterSeconds?: number, detail?: string): SdkError => ({
  ...createError(
    'oauth/temporarily_unavailable',
    detail || `The token endpoint is temporarily unavailable (HTTP ${status})`,
    retryAfterSeconds !== undefined
      ? `Keep the session and retry after ${retryAfterSeconds}s`
      : 'Keep the session and retry with exponential backoff',
  ),
  status,
  ...(retryAfterSeconds !== undefined && { retry_after_seconds: retryAfterSeconds }),
});

/** `true` for an HTTP status that says "try again later": any 5xx, 429, 408. */
export function isTransientHttpStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 408;
}

/** The longest wait a `Retry-After` header can ask for, in seconds (one day); a larger value is read as this. */
export const MAX_RETRY_AFTER_SECONDS = 86_400;

const MONTH = '(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)';
const TIME = '\\d{2}:\\d{2}:\\d{2}';
/** RFC 9110 §5.6.7: the preferred IMF-fixdate and the two obsolete forms a recipient must still accept. */
const IMF_FIXDATE = new RegExp(`^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \\d{2} ${MONTH} \\d{4} ${TIME} GMT$`);
const RFC850_DATE = new RegExp(`^(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), \\d{2}-${MONTH}-\\d{2} ${TIME} GMT$`);
const ASCTIME_DATE = new RegExp(`^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ${MONTH} (?: \\d|\\d{2}) ${TIME} \\d{4}$`);

/**
 * Parse `Retry-After` (RFC 9110 §10.2.3) into whole seconds: delay-seconds (digits only) or an HTTP-date in
 * any of its three forms (IMF-fixdate, RFC 850, asctime — read as GMT). A past date is `0`; a value above
 * {@link MAX_RETRY_AFTER_SECONDS} is capped to it; anything else (`-5`, `1.5`, free text) is `undefined`.
 */
export function parseRetryAfterSeconds(header: string | null, now: number = Date.now()): number | undefined {
  if (header === null) return undefined;
  const value = header.trim();
  if (/^\d+$/.test(value)) return Math.min(Number(value), MAX_RETRY_AFTER_SECONDS);
  let at: number;
  if (IMF_FIXDATE.test(value) || RFC850_DATE.test(value)) at = Date.parse(value);
  else if (ASCTIME_DATE.test(value)) at = Date.parse(`${value} GMT`);
  else return undefined;
  if (Number.isNaN(at)) return undefined;
  return Math.min(Math.max(0, Math.ceil((at - now) / 1000)), MAX_RETRY_AFTER_SECONDS);
}

export const OAUTH_NETWORK_ERROR = (detail?: string) =>
  createError(
    'oauth/network_error',
    `OAuth token request failed${detail ? `: ${detail}` : ''}`,
    'Check network connectivity and that the Rakomi API is reachable',
  );

/**
 * The issuer's discovery document could not be read (network failure, an error status, no document
 * at either well-known URL, or a body that is not JSON). No endpoint is guessed, so nothing was sent.
 */
export const OAUTH_DISCOVERY_UNAVAILABLE = (detail?: string) =>
  createError(
    'oauth/discovery_unavailable',
    `The issuer's discovery document could not be read${detail ? `: ${detail}` : ''}`,
    'Check that the issuer is reachable and serves /.well-known/oauth-authorization-server or /.well-known/openid-configuration; try again later',
  );

/**
 * The issuer's discovery document names another issuer (RFC 8414 §3.3: "the data contained in the
 * response MUST NOT be used"), or an endpoint in it is not https. Nothing was sent.
 */
export const OAUTH_DISCOVERY_UNTRUSTED = (detail?: string) =>
  createError(
    'oauth/discovery_untrusted',
    `The issuer's discovery document cannot be trusted${detail ? `: ${detail}` : ''}`,
    'Pass the exact issuer of your environment (the iss its tokens carry, shown in the dashboard); its discovery document must name the same issuer and https endpoints',
  );

/** The issuer's discovery document names no endpoint for this request. Nothing was sent. */
export const OAUTH_ENDPOINT_MISSING = (endpoint: string) =>
  createError(
    'oauth/endpoint_missing',
    `The issuer's discovery document names no ${endpoint}`,
    'Check that this issuer supports the grant you are using',
  );

export const OAUTH_MISSING_CLIENT_ID = () =>
  createError(
    'oauth/missing_client_id',
    'clientId is required for OAuth token operations',
    'Pass clientId when creating the Rakomi client or in the options',
    'new Rakomi({ apiKey: "...", clientId: "your_client_id" })',
  );

export const OAUTH_MISSING_CLIENT_SECRET = () =>
  createError(
    'oauth/missing_client_secret',
    'clientSecret is required for OAuth token operations',
    'Pass clientSecret when creating the Rakomi client or in the options',
    'new Rakomi({ apiKey: "...", clientSecret: "your_client_secret" })',
  );

export const DEVICE_AUTHORIZATION_PENDING = (detail?: string) =>
  createError(
    'device/authorization_pending',
    detail || 'The user has not yet completed authorization',
    'Continue polling the token endpoint at the suggested interval until success, denial, or expiry',
  );

export const DEVICE_AUTHORIZATION_SLOW_DOWN = (detail?: string) =>
  createError(
    'device/slow_down',
    detail || 'Polling interval too short — increase by 5 seconds',
    'Honor the slow_down server signal: add 5s to your current interval before the next poll (RFC 8628 §3.5)',
  );

export const DEVICE_AUTHORIZATION_DENIED = (detail?: string) =>
  createError(
    'device/access_denied',
    detail || 'The user denied the authorization request',
    'Restart the device flow if the user wants to retry',
  );

export const DEVICE_AUTHORIZATION_EXPIRED = (detail?: string) =>
  createError(
    'device/expired_token',
    detail || 'The device_code has expired before user authorization completed',
    'Restart the device flow to obtain a fresh device_code + user_code',
  );

export const DEVICE_AUTHORIZATION_TIMEOUT = (detail?: string) =>
  createError(
    'device/timeout',
    detail || 'awaitDeviceTokens reached its client-side timeout before the user completed authorization',
    'Pass a longer signal/timeout, or use poll() directly so you control the wait',
  );

export const DEVICE_AUTHORIZATION_RATE_LIMITED = (detail?: string) =>
  createError(
    'device/rate_limited',
    detail || 'Too many active device codes — server returned slow_down on issuance',
    'Wait for older device codes to expire, or reduce concurrent device-flow initiations',
  );

export const ANONYMOUS_DISABLED = () =>
  createError(
    'anonymous/disabled',
    'Anonymous sign-ins are not enabled for this tenant',
    'Enable anonymous sign-ins in the Rakomi dashboard → Settings → Authentication → Anonymous',
  );

export const ANONYMOUS_RATE_LIMITED = (retryAfterSeconds?: number) =>
  createError(
    'anonymous/rate_limited',
    retryAfterSeconds
      ? `Too many anonymous sign-in requests. Retry after ${retryAfterSeconds}s.`
      : 'Too many anonymous sign-in requests',
    'Back off and retry. See https://docs.rakomi.dev/reference/auth/anonymous#rate-limits',
  );

export const ANONYMOUS_MAU_EXHAUSTED = () =>
  createError(
    'anonymous/mau_exhausted',
    'Tenant MAU cap reached — new anonymous users cannot be created until the billing period resets or the plan is upgraded.',
    'Upgrade the tenant plan in the Rakomi dashboard, or wait for the next billing period.',
  );

export const ANONYMOUS_NETWORK_ERROR = (detail?: string) =>
  createError(
    'anonymous/network_error',
    `Anonymous sign-in request failed${detail ? `: ${detail}` : ''}`,
    'Check network connectivity and that the Rakomi API is reachable',
  );

/**
 * Thrown by the auto-refresh path when a refresh returns 401 AND the prior
 * access token was marked `is_anonymous: true`. Distinguishes "the tenant
 * purged your anon user" from generic auth failures so apps can prompt a
 * fresh `client.anonymous` rather than sending the user to a login screen.
 *
 * Carries `suggestedAction: 'call_anonymous'` as a stable hint for DX-level
 * UX routing (DX thread).
 */
export class AnonymousSessionExpiredError extends Error {
  readonly code = 'anonymous/session_expired';
  readonly suggestedAction = 'call_anonymous()' as const;
  readonly suggestion: string;
  readonly docs_url: string;

  constructor(message = 'Anonymous session expired — the tenant purged the underlying anonymous user.') {
    super(message);
    this.name = 'AnonymousSessionExpiredError';
    this.suggestion = 'Call client.anonymous() to mint a fresh guest session.';
    this.docs_url = `${DOCS_BASE}#anonymous-session_expired`;
  }
}

export const ACCOUNT_LINKING_NETWORK_ERROR = (detail?: string) =>
  createError(
    'account_linking/network_error',
    `Account linking request failed${detail ? `: ${detail}` : ''}`,
    'Check network connectivity and that the Rakomi API is reachable',
  );

export const ACCOUNT_LINKING_RATE_LIMITED = (retryAfterSeconds?: number) =>
  createError(
    'account_linking/rate_limited',
    retryAfterSeconds
      ? `Too many account-linking requests. Retry after ${retryAfterSeconds}s.`
      : 'Too many account-linking requests',
    'Back off and retry. Account-linking endpoints enforce a per-user rate limit.',
  );

export const ACCOUNT_LINKING_IDENTITY_NOT_FOUND = () =>
  createError(
    'account_linking/identity_not_found',
    'No such linked identity for the caller',
    'The identity may already have been unlinked. Re-read GET /v1/users/me/link to confirm.',
  );

/**
 * Thrown when POST /v1/users/me/link/{provider} returns 403 —
 * tenant has disabled explicit self-service linking.
 */
export class AccountLinkingDisabledError extends Error {
  readonly code = 'account_linking/disabled_for_tenant';
  readonly suggestion: string;
  readonly docs_url: string;
  readonly retryAfterSeconds?: number;

  constructor(message = 'Explicit account linking is disabled for this tenant.') {
    super(message);
    this.name = 'AccountLinkingDisabledError';
    this.suggestion = 'Contact the tenant administrator. The explicit_account_linking_enabled setting is off.';
    this.docs_url = `${DOCS_BASE}#account_linking-disabled_for_tenant`;
  }
}

/**
 * Thrown when a link attempt finds the identity already owned by a different user.
 * Never include details about the other user — anti-enumeration invariant.
 */
export class IdentityOwnedByOtherUserError extends Error {
  readonly code = 'account_linking/identity_owned_by_other_user';
  readonly suggestion: string;
  readonly docs_url: string;

  constructor(message = 'The requested identity is already linked to a different account.') {
    super(message);
    this.name = 'IdentityOwnedByOtherUserError';
    this.suggestion = 'Ask the user to sign in with a different provider account, or contact support.';
    this.docs_url = `${DOCS_BASE}#account_linking-identity_owned_by_other_user`;
  }
}

/**
 * Thrown when DELETE /v1/users/me/link/{provider} would remove the user's last
 * sign-in method. Includes the remaining method kinds to inform UX.
 */
export class CannotUnlinkLastMethodError extends Error {
  readonly code = 'account_linking/cannot_unlink_last_method';
  readonly suggestion: string;
  readonly docs_url: string;
  readonly remaining_methods: readonly string[];

  constructor(remainingMethods: readonly string[] = [], message = 'Cannot unlink the user\'s last sign-in method.') {
    super(message);
    this.name = 'CannotUnlinkLastMethodError';
    this.suggestion = 'Add another sign-in method (password, passkey, or another social provider) before unlinking.';
    this.docs_url = `${DOCS_BASE}#account_linking-cannot_unlink_last_method`;
    this.remaining_methods = remainingMethods;
  }
}

/**
 * Thrown when a high-risk operation is attempted within the 1-hour post-link
 * cooldown window. Semantically distinct from rate-limit
 * 429s: clients should surface a localized "try again at {time}" hint rather
 * than "too many requests".
 *
 * Exposes both `unlockAt: Date` and `unlockAtIso: string` so consumers can
 * format the timestamp without re-parsing.
 */
export class CooldownActiveError extends Error {
  readonly code = 'account_linking/cooldown_active';
  readonly suggestion: string;
  readonly docs_url: string;
  readonly unlockAt: Date;
  readonly unlockAtIso: string;
  /**
   * User-facing discriminator so consumer UX can render a distinct copy path
   * ("you recently linked an account") vs. the generic rate-limit message.
   * Populated from the server-side `details.reason` when present.
   */
  readonly reason: 'account_recently_linked' | 'unknown';

  constructor(
    unlockAtIso: string,
    reason: 'account_recently_linked' | 'unknown' = 'account_recently_linked',
    message = 'High-risk operation temporarily locked after account linking.',
  ) {
    super(message);
    this.name = 'CooldownActiveError';
    this.unlockAtIso = unlockAtIso;
    this.unlockAt = new Date(unlockAtIso);
    this.reason = reason;
    this.suggestion = `Wait until ${unlockAtIso} before retrying. For immediate access, users can unlink the newly-linked provider.`;
    this.docs_url = `${DOCS_BASE}#account_linking-cooldown_active`;
  }
}

let mfaChallengeTokenWarningEmitted = false;
function emitMfaChallengeTokenDeprecationWarning(): void {
  if (mfaChallengeTokenWarningEmitted) return;
  mfaChallengeTokenWarningEmitted = true;
  console.warn(
    '[@rakomi/node] DEPRECATED: MfaStepUpRequiredError.mfa_challenge_token is a transitional dual-emit field and will be removed in 0.12.0. Switch to `next_action === "verify_mfa"` for MFA step-up branching. See https://docs.rakomi.dev/sdk/errors#account_linking-mfa_required',
  );
}

/**
 * Thrown when POST /v1/users/me/link/{provider} returns 401 with
 * `code: 'account_linking/mfa_required'`.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9470 (Step-Up Authentication
 * Challenge Protocol — conceptual reference; the JSON-body discriminator here
 * mirrors RFC 9470's Bearer `WWW-Authenticate` step-up signal for cookie-session
 * APIs.)
 *
 * In SDK 0.11.0 the canonical post-401 discriminator is `next_action: 'verify_mfa'`
 * (mirrors Stripe `payment_intent.next_action` / AWS Cognito `ChallengeName`).
 * The `mfa_challenge_token` getter is RETAINED for backward compatibility with
 * 0.10.x consumers but will be removed in 0.12.0 — switch to `next_action`.
 *
 * Calling code: guide the user through `POST /v1/auth/step-up/password`, then
 * retry the link initiate with the resulting `X-Step-Up-Token` header.
 *
 * Note: this error is ONLY thrown for users who CAN satisfy step-up (i.e. have
 * a password set). Passwordless users (magic-link / OTP / passkey-only) get the
 * complementary {@link MfaStepUpUnavailableError} instead.
 */
export class MfaStepUpRequiredError extends Error {
  readonly code = 'account_linking/mfa_required';
  readonly suggestion: string;
  readonly docs_url: string;
  /**
   * Canonical post-401 discriminator. Always equals the literal `'verify_mfa'`
   * in SDK 0.11.x. Reserved future literals: `'verify_passkey'`,
   * `'verify_magic_link'`, `'verify_otp'`, `'verify_eudi_wallet'`.
   */
  readonly next_action = 'verify_mfa' as const;

  /**
 * The set of step-up issuance routes the current user can satisfy. The
 * client SHOULD pick one and call the corresponding `/v1/auth/step-up/*`
 * route. Order is a HINT, not a guarantee — the server may personalize
 * ordering by recent success rate or admin policy.
 *
 * Open union: backend-additive values (e.g. `ciba_push`, `eudi_wallet`)
 * MUST NOT trigger a SemVer-major bump for SDK consumers — the
 * `(string & {})` escape hatch keeps the literal-aware autocomplete
 * experience while accepting unknown strings at runtime.
 *
 * Optional: older API responses (servers older than 2026-04-26)
 * lack this field; consumers MUST handle `undefined` by falling through to
 * the legacy `next_action === 'verify_mfa'` flow.
 */
  readonly availableMethods?: ReadonlyArray<
    'password' | 'passkey' | 'magic_link' | 'email_otp' | (string & {})
  >;

  private readonly _mfaChallengeToken: string;

  /**
   * @deprecated Will be removed in 0.12.0+ once the dual-emit window expires
   * (2026-07-24). Switch to `next_action === 'verify_mfa'`. In 0.10.x this field carried the
   * literal string `'mfa_step_up_required'` (a routing marker, never a nonce);
   * the value is preserved here so existing consumers continue working through
   * the dual-emit window.
   */
  get mfa_challenge_token(): string {
    emitMfaChallengeTokenDeprecationWarning();
    return this._mfaChallengeToken;
  }

  constructor(
    mfaChallengeToken: string = 'mfa_step_up_required',
    message = 'MFA verification required before linking a new identity.',
    availableMethods?: ReadonlyArray<
      'password' | 'passkey' | 'magic_link' | 'email_otp' | (string & {})
    >,
  ) {
    super(message);
    this.name = 'MfaStepUpRequiredError';
    this._mfaChallengeToken = mfaChallengeToken;
    this.availableMethods = availableMethods;
    this.suggestion = availableMethods && availableMethods.length > 0
      ? `Direct the user through one of the available step-up methods (${availableMethods.join(', ')}) and retry the link initiate with the resulting X-Step-Up-Token header.`
      : 'Direct the user through a fresh MFA challenge, then retry the link initiate with the resulting X-Step-Up-Token header.';
    this.docs_url = `${DOCS_BASE}#account_linking-mfa_required`;
  }
}

/**
 * Thrown when POST /v1/users/me/link/{provider} returns 401 with
 * `code: 'account_linking/mfa_step_up_unavailable'` — a passwordless user
 * (magic-link / email-OTP / passkey-only) has MFA enabled but no step-up
 * issuance route exists for their authenticator class today (only
 * `POST /v1/auth/step-up/password` ships in 0.11.x).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc9470
 *
 * The complement of {@link MfaStepUpRequiredError}: together the two classes
 * partition the 401-with-MFA-enabled space. UX should surface a "complete
 * account setup (set a password)" affordance — NOT a promise of a passwordless
 * step-up flow (none exists in 0.11.x).
 */
export class MfaStepUpUnavailableError extends Error {
  readonly code = 'account_linking/mfa_step_up_unavailable';
  readonly suggestion: string;
  readonly docs_url: string;
  /**
   * Extensible enum — additional reasons reserved for future passwordless
   * step-up flows. The recognised reasons include
   * `'no_step_up_authenticator_available'`, emitted when the server finds
   * zero satisfiable methods (defensive tripwire).
   */
  readonly reason: string;

  constructor(
    reason: string = 'passwordless_user_no_step_up_route',
    message = 'No step-up authenticator is available for this account.',
  ) {
    super(message);
    this.name = 'MfaStepUpUnavailableError';
    this.reason = reason;
    this.suggestion = 'Reserved for the (now-rare) case where the user has no satisfiable step-up authenticator. Passwordless users with email or passkey receive MfaStepUpRequiredError with availableMethods populated instead.';
    this.docs_url = `${DOCS_BASE}#account_linking-mfa_step_up_unavailable`;
  }
}

/**
 * Returned when an account-changing call (for example `link.remove()`) is refused
 * with `401` and `code: 'passkey/step_up_required'`: the call needs a fresh
 * step-up token in the `X-Step-Up-Token` header, or the token sent was missing,
 * expired, issued for another session, or too weak for the account.
 *
 * An account with an authenticator app or a passkey must step up with one of
 * them; for such an account the server names the methods it accepts
 * (`availableMethods`) and the assurance level it requires (`requiredAal`).
 * Both are absent for an account without a second factor.
 *
 * Calling code: obtain a step-up token through one of the
 * `POST /v1/auth/step-up/*` routes, then retry the same call with it.
 */
export class StepUpRequiredError extends Error {
  readonly code = 'passkey/step_up_required';
  readonly suggestion: string;
  readonly docs_url: string;
  /** Assurance level the server requires (`2` for an account with a second factor), when it said so. */
  readonly requiredAal?: number;
  /** Step-up methods the server accepts for this account, when it named them. Open union. */
  readonly availableMethods?: ReadonlyArray<string>;

  constructor(
    message = 'A fresh step-up is required for this action.',
    requiredAal?: number,
    availableMethods?: ReadonlyArray<string>,
  ) {
    super(message);
    this.name = 'StepUpRequiredError';
    this.requiredAal = requiredAal;
    this.availableMethods = availableMethods;
    this.suggestion = availableMethods && availableMethods.length > 0
      ? `Step the user up with one of the accepted methods (${availableMethods.join(', ')}) and retry with the resulting token in the X-Step-Up-Token header.`
      : 'Step the user up through a POST /v1/auth/step-up/* route and retry with the resulting token in the X-Step-Up-Token header.';
    this.docs_url = `${DOCS_BASE}#passkey-step_up_required`;
  }
}

/**
 * Thrown when an OAuth callback rejects a state row that expired or was
 * already used. The SDK typically surfaces this via the
 * link-list read (consumers infer the failure from a `?error=link_state_expired`
 * query string). Direct API consumers get the typed class.
 */
export class LinkStateExpiredError extends Error {
  readonly code = 'account_linking/link_state_expired_or_missing';
  readonly suggestion: string;
  readonly docs_url: string;

  constructor(message = 'The link request has expired or was already used.') {
    super(message);
    this.name = 'LinkStateExpiredError';
    this.suggestion = 'Restart the link flow from the Connected Accounts dashboard.';
    this.docs_url = `${DOCS_BASE}#account_linking-link_state_expired_or_missing`;
  }
}

/**
 * Returned when POST /v1/users/me/link/{provider} answers 401 with
 * `code: 'auth/reauth_required'`: the request did not carry the proof of a
 * recent re-authentication that the account needs.
 *
 * - `reason: 'password_required'` — the account has a password; retry with
 *   `currentPassword`.
 * - `reason: 'step_up_required'` — the account needs a fresh step-up token;
 *   obtain one through one of `availableMethods` and retry with `stepUpToken`.
 *
 * `requiredAal` is set when the account's floor is a specific authenticator
 * assurance level (for example `2` for an account with a second factor).
 * Retry with every proof the account needs — the API decides, the SDK only
 * passes on what it is given.
 */
export class ReauthRequiredError extends Error {
  readonly code = 'auth/reauth_required';
  readonly suggestion: string;
  readonly docs_url: string;
  /** Which proof is missing. Open union: unknown reasons are passed through. */
  readonly reason: 'password_required' | 'step_up_required' | (string & {});
  /** The authenticator assurance level the step-up token must meet, when the API states one. */
  readonly requiredAal?: number;
  /** The step-up methods the account can complete, when the API states them. */
  readonly availableMethods?: ReadonlyArray<string>;

  constructor(
    reason: 'password_required' | 'step_up_required' | (string & {}) = 'step_up_required',
    message = 'Recent re-authentication is required before linking a new identity.',
    requiredAal?: number,
    availableMethods?: ReadonlyArray<string>,
  ) {
    super(message);
    this.name = 'ReauthRequiredError';
    this.reason = reason;
    this.requiredAal = requiredAal;
    this.availableMethods = availableMethods;
    this.suggestion = reason === 'password_required'
      ? 'Ask the user for their current password and retry with currentPassword.'
      : 'Have the user complete a step-up and retry with the resulting stepUpToken.';
    this.docs_url = `${DOCS_BASE}#auth-reauth_required`;
  }
}

export const ID_TOKEN_MISSING = () =>
  createError(
    'id_token/missing',
    'The token response carried no ID token, although the authorization request sent a nonce',
    'Request the openid scope in the authorization request; an ID token comes back only with it',
  );

export const ID_TOKEN_NONCE_MISMATCH = () =>
  createError(
    'id_token/nonce_mismatch',
    'The ID token nonce claim does not equal the nonce this sign-in sent (OpenID Connect Core §3.1.3.7)',
    'Refuse the sign-in. Pass the nonce stored with this sign-in, the one you put in its authorization request',
  );

export const ID_TOKEN_AZP_MISMATCH = () =>
  createError(
    'id_token/azp_mismatch',
    'The ID token azp claim does not name this client (OpenID Connect Core §3.1.3.7)',
    'Refuse the sign-in; the ID token was issued to another client',
  );

export const ID_TOKEN_AUTH_TIME_REFUSED = (reason: 'auth_time_missing' | 'auth_time_too_old' | 'auth_time_future') =>
  createError(
    'id_token/auth_time_refused',
    `The ID token auth_time does not satisfy the requested max_age: ${reason}`,
    'Send the user through sign-in again; with max_age, the sign-in must be recent enough',
  );
