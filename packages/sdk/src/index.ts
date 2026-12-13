export type { AnonymousSigninOptions, AnonymousSigninResult } from './anonymous.js';
export {
  AnonymousSessionExpiredError,
  anonymousSignin,
  isAnonymousTokenHeuristic,
  maybeThrowAnonymousExpired,
} from './anonymous.js';
export { RakomiClient } from './client.js';
export type { CreateDpopProverOptions, DpopProver } from './dpop.js';
export { createDpopProver } from './dpop.js';
export type { CreateDpopSessionOptions, DpopDowngradeInfo } from './dpop-session.js';
export { createDpopSession, DpopSession } from './dpop-session.js';
export type {
  AwaitDeviceTokensOptions,
  DeviceAuthorizationIssued,
  PollForDeviceTokenOptions,
  RunDeviceFlowOptions,
  StartDeviceAuthorizationOptions,
} from './device.js';
export {
  awaitDeviceTokens,
  pollForDeviceToken,
  run as runDeviceFlow,
  startDeviceAuthorization,
} from './device.js';
export type { ResolveAuthorizationEndpointOptions } from './discovery.js';
export {
  deriveAuthorizationEndpointFallback,
  discoveryIssuerMatchesBaseUrl,
  invalidateAuthorizationEndpointCache,
  resolveAuthorizationEndpoint,
  UntrustedDiscoveryIssuerError,
} from './discovery.js';
export type { ErrorCode } from './errors.js';
export {
  ACCOUNT_LINKING_IDENTITY_NOT_FOUND,
  ACCOUNT_LINKING_NETWORK_ERROR,
  ACCOUNT_LINKING_RATE_LIMITED,
  AccountLinkingDisabledError,
  ANONYMOUS_DISABLED,
  ANONYMOUS_MAU_EXHAUSTED,
  ANONYMOUS_NETWORK_ERROR,
  ANONYMOUS_RATE_LIMITED,
  AUTH_DPOP_PROVER_UNAVAILABLE,
  AUTH_DPOP_ROTATION_DID_NOT_TAKE,
  AUTH_DPOP_ROTATION_NOOP,
  AUTH_INVALID_DPOP_PROOF,
  AUTH_INVALID_REFRESH_TOKEN,
  AUTH_REFRESH_OUTCOME_UNKNOWN,
  AUTH_REFRESH_SUPERSEDED_BY_ROTATION,
  CannotUnlinkLastMethodError,
  CONFIG_INVALID_BASE_URL,
  CONFIG_INVALID_CHALLENGE_PARAM,
  CONFIG_INVALID_OPTION,
  CONFIG_INVALID_RESOURCE,
  CONFIG_INVALID_URL,
  CONFIG_MISSING_API_KEY,
  CONFIG_MISSING_ISSUER,
  CONFIG_MISSING_PIN,
  CONFIG_MISSING_WEBHOOK_SECRET,
  CooldownActiveError,
  ERROR_CODES,
  IdentityOwnedByOtherUserError,
  JWKS_FETCH_FAILED,
  JWKS_INVALID_RESPONSE,
  JWKS_NO_MATCHING_KEY,
  LinkStateExpiredError,
  LOGOUT_TOKEN_INVALID_EVENTS,
  LOGOUT_TOKEN_MISSING_CLAIMS,
  LOGOUT_TOKEN_MISSING_SUBJECT,
  LOGOUT_TOKEN_NONCE_PRESENT,
  LOGOUT_TOKEN_SESSION_MISMATCH,
  MfaStepUpRequiredError,
  MfaStepUpUnavailableError,
  OAUTH_AUTHORIZATION_ENDPOINT_UNRESOLVED,
  OAUTH_DISCOVERY_UNTRUSTED_ISSUER,
  OAUTH_INVALID_CLIENT,
  OAUTH_INVALID_GRANT,
  OAUTH_INVALID_REQUEST,
  OAUTH_MISSING_CLIENT_ID,
  OAUTH_MISSING_CLIENT_SECRET,
  OAUTH_NETWORK_ERROR,
  OAUTH_UNSUPPORTED_GRANT_TYPE,
  RakomiError,
  ReauthRequiredError,
  StepUpRequiredError,
  TOKEN_CLIENT_MISMATCH,
  TOKEN_EXPIRED,
  TOKEN_INVALID_ALGORITHM,
  TOKEN_INVALID_AUDIENCE,
  TOKEN_INVALID_DPOP_PROOF,
  TOKEN_INVALID_ISSUER,
  TOKEN_INVALID_SIGNATURE,
  TOKEN_MALFORMED,
  TOKEN_MISSING_CLAIMS,
  TOKEN_NOT_YET_VALID,
  TOKEN_REVOKED,
  TOKEN_TENANT_MISMATCH,
  WEBHOOK_INVALID_BODY,
  WEBHOOK_INVALID_SECRET,
  WEBHOOK_INVALID_SIGNATURE,
  WEBHOOK_MISSING_HEADER,
  WEBHOOK_TIMESTAMP_EXPIRED,
  WEBHOOK_TIMESTAMP_TOO_NEW,
  WEBHOOK_TIMESTAMP_TOO_OLD,
} from './errors.js';
export type { EidasLevel } from './eudi.js';
export { eidasLevel, isEudiVerified } from './eudi.js';
export type { CircuitState, FlagResult, FlagsAllResult, FlagsOptions, UserContext } from './flags.js';
export { FlagsClient } from './flags.js';
export { requirePermission, requireRole } from './guards.js';
export type {
  AccountLinkingProvider,
  LinkCallOptions,
  LinkCompleteOptions,
  LinkCompleteResponse,
  LinkedMethod,
  LinkedMethodsResponse,
  LinkedVia,
  LinkInitiateOptions,
  LinkInitiateResponse,
  LinkRemoveOptions,
  UnlinkResponse,
} from './link.js';
export { LinkClient } from './link.js';
export type {
  AgentsCallOptions,
  AgentsClientContext,
  ListUserAgentsResponse,
  RevokeUserAgentOptions,
  RevokeUserAgentResponse,
  UserAgentResponse,
} from './agents.js';
export {
  AgentNotFoundError,
  AgentsClient,
  AgentsNetworkError,
  AgentsRateLimitedError,
  AgentsUnauthorizedError,
} from './agents.js';
export type {
  AuthzBatchEvaluationItem,
  AuthzBatchEvaluationResult,
  AuthzClientContext,
  AuthzDiscoveryDocument,
  AuthzenAction,
  AuthzenResource,
  AuthzenSubject,
  AuthzEvaluateBatchOptions,
  AuthzEvaluateOptions,
  AuthzEvaluationResult,
  AuthzSearchActionResult,
  AuthzSearchActionsOptions,
  AuthzSearchPage,
} from './authz.js';
export {
  AuthzClient,
  AuthzDisabledError,
  AuthzForbiddenError,
  AuthzInvalidRequestError,
  AuthzNetworkError,
  AuthzPayloadTooLargeError,
  AuthzRateLimitedError,
  AuthzUnauthorizedError,
} from './authz.js';
export {
  buildAuthorizeUrl,
  exchangeCode,
  generateNonce,
  generatePKCE,
  generateState,
  refreshAgentToken,
  refreshToken,
  rotateRefreshKey,
} from './oauth.js';
export { hasPermission, hasRole } from './rbac.js';
export {
  buildChallenge,
  buildProtectedResourceMetadata,
  verifyRakomiToken,
} from './resource-server.js';
export type {
  TokenExchangeOptions,
  TokenExchangeResponse,
} from './token-exchange.js';
export {
  exchangeTokenOrThrow,
  exchangeTokenViaApi,
  TokenExchangeError,
  TokenExchangeInvalidClientError,
  TokenExchangeInvalidGrantError,
  TokenExchangeInvalidRequestError,
  TokenExchangeInvalidScopeError,
  TokenExchangePlanUpgradeRequiredError,
  TokenExchangeRateLimitedError,
  TokenExchangeUnauthorizedClientError,
} from './token-exchange.js';
export type {
  CibaAwaitDecisionOptions,
  CibaInitiateOptions,
  CibaInitiateResponse,
  CibaPollResponse,
} from './ciba.js';
export {
  awaitCibaDecision,
  CibaAccessDeniedError,
  CibaAuthorizationPendingError,
  CibaError,
  CibaExpiredTokenError,
  CibaInvalidClientError,
  CibaInvalidRequestError,
  CibaInvalidScopeError,
  CibaReplayError,
  CibaSlowDownError,
  CibaUnauthorizedClientError,
  CibaUnknownUserError,
  CibaUserCapReachedError,
  initiateCiba,
  pollCiba,
} from './ciba.js';
export type {
  AgentTokenRefreshOptions,
  AgentTokenRefreshResult,
  AuthorizeUrlOptions,
  ChallengeErrorCode,
  ChallengeOptions,
  CibaRequestCreatedWebhookData,
  DpopJtiHook,
  DpopProofRejectionReason,
  DpopVerifyOptions,
  IdTokenPayload,
  LogoutTokenPayload,
  MiddlewareDpopOptions,
  MiddlewareOptions,
  OAuthExchangeOptions,
  OAuthRefreshOptions,
  OAuthRotateOptions,
  OAuthTokenResponse,
  OrgMembership,
  PkceChallenge,
  ProtectedResourceMetadata,
  ProtectedResourceMetadataOptions,
  PublisherEventType,
  PublisherWebhookEvent,
  PublisherWebhookEventType,
  PublisherWebhookVerifyData,
  RakomiConfig,
  RotationTokenResponse,
  SdkEnvironment,
  SdkError,
  SdkErrorDetails,
  TokenPayload,
  VerifyIdTokenOptions,
  VerifyLogoutTokenOptions,
  VerifyRakomiTokenAudienceOptions,
  VerifyRakomiTokenBaseOptions,
  VerifyRakomiTokenOptions,
  VerifyRakomiTokenTenantPinOptions,
  VerifyResult,
  VerifyTokenOptions,
  WebhookEvent,
  WebhookHeaders,
  WebhookVerifyData,
} from './types.js';
export { verifyIdToken } from './verify-id-token.js';
export { verifyLogoutToken } from './verify-logout-token.js';
export { verifyPublisherWebhook } from './verify-publisher-webhook.js';
export { verifyWebhook } from './verify-webhook.js';
