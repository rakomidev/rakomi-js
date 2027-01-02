/**
 * @rakomi/sdk-core — platform-neutral helpers shared by `@rakomi/react` and `@rakomi/react-native`.
 *
 * Pure helpers live here; platform-coupled I/O
 * is injected via the adapter contracts in `./types/adapters`.
 */

export type {
  CryptoProvider,
  HttpClient,
  HttpClientInit,
  KeyValueGetOptions,
  KeyValueSetOptions,
  KeyValueStore,
} from './types/adapters.js';
export type {
  AuthConfig,
  AuthEvent,
  AuthMachineState,
  BotChallengeConfig,
  BrandingConfig,
  BrandingPalette,
  HasParams,
  InitialAuthState,
  OAuthTokenResponse,
  OrgContext,
  OrgMembership,
  RegisterResult,
  SessionInfo,
  SessionResource,
  SignInOptions,
  SignInResult,
  SocialProviderFlags,
  SwitchOrgResult,
  ThemeMode,
  TokenRequest,
  TokenResult,
  UserResource,
} from './types/auth.js';
export type { AuthError } from './types/auth-error.js';
export { getErrorMessage } from './types/auth-error.js';
/**
 * Shared parser behind `AuthError.requestId` — reads the server's per-request correlation id
 * from either shape the API uses (RFC 9457 top-level, or the legacy nested `error.request_id`
 * envelope). Exported so `@rakomi/react` and `@rakomi/react-native`'s OWN independent fetch-error
 * handling (the endpoints they call directly rather than through this package's helpers) attach
 * the same field the same way, rather than re-declaring the parser per platform.
 */
export type { RequestBound, RequestBoundOptions } from './internal/request-bound.js';
export { boundRequest, DEFAULT_REFRESH_REQUEST_TIMEOUT_MS, DEFAULT_TOKEN_REQUEST_TIMEOUT_MS } from './internal/request-bound.js';
export { extractRequestId } from './internal/request-id.js';

export { parseAuthConfigResponse } from './auth-config-parser.js';
export type { MachineAction, MachineSnapshot } from './auth-machine.js';
export { INITIAL_SNAPSHOT, isSignedIn, reduce, shouldRefresh } from './auth-machine.js';
export type { BotChallengeAction, BotChallengeOptions, BotChallengeTokenProvider } from './bot-challenge.js';
export { botChallengeError, resolveBotChallengeToken } from './bot-challenge.js';
export { isCanonicalCompactJws } from './compact-jws.js';
export { EventLog } from './event-log.js';
export type { Locale, TranslationFn, TranslationKey, Translations } from './i18n.js';
export { createTranslator, selectPluralForm } from './i18n.js';
export type { JwksCache, JwksCacheOptions, JwksDocument } from './jwks-cache.js';
export { createJwksCache, JwksUnavailableError } from './jwks-cache.js';
export { decodeJwtPayload, decodeSession, decodeUser } from './jwt-decode.js';
export type { OrgClaims, OrgMembershipClaim } from './org-claims.js';
export { extractOrgClaims } from './org-claims.js';
export type {
  AcceptedOrganizationInvitation,
  ActiveOrganization,
  CreateOrganizationInput,
  InviteOrganizationMemberInput,
  MyOrganizationMembership,
  MyOrganizationsList,
  MyPendingOrganizationInvitation,
  MyPendingOrganizationInvitationsList,
  Organization,
  OrganizationError,
  OrganizationErrorKind,
  OrganizationInvitationLookup,
  OrganizationMember,
  OrganizationMembersList,
  OrganizationPageInput,
  OrganizationPagination,
  OrganizationPendingInvitation,
  OrganizationPendingInvitationsList,
  OrganizationResult,
  OrganizationRole,
  OrganizationsClient,
  OrganizationsClientOptions,
  SentOrganizationInvitation,
  UpdateOrganizationMemberRoleInput,
  ValidateOrgInvitationInput,
} from './organizations.js';
export { createOrganizationsClient, validateOrgInvitation } from './organizations.js';
export { hasPermission, hasRole } from './rbac.js';
export type { AllowedSigningAlgorithm } from './signing-algorithms.js';
export {
  ALLOWED_SIGNING_ALGORITHMS,
  isAcceptableSigningJwk,
  isAllowedSigningAlgorithm,
} from './signing-algorithms.js';
export type { StorageKeyPurpose } from './storage-keys.js';
export { deriveTenantStorageKey } from './storage-keys.js';
export { isSafeUrl, type PasswordStrength, scorePassword } from './utils.js';

export type {
  ForgotPasswordInput,
  MagicLinkPendingRequest,
  MagicLinkSessionCheck,
  RegisterFlowResult,
  RegisterInput,
  RequestEmailOtpInput,
  RequestEmailOtpResult,
  RequestMagicLinkInput,
  RequestMagicLinkResult,
  RequestResult,
  ResendVerificationInput,
  SignInWithPasswordInput,
  SignInWithPasswordResult,
  TokenPresenter,
  VerifyEmailInput,
  VerifyEmailOtpInput,
  VerifyEmailResult,
  VerifyMagicLinkInput,
  VerifyResult,
} from './auth-flows.js';
export {
  checkMagicLinkSession,
  createMagicLinkDeviceBinding,
  endRefusedSession,
  forgotPassword,
  MAGIC_LINK_PENDING_MAX_AGE_MS,
  magicLinkDeviceBinding,
  magicLinkRequestRefusal,
  normalizeMagicLinkEmail,
  register,
  requestEmailOtp,
  requestMagicLink,
  resendVerification,
  signInWithPassword,
  verifyEmail,
  verifyEmailOtp,
  verifyMagicLink,
} from './auth-flows.js';

export type { AssertPasskeyInput } from './passkeys/assert.js';
export { assertPasskey } from './passkeys/assert.js';
export {
  isPasskeySupported,
  PASSKEY_CEREMONY_TIMEOUT_GRACE_MS,
  PASSKEY_CEREMONY_TIMEOUT_MS,
} from './passkeys/ceremony.js';
export type { ApiErrorBody, PasskeySurface } from './passkeys/errors.js';
export { mapPasskeyHttpError, parseRetryAfterMs, passkeyError } from './passkeys/errors.js';
export type { AuthHeadersProvider } from './passkeys/http.js';
export type {
  DeletePasskeyInput,
  ListPasskeysInput,
  RenamePasskeyInput,
} from './passkeys/management.js';
export { deletePasskey, listPasskeys, renamePasskey } from './passkeys/management.js';
export type { RegisterPasskeyInput } from './passkeys/register.js';
export { registerPasskey } from './passkeys/register.js';
export type { StepUpWithPasskeyInput } from './passkeys/step-up.js';
export { stepUpWithPasskey } from './passkeys/step-up.js';
export type {
  AssertPasskeyResult,
  AttestationConveyancePreference,
  AuthenticationResponseJSON,
  AuthenticatorAttachment,
  AuthenticatorSelectionCriteria,
  AuthenticatorTransport,
  Base64URLString,
  DeletePasskeyResult,
  ListPasskeysResult,
  OpaqueUserHandle,
  PasskeyCeremonyAdapter,
  PasskeyCeremonyErrorKind,
  PasskeyCeremonyOptions,
  PasskeyError,
  PasskeyErrorCause,
  PasskeyErrorCode,
  PasskeyNextAction,
  PasskeySummary,
  PasskeySummaryResult,
  PasskeyTokens,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialDescriptorJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegisterPasskeyResult,
  RegistrationResponseJSON,
  ResidentKeyRequirement,
  StepUpWithPasskeyResult,
  UserVerificationRequirement,
} from './passkeys/types.js';
export { asOpaqueUserHandle,PasskeyCeremonyError } from './passkeys/types.js';
export { rateLimitedError } from './rate-limit.js';

export type { AuthTimeMaxAgeFailure } from './oauth/auth-time.js';
export { AUTH_TIME_CLOCK_TOLERANCE_SECONDS, authTimeMaxAgeFailure } from './oauth/auth-time.js';
export type { AuthenticationRequestOptions, BuildAuthorizationUrlInput } from './oauth/authorize.js';
export {
  authenticationRequestParameters,
  buildAuthorizationUrl,
  InvalidAuthorizationParameterError,
  RESERVED_AUTHORIZATION_PARAMETERS,
} from './oauth/authorize.js';
export type { BuildEndSessionUrlInput } from './oauth/end-session.js';
export { buildEndSessionUrl } from './oauth/end-session.js';
export { networkError, parseOAuthCallbackError, parseTokenEndpointError, refreshOutcomeUnknownError, unreadableRefreshResponseError } from './oauth/errors.js';
export { discoveryOriginFor } from './oauth/issuer.js';
export type { IssuerJwksUriResolver, IssuerJwksUriResolverOptions } from './oauth/issuer-jwks.js';
export {
  createIssuerJwksUriResolver,
  extractJwksUri,
  issuerDiscoveryUrls,
  IssuerMismatchError,
} from './oauth/issuer-jwks.js';
export type { VerifyTotpInput, VerifyTotpResult } from './oauth/mfa.js';
export { MfaStepUpRequiredError, MfaStepUpUnavailableError, verifyTotp } from './oauth/mfa.js';
export { generateNonce, idTokenNonceMatches } from './oauth/nonce.js';
export type { PkceChallenge } from './oauth/pkce.js';
export { base64url, generatePkce } from './oauth/pkce.js';
export { assertRedirectUriShape, InvalidRedirectUriError, redirectUriShapeError } from './oauth/redirect-uri.js';
export {
  browserOfflineBeforeSend,
  isCancelledRefreshResult,
  isDefinitiveRefreshRejection,
  isRefreshRetryOnceStatus,
  isRequestNeverSent,
  isSettledRefreshResult,
  isTransientStatus,
  MAX_REFRESH_RETRY_AFTER_MS,
  REFRESH_RETRY_BASE_DELAYS_MS,
  REFRESH_RETRY_ONCE_DEADLINE_MS,
  refreshRetryDelayMs,
  type RefreshRetryOnceOutcome,
  type RefreshRetryOnceTrigger,
  refreshRetryOnceTriggerOf,
  refreshWithOneImmediateRetry,
} from './oauth/refresh-retry.js';
export { canonicalResourceIndicator, MAX_RESOURCE_INDICATOR_LENGTH, RESOURCE_INDICATOR_REFUSAL } from './oauth/resource.js';
export { consumeState, type IssuedState, issueState, timingSafeStringEqual } from './oauth/state.js';
export type { AbandonedTokens, ExchangeAuthCodeInput, TokenExchangeResult, TokenRequestOptions } from './oauth/token-exchange.js';
export { exchangeAuthCode, refreshAccessToken, refreshErrorCodeOf } from './oauth/token-exchange.js';
