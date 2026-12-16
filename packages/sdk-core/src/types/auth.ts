/**
 * Platform-neutral auth types — single source of truth for `@rakomi/react` and `@rakomi/react-native`.
 * Re-exported from each platform package; consumer code is portable.
 */

import type { AuthError } from './auth-error.js';

/** Decoded JWT user claims. Generic `T` allows tenant-defined extension claims. */
export interface UserResource {
  id: string;
  email: string;
  tenantId: string;
  roles: string[];
  permissions: string[];
  mfaVerified?: boolean;
  mfaVerifiedAt?: string;
  amr?: string[];
  acr?: string;
  /** c: anonymous JWT carries `is_anonymous: true`. NEVER trust outside the verified token. */
  isAnonymous?: boolean;
  rawClaims: Record<string, unknown>;
}

export interface SessionResource {
  id: string;
  userId: string;
  tenantId: string;
  expiresAt: number;
  lastActiveAt: number;
  maxLifetimeExpiresAt?: number;
  effectiveExpiresAt: number;
  expiresInSeconds: number;
  isExpiringSoon: boolean;
}

export interface SessionInfo {
  id: string;
  userAgent: string;
  ipHash: string;
  createdAt: string;
  lastUsedAt: string;
  isCurrent: boolean;
}

export interface SignInOptions {
  mode?: 'redirect' | 'direct' | 'anonymous';
  email?: string;
  password?: string;
  /** Direct mode: a Cloudflare Turnstile token for the `login` action, when the environment requires one. */
  turnstileToken?: string;
  returnTo?: string;
  publicMetadata?: Record<string, unknown>;
}

export type SignInResult =
  | { status: 'complete' }
  | { status: 'redirect' }
  | { status: 'error'; error: AuthError }
  | { status: 'mfa_required'; challengeToken: string; expiresIn: number }
  | { status: 'mfa_setup_required'; graceDeadlineAt: string }
  | { status: 'magic_link_sent'; resendAfterSeconds: number }
  | { status: 'email_otp_sent'; resendAfterSeconds: number; expiresAt: string }
  | { status: 'email_verification_required' };

export type RegisterResult =
  | { status: 'verification_required' }
  | { status: 'error'; error: AuthError };

export type SwitchOrgResult =
  | { status: 'complete' }
  | { status: 'error'; error: AuthError }
  | { status: 'mfa_required' }
  | { status: 'sso_required' };

/**
 * The request a token is for, passed to `getToken(request)`: the HTTP method and the full URL. A DPoP-bound
 * session needs it to build the request's DPoP proof (RFC 9449 §4.2: `htm`, `htu`, `ath`).
 */
export interface TokenRequest {
  method: string;
  url: string;
}

/**
 * `tokenType` is `DPoP` for a DPoP-bound session, else `Bearer`. With a `TokenRequest`, `headers` holds the
 * `Authorization` header (and, for `DPoP`, the `DPoP` proof header) to send on that request; without one it is empty.
 */
export type TokenResult =
  | { ok: true; token: string; tokenType: 'Bearer' | 'DPoP'; headers: Record<string, string>; expiresIn: number }
  | { ok: false; error: AuthError };

/**
 * Discrete auth states for FSM-style consumer UI. Parity-tested 1:1 with `@rakomi/react`.
 */
export type AuthMachineState =
  | 'idle'
  | 'authenticating'
  | 'awaiting_mfa'
  | 'authenticated'
  | 'refreshing'
  | 'offline_stale'
  | 'error';

/** Not to be confused with `OrgMembershipClaim` (the JWT-claim-shaped org membership entry). */
export interface OrgMembership {
  orgId: string;
  role: string;
}

export interface OrgContext {
  orgId: string;
  orgRole: string;
  orgMemberships: OrgMembership[];
}

export interface HasParams {
  permission?: string;
  role?: string;
}

/**
 * Which palettes a tenant supports. CSS `color-scheme` semantics, not `prefers-color-scheme` (which has
 * no `both`): the value declares which palettes exist, and the end user's OS preference selects one.
 * `light` / `dark` additionally mean *force that scheme, ignore the preference*.
 */
export type ThemeMode = 'light' | 'dark' | 'both';

/** A single theme's palette. Every field is the tenant's own stored choice for that theme. */
export interface BrandingPalette {
  logoUrl?: string;
  /** The brand colour ON the background — links and accents. NOT the button fill. */
  primaryColor?: string;
  backgroundColor?: string;
  /** The brand colour AS A FILL. Deliberately distinct from `primaryColor`. */
  buttonColor?: string;
  /** Text ON the fill. Computed from the fill's luminance unless the tenant overrode it. */
  buttonTextColor?: string;
  textColor?: string;
  headingColor?: string;
}

export interface BrandingConfig {
  logoUrl?: string;
  primaryColor?: string;
  backgroundColor?: string;
  buttonColor?: string;
  textColor?: string;
  buttonTextColor?: string;
  headingColor?: string;
  borderRadius?: string;
  tenantName: string;
  /**
   * Which palettes this tenant supports. The flat fields above always carry the LIGHT values.
   * An UNRECOGNISED wire value resolves to `light` rather than rejecting the response: the set is
   * published and may gain members, and an installed client must keep working when it does.
   */
  themeMode?: ThemeMode;
  /** The dark palette. Present when `themeMode` is `dark` or `both`. */
  dark?: BrandingPalette;
}

export interface SocialProviderFlags {
  signIn: boolean;
  signUp: boolean;
}

export interface AuthConfig {
  methods: string[];
  socialProviders: Record<string, SocialProviderFlags>;
  mfaEnforced: boolean;
  mfaGracePeriodHours?: number;
  branding?: BrandingConfig;
  /**
   * Present when this client's register, password sign-in and forgot-password calls must carry a
   * Cloudflare Turnstile token (`turnstileToken`) solved with `siteKey`. Absent: no token needed.
   */
  botChallenge?: BotChallengeConfig;
}

/** The Turnstile widget configuration for an environment that requires a bot challenge. */
export interface BotChallengeConfig {
  /** The environment's Turnstile site key (public). */
  siteKey: string;
}

export interface AuthEvent {
  type:
    | 'initialized'
    | 'restore_attempted'
    | 'restore_succeeded'
    | 'restore_failed'
    | 'token_received'
    | 'refresh_started'
    | 'refresh_succeeded'
    | 'refresh_failed'
    | 'sign_in_attempted'
    | 'sign_in_failed'
    | 'signed_in'
    | 'signed_out'
    | 'tab_sync_received'
    | 'lock_acquired'
    | 'lock_timeout'
    | 'network_retry'
    | 'preflight_complete'
    | 'session_mismatch'
    | 'bfcache_restore'
    | 'component_step_changed'
    | 'component_error'
    | 'consent_granted'
    | 'invalid_context'
    | 'session_expiring_soon'
    | 'biometric_failed'
    | 'offline_queue_drained'
    | 'clock_skew_detected'
    | 'app_state_foreground'
    | 'deep_link_received';
  severity: 'info' | 'warning' | 'security';
  timestamp: number;
  duration?: number;
  tabId: string;
  error?: AuthError;
  metadata?: Record<string, unknown>;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  /** OpenID Connect ID token, returned when the authorization request asked for the `openid` scope. */
  id_token?: string;
  scope?: string;
}

export interface InitialAuthState {
  userId?: string;
  sessionId?: string;
}
