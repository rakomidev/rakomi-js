/**
 * @rakomi/react — TypeScript type definitions.
 *
 * Re-exports safe types from @rakomi/node (types-only — erased at compile time).
 * Defines all React SDK-specific types: AuthState, AuthError, SignInResult, etc.
 *
 * SECURITY: raw `token` string not exposed on AuthState — use getToken instead.
 * Forward-compatible with DPoP (RFC 9449): getToken returns TokenResult with headers.
 */

import type { OrgMembership, SdkError, TokenPayload, VerifyResult } from '@rakomi/node';

import type { TokenStorage } from './storage.js';
export type { OrgMembership, SdkError, TokenPayload, VerifyResult };

import type { Locale } from './i18n/types.js';
export type { Locale };

/** Request body for an anonymous sign-in. */
export interface AnonymousSigninRequest {
  public_metadata?: Record<string, unknown>;
}
/** Response payload from a successful anonymous sign-in. */
export interface AnonymousSigninResponse {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  token_type: 'Bearer' | 'DPoP';
  user: {
    id: string;
    is_anonymous: true;
    created_at: string;
  };
}

import type { AuthError as CoreAuthError } from '@rakomi/sdk-core';
export type AuthError = CoreAuthError;
export { getErrorMessage } from '@rakomi/sdk-core';

export interface OrgContext {
  orgId: string;
  orgRole: string;
  orgMemberships: OrgMembership[];
}

export type SwitchOrgResult =
  | { status: 'complete' }
  | { status: 'error'; error: AuthError }
  | { status: 'mfa_required' }
  | { status: 'sso_required' };

export type TabSyncMessage =
  | { type: 'TOKEN_REFRESHED' }
  | { type: 'SIGNED_OUT' };

import type { AuthEvent as CoreAuthEvent } from '@rakomi/sdk-core';
export type AuthEvent = CoreAuthEvent;

import type { SignOutOptions, SignOutResult } from './oauth/sign-out.js';
export type { SignOutOptions, SignOutResult } from './oauth/sign-out.js';

/**
 * Decoded JWT user claims (no signature verification — standard SPA practice).
 * Generic T allows extending with custom claims (forward-compatible with future claim shapes).
 * rawClaims passes through ALL decoded JWT fields for unknown/custom claims.
 */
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
  /**
 * True when the underlying JWT carries `is_anonymous: true`.
 * Derived from the verified access token via decodeAccessToken — NEVER
 * trust this flag from URL/localStorage/any non-JWT source.
 */
  isAnonymous?: boolean;
  rawClaims: Record<string, unknown>;
}

export interface SessionResource {
  id: string;
  userId: string;
  tenantId: string;
  /** Calculated as Date.now() + expires_in * 1000 (clock-skew immune, not from JWT exp) */
  expiresAt: number;
  /** From token iat claim */
  lastActiveAt: number;
  /**
 * Absolute session end from `session_max_lifetime_exp` JWT claim (Unix ms).
 * Present only when tenant has a custom max lifetime policy.
 * Unlike expiresAt (auto-refresh handles it), this is permanent — user WILL be signed out.
 */
  maxLifetimeExpiresAt?: number;
  /**
 * min(expiresAt, maxLifetimeExpiresAt ?? Infinity) — "when will user lose access?"
 * Use this for isExpiringSoon computations — it reflects the BINDING constraint.
 */
  effectiveExpiresAt: number;
  /**
 * Remaining seconds until effectiveExpiresAt (render-time snapshot, NOT a live counter).
 * For a live countdown UI, use your own setInterval(1000) calling useSession each tick.
 * Stale snapshot caveat: frozen at render time — does not update until next re-render.
 */
  expiresInSeconds: number;
  /**
 * True when session will effectively expire within the configured threshold.
 * Reactive: transitions false→true via a centralized setTimeout in TokenManager.
 * Resets to false after successful token refresh.
 *
 * Short TTL note: if accessTokenTtl ≈ threshold, isExpiringSoon may be permanently true.
 * Set threshold to less than half the access token TTL for meaningful warnings.
 */
  isExpiringSoon: boolean;
}

/**
 * Options of `signIn()`. Every redirect sign-in sends an OpenID Connect `nonce` (OIDC Core §3.1.2.1)
 * and completes only when the verified ID token carries it back (§3.1.3.7); otherwise it fails with
 * `SIGN_IN_FAILED` (`id_token_missing`, `id_token_nonce_mismatch`, or `nonce_invalid` when the nonce
 * stored for the sign-in cannot be read back after the redirect).
 */
export interface SignInOptions {
  /**
 * - 'redirect': OAuth redirect flow with PKCE.
 * - 'direct': POST /v1/auth/login (email + password).
 * - 'anonymous': POST /v1/auth/anonymous — creates a guest session.
 *
 * Default: 'direct'.
 */
  mode?: 'redirect' | 'direct' | 'anonymous';
  email?: string;
  password?: string;
  /**
   * Direct mode: a Cloudflare Turnstile token solved for the `login` action, required when
   * `useAuthConfig().config.botChallenge` is present. Single-use: solve a new one per attempt.
   */
  turnstileToken?: string;
  returnTo?: string;
  /**
   * Redirect mode: the Authentication Context Class References to request (`acr_values`), e.g.
   * `['aal2']` to ask for a second factor. An array is sent space-separated. The values the
   * issuer accepts are in its discovery document's `acr_values_supported`. Asking for `aal2` does
   * not enrol a second factor for a user who has none; see the multi-factor guide.
   */
  acrValues?: string | string[] | null;
  /**
   * Redirect mode: the OpenID Connect `prompt` value, e.g. `'login'` to make the user
   * authenticate again even with a live hosted-login session; several values are space-separated.
   * `none` with another value throws `InvalidAuthorizationParameterError` (OIDC Core §3.1.2.1).
   * `null` is not sent.
   */
  prompt?: string | null;
  /**
   * Redirect mode: `max_age` in seconds — the longest time since the user last authenticated.
   * Rakomi treats `0` like `prompt: 'login'`: the user must sign in during this request; a recent session no longer counts. Must be a non-negative integer (at most 2^53 - 1); any other value
   * throws `InvalidAuthorizationParameterError` before anything is stored or the browser navigates.
   * The returned ID token must then carry an `auth_time` within `maxAge` (`0` means a sign-in made after the app started the authorization request; the age is counted from that start, not from the code exchange) plus
   * one minute, and not more than one minute in the future; otherwise the sign-in fails with
   * `SIGN_IN_FAILED` (`id_token_auth_time_missing`, `id_token_auth_time_too_old`,
   * `id_token_auth_time_future`, or `id_token_missing` when no ID token came back). It applies only
   * to the sign-in that asked for it. This check is for the browser state only: your server checks `auth_time`
   * and `acr` on the token it verifies.
   */
  maxAge?: number | null;
  /**
   * Redirect mode: the OAuth scopes to request; an array is sent space-separated. Default
   * `'openid profile email'`. Add `org` for the organization claims (`useOrganization`,
   * `useOrganizationList`) and for `switchOrganization` after a redirect sign-in.
   * Keep `openid`: the sign-in sends a nonce, which needs it.
   */
  scope?: string | string[];
  /**
 * Tenant-supplied metadata attached to the anonymous user row.
 * Only considered when mode === 'anonymous'. ≤1 KB, no PII keys.
 */
  publicMetadata?: Record<string, unknown>;
}

/**
 * Multi-step sign-in result (forward-compatible with MFA, email verification).
 */
export type SignInResult =
  | { status: 'complete' }
  | { status: 'redirect' }
  | { status: 'error'; error: AuthError }
  | { status: 'mfa_required'; challengeToken: string; expiresIn: number }
  | { status: 'mfa_setup_required'; graceDeadlineAt: string }
  | { status: 'magic_link_sent'; resendAfterSeconds: number }
  | { status: 'email_otp_sent'; resendAfterSeconds: number; expiresAt: string }
  | { status: 'email_verification_required' };

/**
 * Registration result — multi-step (verify email after registration).
 */
export type RegisterResult =
  | { status: 'verification_required' }
  | { status: 'error'; error: AuthError };

/**
 * getToken return type — forward-compatible with DPoP (RFC 9449).
 * v1: headers is empty. Future DPoP: headers = { DPoP: '<proof>' }.
 */
export type TokenResult =
  | {
      ok: true;
      token: string;
      tokenType: 'Bearer';
      headers: Record<string, string>;
      /** Remaining seconds until expiry — recomputed per getToken() call */
      expiresIn: number;
    }
  | { ok: false; error: AuthError };

/**
 * Discriminated union return type from useAuth.
 * 3-state: loading | signed-out | signed-in.
 * Forces correct null-checking in TypeScript.
 *
 * Generic T for custom JWT claims (forward-compatible with future claim shapes).
 */
export type AuthState<T extends Record<string, unknown> = Record<never, never>> =
  | {
      isLoaded: false;
      isSignedIn: undefined;
      userId: undefined;
      user: undefined;
      sessionId: undefined;
      error: null;
      signIn: (options?: SignInOptions) => Promise<SignInResult>;
      signOut: (options?: SignOutOptions) => Promise<SignOutResult>;
      getToken: () => Promise<TokenResult>;
    }
  | {
      isLoaded: true;
      isSignedIn: false;
      userId: null;
      user: null;
      sessionId: null;
      error: AuthError | null;
      signIn: (options?: SignInOptions) => Promise<SignInResult>;
      signOut: (options?: SignOutOptions) => Promise<SignOutResult>;
      getToken: () => Promise<TokenResult>;
    }
  | {
      isLoaded: true;
      isSignedIn: true;
      userId: string;
      user: UserResource & T;
      sessionId: string;
      /** null normally; AuthError during network-error retry (isSignedIn stays true with stale token) */
      error: AuthError | null;
      /** Unified check for permissions and roles. Wildcard-aware. */
      has: (params: HasParams) => boolean;
      /**
 * True when session will expire within the configured threshold.
 * Source: centralized TokenManager timer — reactive, NOT re-computed per render.
 * Use session.isExpiringSoon (from useSession) for full session metadata.
 */
      isExpiringSoon: boolean;
      signIn: (options?: SignInOptions) => Promise<SignInResult>;
      signOut: (options?: SignOutOptions) => Promise<SignOutResult>;
      getToken: () => Promise<TokenResult>;
      switchOrganization: (orgId: string | null) => Promise<SwitchOrgResult>;
    };

/**
 * Parameters for AuthState.has() — unified authorization check.
 * Supports permission and role checks. Future: featureFlag, plan.
 */
export interface HasParams {
  permission?: string;
  role?: string;
}

/**
 * Branding configuration from tenant settings (Pro+ feature).
 * Returned in GET /v1/auth/config when tenant has custom branding.
 */
/**
 * Which palettes a tenant supports. CSS `color-scheme` semantics, not `prefers-color-scheme` (which has
 * no `both`): the value declares which palettes exist, the end user's preference selects one, and
 * `light` / `dark` additionally force that scheme. An unrecognised wire value resolves to `light`.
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
  /** The flat fields above always carry the LIGHT values. */
  themeMode?: ThemeMode;
  /** The dark palette. Present when `themeMode` is `dark` or `both`. */
  dark?: BrandingPalette;
}

export interface SocialProviderFlags {
  signIn: boolean;
  signUp: boolean;
}

/**
 * Tenant auth configuration returned by GET /v1/auth/config.
 * Used by pre-built components to auto-discover available auth methods.
 */
export interface AuthConfig {
  methods: string[];
  socialProviders: Record<string, SocialProviderFlags>;
  mfaEnforced: boolean;
  mfaGracePeriodHours?: number;
  branding?: BrandingConfig;
  /**
   * Present when register, direct sign-in and forgot-password must carry a Cloudflare Turnstile
   * token solved with `siteKey`. The prebuilt components render the widget themselves.
   */
  botChallenge?: BotChallengeConfig;
}

/** The Turnstile widget configuration for an environment that requires a bot challenge. */
export interface BotChallengeConfig {
  /** The environment's Turnstile site key (public). */
  siteKey: string;
}

export interface SessionInfo {
  id: string;
  userAgent: string;
  ipHash: string;
  createdAt: string;
  lastUsedAt: string;
  isCurrent: boolean;
}

/** Where the refresh token is kept; defined (with its contract) in `storage.ts`. */
export type { TokenStorage } from './storage.js';

export interface InitialAuthState {
  userId?: string;
  sessionId?: string;
}

export interface RakomiProviderProps {
  clientId?: string;
  baseUrl?: string;
  /**
   * Required. The issuer of your environment: the exact `iss` its tokens carry (an absolute https
   * URL; plain http only on localhost). Sign-out reads the revocation and end-session endpoints from
   * this issuer's discovery document, and the access token of every sign-in and refresh, and the ID
   * token of a hosted-login sign-in, are verified against its signing keys. The provider throws
   * without it.
   */
  issuer: string;
  /**
   * The expected `aud` of your environment's access tokens. Default: the platform audience. Set it
   * when your tokens carry another one (for example a sandbox environment's). A token without an
   * `aud` that names this value is refused. A non-empty string.
   */
  audience?: string;
  /**
   * RFC 8707 resource indicator: the API your access tokens are for, an absolute `https` URI without
   * a fragment, query or user information, in printable ASCII, at most 2048 bytes (an IDN host is sent
   * in its `xn--` form). The token's `aud` is the exact string sent, so the provider sends the
   * canonical form (lower-case host, port 443 and one trailing slash dropped, dot-segments removed) on
   * the authorization request and repeats it in the code exchange. Unless you set `audience`, the
   * expected `aud` is that canonical form. The provider throws for a value that is not accepted, and
   * for what is not supported yet (an IP address as host, a path character outside RFC 3986 `pchar`).
   */
  resource?: string;
  redirectUrl?: string;
  /**
   * Where the issuer's logout page returns the browser after `signOut()` ends the hosted login.
   * Must be registered on the OAuth client as a post-logout redirect URI. Default: `redirectUrl`.
   */
  postLogoutRedirectUrl?: string;
  persistence?: 'session' | 'local' | 'memory';
  storage?: TokenStorage;
  initialState?: InitialAuthState;
  onRedirectCallback?: (appState: { returnTo?: string }) => void;
  onAuthEvent?: (event: AuthEvent) => void;
  /** Minutes of inactivity before auto-signOut. For HIPAA: 15 minutes. */
  sessionTimeout?: number;
  /**
 * Minutes before session expiry when isExpiringSoon becomes true.
 * Default: 5 minutes. Range: 1–60 (out-of-range values clamped with console.warn).
 * Set this to less than half your access token TTL for meaningful warnings.
 * For PCI DSS 4.0 §8.2.8 (15 min idle): use expiringThresholdMinutes=15.
 */
  expiringThresholdMinutes?: number;
  /** i18n locale for pre-built components. Default: 'en'. */
  locale?: Locale;
  /**
   * Optional per-app translation overrides. Merged on top of the selected locale
   * (priority: `translations` > locale dictionary > English fallback).
   * Pass `Partial<Translations>` — unspecified keys fall through.
   */
  translations?: Partial<import('./i18n/types.js').Translations>;
  /** Color scheme for pre-built components. Default: 'auto' (prefers-color-scheme) */
  colorScheme?: 'light' | 'dark' | 'auto';
  /** Global appearance context for pre-built components */
  appearance?: { elements?: Record<string, string> };
  /**
   * Override or supplement API-fetched branding. Prop values win per-field (merge).
   * For best performance, memoize: `const b = useMemo(() => ({ ... }), [])`.
   */
  branding?: Partial<BrandingConfig>;
  children: React.ReactNode;
}

export interface OAuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  /** OpenID Connect ID token (hosted-login sign-in with the `openid` scope). */
  id_token?: string;
  scope?: string;
}
