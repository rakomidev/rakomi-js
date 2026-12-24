/**
 * TokenManager — manages token lifecycle for @rakomi/react.
 *
 * Non-React class (pure logic). Connected to React via useSyncExternalStore.
 *
 * Security invariants:
 * - Access token: in-memory only, NEVER persisted
 * - Refresh token: in configured storage adapter
 * - Token values NEVER logged
 * - Definitive auth errors (invalid_grant, the API's session-ending codes): clear immediately, ZERO retry
 * - Transient errors (offline, 5xx, 429, 408): keep the session; retry 3x with jittered backoff
 *   (~2s, 8s, 30s), longer when the server sends Retry-After (capped). An exhausted budget
 *   surfaces a typed REFRESH_FAILED/'network' error and keeps the refresh token — never a sign-out
 * - BroadcastChannel: signals only (never token values)
 * - User ID continuity check: mismatch on refresh → session_mismatch + clear
 * - GDPR Art. 17: clear() erases ALL state including event log
 * - A refresh that outlives its session (signed out or cleared while it ran) stores nothing; the
 *   tokens it got are handed to `onDiscardedTokens` to be ended on the server, and a sign-out
 *   waits for that end (`beginSignOut`)
 */

import { getErrorMessage, refreshRetryDelayMs } from '@rakomi/sdk-core';

import type { EventLog } from './event-log.js';
import { decodeJwtPayload, decodeSession,decodeUser } from './jwt-decode.js';
import { sdkFetch } from './lib/fetch-client.js';
import { networkError } from './oauth/errors.js';
import type { AccessTokenVerifier } from './oauth/id-token.js';
import type { IssuerEndpointResult, ServerSignOutOutcome, SessionKind } from './oauth/sign-out.js';
import { refreshToken as doRefreshToken } from './oauth/token.js';
import type { TokenStorage } from './storage.js';
import type { TabSync } from './tab-sync.js';
import type { AuthError, AuthState, HasParams, InitialAuthState, OAuthTokenResponse, SignInOptions, SignInResult, SignOutOptions, SignOutResult, SwitchOrgResult, TokenResult, UserResource } from './types.js';

/** What sign-out reads before the local session is erased. */
export interface SignOutMaterial {
  refreshToken: string | null;
  accessToken: string | null;
  /** The verified ID token of a hosted-login sign-in, if one was kept. */
  idToken: string | null;
  /** The session came from the hosted login (a browser login the issuer may remember). */
  browserLogin: boolean;
  /** The refresh token could not be read (storage threw): whether a session is stored is unknown. */
  unreadable: boolean;
  /**
   * How the session ends on the server, recorded at sign-in: `client` (hosted login, issued to the
   * OAuth client: revoked), `first_party` (any other sign-in: logged out), `null` (none recorded).
   */
  kind: SessionKind | null;
}

function sessionKindOf(raw: string | null): SessionKind | null {
  return raw === 'client' || raw === 'first_party' ? raw : null;
}

/**
 * Create a `has()` authorization check bound to a user's RBAC claims.
 * Wildcard-aware: user with `posts:*` passes `has({ permission: 'posts:read' })`.
 */
function createHasFunction(user: UserResource): (params: HasParams) => boolean {
  return (params: HasParams): boolean => {
    const knownKeys = new Set(['permission', 'role']);
    for (const key of Object.keys(params)) {
      if (!knownKeys.has(key)) {
        throw new TypeError(`${key} check not yet supported. Available in a future release.`);
      }
    }

    if (!params.permission && !params.role) {
      return false;
    }

    if (params.permission) {
      const permissions = user.permissions ?? [];
      if (!permissions.includes(params.permission)) {
        const [namespace] = params.permission.split(':');
        if (!namespace || !permissions.includes(`${namespace}:*`)) {
          return false;
        }
      }
    }

    if (params.role) {
      const roles = user.roles ?? [];
      if (!roles.includes(params.role)) {
        return false;
      }
    }

    return true;
  };
}

type Subscriber = () => void;

/**
 * Adaptive refresh buffer: 10% of expires_in, clamped to [10s, 60s].
 * Handles short-lived tokens (e.g., 90s) without always burning 60s of TTL.
 */
/** The tokens of an unusable refresh answer to end: only the refresh token it rotated to. */
function unusableAnswerTokens(refreshToken: string | undefined, accessToken: string | undefined): OAuthTokenResponse {
  return { access_token: accessToken ?? '', token_type: '', expires_in: 0, ...(refreshToken !== undefined ? { refresh_token: refreshToken } : {}) };
}

function refreshBuffer(expiresIn: number): number {
  return Math.max(10, Math.min(60, Math.floor(expiresIn * 0.1)));
}

export interface TokenManagerOptions {
  clientId: string;
  baseUrl: string;
  storage: TokenStorage;
  tabSync: TabSync;
  eventLog: EventLog;
  initialState?: InitialAuthState;
  sessionTimeout?: number;
  /** Minutes before expiry when isExpiringSoon becomes true. Default: 5. Range: [1, 60]. */
  expiringThresholdMinutes?: number;
  /**
   * Verifies an access token (signature, `iss`, `aud`, `exp`, `typ`) before any of its claims name the
   * user or the session. A token it does not verify is never stored.
   */
  verifyAccessToken: AccessTokenVerifier;
  /**
   * The `token_endpoint` of the issuer's discovery document, where a client session refreshes, or
   * why there is none.
   */
  resolveTokenEndpoint: () => Promise<IssuerEndpointResult>;
}

/** Where the tokens given to `setTokens` came from: what a token that does not verify ends. */
interface TokenOrigin {
  source: 'sign_in' | 'refresh' | 'org_switch';
  kind: SessionKind | null;
}

/** Max safe setTimeout delay: 2^31-1 ms (~24.8 days). Larger values fire immediately. */
const MAX_SAFE_TIMEOUT_MS = 2_147_483_647;

export class TokenManager {
  private readonly clientId: string;
  private readonly baseUrl: string;
  private storage: TokenStorage;
  private readonly tabSync: TabSync;
  private readonly eventLog: EventLog;
  private readonly initialState?: InitialAuthState;
  private readonly sessionTimeout?: number;
  private readonly verifyAccessToken: AccessTokenVerifier;
  private readonly resolveTokenEndpoint: () => Promise<IssuerEndpointResult>;
  private signInFailure: AuthError | null = null;

  private readonly refreshKey: string;
  private refreshSlotUntrusted = false;
  private readonly refreshUntrustedKey: string;
  private untrustedMarkerMaybeStored = true;
  private readonly stateKey: string;
  private readonly idTokenKey: string;
  private readonly sessionKindKey: string;

  private sessionEpoch = 0;
  private signOutsInProgress = 0;
  private lateRefreshEnd: { epoch: number; outcome: ServerSignOutOutcome } | null = null;

  /**
   * Ends, on the server, tokens the server issued that this manager will not keep (set by the
   * provider), and says how that went: every one of them is ended, the refresh token first.
   */
  onDiscardedTokens:
    | ((tokens: OAuthTokenResponse, kind: SessionKind | null) => Promise<ServerSignOutOutcome>)
    | null = null;

  private accessToken: string | null = null;
  private expiresAt: number | null = null;

  private refreshPromise: Promise<boolean> | null = null;
  private refreshAttempts = 0;
  private lastRefreshTime = 0;
  private lastRefreshError: AuthError | null = null;
  private sessionError: AuthError | null = null;

  private refreshTimerId: ReturnType<typeof setTimeout> | null = null;
  private retryTimerId: ReturnType<typeof setTimeout> | null = null;
  private sessionCheckInterval: ReturnType<typeof setInterval> | null = null;

  private isOffline = false;

  private expiryTimerId: ReturnType<typeof setTimeout> | null = null;
  private isExpiringSoon = false;
  private maxLifetimeExpiresAtMs: number | undefined = undefined;
  private readonly expiringThresholdMinutes: number;

  private lastInteractionTime = 0;
  private lastInteractionUpdate = 0;
  private interactionListenersAdded = false;

  private readonly subscribers: Set<Subscriber> = new Set();
  private cachedSnapshot: AuthState;
  private readonly _serverSnapshot: AuthState;

  private readonly _signInDelegate: (options?: SignInOptions) => Promise<SignInResult>;
  private readonly _signOutDelegate: (options?: SignOutOptions) => Promise<SignOutResult>;
  private readonly _getTokenDelegate: () => Promise<TokenResult>;
  private readonly _switchOrgDelegate: (orgId: string | null) => Promise<SwitchOrgResult>;

  private unsubscribeTabSync: (() => void) | null = null;
  private visibilityHandler: (() => void) | null = null;
  private onlineHandler: (() => void) | null = null;
  private offlineHandler: (() => void) | null = null;
  private pageshowHandler: ((e: PageTransitionEvent) => void) | null = null;

  constructor(options: TokenManagerOptions) {
    this.clientId = options.clientId;
    this.baseUrl = options.baseUrl;
    this.storage = options.storage;
    this.tabSync = options.tabSync;
    this.eventLog = options.eventLog;
    this.initialState = options.initialState;
    this.sessionTimeout = options.sessionTimeout;
    this.verifyAccessToken = options.verifyAccessToken;
    this.resolveTokenEndpoint = options.resolveTokenEndpoint;

    const rawThreshold = options.expiringThresholdMinutes ?? 5;
    if (rawThreshold < 1 || rawThreshold > 60) {
      console.warn(`[Rakomi] expiringThresholdMinutes=${rawThreshold} is out of range [1, 60]. Clamping.`);
    }
    this.expiringThresholdMinutes = Math.max(1, Math.min(60, rawThreshold));

    this.refreshKey = `rakomi:${this.clientId}:refresh_token`;
    this.refreshUntrustedKey = `rakomi:${this.clientId}:refresh_untrusted`;
    this.stateKey = `rakomi:${this.clientId}:oauth_state`;
    this.idTokenKey = `rakomi:${this.clientId}:id_token`;
    this.sessionKindKey = `rakomi:${this.clientId}:session_kind`;

    this._signInDelegate = (options?: SignInOptions) => this.signIn(options);
    this._signOutDelegate = (options?: SignOutOptions) => this.signOut(options);
    this._getTokenDelegate = () => this.getToken();
    this._switchOrgDelegate = (orgId: string | null) => this.switchOrganization(orgId);

    this._serverSnapshot = this.makeSignedOutSnapshot();

    this.validateBaseUrl();

    this.cachedSnapshot = this.makeLoadingSnapshot();

    this.setupTabSync();
    this.setupVisibilityListener();
    this.setupOnlineOfflineListeners();
    this.setupBfcacheHandler();
    if (this.sessionTimeout) {
      this.setupSessionTimeout();
    }
  }

  private validateBaseUrl(): void {
    try {
      const url = new URL(this.baseUrl);
      const isLocalhost =
        url.hostname === 'localhost' ||
        url.hostname === '127.0.0.1' ||
        url.hostname === '[::1]';
      if (url.protocol === 'http:' && !isLocalhost) {
        throw new Error('baseUrl must use HTTPS for non-localhost origins');
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('HTTPS')) {
        throw err;
      }
    }
  }

  private makeLoadingSnapshot(): AuthState {
    return Object.freeze({
      isLoaded: false as const,
      isSignedIn: undefined,
      userId: undefined,
      user: undefined,
      sessionId: undefined,
      error: null,
      signIn: this._signInDelegate,
      signOut: this._signOutDelegate,
      getToken: this._getTokenDelegate,
    });
  }

  private makeSignedOutSnapshot(error: AuthError | null = null): AuthState {
    return Object.freeze({
      isLoaded: true as const,
      isSignedIn: false as const,
      userId: null,
      user: null,
      sessionId: null,
      error,
      signIn: this._signInDelegate,
      signOut: this._signOutDelegate,
      getToken: this._getTokenDelegate,
    });
  }

  private makeSignedInSnapshot(token: string, expiresIn: number): AuthState {
    const user = decodeUser(token);
    const session = decodeSession(token, expiresIn);
    if (!user || !session) {
      return this.makeSignedOutSnapshot({
        code: 'SIGN_IN_FAILED',
        message: 'Invalid or missing required JWT claims',
      });
    }
    return Object.freeze({
      isLoaded: true as const,
      isSignedIn: true as const,
      userId: user.id,
      user: user as UserResource & Record<never, never>,
      sessionId: session.id,
      error: this.sessionError,
      has: createHasFunction(user),
      isExpiringSoon: this.isExpiringSoon,
      signIn: this._signInDelegate,
      signOut: this._signOutDelegate,
      getToken: this._getTokenDelegate,
      switchOrganization: this._switchOrgDelegate,
    });
  }

  /**
   * Store tokens after successful sign-in, code exchange, or refresh.
   * Access token: in-memory only. Refresh token: persisted in storage.
   * Broadcasts TOKEN_REFRESHED signal to other tabs (signal only, no token value).
   */
  async setTokens(response: OAuthTokenResponse, origin: TokenOrigin): Promise<boolean> {
    const epoch = this.sessionEpoch;
    const verdict = await this.verifyAccessToken(response.access_token);
    if (verdict.verdict !== 'verified') return this.rejectAccessToken(response, origin, epoch, verdict.verdict);
    if (epoch !== this.sessionEpoch) return false;
    const prevUserId = this.accessToken ? decodeUser(this.accessToken)?.id ?? null : null;
    const newUserId = decodeUser(response.access_token)?.id ?? null;

    if (prevUserId !== null && newUserId !== null && prevUserId !== newUserId) {
      this.eventLog.push({
        type: 'session_mismatch',
        severity: 'security',
        metadata: { reason: 'user_id_changed_on_token_set' },
      });
      await this.clear();
      return false;
    }

    const clampedExpiresIn = Math.max(10, Math.min(86400, Math.floor(response.expires_in)));

    this.accessToken = response.access_token;
    this.expiresAt = Date.now() + clampedExpiresIn * 1000;
    this.lastRefreshTime = Date.now();
    this.refreshAttempts = 0;

    const jwtPayload = decodeJwtPayload(response.access_token);
    const maxLifetimeExpSeconds = typeof jwtPayload?.['session_max_lifetime_exp'] === 'number'
      ? (jwtPayload['session_max_lifetime_exp'] as number)
      : undefined;
    this.maxLifetimeExpiresAtMs = maxLifetimeExpSeconds !== undefined
      ? maxLifetimeExpSeconds * 1000
      : undefined;

    this.isExpiringSoon = false;

    if (response.refresh_token) {
      await this.storeRefreshToken(response.refresh_token);
    }
    if (epoch !== this.sessionEpoch) {
      if (response.refresh_token && (await this.storage.getItem(this.refreshKey)) === 'v1:' + response.refresh_token) {
        if (!(await this.eraseRefreshToken())) this.reportRefreshTokenNotErased();
      }
      return false;
    }

    this.tabSync.broadcast({ type: 'TOKEN_REFRESHED' });

    this.cachedSnapshot = this.makeSignedInSnapshot(this.accessToken, clampedExpiresIn);
    this.notifySubscribers();
    this.startAutoRefresh(clampedExpiresIn);
    this.scheduleExpiryWarning(this.expiresAt, this.maxLifetimeExpiresAtMs);

    this.eventLog.push({ type: 'token_received', severity: 'info' });
    return true;
  }

  /**
   * Switch storage adapter (for "Keep me signed in" feature).
   * Migrates existing refresh token from old to new storage, then removes from old.
   * MUST be called BEFORE setTokens() — ordering critical.
   */
  async setPersistence(newStorage: TokenStorage): Promise<void> {
    if (newStorage === this.storage) return;

    const oldStorage = this.storage;
    const entries: Array<[string, string | null]> = [];
    for (const key of [this.refreshKey, this.idTokenKey, this.sessionKindKey]) {
      entries.push([key, await oldStorage.getItem(key)]);
    }
    this.storage = newStorage;

    for (const [key, value] of entries) {
      if (value) {
        await newStorage.setItem(key, value);
        await oldStorage.removeItem(key);
      }
    }
  }

  /**
   * Synchronous access token getter (in-memory, no storage I/O).
   * Returns null if token is missing or expired.
   */
  getAccessToken(): string | null {
    if (!this.accessToken || this.expiresAt === null) return null;
    if (Date.now() >= this.expiresAt) return null;
    return this.accessToken;
  }

  /**
   * Get a valid token, refreshing proactively if within the refresh buffer.
   * Concurrent calls are deduplicated to a single in-flight refresh Promise.
   */
  async getValidToken(): Promise<string | null> {
    if (this.accessToken && this.expiresAt !== null) {
      if (Date.now() < this.expiresAt - 60_000) {
        return this.accessToken;
      }
    }

    await this.performRefresh();
    return this.accessToken;
  }

  /**
   * Restore session from storage on provider mount.
   * Transitions from isLoaded:false → isLoaded:true.
   */
  async restore(): Promise<boolean> {
    this.eventLog.push({ type: 'restore_attempted', severity: 'info' });

    const stored = await this.readRefreshSlot();
    if (!stored) {
      this.cachedSnapshot = this.makeSignedOutSnapshot(this.sessionError);
      this.notifySubscribers();
      return false;
    }

    const success = await this.performRefresh();
    if (success) {
      this.eventLog.push({ type: 'restore_succeeded', severity: 'info' });
    } else {
      this.eventLog.push({ type: 'restore_failed', severity: 'warning' });
      this.cachedSnapshot = this.makeSignedOutSnapshot(this.lastRefreshError ?? this.sessionError);
      this.notifySubscribers();
    }
    return success;
  }

  /**
   * Start background auto-refresh timer.
   * Fires at expires_in - refreshBuffer(expires_in) seconds.
   */
  startAutoRefresh(expiresIn: number): void {
    this.stopAutoRefresh();
    if (this.isOffline) return;
    const buffer = refreshBuffer(expiresIn);
    const delayMs = Math.max(0, (expiresIn - buffer) * 1000);
    this.refreshTimerId = setTimeout(() => {
      void this.performRefresh();
    }, delayMs);
  }

  stopAutoRefresh(): void {
    if (this.refreshTimerId !== null) {
      clearTimeout(this.refreshTimerId);
      this.refreshTimerId = null;
    }
  }

  /**
   * Erase the stored refresh token so it can never be presented again (a reuse revokes every session of the
   * user): remove it; when the storage refuses, overwrite it with an empty value (a stored empty value is read
   * as "no token" everywhere). When neither works the value stays in storage: it is ignored until a sign-in
   * writes a new token, by this instance and, through a marker under its own key, by a new one after a reload; the
   * failure is reported. Resolves
   * whether the token is gone from storage.
   */
  private async eraseRefreshToken(): Promise<boolean> {
    try {
      await this.storage.removeItem(this.refreshKey);
      return true;
    } catch {
      return this.overwriteRefreshToken();
    }
  }

  /**
   * Store the refresh token a response issued, and check that storage now holds it: a storage that refuses the
   * write without throwing (the built-in adapters on a full or private-mode storage) would otherwise leave the
   * consumed token in the slot, and presenting it again is a reuse that revokes every session of the user. When
   * it is not stored, the consumed token is erased (or the slot marked untrusted) and the failure is reported; the
   * session then lives until its access token expires. Resolves whether the token is stored.
   */
  private async storeRefreshToken(refreshToken: string): Promise<boolean> {
    const value = 'v1:' + refreshToken;
    let stored: boolean;
    try {
      await this.storage.setItem(this.refreshKey, value);
      stored = (await this.storage.getItem(this.refreshKey)) === value;
    } catch {
      stored = false;
    }
    if (stored) {
      await this.trustRefreshSlot();
      return true;
    }
    this.eventLog.push({ type: 'refresh_failed', severity: 'warning', metadata: { reason: 'refresh_token_not_stored' } });
    if (!(await this.eraseRefreshToken())) this.reportRefreshTokenNotErased();
    return false;
  }

  /** The second attempt: an empty value in the slot reads as "no token". */
  private async overwriteRefreshToken(): Promise<boolean> {
    try {
      await this.storage.setItem(this.refreshKey, '');
      return true;
    } catch {
      await this.markRefreshSlotUntrusted();
      return false;
    }
  }

  /** The refresh-token slot holds a consumed token: never present it, in this instance or after a reload. */
  private async markRefreshSlotUntrusted(): Promise<void> {
    this.refreshSlotUntrusted = true;
    this.untrustedMarkerMaybeStored = true;
    try {
      await this.storage.setItem(this.refreshUntrustedKey, '1');
    } catch {
    }
  }

  /** A new refresh token was stored: the slot is trusted again, and the stored marker goes. */
  private async trustRefreshSlot(): Promise<void> {
    this.refreshSlotUntrusted = false;
    if (!this.untrustedMarkerMaybeStored) return;
    try {
      await this.storage.removeItem(this.refreshUntrustedKey);
      this.untrustedMarkerMaybeStored = false;
    } catch {
    }
  }

  /**
   * Whether the refresh-token slot must not be presented: marked by this instance, or by an earlier one (the stored
   * marker; an unreadable marker counts as set). A stored marker gets one more try at erasing the slot.
   */
  private async refreshSlotIsUntrusted(): Promise<boolean> {
    if (this.refreshSlotUntrusted) return true;
    let marked: boolean;
    try {
      const value: unknown = await this.storage.getItem(this.refreshUntrustedKey);
      marked = typeof value === 'string' && value !== '';
    } catch {
      return true;
    }
    if (!marked) return false;
    this.refreshSlotUntrusted = true;
    try {
      await this.storage.removeItem(this.refreshKey);
      await this.storage.removeItem(this.refreshUntrustedKey);
      this.untrustedMarkerMaybeStored = false;
    } catch {
    }
    return true;
  }

  /** Reports a refresh token that could not be erased (the event log is the package's error channel). */
  private reportRefreshTokenNotErased(): void {
    this.eventLog.push({ type: 'refresh_failed', severity: 'security', metadata: { reason: 'refresh_token_not_erased' } });
  }

  /** The stored refresh token, or null: nothing stored, or a value left behind by an erasure that failed. */
  private async readRefreshSlot(): Promise<string | null> {
    const raw = await this.storage.getItem(this.refreshKey);
    if (!raw || (await this.refreshSlotIsUntrusted())) return null;
    return raw;
  }

  /**
   * GDPR Art. 17 compliant erasure of all auth state.
   * Clears: access token, refresh token from storage, PKCE state, event log, timers.
   * Broadcasts SIGNED_OUT signal to other tabs.
   */
  async clear(error: AuthError | null = null): Promise<void> {
    await this.clearInternal(error, true);
  }

  /**
   * Shared erasure path for clear(). `broadcast` is false ONLY when this call is itself
   * reacting to a SIGNED_OUT signal received FROM another instance on the same tab-sync
   * channel (see setupTabSync() below) — re-broadcasting there would echo back to the
   * sender, which would clear() again and re-broadcast again: an unbounded ping-pong
   * between co-resident instances (multiple providers on one page/tab share one channel).
   * Also skips the broadcast when already signed out, so a second clear() call (or a late
   * storage-event echo of the fallback sync path) is a no-op signal-wise.
   */
  private async clearInternal(error: AuthError | null, broadcast: boolean): Promise<void> {
    const wasSignedOut = this.accessToken === null && this.cachedSnapshot.isSignedIn !== true;

    this.sessionEpoch++;
    this.sessionError = null;
    this.accessToken = null;
    this.expiresAt = null;
    this.refreshPromise = null;
    this.refreshAttempts = 0;
    this.lastRefreshError = null;

    this.stopAutoRefresh();
    if (this.retryTimerId !== null) {
      clearTimeout(this.retryTimerId);
      this.retryTimerId = null;
    }
    if (this.sessionCheckInterval !== null) {
      clearInterval(this.sessionCheckInterval);
      this.sessionCheckInterval = null;
    }
    this.clearExpiryTimer();
    this.isExpiringSoon = false;
    this.maxLifetimeExpiresAtMs = undefined;

    let refreshTokenKept = false;
    for (const key of [this.refreshKey, this.idTokenKey, this.sessionKindKey]) {
      try {
        await this.storage.removeItem(key);
      } catch {
        if (key === this.refreshKey && !(await this.overwriteRefreshToken())) refreshTokenKept = true;
      }
    }

    if (typeof window !== 'undefined') {
      try {
        window.sessionStorage.removeItem(this.stateKey);
      } catch {
      }
    }

    this.eventLog.clear();
    if (refreshTokenKept) this.reportRefreshTokenNotErased();

    if (broadcast && !wasSignedOut) {
      this.tabSync.broadcast({ type: 'SIGNED_OUT' });
    }

    this.cachedSnapshot = this.makeSignedOutSnapshot(error);
    this.notifySubscribers();
  }

  /** Moves whenever the session is replaced or ended (sign-in stored, sign-out, clear). */
  get sessionGeneration(): number {
    return this.sessionEpoch;
  }

  /**
   * Surfaces a sign-in error on auth.error without ending the session there is: a refused step-up
   * leaves the signed-in session as it was and the error on it, also when that session is still
   * being restored. Without a session the state is signed out with the error.
   */
  reportSignInError(error: AuthError): void {
    this.sessionError = error;
    const snapshot = this.cachedSnapshot;
    this.cachedSnapshot =
      snapshot.isSignedIn === true ? Object.freeze({ ...snapshot, error }) : this.makeSignedOutSnapshot(error);
    this.notifySubscribers();
  }

  /**
   * Surface sign_in_failed / code exchange error to auth.error in the signed-out snapshot.
   * Called by context.tsx when signIn() fails so consumers can read auth.error.
   */
  setSignedOutWithError(error: AuthError): void {
    this.cachedSnapshot = this.makeSignedOutSnapshot(error);
    this.notifySubscribers();
  }

  /**
   * Tear down all timers and event listeners.
   * Call from provider useEffect cleanup (unmount).
   */
  destroy(): void {
    this.stopAutoRefresh();
    this.clearExpiryTimer();

    if (this.retryTimerId !== null) {
      clearTimeout(this.retryTimerId);
      this.retryTimerId = null;
    }
    if (this.sessionCheckInterval !== null) {
      clearInterval(this.sessionCheckInterval);
      this.sessionCheckInterval = null;
    }
    if (this.unsubscribeTabSync) {
      this.unsubscribeTabSync();
      this.unsubscribeTabSync = null;
    }

    if (typeof window !== 'undefined') {
      if (this.visibilityHandler) {
        document.removeEventListener('visibilitychange', this.visibilityHandler);
        this.visibilityHandler = null;
      }
      if (this.onlineHandler) {
        window.removeEventListener('online', this.onlineHandler);
        this.onlineHandler = null;
      }
      if (this.offlineHandler) {
        window.removeEventListener('offline', this.offlineHandler);
        this.offlineHandler = null;
      }
      if (this.pageshowHandler) {
        window.removeEventListener('pageshow', this.pageshowHandler);
        this.pageshowHandler = null;
      }
      if (this.interactionListenersAdded) {
        window.removeEventListener('mousemove', this.handleInteraction);
        window.removeEventListener('keydown', this.handleInteraction);
        window.removeEventListener('touchstart', this.handleInteraction);
        this.interactionListenersAdded = false;
      }
    }

    this.subscribers.clear();
  }

  /**
   * Subscribe to store changes — for useSyncExternalStore.
   * Returns an unsubscribe function.
   */
  readonly subscribe = (callback: Subscriber): (() => void) => {
    this.subscribers.add(callback);
    return () => {
      this.subscribers.delete(callback);
    };
  };

  /**
   * CRITICAL: returns the SAME cached reference if state has not changed.
   * useSyncExternalStore calls this on every render — returning a new object
   * every time causes infinite re-render loops.
   */
  readonly getSnapshot = (): AuthState => {
    return this.cachedSnapshot;
  };

  /**
   * Server snapshot for SSR hydration.
   * Returns the SAME stable reference on every call. useSyncExternalStore requires
   * referential equality across all subscribers in a single server render pass —
   * creating a new object per call causes hydration mismatches in concurrent SSR.
   */
  readonly getServerSnapshot = (): AuthState => {
    return this._serverSnapshot;
  };

  /**
   * Initiate sign-in. Overridden by RakomiProvider context after construction.
   * Stub returns complete to avoid TypeScript errors before provider overrides.
   */

  signIn: (options?: SignInOptions) => Promise<SignInResult> = (_options?: SignInOptions): Promise<SignInResult> => {
    return Promise.resolve({ status: 'complete' as const });
  };

  /**
   * Sign out — clears local state and broadcasts to other tabs. Overridden by RakomiProvider, which
   * also ends the session on the server and the hosted login.
   */
  signOut: (options?: SignOutOptions) => Promise<SignOutResult> = async (): Promise<SignOutResult> => {
    await this.clear();
    return { serverSession: 'none', browserSession: 'not_needed' };
  };

  /**
   * Record how the session just set was signed in: `browserLogin` for the hosted login (with its
   * verified ID token, or null), `null` for any other sign-in. A new sign-in replaces both.
   */
  async recordSignIn(browserLogin: { idToken: string | null } | null): Promise<void> {
    await this.storage.removeItem(this.idTokenKey);
    await this.storage.setItem(this.sessionKindKey, browserLogin === null ? 'first_party' : 'client');
    if (browserLogin !== null && browserLogin.idToken !== null) await this.storage.setItem(this.idTokenKey, browserLogin.idToken);
  }

  /**
   * Store a sign-in's session: the kind of session (and the hosted login's verified ID token) with its
   * tokens. A new sign-in replaces the session, so a refresh of the previous one still in flight
   * stores nothing (the epoch moves first). The kind is written before the refresh token, so a
   * refresh never finds the new token without its kind; if the token is not stored (a sign-out ran
   * meanwhile, a user mismatch) the kind and ID token are removed again and `false` is returned —
   * the caller reports the sign-in as failed. Resolves `true` when the session was published.
   */
  async storeSignIn(response: OAuthTokenResponse, browserLogin: { idToken: string | null } | null): Promise<boolean> {
    this.sessionEpoch++;
    this.sessionError = null;
    this.signInFailure = null;
    const epoch = this.sessionEpoch;
    this.refreshPromise = null;
    const undo = async (): Promise<false> => {
      await this.storage.removeItem(this.sessionKindKey);
      await this.storage.removeItem(this.idTokenKey);
      return false;
    };
    this.signOutsInProgress++;
    try {
      await this.recordSignIn(browserLogin);
      if (epoch !== this.sessionEpoch) return await undo();
      if (!(await this.setTokens(response, { source: 'sign_in', kind: browserLogin === null ? 'first_party' : 'client' }))) return epoch === this.sessionEpoch ? false : await undo();
      return true;
    } finally {
      this.signOutsInProgress--;
    }
  }

  /**
   * Why the last `storeSignIn` (or organization switch) stored nothing: the access token did not verify (`SIGN_IN_FAILED`), its
   * signing keys could not be fetched (`NETWORK_ERROR`), or the session ended meanwhile. Read once.
   */
  takeSignInFailure(): AuthError {
    const failure = this.signInFailure ?? { code: 'SIGN_IN_FAILED' as const, message: 'session_ended_during_sign_in' };
    this.signInFailure = null;
    return failure;
  }

  /**
   * An access token that did not pass `verifyAccessToken`; nothing of it is stored or used.
   *
   * Keys that cannot be fetched (offline) refuse nothing: a sign-in fails with a network error and
   * ends no token; a refresh keeps the session, stores the refresh token it rotated to (the consumed
   * one must not be presented again) and retries as a network failure.
   *
   * A token that fails a check is refused: a sign-in fails and the tokens issued with it are ended; a
   * refresh has already consumed the stored refresh token, so its session ends here (and `doRefresh`
   * ends the issued tokens); an organization switch keeps the session it was made from.
   */
  private async rejectAccessToken(
    response: OAuthTokenResponse,
    origin: TokenOrigin,
    epoch: number,
    verdict: 'refused' | 'keys_unavailable',
  ): Promise<boolean> {
    if (verdict === 'keys_unavailable') {
      const error: AuthError = { code: 'NETWORK_ERROR', message: 'signing_keys_unavailable' };
      if (origin.source !== 'refresh') {
        this.signInFailure = error;
        return false;
      }
      if (epoch !== this.sessionEpoch) return false;
      if (response.refresh_token) {
        if (!(await this.storeRefreshToken(response.refresh_token))) {
          return this.rejectAccessToken(response, origin, epoch, 'refused');
        }
        if (epoch !== this.sessionEpoch) {
          if ((await this.storage.getItem(this.refreshKey)) === 'v1:' + response.refresh_token && !(await this.eraseRefreshToken())) {
            this.reportRefreshTokenNotErased();
          }
          return false;
        }
      }
      this.eventLog.push({ type: 'refresh_failed', severity: 'warning', metadata: { reason: 'signing_keys_unavailable' } });
      return this.scheduleRetry(error);
    }
    if (origin.source !== 'refresh') {
      this.signInFailure = { code: 'SIGN_IN_FAILED', message: 'access_token_verify_failed' };
    } else if (origin.source === 'refresh' && epoch === this.sessionEpoch) {
      this.eventLog.push({ type: 'refresh_failed', severity: 'security', metadata: { reason: 'access_token_verify_failed' } });
      await this.clear({ code: 'REFRESH_FAILED', reason: 'revoked', message: 'access_token_verify_failed' });
    }
    if (origin.source === 'sign_in') {
      try {
        const outcome = await this.onDiscardedTokens?.(response, origin.kind);
        if (outcome?.serverSession === 'not_confirmed') {
          this.eventLog.push({ type: 'refresh_failed', severity: 'warning', error: outcome.serverError, metadata: { reason: 'issued_tokens_not_ended' } });
        }
      } catch {
        this.eventLog.push({ type: 'refresh_failed', severity: 'warning', metadata: { reason: 'issued_tokens_not_ended' } });
      }
    }
    return false;
  }

  /** The cross-tab refresh lock, held by a sign-out while it reads and erases the session. */
  async acquireCrossTabLock(): Promise<{ release: () => void }> {
    const { release } = await this.tabSync.acquireRefreshLock();
    return { release };
  }

  /**
   * Start a sign-out, before anything is read: the session epoch moves (a refresh in flight stores
   * nothing) and no refresh starts until `end()`. `settle()` waits for the refresh that was in flight
   * and returns how ending the tokens it got went (`null`: there were none), so the sign-out's
   * outcome covers the session the server may have rotated to.
   */
  beginSignOut(): { settle: () => Promise<ServerSignOutOutcome | null>; end: () => void } {
    const endedEpoch = this.sessionEpoch;
    this.sessionEpoch++;
    this.sessionError = null;
    this.signOutsInProgress++;
    const inFlight = this.refreshPromise;
    let ended = false;
    return {
      settle: async () => {
        if (inFlight === null) return null;
        await inFlight.catch(() => false);
        const late = this.lateRefreshEnd;
        if (late === null || late.epoch !== endedEpoch) return null;
        this.lateRefreshEnd = null;
        return late.outcome;
      },
      end: () => {
        if (ended) return;
        ended = true;
        this.signOutsInProgress--;
      },
    };
  }

  /** The values sign-out ends on the server, read before `clear()` erases them. */
  async readSignOutMaterial(): Promise<SignOutMaterial> {
    const accessToken = this.accessToken;
    let unreadable = false;
    const read = async (key: string): Promise<string | null> => {
      try {
        const value: unknown = await this.storage.getItem(key);
        return typeof value === 'string' && value !== '' ? value : null;
      } catch {
        if (key === this.refreshKey) unreadable = true;
        return null;
      }
    };
    const raw = await read(this.refreshKey);
    const refreshToken = raw?.startsWith('v1:') && raw.length > 3 ? raw.slice(3) : null;
    return {
      refreshToken,
      accessToken,
      unreadable,
      idToken: await read(this.idTokenKey),
      ...((kind) => ({ kind, browserLogin: kind === 'client' }))(sessionKindOf(await read(this.sessionKindKey))),
    };
  }

  /**
   * Get a valid access token wrapped in TokenResult (DPoP-ready — RFC 9449).
   */
  getToken = async (): Promise<TokenResult> => {
    const token = await this.getValidToken();
    if (!token || this.expiresAt === null) {
      return {
        ok: false,
        error: this.lastRefreshError ?? { code: 'REFRESH_FAILED', reason: 'expired', message: 'No valid token available' },
      };
    }
    const expiresIn = Math.max(0, Math.floor((this.expiresAt - Date.now()) / 1000));
    return { ok: true, token, tokenType: 'Bearer', headers: {}, expiresIn };
  };

  switchOrganization = async (orgId: string | null): Promise<SwitchOrgResult> => {
    const token = this.accessToken;
    if (!token) {
      return { status: 'error', error: { code: 'SIGN_IN_FAILED', message: 'Not authenticated' } };
    }

    try {
      const response = await sdkFetch(`${this.baseUrl}/v1/organizations/switch`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${token}`,
        },
        body: JSON.stringify({ org_id: orgId }),
      });

      if (response.ok) {
        const data = await response.json() as { access_token: string; expires_in: number; token_type: string };
        const kind = sessionKindOf(await this.storage.getItem(this.sessionKindKey));
        const stored = await this.setTokens(
          { access_token: data.access_token, expires_in: data.expires_in, token_type: data.token_type },
          { source: 'org_switch', kind },
        );
        if (!stored) return { status: 'error', error: this.takeSignInFailure() };
        return { status: 'complete' };
      }

      if (response.status === 403) {
        const body = await response.json().catch(() => null) as { code?: string } | null;
        const code = body?.code;
        if (code === 'organization/mfa_required') return { status: 'mfa_required' };
        if (code === 'organization/sso_required') return { status: 'sso_required' };
      }

      return { status: 'error', error: { code: 'NETWORK_ERROR', message: 'Organization switch failed' } };
    } catch {
      return { status: 'error', error: { code: 'NETWORK_ERROR', message: 'Network error during org switch' } };
    }
  };

  getEventLog() {
    return this.eventLog.getAll();
  }

  private async performRefresh(): Promise<boolean> {
    if (this.refreshPromise) {
      return this.refreshPromise;
    }
    if (this.signOutsInProgress > 0) return false;

    const inFlight: Promise<boolean> = this.doRefresh().finally(() => {
      if (this.refreshPromise === inFlight) this.refreshPromise = null;
    });
    this.refreshPromise = inFlight;
    return inFlight;
  }

  private async doRefresh(): Promise<boolean> {
    const epoch = this.sessionEpoch;
    const raw = await this.readRefreshSlot();
    if (!raw) {
      if (this.cachedSnapshot.isLoaded === false || this.cachedSnapshot.isSignedIn === true) {
        this.cachedSnapshot = this.makeSignedOutSnapshot();
        this.notifySubscribers();
      }
      return false;
    }

    this.eventLog.push({ type: 'refresh_started', severity: 'info' });
    const startTime = Date.now();

    const { acquired, release } = await this.tabSync.acquireRefreshLock();

    if (!acquired) {
      this.eventLog.push({ type: 'lock_timeout', severity: 'warning' });
      return false;
    }

    this.eventLog.push({ type: 'lock_acquired', severity: 'info' });

    const raw2 = await this.readRefreshSlot();
    if (!raw2) {
      release();
      return false;
    }
    if (!raw2.startsWith('v1:')) {
      release();
      this.eventLog.push({ type: 'restore_failed', severity: 'warning', metadata: { reason: 'invalid_storage_prefix' } });
      await this.clear();
      return false;
    }
    const storedRefresh = raw2.slice(3);
    const kind = sessionKindOf(await this.storage.getItem(this.sessionKindKey));
    if (epoch !== this.sessionEpoch) {
      release();
      return false;
    }
    if (kind === null) {
      release();
      this.eventLog.push({ type: 'refresh_failed', severity: 'warning', metadata: { reason: 'session_kind_unknown' } });
      await this.clear({ code: 'REFRESH_FAILED', reason: 'revoked', message: 'session_kind_unknown' });
      return false;
    }

    try {
      const endpoint = kind === 'client' ? await this.clientTokenEndpoint() : { ok: true as const, url: undefined };
      const result = endpoint.ok
        ? await doRefreshToken({
            baseUrl: this.baseUrl,
            clientId: this.clientId,
            refreshToken: storedRefresh,
            firstParty: kind === 'first_party',
            ...(endpoint.url !== undefined && { tokenEndpoint: endpoint.url }),
          })
        : { ok: false as const, error: endpoint.error };

      const duration = Date.now() - startTime;

      if (epoch !== this.sessionEpoch) {
        this.eventLog.push({ type: 'refresh_failed', severity: 'warning', duration, metadata: { reason: 'session_ended_during_refresh' } });
        await this.discardRefreshed(epoch, result, kind);
        return false;
      }

      if (!result.ok) {
        this.eventLog.push({ type: 'refresh_failed', severity: 'warning', duration, error: result.error });

        if (result.outcomeUnknown === true) {
          await this.holdUntilAccessExpiry(result.error);
          return false;
        }

        if (this.isAuthError(result.error)) {
          await this.clear();
          if (this.endsUnusableAnswer(result, kind)) {
            void this.onDiscardedTokens?.(unusableAnswerTokens(result.unusableAnswerRefreshToken, result.unusableAnswerAccessToken), kind).then(
              (outcome) => {
                if (outcome.serverSession === 'not_confirmed') {
                  this.eventLog.push({ type: 'refresh_failed', severity: 'warning', error: outcome.serverError, metadata: { reason: 'issued_tokens_not_ended' } });
                }
              },
              () => this.eventLog.push({ type: 'refresh_failed', severity: 'warning', metadata: { reason: 'issued_tokens_not_ended' } }),
            );
          }
          return false;
        }

        if (result.error.code === 'INVALID_CONFIG') {
          return this.holdForConfigError(result.error);
        }

        return this.scheduleRetry(result.error);
      }

      if (!(await this.setTokens(result.data, { source: 'refresh', kind }))) {
        if (epoch !== this.sessionEpoch) {
          this.eventLog.push({ type: 'refresh_failed', severity: 'warning', duration, metadata: { reason: 'session_ended_during_refresh' } });
          await this.discardRefreshed(epoch, result, kind);
        }
        return false;
      }
      this.eventLog.push({ type: 'refresh_succeeded', severity: 'info', duration });
      this.refreshAttempts = 0;
      this.lastRefreshError = null;
      return true;
    } catch (err) {
      this.eventLog.push({ type: 'refresh_failed', severity: 'warning' });
      const error: AuthError = {
        code: 'NETWORK_ERROR',
        message: err instanceof Error ? err.message : 'Unexpected error during token refresh',
      };
      return this.scheduleRetry(error);
    } finally {
      release();
    }
  }

  /** The client session's token endpoint, or the error that stops the refresh before anything is sent. */
  private async clientTokenEndpoint(): Promise<{ ok: true; url: string } | { ok: false; error: AuthError }> {
    const resolved = await this.resolveTokenEndpoint().catch(
      (): IssuerEndpointResult => ({ ok: false, error: { code: 'NETWORK_ERROR', message: 'discovery_unavailable' } }),
    );
    if (resolved.ok || resolved.error.code !== 'NETWORK_ERROR') return resolved;
    return { ok: false, error: networkError(resolved.error.message, true) };
  }

  /**
   * A refresh whose outcome is unknown (the request was sent, its answer was lost, one immediate retry did not
   * settle it): drop the refresh token so it can never be presented again, keep the access token until it
   * expires, then end the session locally. With no live access token the session ends now.
   */
  private async holdUntilAccessExpiry(error: AuthError): Promise<void> {
    const remainingMs = this.accessToken !== null && this.expiresAt !== null ? this.expiresAt - Date.now() : 0;
    if (remainingMs <= 0) {
      await this.clear(error);
      return;
    }
    if (!(await this.eraseRefreshToken())) {
      await this.clear(error);
      return;
    }
    this.stopAutoRefresh();
    const epoch = this.sessionEpoch;
    this.refreshTimerId = setTimeout(() => {
      this.refreshTimerId = null;
      if (epoch === this.sessionEpoch) void this.clear(error);
    }, remainingMs);
  }

  /**
   * The answer of a refresh whose session ended while it ran: tokens it got are ended (by the
   * session's kind) and an answer whose outcome is unknown (the server may have rotated the token
   * to one never read here) is not confirmed; either is kept for the sign-out that ended the epoch.
   */
  private async discardRefreshed(
    epoch: number,
    result: Awaited<ReturnType<typeof doRefreshToken>>,
    kind: SessionKind | null,
  ): Promise<void> {
    let outcome: ServerSignOutOutcome | null = null;
    if (result.ok) {
      outcome = this.onDiscardedTokens
        ? await this.onDiscardedTokens(result.data, kind).catch((): ServerSignOutOutcome => ({
            serverSession: 'not_confirmed',
            serverError: { code: 'NETWORK_ERROR', message: 'sign_out_network_failure' },
          }))
        : null;
    } else if (this.endsUnusableAnswer(result, kind) && !result.ok) {
      outcome = this.onDiscardedTokens
        ? await this.onDiscardedTokens(unusableAnswerTokens(result.unusableAnswerRefreshToken, result.unusableAnswerAccessToken), kind).catch((): ServerSignOutOutcome => ({
            serverSession: 'not_confirmed',
            serverError: { code: 'NETWORK_ERROR', message: 'sign_out_network_failure' },
          }))
        : null;
    } else if (result.outcomeUnknown === true) {
      outcome = { serverSession: 'not_confirmed', serverError: result.error };
    }
    if (outcome !== null) this.lateRefreshEnd = { epoch, outcome };
  }

  /**
   * A 2xx refresh answer the SDK cannot use (no usable access token, token type or expires_in) that
   * still carries tokens: a client session revokes each (the refresh token it rotated to, its access
   * token; RFC 7009); a first-party session is logged out with the access token (it cannot be ended
   * without one); a body with no readable token sends nothing.
   */
  private endsUnusableAnswer(
    result: Awaited<ReturnType<typeof doRefreshToken>>,
    kind: SessionKind | null,
  ): boolean {
    if (result.ok) return false;
    if (kind === 'client' || kind === null) return result.unusableAnswerRefreshToken !== undefined || result.unusableAnswerAccessToken !== undefined;
    return result.unusableAnswerAccessToken !== undefined;
  }

  /**
   * Determine if an error is an auth error (definitively revoked/expired).
   * Auth errors: ZERO retry — token cannot be recovered.
   * Network errors: retry 3x.
   */
  private isAuthError(error: AuthError): boolean {
    if (error.code === 'REFRESH_FAILED') {
      return error.reason === 'expired' || error.reason === 'revoked';
    }
    return false;
  }

  /** A refresh refused for the app's configuration: the session is kept, the error surfaced, no retry scheduled. */
  private holdForConfigError(error: AuthError): boolean {
    if (this.retryTimerId !== null) {
      clearTimeout(this.retryTimerId);
      this.retryTimerId = null;
    }
    this.refreshAttempts = 0;
    this.lastRefreshError = error;
    this.surfaceRefreshError(error);
    return false;
  }

  /**
   * Schedule a retry with jittered exponential backoff (longer when the server sent Retry-After).
   * Keeps isSignedIn: true with the stale token so the app can show "Reconnecting...".
   * When the budget is spent the session is still kept: the typed transient error stays on the
   * snapshot and on getToken(), and the next trigger (getToken, reconnect, tab focus, bfcache
   * restore) starts a fresh budget. Only a definitive rejection clears the session.
   */
  private scheduleRetry(error: AuthError): boolean {
    if (error.code === 'CODE_EXCHANGE_FAILED') return this.holdForConfigError(toTransientError(error));
    const transient = toTransientError(error);
    this.lastRefreshError = transient;

    const delay = refreshRetryDelayMs(this.refreshAttempts, transient.code === 'REFRESH_FAILED' ? transient.retryAfterMs : undefined);
    if (delay === undefined) {
      this.refreshAttempts = 0;
      this.eventLog.push({ type: 'refresh_failed', severity: 'warning', error: transient, metadata: { reason: 'retries_exhausted' } });
      this.surfaceRefreshError(transient);
      return false;
    }

    this.refreshAttempts++;
    this.eventLog.push({
      type: 'network_retry',
      severity: 'warning',
      error: transient,
      metadata: { delayMs: delay, attempt: this.refreshAttempts },
    });
    this.surfaceRefreshError(transient);

    this.retryTimerId = setTimeout(() => {
      this.retryTimerId = null;
      if (!this.isOffline) {
        void this.performRefresh();
      }
    }, delay);

    return false;
  }

  /** Attach a transient refresh error to the current snapshot without changing who is signed in. */
  private surfaceRefreshError(error: AuthError): void {
    if (this.cachedSnapshot.isSignedIn === true) {
      const prev = this.cachedSnapshot;
      this.cachedSnapshot = Object.freeze({
        isLoaded: true as const,
        isSignedIn: true as const,
        userId: prev.userId,
        user: prev.user,
        sessionId: prev.sessionId,
        error: error as AuthError | null,
        has: prev.has,
        isExpiringSoon: this.isExpiringSoon,
        signIn: this._signInDelegate,
        signOut: this._signOutDelegate,
        getToken: this._getTokenDelegate,
        switchOrganization: this._switchOrgDelegate,
      });
      this.notifySubscribers();
    } else if (this.cachedSnapshot.isLoaded === true) {
      this.cachedSnapshot = this.makeSignedOutSnapshot(error);
      this.notifySubscribers();
    }
  }

  private setupTabSync(): void {
    this.unsubscribeTabSync = this.tabSync.onMessage((message) => {
      if (message.type === 'TOKEN_REFRESHED') {
        this.eventLog.push({
          type: 'tab_sync_received',
          severity: 'info',
          metadata: { event: 'TOKEN_REFRESHED' },
        });
        if (!this.getAccessToken()) {
          void this.performRefresh();
        } else if (this.isExpiringSoon) {
          this.isExpiringSoon = false;
          if (this.cachedSnapshot.isSignedIn === true) {
            const expiresIn = this.expiresAt
              ? Math.max(0, Math.floor((this.expiresAt - Date.now()) / 1000))
              : 0;
            this.cachedSnapshot = this.makeSignedInSnapshot(this.accessToken!, expiresIn);
            this.notifySubscribers();
          }
        }
      } else if (message.type === 'SIGNED_OUT') {
        this.eventLog.push({
          type: 'tab_sync_received',
          severity: 'info',
          metadata: { event: 'SIGNED_OUT' },
        });
        void this.clearInternal(null, false);
      }
    });
  }

  /**
   * Clear the expiry warning timer. Safe to call multiple times.
   */
  private clearExpiryTimer(): void {
    if (this.expiryTimerId !== null) {
      clearTimeout(this.expiryTimerId);
      this.expiryTimerId = null;
    }
  }

  /**
   * Schedule (or re-schedule) the centralized expiry warning timer.
   *
   * Called from setTokens() after every token set/refresh.
   * SSR-safe: setTimeout is only called in browser environments.
   *
   * Guarantees:
   * - Single timer instance regardless of how many useSession() consumers exist
   * - Timer clamp: delay > 2^31-1 ms is clamped to MAX_SAFE_TIMEOUT_MS (prevents overflow)
   * - Immediate case: if already past threshold, state updates immediately (no async)
   * - AuthEvent emitted ONCE per session lifetime (in both immediate and delayed paths)
   */
  private scheduleExpiryWarning(expiresAtMs: number, maxLifetimeExpiresAtMs?: number): void {
    if (typeof window === 'undefined') return;

    this.clearExpiryTimer();

    const thresholdMs = this.expiringThresholdMinutes * 60 * 1000;
    const effectiveExpiresAt = Math.min(expiresAtMs, maxLifetimeExpiresAtMs ?? Infinity);
    const nowMs = Date.now();
    const delay = effectiveExpiresAt - nowMs - thresholdMs;

    const reason: 'token_expiry' | 'max_lifetime' =
      (maxLifetimeExpiresAtMs !== undefined && maxLifetimeExpiresAtMs <= expiresAtMs)
        ? 'max_lifetime'
        : 'token_expiry';

    const fire = () => {
      const remainingMs = effectiveExpiresAt - Date.now() - thresholdMs;
      if (remainingMs > 0) {
        this.expiryTimerId = setTimeout(() => {
          this.expiryTimerId = null;
          fire();
        }, Math.min(remainingMs, MAX_SAFE_TIMEOUT_MS));
        return;
      }

      this.isExpiringSoon = true;
      if (this.cachedSnapshot.isSignedIn === true && this.accessToken) {
        const currentExpiresIn = this.expiresAt
          ? Math.max(0, Math.floor((this.expiresAt - Date.now()) / 1000))
          : 0;
        this.cachedSnapshot = this.makeSignedInSnapshot(this.accessToken, currentExpiresIn);
        this.notifySubscribers();
      }
      this.eventLog.push({
        type: 'session_expiring_soon',
        severity: 'warning',
        metadata: { reason },
      });
    };

    if (delay <= 0) {
      fire();
      return;
    }

    this.expiryTimerId = setTimeout(() => {
      this.expiryTimerId = null;
      fire();
    }, Math.min(delay, MAX_SAFE_TIMEOUT_MS));
  }

  private setupVisibilityListener(): void {
    if (typeof document === 'undefined') return;

    this.visibilityHandler = () => {
      if (document.visibilityState !== 'visible') return;

      if (this.accessToken && this.expiresAt !== null) {
        const remaining = Math.floor((this.expiresAt - Date.now()) / 1000);
        const buffer = refreshBuffer(remaining);
        if (remaining <= buffer) {
          void this.performRefresh();
        }
      } else if (!this.accessToken) {
        void this.restore();
      }
    };

    document.addEventListener('visibilitychange', this.visibilityHandler);
  }

  private setupOnlineOfflineListeners(): void {
    if (typeof window === 'undefined') return;

    this.offlineHandler = () => {
      this.isOffline = true;
      this.stopAutoRefresh();
    };

    this.onlineHandler = () => {
      this.isOffline = false;
      void this.performRefresh();
    };

    window.addEventListener('offline', this.offlineHandler);
    window.addEventListener('online', this.onlineHandler);
  }

  private setupBfcacheHandler(): void {
    if (typeof window === 'undefined') return;

    this.pageshowHandler = (e: PageTransitionEvent) => {
      if (e.persisted) {
        this.eventLog.push({ type: 'bfcache_restore', severity: 'info' });
        void this.performRefresh();
      }
    };

    window.addEventListener('pageshow', this.pageshowHandler);
  }

  /**
   * Interaction handler — debounced to at most once per minute.
   * Arrow function for stable reference (add/remove same listener).
   */
  private readonly handleInteraction = (): void => {
    const now = Date.now();
    if (now - this.lastInteractionUpdate > 60_000) {
      this.lastInteractionTime = now;
      this.lastInteractionUpdate = now;
    }
  };

  private setupSessionTimeout(): void {
    if (!this.sessionTimeout || typeof window === 'undefined') return;
    this.lastInteractionTime = Date.now();

    window.addEventListener('mousemove', this.handleInteraction, { passive: true });
    window.addEventListener('keydown', this.handleInteraction, { passive: true });
    window.addEventListener('touchstart', this.handleInteraction, { passive: true });
    this.interactionListenersAdded = true;

    this.sessionCheckInterval = setInterval(() => {
      if (!this.accessToken) return;
      const inactiveMs = Date.now() - this.lastInteractionTime;
      if (inactiveMs > this.sessionTimeout! * 60_000) {
        this.eventLog.push({
          type: 'signed_out',
          severity: 'info',
          metadata: { reason: 'inactivity_timeout' },
        });
        void this.signOut({ endBrowserSession: false });
      }
    }, 60_000);
  }

  private notifySubscribers(): void {
    for (const subscriber of this.subscribers) {
      subscriber();
    }
  }
}

/**
 * The app-facing shape of a refresh failure that did not end the session: always
 * REFRESH_FAILED + 'network', keeping the HTTP status, OAuth error and Retry-After.
 */
function toTransientError(error: AuthError): AuthError {
  if (error.code === 'REFRESH_FAILED' && error.reason === 'network') return error;
  return {
    code: 'REFRESH_FAILED',
    reason: 'network',
    message: getErrorMessage(error),
    ...('status' in error && error.status !== undefined && { status: error.status }),
    ...('oauthError' in error && typeof error.oauthError === 'string' && { oauthError: error.oauthError }),
    ...(error.requestId !== undefined && { requestId: error.requestId }),
  };
}
