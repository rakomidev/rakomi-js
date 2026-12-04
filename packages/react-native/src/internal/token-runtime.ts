/**
 * `TokenRuntime` — the RN token manager.
 *
 * Pairs the platform-neutral FSM (`@rakomi/sdk-core/auth-machine`) with the RN-coupled
 * adapter (storage / http / crypto / connectivity / biometric). Lives in the SDK layer —
 * NOT in React render tree — so timers + in-flight Promises survive React re-renders.
 *
 * Security invariants (parity with web SDK + RN-specific):
 * - Access token: in-memory only (NEVER persisted).
 * - Refresh token: in `KeyValueStore` (Keychain / Keystore via expo-secure-store), keyed by
 * `deriveTenantStorageKey(tenantId, 'refresh_token')` and prefixed with `'v1:'` integrity tag.
 * - Biometric gate: when `biometric: true`, refresh-token READ requires `BiometricGate.authenticate`
 * AND the secure-store `requireAuthentication` flag — belt-and-suspenders.
 * - Definitive auth errors (`invalid_grant`, a bare 401, …): clear immediately, ZERO retry.
 * - Transient errors (offline, 5xx, 429, 408): the session is kept; retry 3x with jittered
 *   exponential backoff (~2s / 8s / 30s), waiting longer when the server sends `Retry-After`
 *   (capped). An exhausted budget surfaces a typed `REFRESH_FAILED`/`'network'` error and leaves
 *   the refresh token in place for the next foreground/reconnect attempt — never a sign-out.
 * - Single in-flight refresh Promise — concurrent callers dedupe.
 * - GDPR Art. 17: clear erases tokens AND in-memory state.
 * - Sign-out clears the device first, then ends the session on the server (revocation + logout).
 * - A consumed refresh token is never left stored: a token response the SDK cannot use clears the
 *   session, and a refresh that outlived its session (see `sessionEpoch`) stores and reports
 *   nothing. The tokens the server issued in either case are ended best effort.
 * - No token values logged anywhere (eslint the project lint guards enforces).
 */

import { jwtVerify } from 'jose';

import {
  ALLOWED_SIGNING_ALGORITHMS,
  type AuthError,
  createIssuerJwksUriResolver,
  createJwksCache,
  decodeSession,
  decodeUser,
  deriveTenantStorageKey,
  discoveryOriginFor,
  getErrorMessage,
  type HttpClient,
  isSettledRefreshResult,
  issuerDiscoveryUrls,
  type IssuerJwksUriResolver,
  type JwksCache,
  type JwksDocument,
  type KeyValueStore,
  type MachineAction,
  type OAuthTokenResponse,
  refreshAccessToken,
  refreshOutcomeUnknownError,
  refreshRetryDelayMs,
  refreshRetryOnceTriggerOf,
  refreshWithOneImmediateRetry,
  type SessionResource,
  type TokenResult,
  type UserResource,
} from '@rakomi/sdk-core';

import type { BiometricGate } from '../native/types.js';
import { type DpopRefreshError, refreshWithDpop } from './dpop-refresh.js';
import type { DpopSession } from './dpop-session.js';

function originOf(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  const std = btoa(binary);
  return std.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Expected `aud` of Rakomi user-flow access tokens: the platform itself is the resource server, so
 * `aud` never varies with the deployment host.
 *
 * There is no default `iss`. Every environment is its own issuer with its own signing keys, and the
 * issuer of the Rakomi platform tenant is just one of them, so the expected issuer is always the one
 * the app configures (`<RakomiProvider issuer>`); it is never derived from `baseUrl`.
 */
const RAKOMI_PLATFORM_AUDIENCE_DEFAULT = 'https://api.rakomi.com';

const REFRESH_TOKEN_PREFIX = 'v1:';

const REFRESH_BUFFER_SECONDS = 60;

/**
 * Delays between attempts at ending the server session at sign-out after a transient failure
 * (offline, 429, 5xx): two retries, short enough that a sign-out button does not hang. Same as the
 * Swift and Flutter SDKs.
 */
const SIGN_OUT_BACKOFF_MS: readonly number[] = [500, 2000];

/** Upper bound on a server-supplied `Retry-After` honoured during sign-out. */
const SIGN_OUT_MAX_RETRY_AFTER_MS = 5000;

/** The endpoints of the issuer's discovery document sign-out uses. */
export interface IssuerMetadata {
  revocationEndpoint?: string;
  endSessionEndpoint?: string;
}

/** The server side of a sign-out. */
export type ServerSignOutOutcome =
  | { serverSession: 'ended' }
  | { serverSession: 'not_confirmed'; serverError: AuthError }
  | { serverSession: 'none' };

/** What `TokenRuntime.signOut` hands the caller that ends the browser login. */
export type RuntimeSignOutOutcome = ServerSignOutOutcome & { idToken: string | null };

function isHttpsOrLocalhost(raw: unknown): boolean {
  if (typeof raw !== 'string') return false;
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:') return url.hostname !== '';
    return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

function isTransientStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 408;
}

/** `Retry-After` delta-seconds in ms (an HTTP-date or nothing yields `undefined`). */
function retryAfterMsOf(header: string | null): number | undefined {
  if (header === null) return undefined;
  const value = header.trim();
  if (value.length === 0 || value.length > 9) return undefined;
  for (const ch of value) if (ch < '0' || ch > '9') return undefined;
  return Number(value) * 1000;
}

class SignOutAttemptError extends Error {
  constructor(readonly authError: AuthError, readonly retryable: boolean) {
    super(getErrorMessage(authError));
  }
}

export interface TokenRuntimeOptions {
  clientId: string;
  tenantId: string;
  tokenEndpoint: string;
  /**
   * RFC 7009 revocation endpoint used at sign-out. Default: the `revocation_endpoint` of the
   * expected issuer's discovery document; never a guessed URL.
   */
  revocationEndpoint?: string;
  /** Delays between sign-out attempts after a transient failure. Default 500 ms, 2 s. */
  signOutBackoffMs?: readonly number[];
  /**
   * JWKS endpoint for offline access-token verification. Default: the `jwks_uri` named in the
   * expected issuer's discovery document, so only that issuer's keys are ever trusted.
   */
  jwksUri?: string;
  /** TTL for the cached JWKS document. Default 24h, clamped to 7 days. */
  jwksTtlMs?: number;
  /**
   * The consumer-configured API base URL (same value passed to `<RakomiProvider baseUrl>`). Signing
   * keys of a platform-hosted issuer are discovered from this deployment; it never names the issuer.
   * Default: `tokenEndpoint`'s origin.
   */
  baseUrl?: string;
  /**
   * The issuer of the app's environment: the exact `iss` its tokens carry (`<RakomiProvider issuer>`).
   * Required. Signing keys come from this issuer's discovery document. Without it
   * `verifyAccessToken()` accepts no token.
   */
  expectedIssuer: string;
  /** Expected `aud`. Default: the platform audience. */
  expectedAudience?: string | string[];
  storage: KeyValueStore;
  http: HttpClient;
  crypto: { digestSha256(input: Uint8Array): Promise<Uint8Array>; getRandomBytes(length: number): Promise<Uint8Array> };
  biometric?: BiometricGate;
  /** When true, refresh-token READ is biometric-gated. */
  biometricEnabled?: boolean;
  /** When true, biometric strict mode disables device passcode fallback. */
  biometricStrict?: boolean;
  /** Localized prompt for biometric reads. */
  biometricPrompt?: string;
  /** Receives FSM actions — runtime drives the reducer in the Provider. */
  dispatch: (action: MachineAction) => void;
  /**
 * Optional DPoP binding handle. When a
 * session is DPoP-bound, the refresh call attaches a fresh RFC 9449 proof. When
 * absent or unbound, refresh stays a plain Bearer call. One `DpopSession` per
 * logged-in session (one native keypair); never shared across sessions.
 */
  dpopSession?: DpopSession;
  /** Optional sink for retry telemetry / observability. */
  onEvent?: (event: { type: 'network_retry' | 'refresh_started' | 'refresh_succeeded' | 'refresh_failed' | 'biometric_failed' | 'dpop_refresh_failed'; metadata?: Record<string, unknown> }) => void;
  /** Time source — injected for tests. Default: Date.now. */
  now?: () => number;
  /** setTimeout — injected for tests. Default: globalThis.setTimeout. */
  setTimeout?: typeof setTimeout;
  /** clearTimeout — injected for tests. Default: globalThis.clearTimeout. */
  clearTimeout?: typeof clearTimeout;
}

export class TokenRuntime {
  private readonly clientId: string;
  private readonly tenantId: string;
  private readonly tokenEndpoint: string;
  private readonly explicitRevocationEndpoint: string | undefined;
  private readonly logoutEndpoint: string | undefined;
  private readonly signOutBackoffMs: readonly number[];
  private issuerMetadataCached: IssuerMetadata | null = null;
  private readonly storage: KeyValueStore;
  private readonly http: HttpClient;
  private readonly crypto: TokenRuntimeOptions['crypto'];
  private readonly biometric: BiometricGate | undefined;
  private readonly biometricEnabled: boolean;
  private readonly biometricStrict: boolean;
  private readonly biometricPrompt: string;
  private readonly dispatch: (action: MachineAction) => void;
  private readonly dpopSession: DpopSession | undefined;
  private readonly emitEvent: TokenRuntimeOptions['onEvent'];
  private readonly now: () => number;
  private readonly setTimeoutFn: typeof setTimeout;
  private readonly clearTimeoutFn: typeof clearTimeout;

  private storageKeyResolved: string | null = null;
  private jwksKeyResolved: string | null = null;
  private jwksCache: JwksCache | null = null;
  private readonly explicitJwksUri: string | undefined;
  private readonly deploymentBaseUrl: string | undefined;
  private readonly jwksUriResolver: IssuerJwksUriResolver;
  private readonly jwksTtlMs: number;
  private readonly expectedIssuer: string;
  private readonly expectedAudience: string | string[] | undefined;
  private accessToken: string | null = null;
  private expiresAtMs: number | null = null;
  private currentUser: UserResource | null = null;
  private currentSession: SessionResource | null = null;

  private refreshInFlight: Promise<boolean> | null = null;
  private sessionEpoch = 0;
  private heldRefreshToken: string | null = null;
  private refreshSlotChain: Promise<void> = Promise.resolve();
  private refreshAttempts = 0;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private destroyed = false;

  private lastRefreshError: AuthError | null = null;
  private restorePending = false;

  private readonly submitNonces = new Map<string, number>();
  private static readonly NONCE_TTL_MS = 5 * 60 * 1000;
  private static readonly MAX_PENDING_NONCES = 100;

  constructor(options: TokenRuntimeOptions) {
    this.clientId = options.clientId;
    this.tenantId = options.tenantId;
    this.tokenEndpoint = options.tokenEndpoint;
    this.storage = options.storage;
    this.http = options.http;
    this.crypto = options.crypto;
    this.biometric = options.biometric;
    this.biometricEnabled = options.biometricEnabled ?? false;
    this.biometricStrict = options.biometricStrict ?? false;
    this.biometricPrompt = options.biometricPrompt ?? 'Authenticate to continue';
    this.dispatch = options.dispatch;
    this.dpopSession = options.dpopSession;
    this.emitEvent = options.onEvent;
    this.now = options.now ?? Date.now;
    this.setTimeoutFn = options.setTimeout ?? globalThis.setTimeout.bind(globalThis);
    this.clearTimeoutFn = options.clearTimeout ?? globalThis.clearTimeout.bind(globalThis);
    this.explicitJwksUri = options.jwksUri;
    this.deploymentBaseUrl = options.baseUrl ?? originOf(options.tokenEndpoint);
    const apiBase = this.deploymentBaseUrl?.replace(/\/$/, '');
    this.explicitRevocationEndpoint = options.revocationEndpoint;
    this.signOutBackoffMs = options.signOutBackoffMs ?? SIGN_OUT_BACKOFF_MS;
    this.logoutEndpoint = apiBase === undefined ? undefined : `${apiBase}/v1/auth/logout`;
    this.jwksUriResolver = createIssuerJwksUriResolver({
      fetchDiscoveryDocument: async (url) => {
        const response = await this.http.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
        if (response.status === 404) return null;
        if (!response.ok) {
          throw new Error(`discovery fetch failed: HTTP ${response.status}`);
        }
        return response.json();
      },
    });
    this.jwksTtlMs = options.jwksTtlMs ?? 24 * 60 * 60 * 1000;
    this.expectedIssuer = typeof options.expectedIssuer === 'string' ? options.expectedIssuer.trim() : '';
    this.expectedAudience = options.expectedAudience ?? RAKOMI_PLATFORM_AUDIENCE_DEFAULT;
  }

  /**
 * Issue a one-time submit nonce for an authentication ceremony.
 *
 * every public-surface `submitOAuthTokens` call MUST present a nonce
 * issued by an in-flight flow. Nonces are 32 bytes, base64url, single-use, 5-minute TTL.
 */
  async beginAuthFlow(): Promise<string> {
    const bytes = await this.crypto.getRandomBytes(32);
    const nonce = bytesToBase64Url(bytes);
    this.submitNonces.set(nonce, this.now() + TokenRuntime.NONCE_TTL_MS);
    this.gcExpiredNonces();
    while (this.submitNonces.size > TokenRuntime.MAX_PENDING_NONCES) {
      const oldest = this.submitNonces.keys().next().value;
      if (oldest === undefined) break;
      this.submitNonces.delete(oldest);
    }
    return nonce;
  }

  private gcExpiredNonces(): void {
    const cutoff = this.now();
    for (const [nonce, expiresAt] of this.submitNonces) {
      if (expiresAt < cutoff) this.submitNonces.delete(nonce);
    }
  }

  private consumeNonce(nonce: string): boolean {
    this.gcExpiredNonces();
    const entry = this.submitNonces.get(nonce);
    if (entry === undefined) return false;
    this.submitNonces.delete(nonce);
    return true;
  }

  /**
 * Validate a submit nonce — public for Provider-layer nonce gate.
 * Internal class paths (refresh, restore) bypass this; external consumer-facing
 * surfaces (`Provider.submitOAuthTokens`) MUST call this BEFORE invoking `setTokens`.
 */
  validateSubmitNonce(nonce: string): boolean {
    return this.consumeNonce(nonce);
  }

  /**
 * Persist tokens after a successful sign-in or refresh. Updates in-memory state,
 * writes refresh token to secure storage, and dispatches `SIGN_IN_SUCCESS` /
 * `REFRESH_SUCCESS` to the FSM.
 *
 * Internal API — the consumer-facing tokens-write surface is `Provider.submitOAuthTokens`,
 * which gates this with `validateSubmitNonce`.
 *
 * `epoch` (refresh / restore only): the `sessionEpoch` the refresh started in. When the session has
 * ended or been replaced since, nothing is stored or dispatched and the issued tokens are ended.
 * Resolves `true` when the tokens were stored and the session published.
 *
 * The access token's claims are DECODED, not signature-verified. To an OAuth client an access token
 * is opaque (RFC 6749 §1.4); this SDK reads its claims only for the app's own state (the signed-in
 * user and session, and the user-id continuity check), never for an authorization decision: every
 * API call is authorized by the server, which verifies the token. The token comes straight from the
 * token or sign-in endpoint over TLS, or from the app's own nonce-gated `submitOAuthTokens`, so a
 * forged token could only mislabel the app's own display state. `verifyAccessToken` stays
 * available for offline verification by the app.
 */
  async setTokens(
    response: OAuthTokenResponse,
    source: 'sign_in' | 'refresh' | 'restore' = 'sign_in',
    epoch: number = this.sessionEpoch,
  ): Promise<boolean> {
    const user = decodeUser(response.access_token);
    const sessionDecoded = user ? decodeSession(response.access_token, response.expires_in) : null;
    if (!user || !sessionDecoded) {
      return this.rejectIssuedTokens(response, source, epoch, user ? 'Invalid session claims' : 'Invalid or missing JWT claims');
    }

    if (source !== 'sign_in' && epoch !== this.sessionEpoch) {
      await this.endIssuedTokens(response);
      return false;
    }

    if (this.currentUser && this.currentUser.id !== user.id) {
      await this.clear({ code: 'SIGN_IN_FAILED', message: 'session_mismatch on token set' });
      await this.endIssuedTokens(response);
      return false;
    }

    const idToken = source === 'sign_in' && typeof response.id_token === 'string' && response.id_token !== ''
      ? response.id_token
      : null;
    if (idToken !== null && !(await this.verifyIdToken(idToken, user.id))) {
      return this.rejectIssuedTokens(response, source, epoch, 'id_token_verify_failed');
    }

    const sessionEpoch = source === 'sign_in' ? ++this.sessionEpoch : epoch;

    if (response.refresh_token) {
      const refreshToken = response.refresh_token;
      let stored: boolean;
      try {
        stored = await this.withRefreshSlot(async (key) => {
          if (sessionEpoch !== this.sessionEpoch) return false;
          await this.storage.setItem(key, REFRESH_TOKEN_PREFIX + refreshToken, {
            keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY',
            requireAuthentication: this.biometricEnabled,
            authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
          });
          if (sessionEpoch === this.sessionEpoch) this.heldRefreshToken = refreshToken;
          return true;
        });
      } catch {
        return this.rejectIssuedTokens(response, source, sessionEpoch, 'Refresh token could not be stored');
      }
      if (!stored) {
        await this.endIssuedTokens(response);
        return false;
      }
    }

    if (sessionEpoch !== this.sessionEpoch) {
      await this.endIssuedTokens(response);
      return false;
    }

    if (source === 'sign_in') {
      try {
        const key = await this.resolveIdTokenKey();
        if (idToken === null) await this.storage.removeItem(key);
        else await this.storage.setItem(key, idToken, { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });
      } catch {
      }
    }

    const clampedExpiresIn = Math.max(10, Math.min(86400, Math.floor(response.expires_in)));
    this.accessToken = response.access_token;
    this.expiresAtMs = this.now() + clampedExpiresIn * 1000;
    this.refreshAttempts = 0;
    this.currentUser = user;
    this.currentSession = { ...sessionDecoded, isExpiringSoon: false };

    if (source === 'refresh') {
      this.dispatch({ type: 'REFRESH_SUCCESS', session: this.currentSession });
    } else if (source === 'sign_in') {
      this.dispatch({ type: 'SIGN_IN_SUCCESS', user, session: this.currentSession });
    }
    return true;
  }

  /**
   * Public token getter — returns a `TokenResult` shape compatible with `useAuth().getToken`.
   * Refreshes proactively if within the refresh buffer; deduplicates concurrent callers.
   */
  getToken = async (): Promise<TokenResult> => {
    const valid = this.getValidAccessToken();
    if (valid) {
      const expiresIn = Math.max(0, Math.floor(((this.expiresAtMs ?? 0) - this.now()) / 1000));
      return { ok: true, token: valid, tokenType: 'Bearer', headers: {}, expiresIn };
    }
    const success = await this.performRefresh();
    if (!success || !this.accessToken || this.expiresAtMs === null) {
      return {
        ok: false,
        error: this.lastRefreshError ?? { code: 'REFRESH_FAILED', reason: 'expired', message: 'No valid token available' },
      };
    }
    const expiresIn = Math.max(0, Math.floor((this.expiresAtMs - this.now()) / 1000));
    return { ok: true, token: this.accessToken, tokenType: 'Bearer', headers: {}, expiresIn };
  };

  /**
   * Try to restore session from persisted refresh token. Called once on Provider mount.
   * Triggers a refresh — on success dispatches RESTORE_SUCCESS; on failure RESTORE_FAILED.
   */
  async restore(): Promise<boolean> {
    const epoch = this.sessionEpoch;
    const success = await this.performRefresh({ duringRestore: true });
    if (success && this.currentUser && this.currentSession) {
      this.dispatch({ type: 'RESTORE_SUCCESS', user: this.currentUser, session: this.currentSession });
      return true;
    }
    if (epoch !== this.sessionEpoch && this.currentUser) return false;
    this.dispatch({ type: 'RESTORE_FAILED' });
    return false;
  }

  /**
   * Foreground refresh — called by Provider AppState handler. Dispatches REFRESH_START
   * and kicks a single in-flight refresh. No-op if no refresh token / already in flight.
   */
  async refreshOnForeground(): Promise<void> {
    if (this.refreshInFlight) return;
    if (this.restorePending) {
      await this.performRefresh({ duringRestore: true });
      return;
    }
    if (!this.currentUser) return;
    this.dispatch({ type: 'REFRESH_START' });
    await this.performRefresh();
  }

  /**
   * Sign out: end the session locally first, then on the server, from any state.
   *
   * Before the first suspension the session is stopped (epoch advanced, tokens dropped from memory,
   * retry timer cancelled, `SIGN_OUT` dispatched) and one storage operation is queued that reads the
   * refresh token and deletes it. Every refresh reads storage through the same queue and checks the
   * epoch, so nothing can present the token between the stop and the revocation. The token read is
   * the stored one (the one this runtime holds when a biometric-gated read would prompt), so a
   * session left stored in an error state or before restore finished is ended too. The server calls
   * use the values captured before: the RFC 7009 revocation at the issuer's discovered
   * `revocation_endpoint` (`client_id` in the body) ends the session of the refresh token; without
   * a refresh token, the logout with the access token held in memory ends a first-party session. A
   * transport failure, a 429 or a 5xx is retried twice (a `Retry-After` up to five seconds is
   * honoured); the outcome says whether the server confirmed the end. A session with no refresh
   * token and no usable access token in memory (or a DPoP-bound one) is not ended on the server.
   * The stored ID token, if any, is returned for an RP-initiated logout and deleted.
   *
   * A refresh in flight stores and reports nothing (see `sessionEpoch`) and ends the tokens it got.
   */
  async signOut(): Promise<RuntimeSignOutOutcome> {
    const accessToken = this.dpopSession?.isBound === true ? null : this.accessToken;
    const held = this.heldRefreshToken;
    const readStored = !(this.biometricEnabled && held !== null);
    this.stopSession();
    this.dispatch({ type: 'SIGN_OUT' });
    const taken = this.withRefreshSlot(async (key) => {
      let stored: string | null = null;
      if (readStored) {
        try {
          stored = refreshTokenOf(
            await this.storage.getItem(key, {
              requireAuthentication: this.biometricEnabled,
              authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
            }),
          );
        } catch {
        }
      }
      try {
        await this.storage.removeItem(key);
      } catch {
      }
      return stored;
    });
    let refreshToken: string | null = null;
    try {
      refreshToken = await taken;
    } catch {
    }
    const idToken = await this.takeIdToken();
    const server = await this.endServerSession(refreshToken ?? held, accessToken);
    return { ...server, idToken };
  }

  /**
   * The issuer's `end_session_endpoint` (OpenID Connect RP-Initiated Logout 1.0), or the reason it
   * is not available: `discovery_unavailable` or `end_session_endpoint_missing`.
   */
  async resolveEndSessionEndpoint(): Promise<{ ok: true; endpoint: string } | { ok: false; reason: string }> {
    let metadata: IssuerMetadata;
    try {
      metadata = await this.issuerMetadata();
    } catch {
      return { ok: false, reason: 'discovery_unavailable' };
    }
    if (metadata.endSessionEndpoint === undefined) return { ok: false, reason: 'end_session_endpoint_missing' };
    return { ok: true, endpoint: metadata.endSessionEndpoint };
  }

  /**
   * Clear all auth state. GDPR Art. 17 erasure.
   */
  async clear(error?: AuthError): Promise<void> {
    this.stopSession();
    try {
      await this.withRefreshSlot((key) => this.storage.removeItem(key));
    } catch {
    }
    await this.takeIdToken();
    if (error) {
      this.dispatch({ type: 'REFRESH_REVOKED', error });
    } else {
      this.dispatch({ type: 'SIGN_OUT' });
    }
  }

  /**
   * End the session in memory, synchronously: advance the epoch (a refresh in flight stores and
   * reports nothing), drop the tokens, cancel the retry timer.
   */
  private stopSession(): void {
    this.sessionEpoch++;
    this.heldRefreshToken = null;
    this.accessToken = null;
    this.expiresAtMs = null;
    this.currentUser = null;
    this.currentSession = null;
    this.refreshInFlight = null;
    this.refreshAttempts = 0;
    this.lastRefreshError = null;
    this.restorePending = false;
    if (this.retryTimer) {
      this.clearTimeoutFn(this.retryTimer);
      this.retryTimer = null;
    }
  }

  /**
 * Verify a JWT against the cached JWKS (offline-capable).
 *
 * uses `jose.createLocalJWKSet` so verification is purely local once
 * the JWKS document has been fetched and cached. The cache is preloaded from `KeyValueStore`
 * on cold-start (slot `jwks_cache`) and refreshed on TTL miss, or once when the token's `kid` is not in
 * the cached set (a rotated key; rate-limited by a cooldown); on persistent network failure
 * the stale-while-error fallback keeps verification working until the cached doc itself expires.
 */
  async verifyAccessToken(token: string): Promise<{ ok: true; payload: Record<string, unknown> } | { ok: false; reason: string }> {
    if (this.expectedIssuer === '') return { ok: false, reason: 'missing_issuer' };
    try {
      const cache = await this.getOrCreateJwksCache();
      const result = await cache.withKeyRotationRetry((keySet) =>
        jwtVerify(token, keySet, {
          issuer: this.expectedIssuer,
          audience: this.expectedAudience,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
        }),
      );
      return { ok: true, payload: result.payload as Record<string, unknown> };
    } catch (err) {
      return { ok: false, reason: err instanceof Error ? err.message : 'verify failed' };
    }
  }

  destroy(): void {
    this.destroyed = true;
    if (this.retryTimer) {
      this.clearTimeoutFn(this.retryTimer);
      this.retryTimer = null;
    }
    this.refreshInFlight = null;
  }

  private idTokenKeyResolved: string | null = null;

  private async resolveIdTokenKey(): Promise<string> {
    if (this.idTokenKeyResolved) return this.idTokenKeyResolved;
    this.idTokenKeyResolved = await deriveTenantStorageKey(this.crypto, this.tenantId, 'id_token');
    return this.idTokenKeyResolved;
  }

  /** Read and delete the stored ID token. */
  private async takeIdToken(): Promise<string | null> {
    try {
      const key = await this.resolveIdTokenKey();
      const value = await this.storage.getItem(key);
      await this.storage.removeItem(key);
      return value !== null && value !== '' ? value : null;
    } catch {
      return null;
    }
  }

  /** OpenID Connect Core §3.1.3.7: signed by the expected issuer, `aud` = this client, `sub` = the user. */
  private async verifyIdToken(idToken: string, userId: string): Promise<boolean> {
    if (this.expectedIssuer === '') return false;
    try {
      const cache = await this.getOrCreateJwksCache();
      const result = await cache.withKeyRotationRetry((keySet) =>
        jwtVerify(idToken, keySet, {
          issuer: this.expectedIssuer,
          audience: this.clientId,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
          requiredClaims: ['exp', 'sub'],
        }),
      );
      return result.payload.sub === userId;
    } catch {
      return false;
    }
  }

  private async resolveStorageKey(): Promise<string> {
    if (this.storageKeyResolved) return this.storageKeyResolved;
    this.storageKeyResolved = await deriveTenantStorageKey(this.crypto, this.tenantId, 'refresh_token');
    return this.storageKeyResolved;
  }

  /** Run `op` on the refresh-token slot after every write or delete queued before it. */
  private withRefreshSlot<T>(op: (key: string) => Promise<T>): Promise<T> {
    const run = this.refreshSlotChain.then(async () => op(await this.resolveStorageKey()));
    this.refreshSlotChain = run.then(() => undefined, () => undefined);
    return run;
  }

  /**
   * End a session on the server: revoke the refresh token (RFC 7009 at the issuer's
   * `revocation_endpoint`, `client_id` in the body, the same client the refresh grant authenticates
   * as); without a refresh token, log out with the access token (`POST /v1/auth/logout`, which ends a
   * first-party session). With both, the logout follows the revocation once, best effort. Transient
   * failures are retried; the outcome says whether the server confirmed the end.
   */
  private async endServerSession(refreshToken: string | null, accessToken: string | null): Promise<ServerSignOutOutcome> {
    if (refreshToken !== null) {
      const outcome = await this.withSignOutRetry(() => this.revokeOnce(refreshToken));
      if (accessToken !== null) await this.logoutOnce(accessToken).catch(() => undefined);
      return outcome;
    }
    if (accessToken !== null && this.logoutEndpoint !== undefined) {
      return this.withSignOutRetry(() => this.logoutOnce(accessToken));
    }
    return { serverSession: 'none' };
  }

  private async revokeOnce(refreshToken: string): Promise<Response> {
    let endpoint = this.explicitRevocationEndpoint;
    if (endpoint === undefined) {
      let metadata: IssuerMetadata;
      try {
        metadata = await this.issuerMetadata();
      } catch (err) {
        if (err instanceof SignOutAttemptError) throw err;
        throw new SignOutAttemptError({ code: 'NETWORK_ERROR', message: 'discovery_unavailable' }, true);
      }
      endpoint = metadata.revocationEndpoint;
      if (endpoint === undefined) {
        throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'revocation_endpoint_missing' }, false);
      }
    }
    return this.http.fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams({ token: refreshToken, token_type_hint: 'refresh_token', client_id: this.clientId }),
    });
  }

  private async logoutOnce(accessToken: string): Promise<Response> {
    if (this.logoutEndpoint === undefined) {
      throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'logout_endpoint_missing' }, false);
    }
    return this.http.fetch(this.logoutEndpoint, {
      method: 'POST',
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
    });
  }

  /**
   * Run `attempt` until the server answers 2xx, retrying a transport failure, a 429 or a 5xx after
   * `signOutBackoffMs` (or the server's `Retry-After`, capped at five seconds).
   */
  private async withSignOutRetry(attempt: () => Promise<Response>): Promise<ServerSignOutOutcome> {
    for (let index = 0; ; index++) {
      let error: AuthError;
      let retryable: boolean;
      let wait: number | undefined;
      try {
        const response = await attempt();
        if (response.status >= 200 && response.status < 300) return { serverSession: 'ended' };
        retryable = isTransientStatus(response.status);
        wait = retryable ? retryAfterMsOf(response.headers.get('retry-after')) : undefined;
        error = retryable
          ? { code: 'NETWORK_ERROR', message: `sign_out_http_${response.status}` }
          : { code: 'PROVIDER_ERROR', message: `sign_out_http_${response.status}` };
      } catch (err) {
        if (err instanceof SignOutAttemptError) {
          error = err.authError;
          retryable = err.retryable;
        } else {
          error = { code: 'NETWORK_ERROR', message: 'sign_out_network_failure' };
          retryable = true;
        }
      }
      const backoff = this.signOutBackoffMs[index];
      if (!retryable || backoff === undefined) return { serverSession: 'not_confirmed', serverError: error };
      const delay = Math.min(wait ?? backoff, SIGN_OUT_MAX_RETRY_AFTER_MS);
      await new Promise<void>((resolve) => {
        this.setTimeoutFn(resolve, delay);
      });
    }
  }

  /**
   * The expected issuer's discovery document, tried in the RFC 8414 then OpenID Connect form. Its
   * `issuer` must equal the expected one; the revocation and end-session endpoints it names must be
   * https (plain http only on localhost), or the document is refused whole.
   */
  private async issuerMetadata(): Promise<IssuerMetadata> {
    if (this.issuerMetadataCached) return this.issuerMetadataCached;
    if (this.expectedIssuer === '') {
      throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'issuer_missing' }, false);
    }
    let lastError: unknown = null;
    for (const url of issuerDiscoveryUrls(this.expectedIssuer, discoveryOriginFor(this.expectedIssuer, this.deploymentBaseUrl))) {
      let response: Response;
      try {
        response = await this.http.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
      } catch (err) {
        lastError = err;
        continue;
      }
      if (response.status === 404) continue;
      if (!response.ok) {
        lastError = new SignOutAttemptError({ code: 'NETWORK_ERROR', message: 'discovery_unavailable' }, true);
        continue;
      }
      const doc = ((await response.json().catch(() => null)) ?? {}) as Record<string, unknown>;
      const issuer = doc.issuer;
      if (typeof issuer !== 'string' || issuer.replace(/\/$/, '') !== this.expectedIssuer.replace(/\/$/, '')) {
        throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'discovery_untrusted' }, false);
      }
      const metadata: IssuerMetadata = {};
      for (const [name, field] of [['revocation_endpoint', 'revocationEndpoint'], ['end_session_endpoint', 'endSessionEndpoint']] as const) {
        const value = doc[name];
        if (value === undefined || value === null) continue;
        if (!isHttpsOrLocalhost(value)) {
          throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'discovery_untrusted' }, false);
        }
        metadata[field] = value as string;
      }
      this.issuerMetadataCached = metadata;
      return metadata;
    }
    if (lastError instanceof SignOutAttemptError) throw lastError;
    throw new SignOutAttemptError(
      { code: lastError === null ? 'INVALID_CONFIG' : 'NETWORK_ERROR', message: 'discovery_unavailable' },
      lastError !== null,
    );
  }

  /**
   * End, best effort, tokens the server issued that this runtime will not keep (a refresh that
   * outlived its session, a response it cannot use): left alone they stay valid until they expire.
   */
  private async endIssuedTokens(response: OAuthTokenResponse): Promise<void> {
    const accessToken = this.dpopSession?.isBound === true || !response.access_token ? null : response.access_token;
    await this.endServerSession(response.refresh_token || null, accessToken);
  }

  /**
   * Refuse a token response the SDK cannot use. A sign-in reports the failure. A refresh or restore
   * has already rotated the stored token on the server, so the session it belongs to is cleared
   * (unless it already ended): the consumed token must never be presented again. The issued tokens
   * are ended either way.
   */
  private async rejectIssuedTokens(
    response: OAuthTokenResponse,
    source: 'sign_in' | 'refresh' | 'restore',
    epoch: number,
    message: string,
  ): Promise<false> {
    if (source === 'sign_in') {
      this.dispatch({ type: 'SIGN_IN_FAILED', error: { code: 'SIGN_IN_FAILED', message } });
    } else {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'unusable_token_response' } });
      await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message });
    }
    await this.endIssuedTokens(response);
    return false;
  }

  /**
   * Clear after a refresh failure, unless the session the refresh was for has already ended or been
   * replaced: an answer about the old session never clears a newer one.
   */
  private async clearIfCurrent(epoch: number, error: AuthError): Promise<void> {
    if (epoch !== this.sessionEpoch) return;
    await this.clear(error);
  }

  /**
   * The persisted JWKS-cache slot, scoped per-host in addition to per-tenant.
   *
   * `deriveTenantStorageKey`'s own domain separation is tenant-only, which was correct while every
   * tenant verified against ONE platform-wide JWKS document. Now that a tenant's issuer host can
   * change across the app's lifetime (a custom domain bound after this SDK version first shipped, or
   * simply a dev pointed at a different host between builds), a slot keyed by tenant alone would
   * silently reuse a PREVIOUS host's persisted document as this instance's "fresh" cache on cold
   * start — cross-host reuse this offline-verification path must never do. The host segment is not
   * secret (it is the caller's own `jwksUri` or expected-issuer configuration), so a plain suffix is enough; this only
   * needs to be a stable, DIFFERENT key per host, not a cryptographically-opaque one.
   */
  private async resolveJwksKey(): Promise<string> {
    if (this.jwksKeyResolved) return this.jwksKeyResolved;
    const base = await deriveTenantStorageKey(this.crypto, this.tenantId, 'jwks_cache');
    const host = this.jwksHost();
    this.jwksKeyResolved = host ? `${base}.h.${host}` : base;
    return this.jwksKeyResolved;
  }

  private jwksHost(): string | null {
    try {
      if (this.explicitJwksUri !== undefined) return new URL(this.explicitJwksUri).hostname;
      const issuer = encodeURIComponent(this.expectedIssuer);
      const origin = this.deploymentBaseUrl === undefined ? '' : new URL(this.deploymentBaseUrl).hostname;
      return `${origin}.i.${issuer}`;
    } catch {
      return null;
    }
  }

  /** The JWKS document URL: the explicit override, or the expected issuer's discovered `jwks_uri`. */
  private async currentJwksUri(): Promise<string> {
    if (this.explicitJwksUri !== undefined) return this.explicitJwksUri;
    if (this.expectedIssuer === '') {
      throw new Error('no issuer configured to discover signing keys from');
    }
    return this.jwksUriResolver.resolve(
      this.expectedIssuer,
      discoveryOriginFor(this.expectedIssuer, this.deploymentBaseUrl),
    );
  }

  private async getOrCreateJwksCache(): Promise<JwksCache> {
    if (this.jwksCache) return this.jwksCache;
    const key = await this.resolveJwksKey();
    let initial: { document: JwksDocument; fetchedAt: number } | undefined;
    try {
      const raw = await this.storage.getItem(key);
      if (raw) {
        const parsed = JSON.parse(raw) as { document?: JwksDocument; fetchedAt?: number };
        if (parsed.document && typeof parsed.fetchedAt === 'number') {
          initial = { document: parsed.document, fetchedAt: parsed.fetchedAt };
        }
      }
    } catch {
    }
    this.jwksCache = createJwksCache({
      ttlMs: this.jwksTtlMs,
      fetchJwks: async () => {
        const response = await this.http.fetch(await this.currentJwksUri(), {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        if (!response.ok) {
          throw new Error(`JWKS fetch failed: HTTP ${response.status}`);
        }
        return (await response.json()) as JwksDocument;
      },
      initial,
      onFetched: (document, fetchedAt) => {
        void this.storage.setItem(key, JSON.stringify({ document, fetchedAt })).catch(() => undefined);
      },
    });
    return this.jwksCache;
  }

  private getValidAccessToken(): string | null {
    if (!this.accessToken || this.expiresAtMs === null) return null;
    if (this.now() >= this.expiresAtMs - REFRESH_BUFFER_SECONDS * 1000) return null;
    return this.accessToken;
  }

  private async performRefresh(opts: { duringRestore?: boolean } = {}): Promise<boolean> {
    if (this.refreshInFlight) return this.refreshInFlight;
    const inFlight: Promise<boolean> = this.doRefresh(opts).finally(() => {
      if (this.refreshInFlight === inFlight) this.refreshInFlight = null;
    });
    this.refreshInFlight = inFlight;
    return inFlight;
  }

  private async doRefresh(opts: { duringRestore?: boolean }): Promise<boolean> {
    if (this.destroyed) return false;
    const epoch = this.sessionEpoch;
    this.emitEvent?.({ type: 'refresh_started' });

    if (this.biometricEnabled && this.biometric) {
      const available = await this.biometric.isAvailable();
      if (!available) {
        this.emitEvent?.({ type: 'biometric_failed', metadata: { reason: 'unavailable' } });
        if (!opts.duringRestore) {
          await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message: 'Biometric unavailable' });
        }
        return false;
      }
      const result = await this.biometric.authenticate({ promptMessage: this.biometricPrompt, strict: this.biometricStrict });
      if (!result.success) {
        this.emitEvent?.({ type: 'biometric_failed', metadata: { reason: result.reason } });
        if (!opts.duringRestore) {
          if (result.reason === 'lockout' || result.reason === 'not_enrolled') {
            await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message: `Biometric ${result.reason}` });
          }
        }
        return false;
      }
    }

    let raw: string | null;
    try {
      raw = await this.withRefreshSlot((key) =>
        this.storage.getItem(key, {
          requireAuthentication: this.biometricEnabled,
          authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
        }),
      );
    } catch {
      raw = null;
    }
    if (epoch !== this.sessionEpoch) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      return false;
    }

    if (!raw) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'no_refresh_token' } });
      return false;
    }
    if (!raw.startsWith(REFRESH_TOKEN_PREFIX)) {
      await this.withRefreshSlot(async (slot) => {
        if (epoch === this.sessionEpoch) await this.storage.removeItem(slot);
      }).catch(() => undefined);
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'invalid_storage_prefix' } });
      return false;
    }
    const refreshToken = raw.slice(REFRESH_TOKEN_PREFIX.length);

    if (this.dpopSession?.isBound) {
      const dResult = await refreshWithDpop({
        http: this.http,
        tokenEndpoint: this.tokenEndpoint,
        refreshToken,
        clientId: this.clientId,
        dpopSession: this.dpopSession,
      });
      if (!dResult.ok) {
        return this.handleDpopRefreshFailure(dResult.error, opts.duringRestore ?? false, epoch);
      }
      return this.completeRefresh(dResult.tokens, opts.duringRestore ?? false, epoch);
    }

    const outcome = await refreshWithOneImmediateRetry({
      send: () =>
        refreshAccessToken({
          http: this.http,
          tokenEndpoint: this.tokenEndpoint,
          refreshToken,
          clientId: this.clientId,
        }),
      retryOnceTrigger: refreshRetryOnceTriggerOf,
      isSettled: isSettledRefreshResult,
    });
    const result =
      outcome.uncertainAfter !== undefined
        ? { ok: false as const, error: refreshOutcomeUnknownError(outcome.uncertainAfter) }
        : outcome.result;

    if (!result.ok) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { code: result.error.code } });
      if (this.isAuthError(result.error)) {
        await this.clearIfCurrent(epoch, result.error);
        return false;
      }
      return this.scheduleRetry(result.error, opts.duringRestore ?? false, epoch);
    }

    return this.completeRefresh(result.tokens, opts.duringRestore ?? false, epoch);
  }

  /**
   * Commit a successful refresh. A restore that only succeeded on a later retry (the first
   * attempt at cold start hit a transient failure and `restore()` already returned) is completed
   * here: the tokens are applied as a restore and RESTORE_SUCCESS loads the user, instead of a
   * REFRESH_SUCCESS that would mark the machine authenticated with no user.
   *
   * A refresh whose session ended or was replaced while it ran (`epoch` moved on) stores nothing,
   * dispatches nothing, ends the tokens it got and fails.
   */
  private async completeRefresh(tokens: OAuthTokenResponse, duringRestore: boolean, epoch: number): Promise<boolean> {
    if (epoch !== this.sessionEpoch) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      await this.endIssuedTokens(tokens);
      return false;
    }
    const resumedRestore = this.restorePending;
    const accepted = await this.setTokens(tokens, duringRestore || resumedRestore ? 'restore' : 'refresh', epoch);
    if (!accepted) {
      if (epoch !== this.sessionEpoch) {
        this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      }
      return false;
    }
    this.restorePending = false;
    this.refreshAttempts = 0;
    this.lastRefreshError = null;
    this.emitEvent?.({ type: 'refresh_succeeded' });
    if (resumedRestore && this.currentUser && this.currentSession) {
      this.dispatch({ type: 'RESTORE_SUCCESS', user: this.currentUser, session: this.currentSession });
    }
    return true;
  }

  private isAuthError(error: AuthError): boolean {
    return error.code === 'REFRESH_FAILED' && (error.reason === 'expired' || error.reason === 'revoked');
  }

  /**
 * Map a DPoP-refresh failure (three-class taxonomy) onto the FSM. The
 * distinct `code` is emitted as telemetry, so consumers can tell an
 * `auth/invalid_dpop_proof` spike apart from `auth/invalid_refresh_token`
 * (the classes are kept distinct deliberately).
 */
  private async handleDpopRefreshFailure(error: DpopRefreshError, duringRestore: boolean, epoch: number): Promise<boolean> {
    this.emitEvent?.({ type: 'dpop_refresh_failed', metadata: { code: error.code } });
    if (error.class === 'network') {
      return this.scheduleRetry(error.cause ?? { code: 'REFRESH_FAILED', reason: 'network', message: error.message }, duringRestore, epoch);
    }
    if (error.class === 'dpop_prover_unavailable') {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'dpop_prover_unavailable' } });
      return false;
    }
    await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message: error.message });
    return false;
  }

  /**
   * Back off and retry a transient refresh failure. The session is never cleared here: when the
   * budget is spent the typed transient error is surfaced (state `offline_stale` when signed in)
   * and the stored refresh token waits for the next foreground / reconnect / `getToken()`.
   */
  private scheduleRetry(error: AuthError, duringRestore: boolean, epoch: number): boolean {
    if (epoch !== this.sessionEpoch) return false;
    const transient = toTransientError(error);
    this.lastRefreshError = transient;
    if (duringRestore) this.restorePending = true;
    const restoring = this.restorePending;

    const delay = refreshRetryDelayMs(this.refreshAttempts, transient.code === 'REFRESH_FAILED' ? transient.retryAfterMs : undefined);
    if (delay === undefined) {
      this.refreshAttempts = 0;
      this.emitEvent?.({
        type: 'refresh_failed',
        metadata: { reason: 'retries_exhausted', ...(transient.code === 'REFRESH_FAILED' && transient.status !== undefined && { status: transient.status }) },
      });
      if (!restoring) {
        this.dispatch({ type: 'REFRESH_NETWORK_ERROR', error: transient });
        this.dispatch({ type: 'OFFLINE_STALE' });
      }
      return false;
    }
    this.refreshAttempts++;
    this.emitEvent?.({ type: 'network_retry', metadata: { delayMs: delay, attempt: this.refreshAttempts } });
    if (!restoring) {
      this.dispatch({ type: 'REFRESH_NETWORK_ERROR', error: transient });
    }

    if (this.retryTimer) this.clearTimeoutFn(this.retryTimer);
    this.retryTimer = this.setTimeoutFn(() => {
      this.retryTimer = null;
      void this.performRefresh({ duringRestore: this.restorePending });
    }, delay);
    return false;
  }
}

/** A stored refresh-token value without its integrity prefix, or null (absent, empty, tampered). */
function refreshTokenOf(raw: string | null): string | null {
  if (!raw?.startsWith(REFRESH_TOKEN_PREFIX)) return null;
  const token = raw.slice(REFRESH_TOKEN_PREFIX.length);
  return token.length > 0 ? token : null;
}

/**
 * The app-facing shape of a refresh failure that did not end the session: always
 * `REFRESH_FAILED` + `'network'`, keeping the HTTP status, OAuth `error` and `Retry-After`.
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
