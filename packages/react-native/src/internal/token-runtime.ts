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
 * - Definitive auth errors (`invalid_grant`, the API's session-ending codes): clear immediately, ZERO retry.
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
  base64url,
  boundRequest,
  createIssuerJwksUriResolver,
  createJwksCache,
  decodeSession,
  decodeUser,
  deriveTenantStorageKey,
  discoveryOriginFor,
  getErrorMessage,
  type HttpClient,
  isCancelledRefreshResult,
  isCanonicalCompactJws,
  isSettledRefreshResult,
  issuerDiscoveryUrls,
  type IssuerJwksUriResolver,
  type JwksCache,
  type JwksDocument,
  JwksUnavailableError,
  type KeyValueStore,
  type MachineAction,
  type OAuthTokenResponse,
  refreshAccessToken,
  refreshOutcomeUnknownError,
  refreshRetryDelayMs,
  refreshRetryOnceTriggerOf,
  refreshWithOneImmediateRetry,
  type SessionResource,
  type TokenRequest,
  type TokenResult,
  type UserResource,
} from '@rakomi/sdk-core';

import type { BiometricGate } from '../native/types.js';
import { type DpopRefreshError, refreshWithDpop } from './dpop-refresh.js';
import type { DpopSession } from './dpop-session.js';
import {
  DISCOVERY_UNAVAILABLE,
  type DiscoveryEndpointName,
  isEmptyRevocationEndpoint,
  readDiscoveryDocument,
} from './issuer-discovery.js';

function originOf(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

/**
 * `value` without its trailing `=` padding, by a linear scan: the regex `/=+$/` backtracks in
 * polynomial time on a long run of `=` followed by another character (js/polynomial-redos).
 */
function withoutPadding(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 61) end--;
  return value.slice(0, end);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  const std = btoa(binary);
  return withoutPadding(std).replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * Expected `aud` of Rakomi user-flow access tokens: the platform itself is the resource server, so
 * `aud` never varies with the deployment host.
 *
 * There is no default `iss`. Every environment is its own issuer with its own signing keys, and the
 * issuer of the Rakomi platform tenant is just one of them, so the expected issuer is always the one
 * the app configures (`<RakomiProvider issuer>`); it is never derived from `baseUrl`.
 */
export const RAKOMI_PLATFORM_AUDIENCE_DEFAULT = 'https://api.rakomi.com';

/** The protected-header `typ` an access token must carry (RFC 9068 §2.1, §4). */
export const ACCESS_TOKEN_JWT_TYP = 'at+jwt';

const REFRESH_TOKEN_PREFIX = 'v1:';

const REFRESH_BUFFER_SECONDS = 60;

/**
 * Delays between attempts at ending the server session at sign-out after a transient failure
 * (offline, 429, 5xx): two retries, short enough that a sign-out button does not hang. Same as the
 * Swift and Flutter SDKs.
 */
const SIGN_OUT_BACKOFF_MS: readonly number[] = [500, 2000];

/**
 * Clock tolerance of the ID token's time claims (`exp`, `nbf`): the device clock may be off from the
 * issuer's by up to five minutes. The Swift and Flutter SDKs accept the same bound, as a correction
 * by the offset of the server's `Date` header; the token responses reach this runtime without their
 * headers, so here it is a fixed tolerance.
 */
const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 300;

/** How long a fetched key set verifies tokens by default (`offlineMaxAgeSeconds`): 24 hours. */
export const DEFAULT_OFFLINE_MAX_AGE_MS = 24 * 60 * 60 * 1000;

/** The longest a fetched key set may verify tokens, whatever `offlineMaxAgeSeconds` asks: 7 days. */
export const MAX_OFFLINE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;

/** The result of {@link TokenRuntime.verifyAccessToken}. */
export type VerifyAccessTokenResult = { ok: true; payload: Record<string, unknown> } | { ok: false; reason: string };

/** The cached key set is older than the ceiling and could not be fetched again. */
class KeysExpiredError extends Error {}

/** The key set (or the discovery document naming it) could not be fetched: no answer, or a non-2xx one. */
class KeysUnavailableError extends Error {}

/**
 * A `verifyAccessToken` reason that says the signing keys could not be had (offline), not that the
 * token was refused: nothing the server issued is ended for it.
 */
function isKeysUnavailable(reason: string): boolean {
  return reason === 'keys_expired' || reason === 'keys_unavailable';
}

/** `fetch` for the key set and its discovery document: a transport failure is `KeysUnavailableError`. */
async function fetchSigningKeyDocument(http: HttpClient, url: string): Promise<Response> {
  try {
    return await http.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
  } catch {
    throw new KeysUnavailableError('keys_unavailable');
  }
}

/** Upper bound on a server-supplied `Retry-After` honoured during sign-out. */
const SIGN_OUT_MAX_RETRY_AFTER_MS = 5000;

/** The endpoints of the issuer's discovery document sign-out uses. */
export interface IssuerMetadata {
  revocationEndpoint?: string;
  endSessionEndpoint?: string;
  tokenEndpoint?: string;
}

/** The server side of a sign-out. */
export type ServerSignOutOutcome =
  | { serverSession: 'ended' }
  | { serverSession: 'not_confirmed'; serverError: AuthError }
  | { serverSession: 'none' };

/**
 * What `TokenRuntime.signOut` hands the caller that ends the browser login: the stored ID token of a
 * browser sign-in, or `null` (`browserSignIn` says whether the session came from one at all; `unknown` when
 * the storage did not answer).
 */
export type RuntimeSignOutOutcome = ServerSignOutOutcome & { idToken: string | null; browserSignIn: boolean | 'unknown' };

/** The outcome of storing a sign-in's tokens. */
export type SignInSubmitResult = { ok: true } | { ok: false; error: AuthError };

/** Marker stored with the ID token slot when a session came from a browser sign-in without one. */
const BROWSER_SIGN_IN_WITHOUT_ID_TOKEN = '-';

/**
 * How a session ends on the server, recorded at sign-in: a session issued to the OAuth client (a
 * browser sign-in) by the RFC 7009 revocation of its refresh token; a first-party session (password,
 * passkey, magic link, code, MFA) only by `POST /v1/auth/logout` with its access token, since the
 * revocation endpoint ends only sessions of the client that presents the token.
 */
type SessionKind = 'client' | 'first_party';

function sessionKindOf(raw: string | null): SessionKind | null {
  return raw === 'client' || raw === 'first_party' ? raw : null;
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

/** A sign-in storage step that failed for a named reason (the sign-in fails with it). */
class SignInStorageError extends Error {}

/** Every endpoint of the discovery document the SDK calls: one that is not https refuses the document whole. */
const DISCOVERY_ENDPOINT_FIELDS: readonly DiscoveryEndpointName[] = ['authorization_endpoint', 'token_endpoint', 'revocation_endpoint', 'end_session_endpoint'];

class SignOutAttemptError extends Error {
  constructor(readonly authError: AuthError, readonly retryable: boolean) {
    super(getErrorMessage(authError));
  }
}

export interface TokenRuntimeOptions {
  clientId: string;
  tenantId: string;
  /**
   * The OAuth token endpoint a client session refreshes at. Default: the `token_endpoint` of the
   * expected issuer's discovery document, whose `issuer` must equal `expectedIssuer`; never built
   * from `baseUrl`. When it cannot be resolved nothing is sent and the refresh token is kept.
   */
  tokenEndpoint?: string;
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
  /**
   * The age ceiling of the fetched key set (`<RakomiProvider offlineMaxAgeSeconds>`): an older set is
   * fetched again, and while it cannot be, no token verifies. Default 24h, capped at 7 days.
   */
  jwksTtlMs?: number;
  /**
   * The consumer-configured API base URL (same value passed to `<RakomiProvider baseUrl>`). Signing
   * keys of a platform-hosted issuer are discovered from this deployment; it never names the issuer.
   * Default: `tokenEndpoint`'s origin, when one is given.
   */
  baseUrl?: string;
  /**
   * The issuer of the app's environment: the exact `iss` its tokens carry (`<RakomiProvider issuer>`).
   * Required. Signing keys come from this issuer's discovery document. Without it
   * `verifyAccessToken()` accepts no token.
   */
  expectedIssuer: string;
  /**
   * Expected `aud` of access tokens (`<RakomiProvider audience>`). Default: the platform audience. A
   * token's `aud` is required and must name this value (as the Swift and Flutter SDKs).
   */
  expectedAudience?: string;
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
  /**
   * Reads the device connectivity flag before a refresh is sent (`true` = offline). A refresh that fails while the
   * device was offline never left: the session and the refresh token are kept and retried later.
   */
  isOffline?: () => Promise<boolean>;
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
  private readonly explicitTokenEndpoint: string | undefined;
  private readonly explicitRevocationEndpoint: string | undefined;
  private readonly logoutEndpoint: string | undefined;
  private refreshSlotUntrusted = false;
  private untrustedMarkerKeyResolved: string | undefined;
  private untrustedMarkerMaybeStored = true;
  private readonly firstPartyRefreshEndpoint: string | undefined;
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
  private readonly expectedAudience: string;
  private accessToken: string | null = null;
  private expiresAtMs: number | null = null;
  private currentUser: UserResource | null = null;
  private currentSession: SessionResource | null = null;

  private refreshInFlight: Promise<boolean> | null = null;
  private sessionEpoch = 0;
  private explicitEnds = 0;
  private heldRefreshToken: string | null = null;
  private refreshSlotChain: Promise<void> = Promise.resolve();
  private lateRefreshEnd: { epoch: number; outcome: ServerSignOutOutcome } | null = null;
  private signOutsInProgress = 0;
  private refreshAttempts = 0;
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  /** Ends the session when the access token expires after a refresh whose outcome is unknown. */
  private expiryEndTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly isOffline: (() => Promise<boolean>) | undefined;
  private destroyed = false;

  private lastRefreshError: AuthError | null = null;
  private lastSignInError: AuthError | null = null;
  private restorePending = false;
  private restoreErrorShown = false;

  private readonly submitNonces = new Map<string, number>();
  private static readonly NONCE_TTL_MS = 5 * 60 * 1000;
  private static readonly MAX_PENDING_NONCES = 100;

  constructor(options: TokenRuntimeOptions) {
    this.clientId = options.clientId;
    this.tenantId = options.tenantId;
    this.explicitTokenEndpoint = options.tokenEndpoint;
    this.storage = options.storage;
    this.http = options.http;
    this.crypto = options.crypto;
    this.biometric = options.biometric;
    this.biometricEnabled = options.biometricEnabled ?? false;
    this.biometricStrict = options.biometricStrict ?? false;
    this.biometricPrompt = options.biometricPrompt ?? 'Authenticate to continue';
    this.dispatch = options.dispatch;
    this.dpopSession = options.dpopSession;
    this.isOffline = options.isOffline;
    this.emitEvent = options.onEvent;
    this.now = options.now ?? Date.now;
    this.setTimeoutFn = options.setTimeout ?? globalThis.setTimeout.bind(globalThis);
    this.clearTimeoutFn = options.clearTimeout ?? globalThis.clearTimeout.bind(globalThis);
    this.explicitJwksUri = options.jwksUri;
    this.deploymentBaseUrl = options.baseUrl ?? (options.tokenEndpoint === undefined ? undefined : originOf(options.tokenEndpoint));
    const apiBase = this.deploymentBaseUrl?.replace(/\/$/, '');
    this.explicitRevocationEndpoint = options.revocationEndpoint;
    this.signOutBackoffMs = options.signOutBackoffMs ?? SIGN_OUT_BACKOFF_MS;
    this.logoutEndpoint = apiBase === undefined ? undefined : `${apiBase}/v1/auth/logout`;
    this.firstPartyRefreshEndpoint = apiBase === undefined ? undefined : `${apiBase}/v1/auth/refresh`;
    this.jwksUriResolver = createIssuerJwksUriResolver({
      fetchDiscoveryDocument: async (url) => {
        const response = await fetchSigningKeyDocument(this.http, url);
        if (response.status === 404) return null;
        if (!response.ok) {
          throw new KeysUnavailableError(`discovery fetch failed: HTTP ${response.status}`);
        }
        return response.json();
      },
    });
    this.jwksTtlMs = Math.min(options.jwksTtlMs ?? DEFAULT_OFFLINE_MAX_AGE_MS, MAX_OFFLINE_MAX_AGE_MS);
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
 * The access token is verified with the expected issuer's keys (`verifyAccessToken`, the same check
 * and key-age ceiling the app's `useVerifyAccessToken()` uses) before its claims set the app's state
 * (the signed-in user and session, and the user-id continuity check); one that does not verify ends
 * the answer the way an unusable one does: a sign-in fails, a refresh ends the session, and the
 * issued tokens are ended. The claims are still never an authorization decision: every API call is
 * authorized by the server, which verifies the token itself.
 */
  async setTokens(
    response: OAuthTokenResponse,
    source: 'sign_in' | 'refresh' | 'restore' = 'sign_in',
    epoch: number = this.sessionEpoch,
    options: { browserSignIn?: boolean; sessionKind?: SessionKind | null } = {},
  ): Promise<boolean> {
    if (source === 'sign_in') this.lastSignInError = null;
    const signInStartEnds = source === 'sign_in' ? this.explicitEnds : undefined;
    const browserSession = options.browserSignIn === true || (typeof response.id_token === 'string' && response.id_token !== '');
    const kind: SessionKind | null =
      source === 'sign_in' ? (browserSession ? 'client' : 'first_party') : (options.sessionKind ?? null);
    const user = decodeUser(response.access_token);
    const sessionDecoded = user ? decodeSession(response.access_token, response.expires_in) : null;
    if (!user || !sessionDecoded) {
      return this.rejectIssuedTokens(response, source, epoch, user ? 'Invalid session claims' : 'Invalid or missing JWT claims', kind);
    }

    if (source !== 'sign_in' && epoch !== this.sessionEpoch) {
      await this.endIssuedTokens(response, kind, epoch);
      return false;
    }

    const accessVerdict = await this.verifyAccessToken(response.access_token);
    if (!accessVerdict.ok) {
      if (isKeysUnavailable(accessVerdict.reason)) return this.holdForUnavailableKeys(response, source, epoch, kind);
      return this.rejectIssuedTokens(response, source, epoch, 'access_token_verify_failed', kind);
    }

    if (this.currentUser && this.currentUser.id !== user.id) {
      if (source === 'sign_in') this.lastSignInError = { code: 'SIGN_IN_FAILED', message: 'session_mismatch' };
      await this.endIssuedTokens(response, kind);
      await this.endSession({ code: 'SIGN_IN_FAILED', message: 'session_mismatch on token set' });
      return false;
    }

    const idToken = source === 'sign_in' && typeof response.id_token === 'string' && response.id_token !== ''
      ? response.id_token
      : null;
    const idTokenVerdict = idToken === null ? 'verified' : await this.verifyIdToken(idToken, user.id);
    if (idTokenVerdict === 'keys_unavailable') return this.holdForUnavailableKeys(response, source, epoch, kind);
    if (idTokenVerdict !== 'verified') {
      return this.rejectIssuedTokens(response, source, epoch, 'id_token_verify_failed', kind);
    }
    const idTokenSlot = idToken ?? (options.browserSignIn === true ? BROWSER_SIGN_IN_WITHOUT_ID_TOKEN : null);

    let signInEpoch: number | undefined;
    if (source === 'sign_in') {
      if (signInStartEnds !== this.explicitEnds) {
        this.lastSignInError = { code: 'SIGN_IN_FAILED', message: 'session_ended_during_sign_in' };
        await this.endIssuedTokens(response, kind);
        return false;
      }
      signInEpoch = ++this.sessionEpoch;
    }
    const sessionEpoch = signInEpoch ?? epoch;

    const refreshToken = response.refresh_token || null;
    if (refreshToken !== null || source === 'sign_in') {
      let stored: boolean;
      try {
        stored = await this.withRefreshSlot(async (key) => {
          if (sessionEpoch !== this.sessionEpoch) return false;
          if (source === 'sign_in') {
            const kindKey = await this.resolveSessionKindKey();
            await this.storage.removeItem(kindKey);
            await this.storage.setItem(kindKey, kind ?? 'first_party', { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });
            try {
              try {
                await this.storage.removeItem(await this.resolveDpopBindingKey());
                if (this.dpopSession?.isBound === true) {
                  const jkt = this.dpopSession.boundJkt ?? (await this.dpopSession.jktHint());
                  await this.storage.setItem(await this.resolveDpopBindingKey(), JSON.stringify({ jkt }), { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });
                }
              } catch {
                throw new SignInStorageError('dpop_binding_not_stored');
              }
              try {
                await this.storage.removeItem(await this.resolveIdTokenKey());
              } catch {
                throw new SignInStorageError('id_token_not_cleared');
              }
              if (refreshToken !== null) {
                await this.storage.setItem(key, REFRESH_TOKEN_PREFIX + refreshToken, {
                  keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY',
                  requireAuthentication: this.biometricEnabled,
                  authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
                });
                await this.trustRefreshSlot();
              }
            } catch (err) {
              await this.storage.removeItem(kindKey).catch(() => undefined);
              await this.removeDpopBinding();
              throw err;
            }
          } else if (refreshToken !== null) {
            await this.storage.setItem(key, REFRESH_TOKEN_PREFIX + refreshToken, {
              keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY',
              requireAuthentication: this.biometricEnabled,
              authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
            });
            await this.trustRefreshSlot();
          }
          if (source !== 'sign_in' && this.dpopSession && !this.dpopSession.isBound) await this.removeDpopBinding();
          if (refreshToken !== null) {
            if (sessionEpoch === this.sessionEpoch) this.heldRefreshToken = refreshToken;
          }
          if (source === 'sign_in' && idTokenSlot !== null) {
            try {
              await this.storage.setItem(await this.resolveIdTokenKey(), idTokenSlot, { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });
            } catch {
            }
          }
          return true;
        });
      } catch (err) {
        const message = err instanceof SignInStorageError ? err.message : 'Refresh token could not be stored';
        return this.rejectIssuedTokens(response, source, sessionEpoch, message, kind);
      }
      if (!stored) {
        if (source === 'sign_in') this.lastSignInError = { code: 'SIGN_IN_FAILED', message: 'session_ended_during_sign_in' };
        await this.endIssuedTokens(response, kind, source === 'sign_in' ? undefined : epoch);
        return false;
      }
    }

    if (sessionEpoch !== this.sessionEpoch) {
      if (source === 'sign_in') this.lastSignInError = { code: 'SIGN_IN_FAILED', message: 'session_ended_during_sign_in' };
      await this.endIssuedTokens(response, kind, source === 'sign_in' ? undefined : epoch);
      return false;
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
   * Store a sign-in's tokens (see `setTokens`) and say whether the session was published. A refused
   * response (unusable claims, an ID token that fails verification, a storage failure, a sign-out
   * that overtook it) is a failure: `SIGN_IN_FAILED` was dispatched where the caller must report it.
   */
  async submitSignIn(response: OAuthTokenResponse, options: { browserSignIn?: boolean } = {}): Promise<SignInSubmitResult> {
    const dpop = this.dpopSession;
    const issuance = dpop?.issuanceFor(response.access_token);
    if (dpop && issuance) {
      if (response.token_type === 'DPoP') await dpop.observeIssuance(issuance, response.access_token, 'DPoP', true);
      else dpop.noteIssuanceUnbound(issuance, response.access_token);
    }
    if (await this.setTokens(response, 'sign_in', this.sessionEpoch, options)) {
      if (dpop && issuance) dpop.settleIssuance(issuance);
      return { ok: true };
    }
    if (dpop && issuance) dpop.rollbackIssuance(issuance);
    return { ok: false, error: this.lastSignInError ?? { code: 'SIGN_IN_FAILED', message: 'sign_in_not_stored' } };
  }

  /**
   * Public token getter — returns a `TokenResult` shape compatible with `useAuth().getToken`.
   * Refreshes proactively if within the refresh buffer; deduplicates concurrent callers.
   */
  getToken = async (request?: TokenRequest): Promise<TokenResult> => {
    const valid = this.getValidAccessToken();
    if (valid) {
      const expiresIn = Math.max(0, Math.floor(((this.expiresAtMs ?? 0) - this.now()) / 1000));
      return this.tokenResult(valid, expiresIn, request);
    }
    const success = await this.performRefresh();
    if (!success || !this.accessToken || this.expiresAtMs === null) {
      return {
        ok: false,
        error: this.lastRefreshError ?? { code: 'REFRESH_FAILED', reason: 'expired', message: 'No valid token available' },
      };
    }
    const expiresIn = Math.max(0, Math.floor((this.expiresAtMs - this.now()) / 1000));
    return this.tokenResult(this.accessToken, expiresIn, request);
  };

  /**
   * A DPoP-bound session's access token is presented as `DPoP` with a proof for the request that carries its `ath`
   * (RFC 9449 §4.2, §7.1); the server refuses it as `Bearer`. A proof that cannot be built is an error, never a
   * `Bearer` fallback.
   */
  private async tokenResult(token: string, expiresIn: number, request: TokenRequest | undefined): Promise<TokenResult> {
    const dpop = this.dpopSession;
    if (dpop?.isBound !== true) {
      const headers: Record<string, string> = request === undefined ? {} : { Authorization: `Bearer ${token}` };
      return { ok: true, token, tokenType: 'Bearer', headers, expiresIn };
    }
    if (request === undefined) return { ok: true, token, tokenType: 'DPoP', headers: {}, expiresIn };
    let proof: string;
    try {
      const ath = base64url(await this.crypto.digestSha256(new TextEncoder().encode(token)));
      proof = await dpop.resolveProof(request.method.toUpperCase(), request.url, { ath });
    } catch {
      return { ok: false, error: { code: 'INVALID_CONFIG', message: 'dpop_prover_unavailable' } };
    }
    return { ok: true, token, tokenType: 'DPoP', headers: { Authorization: `DPoP ${token}`, DPoP: proof }, expiresIn };
  }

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
    const configError = this.restorePending && this.lastRefreshError?.code === 'INVALID_CONFIG' ? this.lastRefreshError : undefined;
    if (configError) this.restoreErrorShown = true;
    this.dispatch({ type: 'RESTORE_FAILED', ...(configError && { error: configError }) });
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
   * use the values captured before and the session kind recorded at sign-in: a session of the OAuth
   * client (a browser sign-in) ends by the RFC 7009 revocation of its refresh token at the issuer's
   * discovered `revocation_endpoint` (`client_id` in the body); a first-party session (password,
   * passkey, magic link, code, MFA) by `POST /v1/auth/logout` with the access token held in memory
   * (`DPoP` and a proof when bound). A transport failure, a 429 or a 5xx is retried twice (a
   * `Retry-After` up to five seconds is honoured); the outcome says whether the server confirmed the
   * end. A session that cannot be ended (a first-party one with no access token in memory, a refresh
   * token that could not be read, no recorded kind) is `not_confirmed`; `none` means no session.
   * The stored ID token, if any, is returned for an RP-initiated logout and deleted.
   *
   * A refresh in flight stores and reports nothing (see `sessionEpoch`) and ends the tokens it got;
   * the sign-out waits for it, so the outcome covers the session the server rotated to.
   */
  async signOut(): Promise<RuntimeSignOutOutcome> {
    this.explicitEnds++;
    this.signOutsInProgress++;
    try {
      return await this.signOutSession();
    } finally {
      this.signOutsInProgress--;
    }
  }

  private async signOutSession(): Promise<RuntimeSignOutOutcome> {
    const accessToken = this.accessToken;
    const held = this.heldRefreshToken;
    const readStored = !(this.biometricEnabled && held !== null);
    const lateRefresh = this.refreshInFlight;
    const endedEpoch = this.sessionEpoch;
    this.stopSession();
    this.dispatch({ type: 'SIGN_OUT' });
    const taken = this.withRefreshSlot(async (key) => {
      const { value: idSlot, unreadable: idSlotUnreadable } = await this.takeIdToken();
      const kind = await this.takeSessionKind();
      await this.removeDpopBinding();
      let stored: string | null = null;
      let unreadable = false;
      if (readStored) {
        try {
          stored = refreshTokenOf(
            await this.storage.getItem(key, {
              requireAuthentication: this.biometricEnabled,
              authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
            }),
          );
        } catch {
          unreadable = true;
        }
      }
      await this.eraseRefreshSlot(key);
      return { stored, idSlot, idSlotUnreadable, kind, unreadable };
    });
    let refreshToken: string | null = null;
    let idSlot: string | null = null;
    let idSlotUnreadable: boolean;
    let kind: SessionKind | null = null;
    let unreadable: boolean;
    try {
      ({ stored: refreshToken, idSlot, idSlotUnreadable, kind, unreadable } = await taken);
    } catch {
      unreadable = true;
      idSlotUnreadable = true;
    }
    let server = await this.endServerSession({
      kind,
      refreshToken: refreshToken ?? held,
      accessToken,
      unreadable: unreadable && held === null,
    });
    if (lateRefresh !== null) {
      await lateRefresh.catch(() => false);
      const late = this.lateRefreshEnd;
      if (late !== null && late.epoch === endedEpoch) {
        this.lateRefreshEnd = null;
        const alreadyEnded =
          server.serverSession === 'ended' &&
          late.outcome.serverSession === 'not_confirmed' &&
          'message' in late.outcome.serverError &&
          late.outcome.serverError.message === 'sign_out_http_401';
        if (!alreadyEnded && server.serverSession !== 'not_confirmed' && late.outcome.serverSession !== 'none') server = late.outcome;
      }
    }
    if (this.sessionEpoch === endedEpoch + 1) await this.dropDpopBinding();
    const idToken = idSlot === BROWSER_SIGN_IN_WITHOUT_ID_TOKEN ? null : idSlot;
    return { ...server, idToken, browserSignIn: idSlotUnreadable && kind !== 'first_party' ? 'unknown' : idSlot !== null };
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
    this.explicitEnds++;
    await this.endSession(error);
  }

  /**
   * Erase the stored refresh token so it can never be presented again (a reuse revokes every session of the
   * user): remove it; when the storage refuses, overwrite it with an empty value (read as "no token"). When
   * neither works the value stays in storage: it is ignored until a sign-in writes a new token, by this runtime
   * and, through a marker in its own slot, by a new one after a reload; the failure is reported as an event. Resolves whether the token is gone.
   */
  private async eraseRefreshSlot(slot: string): Promise<boolean> {
    try {
      await this.storage.removeItem(slot);
      return true;
    } catch {
    }
    try {
      await this.storage.setItem(slot, '');
      return true;
    } catch {
      await this.markRefreshSlotUntrusted();
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'refresh_token_not_erased' } });
      return false;
    }
  }

  /** End the stored session (see `clear()`); not an explicit end, a sign-in in progress goes on. */
  private async endSession(error?: AuthError): Promise<void> {
    this.stopSession();
    try {
      await this.withRefreshSlot(async (key) => {
        await this.takeIdToken();
        await this.takeSessionKind();
        await this.eraseRefreshSlot(key);
      });
    } catch {
    }
    await this.dropDpopBinding();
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
    this.restoreErrorShown = false;
    if (this.retryTimer) {
      this.clearTimeoutFn(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.expiryEndTimer) {
      this.clearTimeoutFn(this.expiryEndTimer);
      this.expiryEndTimer = null;
    }
  }

  /**
 * Verify an access token offline: signed by a key of the expected issuer's key set (taken from that
 * issuer's discovery document, never another issuer's), `iss` equal to the expected issuer, `aud`
 * present and naming the expected audience, `exp` present and not past, and an algorithm on the pinned list (the key's `alg`, never
 * the token's alone; `none` and HMAC never verify). Only a JWT typed as an access token (`typ` `at+jwt` or `application/at+jwt`,
 * any case; RFC 9068 §4) verifies: an ID token, logout token or a JWT without `typ` signed by the same issuer is refused.
 *
 * The key set is fetched once and kept (also across cold starts, in storage) for `jwksTtlMs`
 * (`offlineMaxAgeSeconds`); within that age verification needs no network. An older set is fetched
 * again; while it cannot be (offline) the result is `{ ok: false, reason: 'keys_expired' }`. A token
 * whose `kid` is not in the set refreshes it once (a rotated key; rate-limited by a cooldown).
 */
  async verifyAccessToken(token: string): Promise<VerifyAccessTokenResult> {
    if (this.expectedIssuer === '') return { ok: false, reason: 'missing_issuer' };
    if (!isCanonicalCompactJws(token)) return { ok: false, reason: 'malformed' };
    try {
      const cache = await this.issuerKeys();
      const result = await cache.withKeyRotationRetry((keySet) =>
        jwtVerify(token, keySet, {
          issuer: this.expectedIssuer,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
          requiredClaims: ['exp'],
          typ: ACCESS_TOKEN_JWT_TYP,
        }),
      );
      const { aud } = result.payload;
      const audiences = aud === undefined ? [] : Array.isArray(aud) ? aud : [aud];
      if (!audiences.includes(this.expectedAudience)) {
        return { ok: false, reason: 'audience_mismatch' };
      }
      return { ok: true, payload: result.payload as Record<string, unknown> };
    } catch (err) {
      if (err instanceof KeysExpiredError) return { ok: false, reason: 'keys_expired' };
      if (err instanceof KeysUnavailableError || err instanceof JwksUnavailableError) return { ok: false, reason: 'keys_unavailable' };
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

  private sessionKindKeyResolved: string | null = null;

  private async resolveSessionKindKey(): Promise<string> {
    if (this.sessionKindKeyResolved) return this.sessionKindKeyResolved;
    this.sessionKindKeyResolved = await deriveTenantStorageKey(this.crypto, this.tenantId, 'session_kind');
    return this.sessionKindKeyResolved;
  }

  private dpopBindingKeyResolved: string | null = null;

  private async resolveDpopBindingKey(): Promise<string> {
    if (this.dpopBindingKeyResolved) return this.dpopBindingKeyResolved;
    this.dpopBindingKeyResolved = await deriveTenantStorageKey(this.crypto, `${this.tenantId}\u0000dpop_binding`, 'session_kind');
    return this.dpopBindingKeyResolved;
  }

  private async resolveUntrustedMarkerKey(): Promise<string> {
    if (this.untrustedMarkerKeyResolved) return this.untrustedMarkerKeyResolved;
    this.untrustedMarkerKeyResolved = await deriveTenantStorageKey(this.crypto, `${this.tenantId}\u0000refresh_untrusted`, 'refresh_token');
    return this.untrustedMarkerKeyResolved;
  }

  /** The refresh-token slot holds a consumed token: never present it, in this runtime or after a reload. */
  private async markRefreshSlotUntrusted(): Promise<void> {
    this.refreshSlotUntrusted = true;
    this.untrustedMarkerMaybeStored = true;
    try {
      await this.storage.setItem(await this.resolveUntrustedMarkerKey(), '1');
    } catch {
    }
  }

  /** A new refresh token was stored: the slot is trusted again, and the stored marker goes. */
  private async trustRefreshSlot(): Promise<void> {
    this.refreshSlotUntrusted = false;
    if (!this.untrustedMarkerMaybeStored) return;
    try {
      await this.storage.removeItem(await this.resolveUntrustedMarkerKey());
      this.untrustedMarkerMaybeStored = false;
    } catch {
    }
  }

  /**
   * Whether the refresh-token slot must not be presented: marked by this runtime, or by an earlier one (the stored
   * marker; an unreadable marker counts as set). A stored marker gets one more try at erasing the slot.
   */
  private async refreshSlotIsUntrusted(slot: string): Promise<boolean> {
    if (this.refreshSlotUntrusted) return true;
    let marked: boolean;
    try {
      const value: unknown = await this.storage.getItem(await this.resolveUntrustedMarkerKey());
      marked = typeof value === 'string' && value !== '';
    } catch {
      return true;
    }
    if (!marked) return false;
    this.refreshSlotUntrusted = true;
    this.untrustedMarkerMaybeStored = true;
    try {
      await this.storage.removeItem(slot);
      await this.storage.removeItem(await this.resolveUntrustedMarkerKey());
      this.untrustedMarkerMaybeStored = false;
    } catch {
    }
    return true;
  }

  /** The persisted bound `jkt` of the stored session; `null` when none is recorded; `'unreadable'` when storage cannot say. */
  private async readDpopBinding(): Promise<string | null | 'unreadable'> {
    const raw: unknown = await this.storage.getItem(await this.resolveDpopBindingKey());
    if (raw === null || raw === undefined) return null;
    if (typeof raw !== 'string') return 'unreadable';
    try {
      const jkt = (JSON.parse(raw) as { jkt?: unknown } | null)?.jkt;
      return typeof jkt === 'string' && jkt !== '' ? jkt : 'unreadable';
    } catch {
      return 'unreadable';
    }
  }

  private async removeDpopBinding(): Promise<void> {
    try {
      await this.storage.removeItem(await this.resolveDpopBindingKey());
    } catch {
    }
  }

  /**
   * The session ended: the DPoP binding is forgotten and the native key deleted, so a later session starts
   * with a new key. A key that cannot be deleted is reported, never retried silently.
   */
  private async dropDpopBinding(): Promise<void> {
    const dpop = this.dpopSession;
    if (dpop === undefined) return;
    dpop.end();
    await this.removeDpopBinding();
    try {
      await dpop.deleteKey();
    } catch {
      this.emitEvent?.({ type: 'dpop_refresh_failed', metadata: { code: 'auth/dpop_key_delete_failed' } });
    }
  }

  /** The recorded kind of the stored session, or `null` (none recorded, or unreadable). */
  private async readSessionKind(): Promise<SessionKind | null> {
    try {
      return sessionKindOf(await this.storage.getItem(await this.resolveSessionKindKey()));
    } catch {
      return null;
    }
  }

  /** Read and delete the recorded session kind. */
  private async takeSessionKind(): Promise<SessionKind | null> {
    const kind = await this.readSessionKind();
    try {
      await this.storage.removeItem(await this.resolveSessionKindKey());
    } catch {
    }
    return kind;
  }

  /** Read and delete the stored ID-token slot (the ID token, or the browser-sign-in marker). */
  private async takeIdToken(): Promise<{ value: string | null; unreadable: boolean }> {
    let key: string;
    try {
      key = await this.resolveIdTokenKey();
    } catch {
      return { value: null, unreadable: true };
    }
    let value: unknown = null;
    let unreadable = false;
    try {
      value = await this.storage.getItem(key);
    } catch {
      unreadable = true;
    }
    try {
      await this.storage.removeItem(key);
    } catch {
    }
    return { value: typeof value === 'string' && value !== '' ? value : null, unreadable };
  }

  /**
   * OpenID Connect Core §3.1.3.7: signed by the expected issuer, `aud` containing this client, not
   * expired (with `ID_TOKEN_CLOCK_TOLERANCE_SECONDS`), `azp` = this client when `aud` names more
   * than one party (and whenever present), `sub` = the user. `nonce` is not checked: the SDK sends
   * none (PKCE binds the code to this sign-in, and the ID token comes straight from the token endpoint).
   */
  private async verifyIdToken(idToken: string, userId: string): Promise<'verified' | 'refused' | 'keys_unavailable'> {
    if (this.expectedIssuer === '') return 'refused';
    if (!isCanonicalCompactJws(idToken)) return 'refused';
    try {
      const cache = await this.issuerKeys();
      const result = await cache.withKeyRotationRetry((keySet) =>
        jwtVerify(idToken, keySet, {
          issuer: this.expectedIssuer,
          audience: this.clientId,
          algorithms: [...ALLOWED_SIGNING_ALGORITHMS],
          requiredClaims: ['exp', 'sub'],
          clockTolerance: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
        }),
      );
      const { aud, azp, sub } = result.payload;
      if (Array.isArray(aud) && aud.length > 1 && azp === undefined) return 'refused';
      if (azp !== undefined && azp !== this.clientId) return 'refused';
      return sub === userId ? 'verified' : 'refused';
    } catch (err) {
      return err instanceof KeysExpiredError || err instanceof KeysUnavailableError || err instanceof JwksUnavailableError
        ? 'keys_unavailable'
        : 'refused';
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
   * End a session on the server, by its recorded kind: a client session by the RFC 7009 revocation
   * of its refresh token (at the issuer's `revocation_endpoint`, `client_id` in the body, the same
   * client the refresh grant authenticates as); a first-party session by `POST /v1/auth/logout` with
   * its access token (`DPoP` and a proof when the session is bound). Transient failures are retried;
   * the outcome says whether the server confirmed the end. A session stored without a recorded kind
   * (by an earlier SDK version) tries both ends and is ended when either confirms. A session that
   * cannot be ended (no refresh token or no access token for its kind, a refresh token that could not
   * be read) is `not_confirmed`, never `none`: `none` means no session was found.
   */
  private async endServerSession(input: {
    kind: SessionKind | null;
    refreshToken: string | null;
    accessToken: string | null;
    unreadable?: boolean;
  }): Promise<ServerSignOutOutcome> {
    const { kind, refreshToken, accessToken } = input;
    const notConfirmed = (code: 'INVALID_CONFIG' | 'PROVIDER_ERROR', message: string): ServerSignOutOutcome => ({
      serverSession: 'not_confirmed',
      serverError: { code, message },
    });
    if (input.unreadable === true && refreshToken === null && (kind === 'client' || accessToken === null)) {
      return notConfirmed('PROVIDER_ERROR', 'refresh_token_unreadable');
    }
    if (refreshToken === null && accessToken === null) return { serverSession: 'none' };
    if (kind === 'client') {
      if (refreshToken === null) return notConfirmed('INVALID_CONFIG', 'sign_out_refresh_token_missing');
      return this.withSignOutRetry(() => this.revokeOnce(refreshToken));
    }
    if (kind === 'first_party') {
      if (accessToken === null) return notConfirmed('INVALID_CONFIG', 'sign_out_access_token_missing');
      return this.withSignOutRetry(() => this.logoutOnce(accessToken));
    }
    const revoked = refreshToken === null ? null : await this.endServerSession({ kind: 'client', refreshToken, accessToken });
    const loggedOut = accessToken === null ? null : await this.endServerSession({ kind: 'first_party', refreshToken, accessToken });
    if (revoked?.serverSession === 'ended' || loggedOut?.serverSession === 'ended') return { serverSession: 'ended' };
    return loggedOut ?? revoked ?? { serverSession: 'none' };
  }

  private async revokeOnce(token: string, tokenTypeHint: 'refresh_token' | 'access_token' = 'refresh_token'): Promise<Response> {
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
    const bound = boundRequest();
    try {
      return await bound.guard(
        this.http.fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
          body: new URLSearchParams({ token, token_type_hint: tokenTypeHint, client_id: this.clientId }),
          signal: bound.signal,
        }),
      );
    } finally {
      bound.dispose();
    }
  }

  private async logoutOnce(accessToken: string): Promise<Response> {
    if (this.logoutEndpoint === undefined) {
      throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'logout_endpoint_missing' }, false);
    }
    const endpoint = this.logoutEndpoint;
    const dpop = this.dpopSession;
    if (dpop?.isBound === true) {
      let proof: string;
      try {
        const ath = base64url(await this.crypto.digestSha256(new TextEncoder().encode(accessToken)));
        proof = await dpop.resolveProof('POST', endpoint, { ath });
      } catch {
        throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'dpop_prover_unavailable' }, false);
      }
      return this.boundedLogoutFetch(endpoint, { Authorization: `DPoP ${accessToken}`, DPoP: proof, Accept: 'application/json' });
    }
    return this.boundedLogoutFetch(endpoint, { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' });
  }

  /** The logout request, ended at the request bound (10 s) like the revocation. */
  private async boundedLogoutFetch(endpoint: string, headers: Record<string, string>): Promise<Response> {
    const bound = boundRequest();
    try {
      return await bound.guard(this.http.fetch(endpoint, { method: 'POST', headers, signal: bound.signal }));
    } finally {
      bound.dispose();
    }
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
   * `issuer` must equal the expected one; the authorization, token, revocation and end-session
   * endpoints it names must be https (plain http only on localhost), or the document is refused whole.
   */
  private async issuerMetadata(): Promise<IssuerMetadata> {
    if (this.issuerMetadataCached) return this.issuerMetadataCached;
    if (this.expectedIssuer === '') {
      throw new SignOutAttemptError({ code: 'INVALID_CONFIG', message: 'issuer_missing' }, false);
    }
    const read = await readDiscoveryDocument(
      this.http,
      this.expectedIssuer,
      issuerDiscoveryUrls(this.expectedIssuer, discoveryOriginFor(this.expectedIssuer, this.deploymentBaseUrl)),
      DISCOVERY_ENDPOINT_FIELDS,
    );
    if (!read.ok) {
      throw new SignOutAttemptError(read.notFound ? { code: 'INVALID_CONFIG', message: 'discovery_unavailable' } : read.error, read.retryable);
    }
    const metadata: IssuerMetadata = {};
    for (const [name, field] of [
      ['revocation_endpoint', 'revocationEndpoint'],
      ['end_session_endpoint', 'endSessionEndpoint'],
      ['token_endpoint', 'tokenEndpoint'],
    ] as const) {
      const value = read.doc[name];
      if (typeof value === 'string' && !isEmptyRevocationEndpoint(name, value)) metadata[field] = value;
    }
    this.issuerMetadataCached = metadata;
    return metadata;
  }

  /**
   * The token endpoint of a client session's refresh: the configured one, otherwise the
   * `token_endpoint` of the expected issuer's discovery document. Names why there is none (the
   * document cannot be read or trusted, or names none) instead of guessing a URL.
   */
  private async resolveTokenEndpoint(): Promise<{ endpoint: string } | { error: AuthError }> {
    if (this.explicitTokenEndpoint !== undefined) return { endpoint: this.explicitTokenEndpoint };
    try {
      const metadata = await this.issuerMetadata();
      if (metadata.tokenEndpoint === undefined) return { error: { code: 'INVALID_CONFIG', message: 'token_endpoint_missing' } };
      return { endpoint: metadata.tokenEndpoint };
    } catch (err) {
      if (err instanceof SignOutAttemptError) return { error: err.authError };
      return { error: DISCOVERY_UNAVAILABLE };
    }
  }

  /**
   * End, best effort, tokens the server issued that this runtime will not keep (a refresh that
   * outlived its session, a response it cannot use): left alone they stay valid until they expire.
   */
  private async endIssuedTokens(response: OAuthTokenResponse, kind: SessionKind | null, refreshEpoch?: number): Promise<void> {
    const refreshToken = response.refresh_token || null;
    const accessToken = response.access_token || null;
    let outcome: ServerSignOutOutcome;
    if (kind === 'client') {
      const ended: ServerSignOutOutcome = { serverSession: 'ended' };
      const refreshEnd = refreshToken === null ? ended : await this.withSignOutRetry(() => this.revokeOnce(refreshToken));
      const accessEnd =
        accessToken === null ? ended : await this.withSignOutRetry(() => this.revokeOnce(accessToken, 'access_token'));
      outcome = refreshEnd.serverSession === 'ended' ? accessEnd : refreshEnd;
    } else {
      outcome = await this.endServerSession({ kind, refreshToken, accessToken });
    }
    if (refreshEpoch !== undefined) this.lateRefreshEnd = { epoch: refreshEpoch, outcome };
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
    kind: SessionKind | null,
  ): Promise<false> {
    if (source === 'sign_in') {
      this.lastSignInError = { code: 'SIGN_IN_FAILED', message };
      this.dispatch({ type: 'SIGN_IN_FAILED', error: this.lastSignInError });
    } else {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'unusable_token_response' } });
      await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message });
    }
    await this.endIssuedTokens(response, kind, source === 'sign_in' ? undefined : epoch);
    return false;
  }

  /**
   * The signing keys could not be fetched (offline, or a key set past its age that cannot be fetched
   * again): a network failure, not a refusal of the answer, so nothing it issued is ended. A sign-in
   * fails (`NETWORK_ERROR`, `signing_keys_unavailable`). A refresh or restore keeps the session: the refresh token the
   * answer rotated to replaces the consumed one in storage (presenting that one again would be a
   * reuse), the unverified access token is not used, and the refresh is retried as a network
   * failure. A rotated token that cannot be stored leaves no usable session: refused as before.
   */
  private async holdForUnavailableKeys(
    response: OAuthTokenResponse,
    source: 'sign_in' | 'refresh' | 'restore',
    epoch: number,
    kind: SessionKind | null,
  ): Promise<false> {
    if (source === 'sign_in') {
      this.lastSignInError = { code: 'NETWORK_ERROR', message: 'signing_keys_unavailable' };
      this.dispatch({ type: 'SIGN_IN_FAILED', error: this.lastSignInError });
      return false;
    }
    const rotated = response.refresh_token || null;
    if (rotated !== null) {
      let stored: boolean;
      try {
        stored = await this.withRefreshSlot(async (key) => {
          if (epoch !== this.sessionEpoch) return false;
          await this.storage.setItem(key, REFRESH_TOKEN_PREFIX + rotated, {
            keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY',
            requireAuthentication: this.biometricEnabled,
            authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
          });
          if (epoch === this.sessionEpoch) this.heldRefreshToken = rotated;
          await this.trustRefreshSlot();
          return true;
        });
      } catch {
        return this.rejectIssuedTokens(response, source, epoch, 'Refresh token could not be stored', kind);
      }
      if (!stored) {
        await this.endIssuedTokens(response, kind, epoch);
        return false;
      }
    }
    this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'signing_keys_unavailable' } });
    this.scheduleRetry({ code: 'REFRESH_FAILED', reason: 'network', message: 'signing_keys_unavailable' }, source === 'restore', epoch);
    return false;
  }

  /**
   * Clear after a refresh failure, unless the session the refresh was for has already ended or been
   * replaced: an answer about the old session never clears a newer one.
   */
  private async clearIfCurrent(epoch: number, error: AuthError): Promise<void> {
    if (epoch !== this.sessionEpoch) return;
    await this.endSession(error);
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

  /**
   * The expected issuer's key set, no older than `jwksTtlMs`: a set past that age is fetched again,
   * and when the fetch fails the old set is not used (`KeysExpiredError`).
   */
  private async issuerKeys(): Promise<JwksCache> {
    const cache = await this.getOrCreateJwksCache();
    await cache.getKeySet();
    const held = cache.peek();
    if (held === null || this.now() - held.fetchedAt >= this.jwksTtlMs) {
      throw new KeysExpiredError('keys_expired');
    }
    return cache;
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
      now: this.now,
      fetchJwks: async () => {
        const response = await fetchSigningKeyDocument(this.http, await this.currentJwksUri());
        if (!response.ok) {
          throw new KeysUnavailableError(`JWKS fetch failed: HTTP ${response.status}`);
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
    if (this.signOutsInProgress > 0) return false;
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
    let kind: SessionKind | null = null;
    let persistedBinding: string | null | 'unreadable' = null;
    let storageUnavailable = false as boolean;
    try {
      raw = await this.withRefreshSlot(async (key) => {
        storageUnavailable = true;
        kind = sessionKindOf(await this.storage.getItem(await this.resolveSessionKindKey()));
        persistedBinding = await this.readDpopBinding();
        if (await this.refreshSlotIsUntrusted(key)) return null;
        storageUnavailable = !this.biometricEnabled;
        const value = await this.storage.getItem(key, {
          requireAuthentication: this.biometricEnabled,
          authenticationPrompt: this.biometricEnabled ? this.biometricPrompt : undefined,
        });
        storageUnavailable = false;
        return value;
      });
    } catch {
      raw = null;
    }
    if (epoch !== this.sessionEpoch) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      return false;
    }

    if (this.refreshSlotUntrusted) raw = null;
    else if (storageUnavailable) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'storage_unavailable' } });
      return this.scheduleRetry({ code: 'REFRESH_FAILED', reason: 'storage_unavailable', message: 'storage_unavailable' }, opts.duringRestore ?? false, epoch);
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

    if (persistedBinding !== null && this.dpopSession?.isBound !== true) {
      const restored = this.dpopSession === undefined || persistedBinding === 'unreadable'
        ? ('key_changed' as const)
        : await this.dpopSession.restoreBound(persistedBinding);
      if (restored === 'prover_failed') {
        this.emitEvent?.({ type: 'dpop_refresh_failed', metadata: { code: 'auth/dpop_prover_unavailable' } });
        return this.scheduleRetry({ code: 'REFRESH_FAILED', reason: 'network', message: 'dpop_prover_unavailable' }, opts.duringRestore ?? false, epoch);
      }
      if (restored !== 'bound') {
        if (epoch !== this.sessionEpoch) return false;
        const reason = 'jkt_mismatch';
        this.emitEvent?.({ type: 'dpop_refresh_failed', metadata: { code: 'auth/dpop_key_lost', reason } });
        this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'dpop_key_lost' } });
        await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message: `dpop_key_lost:${reason}` });
        return false;
      }
    }

    let endpoint: string | undefined;
    if (kind === 'client') {
      const resolved = await this.resolveTokenEndpoint();
      if ('error' in resolved) {
        if (epoch !== this.sessionEpoch) return false;
        this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: resolved.error.code === 'INVALID_CONFIG' ? 'token_endpoint_unresolved' : 'discovery_unavailable' } });
        return this.scheduleRetry(resolved.error, opts.duringRestore ?? false, epoch);
      }
      endpoint = resolved.endpoint;
    } else if (kind === 'first_party') {
      endpoint = this.firstPartyRefreshEndpoint;
    }
    if (endpoint === undefined) {
      const message = kind === null ? 'session_kind_unknown' : 'refresh_endpoint_missing';
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: message } });
      await this.clearIfCurrent(epoch, { code: 'REFRESH_FAILED', reason: 'revoked', message });
      return false;
    }
    const firstPartyApiKey = kind === 'first_party' ? this.clientId : undefined;
    const offline = (await this.isOffline?.().catch(() => false)) === true;

    if (this.dpopSession?.isBound) {
      const dResult = await refreshWithDpop({
        http: this.http,
        tokenEndpoint: endpoint,
        refreshToken,
        clientId: this.clientId,
        ...(firstPartyApiKey !== undefined && { firstPartyApiKey }),
        dpopSession: this.dpopSession,
        ...(offline && { offline }),
      });
      if (!dResult.ok && dResult.error.outcomeUnknown === true && epoch === this.sessionEpoch) {
        this.emitEvent?.({ type: 'dpop_refresh_failed', metadata: { code: dResult.error.code } });
        await this.holdUntilAccessExpiry(epoch, dResult.error.cause ?? { code: 'REFRESH_FAILED', reason: 'revoked', message: dResult.error.message });
        return false;
      }
      if (!dResult.ok) {
        const endedMeanwhile = epoch !== this.sessionEpoch;
        const handled = await this.handleDpopRefreshFailure(dResult.error, opts.duringRestore ?? false, epoch);
        await this.endUnusableAnswer(dResult.unusableAnswerRefreshToken, dResult.unusableAnswerAccessToken, kind, epoch, endedMeanwhile);
        return handled;
      }
      return this.completeRefresh(dResult.tokens, opts.duringRestore ?? false, epoch, kind);
    }

    const outcome = await refreshWithOneImmediateRetry({
      send: () =>
        refreshAccessToken({
          http: this.http,
          tokenEndpoint: endpoint,
          refreshToken,
          clientId: this.clientId,
          ...(firstPartyApiKey !== undefined && { firstPartyApiKey }),
          ...(offline && { offline }),
        }),
      retryOnceTrigger: refreshRetryOnceTriggerOf,
      isSettled: isSettledRefreshResult,
      cancelled: isCancelledRefreshResult,
    });
    const result =
      outcome.uncertainAfter !== undefined
        ? { ok: false as const, error: refreshOutcomeUnknownError(outcome.uncertainAfter) }
        : outcome.result;

    if (!result.ok) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { code: result.error.code } });
      if (outcome.uncertainAfter !== undefined && epoch !== this.sessionEpoch) {
        this.lateRefreshEnd = {
          epoch,
          outcome: { serverSession: 'not_confirmed', serverError: { code: 'NETWORK_ERROR', message: 'refresh_outcome_unknown' } },
        };
      }
      if (outcome.uncertainAfter !== undefined && epoch === this.sessionEpoch) {
        await this.holdUntilAccessExpiry(epoch, result.error);
        return false;
      }
      if (this.isAuthError(result.error)) {
        const endedMeanwhile = epoch !== this.sessionEpoch;
        await this.clearIfCurrent(epoch, result.error);
        await this.endUnusableAnswer(
          'unusableAnswerRefreshToken' in result ? result.unusableAnswerRefreshToken : undefined,
          'unusableAnswerAccessToken' in result ? result.unusableAnswerAccessToken : undefined,
          kind,
          epoch,
          endedMeanwhile,
        );
        return false;
      }
      return this.scheduleRetry(result.error, opts.duringRestore ?? false, epoch);
    }

    return this.completeRefresh(result.tokens, opts.duringRestore ?? false, epoch, kind);
  }

  /**
   * A refresh whose outcome is unknown (sent, answer lost, one immediate retry did not settle it): the refresh token
   * is dropped so it can never be presented again, the access token serves until it expires, then the session ends
   * locally. With no live access token the session ends now.
   */
  private async holdUntilAccessExpiry(epoch: number, error: AuthError): Promise<void> {
    const remainingMs = this.accessToken !== null && this.expiresAtMs !== null ? this.expiresAtMs - this.now() : 0;
    if (remainingMs <= 0) {
      await this.clearIfCurrent(epoch, error);
      return;
    }
    let dropped = false;
    await this.withRefreshSlot(async (slot) => {
      if (epoch === this.sessionEpoch) dropped = await this.eraseRefreshSlot(slot);
    }).catch(() => undefined);
    if (!dropped && epoch === this.sessionEpoch) {
      await this.clearIfCurrent(epoch, error);
      return;
    }
    if (this.retryTimer) {
      this.clearTimeoutFn(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.expiryEndTimer) this.clearTimeoutFn(this.expiryEndTimer);
    this.expiryEndTimer = this.setTimeoutFn(() => {
      this.expiryEndTimer = null;
      void this.clearIfCurrent(epoch, error);
    }, remainingMs);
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
  private async completeRefresh(
    tokens: OAuthTokenResponse,
    duringRestore: boolean,
    epoch: number,
    kind: SessionKind | null,
  ): Promise<boolean> {
    if (epoch !== this.sessionEpoch) {
      this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      await this.endIssuedTokens(tokens, kind, epoch);
      return false;
    }
    const resumedRestore = this.restorePending;
    const accepted = await this.setTokens(tokens, duringRestore || resumedRestore ? 'restore' : 'refresh', epoch, {
      sessionKind: kind,
    });
    if (!accepted) {
      if (epoch !== this.sessionEpoch) {
        this.emitEvent?.({ type: 'refresh_failed', metadata: { reason: 'session_ended_during_refresh' } });
      }
      return false;
    }
    this.restorePending = false;
    this.restoreErrorShown = false;
    this.refreshAttempts = 0;
    this.lastRefreshError = null;
    this.emitEvent?.({ type: 'refresh_succeeded' });
    if (resumedRestore && this.currentUser && this.currentSession) {
      this.dispatch({ type: 'RESTORE_SUCCESS', user: this.currentUser, session: this.currentSession });
    }
    return true;
  }

  /**
   * End the refresh token of a 2xx refresh answer the SDK could not use (no access token), after the
   * local clear: the server rotated to it, so left alone it would stay valid until it expires. A
   * client session revokes it (RFC 7009) without waiting; when the session had already ended (a
   * sign-out waits for this refresh) the outcome is awaited and kept for that sign-out. A first-party
   * session cannot be ended without the access token the answer lacks; a body with no readable refresh
   * token sends nothing.
   */
  private async endUnusableAnswer(
    rotated: string | undefined,
    access: string | undefined,
    kind: SessionKind | null,
    epoch: number,
    endedMeanwhile: boolean,
  ): Promise<void> {
    if (rotated === undefined && access === undefined) return;
    const end = (async () => {
      if (kind !== 'client') {
        if (kind === 'first_party' && access === undefined) return;
        await this.endIssuedTokens({ access_token: access ?? '', token_type: '', expires_in: 0, ...(rotated !== undefined ? { refresh_token: rotated } : {}) }, kind, endedMeanwhile ? epoch : undefined);
        return;
      }
      if (rotated !== undefined) {
        await this.endIssuedTokens({ access_token: '', token_type: '', expires_in: 0, refresh_token: rotated }, kind, endedMeanwhile ? epoch : undefined);
      }
      if (access !== undefined) await this.withSignOutRetry(() => this.revokeOnce(access, 'access_token'));
    })();
    if (endedMeanwhile) await end;
    else void end.catch(() => undefined);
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
   * A refresh refused for the app's configuration (the publishable key, on the Bearer or the
   * DPoP-bound path): definitive for the configuration, nothing about the session, which is kept.
   * The app sees the error as it is (`INVALID_CONFIG` with its status and code); no backoff retry
   * of a key that will be refused again — the next foreground, reconnect or `getToken()` tries once
   * more.
   */
  private holdForConfigError(error: AuthError, duringRestore: boolean): boolean {
    if (this.retryTimer) {
      this.clearTimeoutFn(this.retryTimer);
      this.retryTimer = null;
    }
    this.refreshAttempts = 0;
    this.lastRefreshError = error;
    if (duringRestore) this.restorePending = true;
    if (!this.restorePending) this.dispatch({ type: 'REFRESH_NETWORK_ERROR', error });
    else this.reportPendingRestoreFailure(error);
    return false;
  }

  /** A failure of a pending restore that already showed the app an error replaces that error. */
  private reportPendingRestoreFailure(error: AuthError): void {
    if (this.restoreErrorShown) this.dispatch({ type: 'RESTORE_FAILED', error });
  }

  /**
   * Back off and retry a transient refresh failure. The session is never cleared here: when the
   * budget is spent the typed transient error is surfaced (state `offline_stale` when signed in)
   * and the stored refresh token waits for the next foreground / reconnect / `getToken()`.
   */
  private scheduleRetry(error: AuthError, duringRestore: boolean, epoch: number): boolean {
    if (epoch !== this.sessionEpoch) return false;
    if (error.code === 'INVALID_CONFIG') return this.holdForConfigError(error, duringRestore);
    if (error.code === 'CODE_EXCHANGE_FAILED') return this.holdForConfigError(toTransientError(error), duringRestore);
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
      } else {
        this.reportPendingRestoreFailure(transient);
      }
      return false;
    }
    this.refreshAttempts++;
    this.emitEvent?.({ type: 'network_retry', metadata: { delayMs: delay, attempt: this.refreshAttempts } });
    if (!restoring) {
      this.dispatch({ type: 'REFRESH_NETWORK_ERROR', error: transient });
    } else {
      this.reportPendingRestoreFailure(transient);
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
 * `REFRESH_FAILED` + `'network'` (or `'storage_unavailable'`), keeping the HTTP status, OAuth `error` and `Retry-After`.
 */
function toTransientError(error: AuthError): AuthError {
  if (error.code === 'REFRESH_FAILED' && (error.reason === 'network' || error.reason === 'storage_unavailable')) return error;
  return {
    code: 'REFRESH_FAILED',
    reason: 'network',
    message: getErrorMessage(error),
    ...('status' in error && error.status !== undefined && { status: error.status }),
    ...('oauthError' in error && typeof error.oauthError === 'string' && { oauthError: error.oauthError }),
    ...(error.requestId !== undefined && { requestId: error.requestId }),
  };
}
