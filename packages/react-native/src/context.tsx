/**
 * `<RakomiProvider>` — RN context provider.
 *
 * Owns:
 * - The frozen `NativeAuthAdapter`.
 * - The auth-machine snapshot (`@rakomi/sdk-core` `MachineSnapshot`).
 * - The HTTP client.
 * - The `TokenRuntime` — drives the FSM, manages refresh + storage.
 * - Deep-link callback subscription (single-use, idempotent).
 * - AppState listener (debounced 300ms) for
 * foreground refresh, with single in-flight Promise dedup.
 * - Network connectivity listener for online/offline transitions.
 *
 * Hooks read from this context — they're thin wrappers.
 */

'use client';

import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useMemo,
  useReducer,
  useRef,
} from 'react';

import type {
  AuthError,
  AuthEvent,
  AuthMachineState,
  AuthorizationEndpointCache,
  HttpClient,
  Locale,
  MachineAction,
  MachineSnapshot,
  OAuthTokenResponse,
  TokenResult,
  Translations,
  UserResource,
} from '@rakomi/sdk-core';
import {
  createAuthorizationEndpointCache,
  createTranslator,
  EventLog,
  INITIAL_SNAPSHOT,
  isSignedIn as projectionIsSignedIn,
  redirectUriShapeError,
  reduce,
} from '@rakomi/sdk-core';

import { type CeremonyLock, createCeremonyLock } from './internal/ceremony-lock.js';
import { createDpopSession, type DpopSession } from './internal/dpop-session.js';
import { createRnHttpClient } from './internal/http-client.js';
import {
  MAX_OFFLINE_MAX_AGE_MS,
  RAKOMI_PLATFORM_AUDIENCE_DEFAULT,
  type SignInSubmitResult,
  TokenRuntime,
  type VerifyAccessTokenResult,
} from './internal/token-runtime.js';
import { createDefaultExpoAdapter } from './native/expo-adapter.js';
import type { NativeAuthAdapter, TokenCache } from './native/types.js';
import { endBrowserLogin, type SignOutOptions, type SignOutResult } from './oauth/end-session.js';
import { nativeRedirectUriError } from './oauth/native-redirect.js';

export interface RakomiProviderProps {
  /** Tenant publishable key — used to derive base URL + tenant ID. */
  publishableKey: string;
  /** API base URL. Required if `publishableKey` is dev/local. */
  baseUrl?: string;
  /**
   * The issuer of your environment: the exact `iss` its tokens carry (for example
   * `https://api.rakomi.com/t/tn_…`, or your custom domain). Required, with no default: every
   * environment is its own issuer with its own signing keys. Offline token verification reads the
   * keys from this issuer's discovery document and rejects a token whose `iss` differs. Must be an
   * absolute `https` URL (`http` only on localhost).
   */
  issuer: string;
  /**
   * The expected `aud` of your environment's access tokens. Default `https://api.rakomi.com`, the
   * platform audience; set it when your tokens carry another one (for example a sandbox environment's).
   * A token must carry `aud` naming this value; one without `aud` is refused.
   */
  audience?: string;
  /**
   * OAuth callback URI (RFC 8252). Recommended: a claimed `https` URI (§7.2, e.g.
   * `https://app.example.com/oauth/callback`) served as a Universal Link (iOS 17.4+) and an Android
   * App Link — the app proves it owns the domain, so the server may reuse the user's stored consent
   * instead of showing the consent screen at every sign-in. Otherwise a reverse-DNS private-use
   * scheme (§7.1, e.g. `com.example.app:/callback`), for which the consent screen shows every time.
   */
  redirectUri: string;
  /** Override the default Expo adapter. Bare-RN consumers MUST supply this. */
  nativeAdapter?: NativeAuthAdapter;
  /** Sugar override: replace only storage in the default adapter. */
  tokenCache?: TokenCache;
  /** Enable biometric gate before reading refresh tokens. */
  biometric?: boolean;
  /** When `biometric: true`, disable device passcode fallback. Default false. */
  biometricStrict?: boolean;
  /** Localized prompt for biometric reads. */
  biometricPrompt?: string;
  /**
   * Run the sign-in browser as an ephemeral session (`ASWebAuthenticationSession`
   * `prefersEphemeralWebBrowserSession` on iOS). Default true: no cookies shared with Safari and no
   * iOS "wants to use … to sign in" prompt; the hosted login does not remember the user between
   * sign-ins. Applied to every browser sign-in `<SignIn>` starts.
   *
   * With `false` the browser keeps the hosted login's cookie, so `signOut()` also opens the
   * issuer's `end_session_endpoint` (RP-initiated logout) and returns to `postLogoutRedirectUri`.
   * On Android the browser tab shares the browser's cookies whatever this says, so `signOut()`
   * ends the browser login there in both modes.
   */
  browserPreferEphemeralSession?: boolean;
  /**
   * Where the hosted logout page returns the browser after `signOut()` ends the browser login (only
   * with `browserPreferEphemeralSession: false`). Must be registered on the OAuth client as a
   * post-logout redirect URI; same rules as `redirectUri`. Default: `redirectUri`.
   */
  postLogoutRedirectUri?: string;
  /** How long `signOut()` waits for the logout page to return to the app. Default 30 000 ms. */
  endSessionTimeoutMs?: number;
  /**
   * How long, in seconds, the issuer's signing keys fetched for offline token verification
   * (`useVerifyAccessToken()`) stay usable. Older keys are fetched again; while they cannot be
   * (offline), no token verifies. Default 86 400 (24 hours); values above 604 800 (7 days) are capped
   * at 7 days. Must be a positive finite number.
   */
  offlineMaxAgeSeconds?: number;
  /** opt-out of automatic deep-link handling. */
  deepLinkAutoHandle?: boolean;
  /** Typed event bus. Consumer wires telemetry. */
  onEvent?: (event: AuthEvent) => void;
  /** i18n locale. Default 'en'. */
  locale?: Locale;
  /** Translation overrides — merged onto locale dictionary. */
  translations?: Partial<Translations>;
  /** Override the OAuth token endpoint. Default: `<baseUrl>/oauth/token`. */
  tokenEndpoint?: string;
  /** Tenant identifier for storage-key derivation. Defaults to `publishableKey`. */
  tenantId?: string;
  children: ReactNode;
}

interface RakomiContextValue {
  publishableKey: string;
  baseUrl: string;
  /** `RakomiProviderProps.issuer`, trimmed. */
  issuer: string;
  redirectUri: string;
  /** `RakomiProviderProps.browserPreferEphemeralSession`, default true. */
  browserPreferEphemeralSession: boolean;
  adapter: NativeAuthAdapter;
  http: HttpClient;
  /**
   * Resolves the REAL `authorization_endpoint` a top-level browser navigation must target — the
   * issuer's routing host (`baseUrl`) is not always the host that renders the hosted login UI.
   * `<SignIn>`/`startSocialSignIn` callers MUST resolve this before building the authorize URL; a
   * plain `${baseUrl}/oauth/authorize` string is a JSON API response, not a login form.
   */
  authorizationEndpointCache: AuthorizationEndpointCache;
  snapshot: MachineSnapshot;
  state: AuthMachineState;
  isSignedIn: boolean;
  user: UserResource | null;
  events: EventLog;
  locale: Locale;
  translate: ReturnType<typeof createTranslator>;
  dispatch: (action: MachineAction) => void;
  /**
   * Sign-out: clears the device first, then ends the session on the server (retried) and, with a
   * persistent browser, the hosted login; the result says which ends were confirmed.
   */
  signOut: (options?: SignOutOptions) => Promise<SignOutResult>;
  /** `useVerifyAccessToken()` delegates here — offline verification against the configured issuer. */
  verifyAccessToken: (token: string) => Promise<VerifyAccessTokenResult>;
  /** `useAuth().getToken` delegates here — reads in-memory access token, refreshes if stale. */
  getToken: () => Promise<TokenResult>;
  /**
 * Issue a one-time submit nonce — required to call `submitOAuthTokens`.
 * gates the consumer-facing tokens-write surface.
 */
  beginAuthFlow: () => Promise<string>;
  /**
 * Submit OAuth tokens after `startSocialSignIn` (or password / magic-link / email-OTP) completes.
 * Persists refresh token, decodes user/session, dispatches `SIGN_IN_SUCCESS`. Resolves `{ ok: false }`
 * when nothing was stored (the tokens were refused, e.g. an ID token that fails verification): the
 * sign-in failed and must not be reported as a success. `browserSignIn`: the tokens come from a
 * browser sign-in (`startSocialSignIn`), whose hosted login sign-out also ends.
 *
 * requires a `nonce` previously issued by `beginAuthFlow`. Without it,
 * the runtime dispatches `SIGN_IN_FAILED` with `CSRF_MISMATCH` and the tokens are NOT persisted.
 */
  submitOAuthTokens: (
    tokens: OAuthTokenResponse,
    nonce: string,
    options?: { browserSignIn?: boolean },
  ) => Promise<SignInSubmitResult>;
  /**
 * Session-scoped DPoP binding handle,
 * auto-constructed when the adapter exposes a `dpopProver`. Pass it to
 * `startSocialSignIn({ dpopSession })` so a proof is attached at issuance
 * — the SAME handle is wired into the runtime, so every refresh
 * re-presents the bound key. `undefined` when the adapter has no native prover.
 */
  dpopSession?: DpopSession;
  passkeyCeremonyLock: CeremonyLock;
}

const RakomiContext = createContext<RakomiContextValue | null>(null);

const APP_STATE_DEBOUNCE_MS = 300;

function assertIssuer(issuer: unknown): string {
  let parsed: URL | null = null;
  if (typeof issuer === 'string' && issuer.trim() !== '') {
    try {
      parsed = new URL(issuer.trim());
    } catch {
      parsed = null;
    }
  }
  const loopback = parsed !== null && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (parsed === null || !(parsed.protocol === 'https:' || (parsed.protocol === 'http:' && loopback))) {
    throw new Error(
      '[Rakomi] issuer is required: pass the issuer of your environment (the exact `iss` of its tokens, ' +
        'an absolute https URL such as https://api.rakomi.com/t/tn_…). There is no default issuer.',
    );
  }
  return (issuer as string).trim();
}

/** `offlineMaxAgeSeconds` in milliseconds: default 24 h, capped at 7 days; anything else is refused. */
function offlineMaxAgeMs(seconds: unknown): number | undefined {
  if (seconds === undefined) return undefined;
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) {
    throw new Error('[Rakomi] offlineMaxAgeSeconds must be a positive number of seconds (at most 604800, 7 days).');
  }
  return Math.min(seconds * 1000, MAX_OFFLINE_MAX_AGE_MS);
}

/** `audience`, trimmed; the platform audience when absent; anything but a non-blank string is refused. */
function resolveAudience(audience: unknown): string {
  if (audience === undefined) return RAKOMI_PLATFORM_AUDIENCE_DEFAULT;
  if (typeof audience !== 'string' || audience.trim() === '') {
    throw new Error('[Rakomi] audience must be a non-empty string (default https://api.rakomi.com).');
  }
  return audience.trim();
}

function assertPostLogoutRedirectUri(uri: string | undefined): void {
  if (uri === undefined) return;
  const reason = nativeRedirectUriError(uri) ?? redirectUriShapeError(uri);
  if (reason !== undefined) {
    throw new Error(`[Rakomi] postLogoutRedirectUri "${uri}" cannot be used: ${reason}`);
  }
}

export function RakomiProvider(props: RakomiProviderProps): ReactNode {
  const issuer = assertIssuer(props.issuer);
  assertPostLogoutRedirectUri(props.postLogoutRedirectUri);
  const jwksTtlMs = offlineMaxAgeMs(props.offlineMaxAgeSeconds);
  const audience = resolveAudience(props.audience);
  const adapter = useMemo<NativeAuthAdapter>(() => {
    const built = props.nativeAdapter ?? createDefaultExpoAdapter({ tokenCache: props.tokenCache });
    return Object.freeze(built);
  }, [props.nativeAdapter, props.tokenCache]);

  const http = useMemo(() => createRnHttpClient({ baseUrl: props.baseUrl }), [props.baseUrl]);

  const authorizationEndpointCache = useMemo(
    () =>
      createAuthorizationEndpointCache({
        fetchDiscoveryDocument: async () => {
          const response = await http.fetch('/.well-known/openid-configuration', {
            method: 'GET',
            headers: { Accept: 'application/json' },
          });
          if (!response.ok) {
            throw new Error(`discovery fetch failed: HTTP ${response.status}`);
          }
          return response.json();
        },
      }),
    [http],
  );

  const events = useMemo(() => new EventLog(props.onEvent), [props.onEvent]);

  const [snapshot, dispatch] = useReducer(reduce, INITIAL_SNAPSHOT);

  const passkeyCeremonyLock = useRef<CeremonyLock>(createCeremonyLock()).current;

  const translate = useMemo(
    () => createTranslator(props.locale ?? 'en', props.translations),
    [props.locale, props.translations],
  );

  const dpopSession = useMemo<DpopSession | undefined>(() => {
    if (!adapter.dpopProver) return undefined;
    return createDpopSession({
      prover: adapter.dpopProver,
      baseUrl: props.baseUrl ?? '',
      onDowngrade: () => {
        events.push({ type: 'sign_in_failed', severity: 'security', metadata: { reason: 'dpop_downgrade' } });
      },
    });
  }, [adapter, props.baseUrl, events]);

  const runtime = useMemo(() => {
    const tokenEndpoint = props.tokenEndpoint
      ?? `${(props.baseUrl ?? '').replace(/\/$/, '')}/oauth/token`;
    return new TokenRuntime({
      clientId: props.publishableKey,
      tenantId: props.tenantId ?? props.publishableKey,
      tokenEndpoint,
      baseUrl: props.baseUrl,
      expectedIssuer: issuer,
      expectedAudience: audience,
      jwksTtlMs,
      storage: adapter.storage,
      http,
      crypto: adapter.crypto,
      biometric: adapter.biometric,
      biometricEnabled: props.biometric ?? false,
      biometricStrict: props.biometricStrict ?? false,
      biometricPrompt: props.biometricPrompt ?? 'Authenticate to continue',
      dispatch,
      dpopSession,
      onEvent: ({ type, metadata }) => {
        if (type === 'biometric_failed') {
          events.push({ type: 'biometric_failed', severity: 'warning', metadata });
        } else if (type === 'network_retry') {
          events.push({ type: 'network_retry', severity: 'warning', metadata });
        } else if (type === 'refresh_started') {
          events.push({ type: 'refresh_started', severity: 'info', metadata });
        } else if (type === 'refresh_succeeded') {
          events.push({ type: 'refresh_succeeded', severity: 'info', metadata });
        } else if (type === 'refresh_failed') {
          events.push({ type: 'refresh_failed', severity: 'warning', metadata });
        }
      },
    });
  }, [adapter, http, props.publishableKey, props.tenantId, props.baseUrl, issuer, audience, jwksTtlMs, props.tokenEndpoint, props.biometric, props.biometricStrict, props.biometricPrompt, events, dpopSession]);

  const restoreStarted = useRef(false);
  useEffect(() => {
    if (!restoreStarted.current) {
      restoreStarted.current = true;
      void runtime.restore();
    }
    return () => runtime.destroy();
  }, [runtime]);

  const debounceTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    const sub = adapter.appLifecycle.addStateChangeListener((next) => {
      if (next !== 'active') return;
      if (debounceTimer.current) clearTimeout(debounceTimer.current);
      debounceTimer.current = setTimeout(() => {
        events.push({ type: 'app_state_foreground', severity: 'info' });
        void runtime.refreshOnForeground();
      }, APP_STATE_DEBOUNCE_MS);
    });
    return () => {
      sub.remove();
      if (debounceTimer.current) clearTimeout(debounceTimer.current);
    };
  }, [adapter, events, runtime]);

  useEffect(() => {
    const bg = adapter.backgroundTask;
    if (!bg) return undefined;
    let unregister: (() => Promise<void>) | null = null;
    void (async () => {
      try {
        const ok = await bg.isAvailable();
        if (!ok) return;
        unregister = await bg.register(async () => {
          await runtime.refreshOnForeground();
        });
      } catch {
      }
    })();
    return () => {
      if (unregister) void unregister().catch(() => undefined);
    };
  }, [adapter, runtime]);

  useEffect(() => {
    const sub = adapter.connectivity.addListener((isConnected) => {
      if (isConnected) {
        events.push({ type: 'offline_queue_drained', severity: 'info' });
        dispatch({ type: 'BACK_ONLINE' });
        void runtime.refreshOnForeground();
      } else {
        dispatch({ type: 'OFFLINE_STALE' });
      }
    });
    return () => sub.remove();
  }, [adapter, events, runtime]);

  useEffect(() => {
    if (props.deepLinkAutoHandle === false) return undefined;
    const sub = adapter.deepLink.addListener(() => {
      events.push({ type: 'deep_link_received', severity: 'info' });
    });
    void adapter.deepLink.getInitialUrl().then((url) => {
      if (url) {
        events.push({ type: 'deep_link_received', severity: 'info', metadata: { coldStart: true } });
      }
    }).catch(() => undefined);
    return () => sub.remove();
  }, [adapter, events, props.deepLinkAutoHandle]);

  const ephemeral = props.browserPreferEphemeralSession ?? true;
  const postLogoutRedirectUri = props.postLogoutRedirectUri ?? props.redirectUri;
  const endSessionTimeoutMs = props.endSessionTimeoutMs ?? 30_000;
  const signOut = useMemo(
    () => async (options?: SignOutOptions): Promise<SignOutResult> => {
      events.push({ type: 'signed_out', severity: 'info' });
      const outcome = await runtime.signOut();
      const server: Pick<SignOutResult, 'serverSession' | 'serverError'> =
        outcome.serverSession === 'not_confirmed'
          ? { serverSession: 'not_confirmed', serverError: outcome.serverError }
          : { serverSession: outcome.serverSession };
      if (options?.endBrowserSession === false) return { ...server, browserSession: 'not_requested' };
      if (outcome.serverSession === 'none' || !outcome.browserSignIn) return { ...server, browserSession: 'not_needed' };
      if (ephemeral && (await adapter.browser.ephemeralSessionGuaranteed?.()) === true) {
        return { ...server, browserSession: 'not_needed' };
      }
      const endpoint = await runtime.resolveEndSessionEndpoint();
      if (!endpoint.ok) return { ...server, browserSession: 'not_ended', browserReason: endpoint.reason };
      const reason = await endBrowserLogin({
        adapter,
        endSessionEndpoint: endpoint.endpoint,
        idToken: outcome.idToken,
        clientId: props.publishableKey,
        postLogoutRedirectUri,
        timeoutMs: endSessionTimeoutMs,
      });
      return reason === undefined
        ? { ...server, browserSession: 'ended' }
        : { ...server, browserSession: 'not_ended', browserReason: reason };
    },
    [events, runtime, adapter, ephemeral, postLogoutRedirectUri, endSessionTimeoutMs, props.publishableKey],
  );

  const getToken = useMemo(() => () => runtime.getToken(), [runtime]);

  const verifyAccessToken = useMemo(() => (token: string) => runtime.verifyAccessToken(token), [runtime]);

  const submitOAuthTokens = useMemo(
    () => async (tokens: OAuthTokenResponse, nonce: string, options?: { browserSignIn?: boolean }): Promise<SignInSubmitResult> => {
      if (!runtime.validateSubmitNonce(nonce)) {
        const error: AuthError = { code: 'CSRF_MISMATCH', message: 'Submit nonce missing or expired' };
        events.push({ type: 'sign_in_failed', severity: 'security', error });
        dispatch({ type: 'SIGN_IN_FAILED', error });
        return { ok: false, error };
      }
      return runtime.submitSignIn(tokens, options);
    },
    [runtime, events],
  );

  const beginAuthFlow = useMemo(() => () => runtime.beginAuthFlow(), [runtime]);

  const value = useMemo<RakomiContextValue>(
    () => ({
      publishableKey: props.publishableKey,
      baseUrl: props.baseUrl ?? '',
      issuer,
      redirectUri: props.redirectUri,
      browserPreferEphemeralSession: props.browserPreferEphemeralSession ?? true,
      adapter,
      http,
      authorizationEndpointCache,
      snapshot,
      state: snapshot.state,
      isSignedIn: projectionIsSignedIn(snapshot),
      user: snapshot.user,
      events,
      locale: props.locale ?? 'en',
      translate,
      dispatch,
      signOut,
      getToken,
      verifyAccessToken,
      submitOAuthTokens,
      passkeyCeremonyLock,
      beginAuthFlow,
      dpopSession,
    }),
    [adapter, http, authorizationEndpointCache, snapshot, events, props.publishableKey, props.baseUrl, issuer, props.redirectUri, props.browserPreferEphemeralSession, props.locale, translate, signOut, getToken, verifyAccessToken, submitOAuthTokens, beginAuthFlow, dpopSession, passkeyCeremonyLock],
  );

  return <RakomiContext.Provider value={value}>{props.children}</RakomiContext.Provider>;
}

/** Internal hook — read the live RakomiContextValue. Throws if not inside a provider. */
export function useRakomiContext(): RakomiContextValue {
  const ctx = useContext(RakomiContext);
  if (!ctx) {
    throw new Error('useRakomi*() must be called inside a <RakomiProvider>.');
  }
  return ctx;
}
