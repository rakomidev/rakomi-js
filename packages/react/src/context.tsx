'use client';

/**
 * RakomiContext & RakomiProvider — React context for @rakomi/react.
 *
 * "use client" directive required for Next.js App Router.
 * All browser API access is guarded (typeof window !== 'undefined').
 *
 * Security invariants:
 * - baseUrl HTTPS validation (rejects http:// on non-localhost)
 * - returnTo MUST be a same-origin relative path — prevents open redirect
 * - OAuth state validated BEFORE code exchange (CSRF protection)
 * - Code exchange is deduplicated via useRef StrictMode guard
 * - URL cleaned via replaceState BEFORE exchange (prevents replay on refresh)
 * - signOut: local clear first, then the server end by the session's kind (RFC 7009 revocation at the
 *   issuer's discovered revocation_endpoint for a hosted-login session, /v1/auth/logout for a
 *   first-party one, both retried) and the hosted login (RP-initiated logout, state checked on return)
 * - credentials: 'omit' on all fetch calls
 */

import React, {
  createContext,
  useContext,
  useEffect,
  useRef,
  useSyncExternalStore,
} from 'react';

import {
  AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
  authenticationRequestParameters,
  authTimeMaxAgeFailure,
  canonicalResourceIndicator,
  decodeJwtPayload,
  idTokenNonceMatches,
  redirectUriShapeError,
  RESOURCE_INDICATOR_REFUSAL,
} from '@rakomi/sdk-core';
import { RAKOMI_PLATFORM_AUDIENCE } from './_inlined-symbols.js';

import { AppearanceContext } from './appearance.js';
import { EventLog } from './event-log.js';
import type { Locale } from './i18n/types.js';
import { sdkFetch } from './lib/fetch-client.js';
import { anonymousSignIn } from './oauth/anonymous-signin.js';
import { AuthConfigManager } from './oauth/auth-config.js';
import { buildAuthorizeUrl } from './oauth/authorize.js';
import { type CallbackIssFailure, callbackIssFailure, type CallbackRepeatFailure, callbackRepeatFailure } from './oauth/callback-iss.js';
import { directSignIn } from './oauth/direct-auth.js';
import { parseOAuthCallbackError } from './oauth/errors.js';
import {
  type AccessTokenVerifier,
  createAccessTokenVerifier,
  createIdTokenVerifier,
  createIssuerKeys,
  type IdTokenVerifier,
} from './oauth/id-token.js';
import { pendingMaxAgeEntry, pendingMaxAgeFor, pendingNonceEntry, pendingNonceFor, pendingResourceEntry, pendingResourceFor } from './oauth/pending-max-age.js';
import { generatePKCE } from './oauth/pkce.js';
import { REFUSED_SIGN_IN_REVOKE_WAIT_MS, settledWithin } from './oauth/refused-sign-in.js';
import {
  buildEndSessionUrl,
  createIssuerMetadataSource,
  endServerSession,
  generateLogoutState,
  issuerEndpoint,
  type IssuerEndpointResult,
  type IssuerMetadataSource,
  type ServerSignOutOutcome,
  type SessionKind,
  SignOutAttemptError,
  type SignOutOptions,
  type SignOutResult,
} from './oauth/sign-out.js';
import { generateNonce, generateState } from './oauth/state.js';
import { exchangeCode } from './oauth/token.js';
import { resolveStorage } from './storage.js';
import { TabSync } from './tab-sync.js';
import { TokenManager } from './token-manager.js';
import type { AuthError, AuthState, OAuthTokenResponse, RakomiProviderProps, SignInOptions, SignInResult } from './types.js';
import { isSameOriginPath } from './utils/safe-url.js';

const DEFAULT_BASE_URL = 'https://api.rakomi.com';

/**
 * Internal context — provides baseUrl, clientId, redirectUrl, and completeSignIn to pre-built components.
 * Not part of public API — components access via useRakomiInternals() internal hook.
 */
export interface RakomiInternals {
  baseUrl: string;
  clientId: string;
  redirectUrl: string;
  completeSignIn: (tokens: OAuthTokenResponse) => Promise<void>;
  emitEvent: (event: Omit<import('./types.js').AuthEvent, 'timestamp' | 'tabId'>) => void;
  setPersistence: (persistence: 'session' | 'local') => Promise<void>;
  brandingOverride?: Partial<import('./types.js').BrandingConfig>;
}

function oauthStateKey(clientId: string): string {
  return `rakomi:${clientId}:oauth_state`;
}

/** The `state` of an RP-initiated logout in progress (sessionStorage, single-use). */
function logoutStateKey(clientId: string): string {
  return `rakomi:${clientId}:logout_state`;
}

/**
 * Constant-time string comparison — prevents timing side-channel on OAuth state.
 * JavaScript's === short-circuits on first mismatch, leaking partial timing information.
 * This implementation runs in O(n) regardless of where characters differ.
 */
function timeSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

/**
 * An absolute https URL with a host (plain http only on localhost), compared with the `iss` of the
 * tokens as written: a trailing `/` is refused, since no Rakomi issuer carries one and every
 * sign-in would then fail its issuer check.
 */
function isUsableIssuer(raw: string): boolean {
  if (raw === '' || raw.endsWith('/')) return false;
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:') return url.hostname !== '';
    return url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

function getViteEnv(): Record<string, string> {
  try {
    return ((import.meta as unknown as { env?: Record<string, string> }).env) ?? {};
  } catch { return {}; }
}

function getNextEnv(): Record<string, string | undefined> {
  try {
    const g = globalThis as unknown as { process?: { env?: Record<string, string | undefined> } };
    return g.process?.env ?? {};
  } catch { return {}; }
}

function getEnvClientId(): string | undefined {
  const vite = getViteEnv();
  if (vite['VITE_RAKOMI_CLIENT_ID']) return vite['VITE_RAKOMI_CLIENT_ID'];
  const next = getNextEnv();
  if (next['NEXT_PUBLIC_RAKOMI_CLIENT_ID']) return next['NEXT_PUBLIC_RAKOMI_CLIENT_ID'];
  return undefined;
}

function getEnvBaseUrl(): string | undefined {
  const vite = getViteEnv();
  if (vite['VITE_RAKOMI_BASE_URL']) return vite['VITE_RAKOMI_BASE_URL'];
  const next = getNextEnv();
  if (next['NEXT_PUBLIC_RAKOMI_BASE_URL']) return next['NEXT_PUBLIC_RAKOMI_BASE_URL'];
  return undefined;
}

export const RakomiContext = createContext<AuthState | undefined>(undefined);
export const AuthConfigManagerContext = createContext<AuthConfigManager | null>(null);
export const RakomiLocaleContext = createContext<Locale | undefined>(undefined);
export const RakomiTranslationsContext = createContext<
  Partial<import('./i18n/types.js').Translations> | undefined
>(undefined);
export const RakomiColorSchemeContext = createContext<'light' | 'dark' | 'auto' | undefined>(undefined);
export const RakomiInternalsContext = createContext<RakomiInternals | null>(null);

export function RakomiProvider(props: RakomiProviderProps): React.ReactElement {
  const {
    children,
    persistence = 'session',
    storage: customStorage,
    initialState,
    onRedirectCallback,
    onAuthEvent,
    sessionTimeout,
    expiringThresholdMinutes,
  } = props;

  const clientId = props.clientId ?? getEnvClientId();
  const baseUrl = props.baseUrl ?? getEnvBaseUrl() ?? DEFAULT_BASE_URL;
  const redirectUrl =
    props.redirectUrl ??
    (typeof window !== 'undefined'
      ? `${window.location.origin}/oauth/callback`
      : undefined);

  const issuer = props.issuer?.trim() ?? '';
  const resource = props.resource?.trim() === '' ? undefined : props.resource?.trim();
  const canonicalResource = resource === undefined ? undefined : canonicalResourceIndicator(resource);
  const audience =
    props.audience === undefined ? (canonicalResource ?? RAKOMI_PLATFORM_AUDIENCE) : String(props.audience).trim();
  const postLogoutRedirectUrl = props.postLogoutRedirectUrl ?? redirectUrl;

  const parentContext = useContext(RakomiContext);
  if (parentContext !== undefined && getNextEnv()['NODE_ENV'] !== 'production') {
    console.warn('[Rakomi] Nested <RakomiProvider> detected. Remove the inner provider.');
  }

  if (!clientId) {
    throw new Error(
      '[Rakomi] clientId is required. Pass it as a prop or set VITE_RAKOMI_CLIENT_ID / NEXT_PUBLIC_RAKOMI_CLIENT_ID.',
    );
  }

  if (!isUsableIssuer(issuer)) {
    throw new Error(
      '[Rakomi] issuer is required: the exact `iss` of your environment\'s tokens (an https URL without a trailing slash, http only on localhost).',
    );
  }

  if (resource !== undefined && canonicalResource === undefined) {
    throw new Error(`[Rakomi] resource ${RESOURCE_INDICATOR_REFUSAL}`);
  }

  if (audience === '') {
    throw new Error('[Rakomi] audience must be a non-empty string (default: the platform audience).');
  }

  if (!/^[a-zA-Z0-9_-]{1,128}$/.test(clientId)) {
    throw new Error('[Rakomi] clientId contains invalid characters. Must match /^[a-zA-Z0-9_-]{1,128}$/.');
  }

  const signOutDepsRef = useRef<{
    key: string;
    metadata: IssuerMetadataSource;
    verifyIdToken: IdTokenVerifier;
    verifyAccessToken: AccessTokenVerifier;
  } | null>(null);
  const signOutDepsKey = `${issuer} ${baseUrl} ${clientId} ${audience}`;
  if (signOutDepsRef.current === null || signOutDepsRef.current.key !== signOutDepsKey) {
    const keys = createIssuerKeys({ issuer, baseUrl, fetch: sdkFetch });
    const accessVerifier = createAccessTokenVerifier({ issuer, baseUrl, audience, fetch: sdkFetch, keys });
    signOutDepsRef.current = {
      key: signOutDepsKey,
      metadata: createIssuerMetadataSource({ issuer, baseUrl, fetch: sdkFetch }),
      verifyIdToken: createIdTokenVerifier({ issuer, baseUrl, clientId, fetch: sdkFetch, keys }),
      verifyAccessToken: accessVerifier,
    };
  }

  const verifyCurrentAccess: AccessTokenVerifier = (token) => signOutDepsRef.current!.verifyAccessToken(token);
  const currentTokenEndpoint = (): Promise<IssuerEndpointResult> => issuerEndpoint(signOutDepsRef.current!.metadata, 'tokenEndpoint');

  const tokenManagerRef = useRef<TokenManager | null>(null);
  const configManagerRef = useRef<AuthConfigManager | null>(null);

  if (tokenManagerRef.current === null) {
    const storage = resolveStorage(persistence, customStorage);
    const tabSync = new TabSync(clientId, persistence);
    const eventLog = new EventLog(onAuthEvent);

    tokenManagerRef.current = new TokenManager({
      clientId,
      baseUrl,
      storage,
      tabSync,
      eventLog,
      initialState,
      sessionTimeout,
      expiringThresholdMinutes,
      verifyAccessToken: verifyCurrentAccess,
      resolveTokenEndpoint: currentTokenEndpoint,
    });
  }

  const tokenManager = tokenManagerRef.current;

  if (
    configManagerRef.current === null ||
    !configManagerRef.current.isSameConfig(clientId, baseUrl)
  ) {
    configManagerRef.current = new AuthConfigManager(clientId, baseUrl, clientId);
  }
  const configManager = configManagerRef.current;

  const authState = useSyncExternalStore(
    tokenManager.subscribe,
    tokenManager.getSnapshot,
    tokenManager.getServerSnapshot,
  );

  const codeExchangeStarted = useRef(false);
  const preflightStarted = useRef(false);
  const restoredInstance = useRef<TokenManager | null>(null);

  useEffect(() => {
    if (tokenManagerRef.current === null) {
      const storage = resolveStorage(persistence, customStorage);
      const tabSync = new TabSync(clientId, persistence);
      const eventLog = new EventLog(onAuthEvent);
      tokenManagerRef.current = new TokenManager({
        clientId,
        baseUrl,
        storage,
        tabSync,
        eventLog,
        initialState,
        sessionTimeout,
        expiringThresholdMinutes,
        verifyAccessToken: verifyCurrentAccess,
        resolveTokenEndpoint: currentTokenEndpoint,
      });
    }
    const tm = tokenManagerRef.current;

    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);

      const code = url.searchParams.get('code');
      const stateParam = url.searchParams.get('state');
      const errorParam = url.searchParams.get('error');
      const errorDescription = (url.searchParams.get('error_description') ?? '').slice(0, 512);

      if (
        (code && code.length > 512) ||
        (stateParam && stateParam.length > 128) ||
        (errorParam && errorParam.length > 256)
      ) {
        cleanOAuthParams(url);
        return;
      }

      const issValues = url.searchParams.getAll('iss');
      const repeatFailure = callbackRepeatFailure(url.searchParams);
      const reportCallbackFailure = async (error: AuthError): Promise<void> => {
        if (restoredInstance.current !== tm) {
          restoredInstance.current = tm;
          await tm.restore();
        }
        tm.reportSignInError(error);
      };
      const refuseCallback = (failure: CallbackIssFailure | CallbackRepeatFailure): void => {
        tm['eventLog'].push({ type: 'session_mismatch', severity: 'security', metadata: { reason: `oauth_${failure}` } });
        void reportCallbackFailure({ code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_state_mismatch', description: failure });
      };

      const discardPendingSignIn = (): void => {
        removeSessionItem(oauthStateKey(clientId));
        removeSessionItem(`rakomi:${clientId}:pkce_verifier`);
        removeSessionItem(`rakomi:${clientId}:return_to`);
        removeSessionItem(`rakomi:${clientId}:max_age`);
        removeSessionItem(`rakomi:${clientId}:resource`);
      };

      if (errorParam) {
        const authError = parseOAuthCallbackError(errorParam, errorDescription);
        cleanOAuthParams(url);
        const storedState = getSessionItem(oauthStateKey(clientId));
        discardPendingSignIn();
        void (async () => {
          const responseFailure = repeatFailure ?? (await callbackIssFailure(issValues, issuer, signOutDepsRef.current?.metadata));
          if (responseFailure !== undefined) {
            refuseCallback(responseFailure);
            return;
          }
          if (!storedState || !stateParam || !timeSafeEqual(storedState, stateParam)) {
            tm['eventLog'].push({ type: 'session_mismatch', severity: 'security', metadata: { reason: 'oauth_state_mismatch' } });
            await reportCallbackFailure({ code: 'CSRF_MISMATCH', message: 'OAuth state mismatch — possible CSRF attack.' });
            return;
          }
          await reportCallbackFailure(authError);
        })();
        return;
      }

      if (code && stateParam && !codeExchangeStarted.current) {
        codeExchangeStarted.current = true;

        void (async () => {
          const storedState = getSessionItem(oauthStateKey(clientId));

          if (!storedState || !/^[a-f0-9]{64}$/.test(storedState)) {
            cleanOAuthParams(url);
            discardPendingSignIn();
            tm['eventLog'].push({
              type: 'session_mismatch',
              severity: 'security',
              metadata: { reason: 'oauth_state_invalid_format' },
            });
            await reportCallbackFailure({ code: 'CSRF_MISMATCH', message: 'OAuth state has invalid format.' });
            return;
          }

          if (!timeSafeEqual(storedState, stateParam)) {
            cleanOAuthParams(url);
            discardPendingSignIn();
            tm['eventLog'].push({
              type: 'session_mismatch',
              severity: 'security',
              metadata: { reason: 'oauth_state_mismatch' },
            });
            await reportCallbackFailure({ code: 'CSRF_MISMATCH', message: 'OAuth state mismatch — possible CSRF attack.' });
            return;
          }

          removeSessionItem(oauthStateKey(clientId));

          const verifierKey = `rakomi:${clientId}:pkce_verifier`;
          const returnToKey = `rakomi:${clientId}:return_to`;
          const maxAgeKey = `rakomi:${clientId}:max_age`;
          const storedVerifier = getSessionItem(verifierKey);
          const returnTo = getSessionItem(returnToKey) ?? undefined;
          const requestedMaxAge = pendingMaxAgeFor(getSessionItem(maxAgeKey), stateParam);
          const nonceKey = `rakomi:${clientId}:nonce`;
          const sentNonce = pendingNonceFor(getSessionItem(nonceKey), stateParam);
          const resourceKey = `rakomi:${clientId}:resource`;
          const storedResource = canonicalResource === undefined ? undefined : pendingResourceFor(getSessionItem(resourceKey), stateParam);
          const sentResource =
            storedResource === undefined
              ? undefined
              : storedResource !== 'invalid' && canonicalResourceIndicator(storedResource) === storedResource && storedResource === canonicalResource
                ? storedResource
                : 'invalid';

          cleanOAuthParams(url);

          removeSessionItem(verifierKey);
          removeSessionItem(returnToKey);
          removeSessionItem(maxAgeKey);
          removeSessionItem(nonceKey);
          removeSessionItem(resourceKey);

          const responseFailure = repeatFailure ?? (await callbackIssFailure(issValues, issuer, signOutDepsRef.current?.metadata));
          if (responseFailure !== undefined) {
            refuseCallback(responseFailure);
            return;
          }

          if (!storedVerifier || !redirectUrl) {
            const exchangeError = !storedVerifier
              ? { code: 'CODE_EXCHANGE_FAILED' as const, message: 'PKCE verifier missing — sessionStorage may be unavailable in this browser.' }
              : { code: 'CODE_EXCHANGE_FAILED' as const, message: 'Redirect URL not configured.' };
            await reportCallbackFailure(exchangeError);
            return;
          }
          if (requestedMaxAge === 'invalid') {
            await reportCallbackFailure({ code: 'SIGN_IN_FAILED', message: 'max_age_invalid' });
            return;
          }
          if (sentResource === 'invalid') {
            await reportCallbackFailure({ code: 'SIGN_IN_FAILED', message: 'resource_invalid' });
            return;
          }
          if (sentNonce === 'invalid') {
            await reportCallbackFailure({ code: 'SIGN_IN_FAILED', message: 'nonce_invalid' });
            return;
          }

          const tokenEndpoint = await currentTokenEndpoint();
          if (!tokenEndpoint.ok) {
            await reportCallbackFailure(tokenEndpoint.error);
            return;
          }
          const result = await exchangeCode({
            code,
            codeVerifier: storedVerifier,
            redirectUri: redirectUrl,
            clientId,
            tokenEndpoint: tokenEndpoint.url,
            ...(sentResource !== undefined ? { resource: sentResource } : {}),
          });

          if (result.ok) {
            const idToken = typeof result.data.id_token === 'string' && result.data.id_token !== '' ? result.data.id_token : null;
            const verifyIdToken = signOutDepsRef.current?.verifyIdToken;
            let keptIdToken: string | null = null;
            const refuseIdToken = async (message: string): Promise<void> => {
              const generation = tm.sessionGeneration;
              const ending = endingOf(endIssuedTokens(result.data, 'client'));
              await settledWithin(ending.done, REFUSED_SIGN_IN_REVOKE_WAIT_MS);
              const error = { code: 'SIGN_IN_FAILED' as const, message };
              tm['eventLog'].push({ type: 'sign_in_failed', severity: 'security', error, metadata: ending.metadata() });
              if (tm.sessionGeneration !== generation) return;
              await reportCallbackFailure(error);
            };
            const accessVerdict = await signOutDepsRef.current!.verifyAccessToken(result.data.access_token);
            if (accessVerdict.verdict === 'keys_unavailable') {
              const error = { code: 'NETWORK_ERROR' as const, message: 'signing_keys_unavailable' };
              tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
              await reportCallbackFailure(error);
              return;
            }
            if (accessVerdict.verdict !== 'verified') {
              await refuseIdToken('access_token_verify_failed');
              return;
            }
            if (idToken !== null && verifyIdToken !== undefined) {
              const userId = accessVerdict.payload['sub'];
              const verdict = typeof userId !== 'string' || userId === '' ? 'refused' : await verifyIdToken(idToken, userId);
              if (verdict === 'keys_unavailable') {
                const error = { code: 'NETWORK_ERROR' as const, message: 'signing_keys_unavailable' };
                tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
                await reportCallbackFailure(error);
                return;
              }
              if (verdict !== 'verified') {
                await refuseIdToken('id_token_verify_failed');
                return;
              }
              keptIdToken = idToken;
            }
            if (keptIdToken === null) {
              await refuseIdToken('id_token_missing');
              return;
            }
            if (!idTokenNonceMatches(decodeJwtPayload(keptIdToken)?.['nonce'], sentNonce)) {
              await refuseIdToken('id_token_nonce_mismatch');
              return;
            }
            if (requestedMaxAge !== undefined) {
              const failure = authTimeMaxAgeFailure(
                decodeJwtPayload(keptIdToken)?.['auth_time'],
                requestedMaxAge.maxAge,
                requestedMaxAge.requestedAt,
                Math.floor(Date.now() / 1000),
                AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
              );
              if (failure !== undefined) {
                await refuseIdToken(`id_token_${failure}`);
                return;
              }
            }
            if (!(await tm.storeSignIn(result.data, { idToken: keptIdToken }))) {
              const error = tm.takeSignInFailure();
              tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
              tm.setSignedOutWithError(error);
              return;
            }
            tm['eventLog'].push({ type: 'signed_in', severity: 'info' });

            if (onRedirectCallback) {
              onRedirectCallback({ returnTo });
            } else if (returnTo && typeof window !== 'undefined') {
              window.history.replaceState(window.history.state, '', returnTo);
            }
          } else {
            await reportCallbackFailure(result.error);
            if (result.unusableAnswerRefreshToken !== undefined || result.unusableAnswerAccessToken !== undefined) {
              const ending = endingOf(
                endIssuedTokens(
                  {
                    access_token: result.unusableAnswerAccessToken ?? '',
                    token_type: '',
                    expires_in: 0,
                    ...(result.unusableAnswerRefreshToken !== undefined ? { refresh_token: result.unusableAnswerRefreshToken } : {}),
                  },
                  'client',
                ),
              );
              void ending.done.then(() =>
                tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error: result.error, metadata: ending.metadata() }),
              );
            } else {
              tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error: result.error });
            }
          }
        })();

        return;
      }
    }

    const sentLogoutState = typeof window === 'undefined' ? null : getSessionItem(logoutStateKey(clientId));
    if (sentLogoutState !== null) {
      const url = new URL(window.location.href);
      const returnedState = url.searchParams.get('state') ?? '';
      if (timeSafeEqual(returnedState, sentLogoutState)) {
        removeSessionItem(logoutStateKey(clientId));
        cleanLogoutReturnParams(url);
        tm['eventLog'].push({ type: 'signed_out', severity: 'info', metadata: { browserSession: 'ended' } });
      } else if (returnedState !== '' && !url.searchParams.has('code')) {
        tm['eventLog'].push({
          type: 'session_mismatch',
          severity: 'security',
          metadata: { browserSession: 'not_ended', browserReason: 'callback_mismatch' },
        });
      }
    }

    if (restoredInstance.current !== tm) {
      restoredInstance.current = tm;
      void tm.restore();
    }

    if (getNextEnv()['NODE_ENV'] !== 'production' && !preflightStarted.current) {
      preflightStarted.current = true;
      const runPreflight = () => {
        void (async () => {
          const issues: string[] = [];
          const ok: string[] = [];

          try {
            const res = await sdkFetch(`${baseUrl}/.well-known/openid-configuration`, {
              method: 'HEAD',
              signal: AbortSignal.timeout(5000),
            });
            if (res.ok) {
              ok.push('API reachable');
            } else {
              issues.push(`API returned ${res.status}`);
            }

            const serverDate = res.headers.get('Date');
            if (serverDate) {
              const serverTime = new Date(serverDate).getTime();
              const skewMs = Math.abs(Date.now() - serverTime);
              if (skewMs > 30_000) {
                issues.push(`Clock skew detected (${Math.floor(skewMs / 1000)}s) — token expiry may be unreliable`);
              }
            }
          } catch {
            issues.push('API unreachable — check baseUrl and network connectivity');
          }

          if (typeof crypto === 'undefined' || typeof crypto.subtle === 'undefined') {
            issues.push('Web Crypto API unavailable — PKCE requires HTTPS or localhost');
          } else {
            ok.push('Web Crypto available');
          }

          if (redirectUrl && typeof window !== 'undefined') {
            try {
              const redir = new URL(redirectUrl);
              if (redir.origin !== window.location.origin) {
                issues.push(`redirectUrl origin (${redir.origin}) ≠ current origin (${window.location.origin})`);
              }
              const shapeError = redirectUriShapeError(redirectUrl);
              if (shapeError !== undefined) {
                issues.push(`redirectUrl cannot be registered on an OAuth client: ${shapeError}`);
              }
            } catch {
              issues.push('redirectUrl is not a valid URL');
            }
          }

          const lines = [
            '[Rakomi Preflight]',
            ...ok.map(m => `  ✓ ${m}`),
            ...issues.map(m => `  ✗ ${m}`),
          ];
          if (issues.length > 0) {
            console.warn(lines.join('\n'));
          } else {
            console.debug(lines.join('\n'));
          }

          tm['eventLog'].push({
            type: 'preflight_complete',
            severity: issues.length > 0 ? 'warning' : 'info',
            metadata: { issues, ok },
          });
        })();
      };

      if (typeof requestIdleCallback !== 'undefined') {
        requestIdleCallback(runPreflight, { timeout: 1000 });
      } else {
        setTimeout(runPreflight, 1000);
      }
    }

    return () => {
      tm.destroy();
      tokenManagerRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (tokenManagerRef.current === null) return;

  }, [clientId, baseUrl]);

  const signInImpl = React.useCallback(
    async (options?: SignInOptions): Promise<SignInResult> => {
      const mode = options?.mode ?? 'direct';
      const tm = tokenManagerRef.current;
      if (!tm) return { status: 'error', error: { code: 'INVALID_CONFIG' as const, message: 'RakomiProvider not initialized' } };

      tm['eventLog'].push({ type: 'sign_in_attempted', severity: 'info' });
      removeSessionItem(logoutStateKey(clientId));

      if (mode === 'anonymous') {
        const anonResult = await anonymousSignIn({
          baseUrl,
          apiKey: clientId,
          publicMetadata: options?.publicMetadata,
        });
        if (!anonResult.ok) {
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error: anonResult.error });
          tm.setSignedOutWithError(anonResult.error);
          return { status: 'error', error: anonResult.error };
        }
        if (!(await tm.storeSignIn(anonResult.data, null))) {
          const error = tm.takeSignInFailure();
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
          tm.setSignedOutWithError(error);
          return { status: 'error', error };
        }
        tm['eventLog'].push({ type: 'signed_in', severity: 'info' });
        return { status: 'complete' };
      }

      if (mode === 'direct') {
        if (!options?.email || !options?.password) {
          const error = { code: 'SIGN_IN_FAILED' as const, message: 'email and password are required for direct mode' };
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
          tm.setSignedOutWithError(error);
          return { status: 'error', error };
        }

        const result = await directSignIn({
          baseUrl,
          email: options.email,
          password: options.password,
          apiKey: clientId,
          ...(options.turnstileToken ? { turnstileToken: options.turnstileToken } : {}),
        });

        if (!result.ok) {
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error: result.error });
          tm.setSignedOutWithError(result.error);
          return { status: 'error', error: result.error };
        }

        if ('nextStep' in result && result.nextStep === 'mfa_challenge') {
          return { status: 'mfa_required', challengeToken: result.challengeToken, expiresIn: result.expiresIn };
        }

        if ('nextStep' in result && result.nextStep === 'mfa_setup_required') {
          return { status: 'mfa_setup_required', graceDeadlineAt: result.graceDeadlineAt };
        }

        if (!(await tm.storeSignIn(result.data, null))) {
          const error = tm.takeSignInFailure();
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
          tm.setSignedOutWithError(error);
          return { status: 'error', error };
        }
        tm['eventLog'].push({ type: 'signed_in', severity: 'info' });
        return { status: 'complete' };
      }

      if (typeof window === 'undefined') {
        return { status: 'complete' };
      }

      const returnTo = options?.returnTo;
      if (returnTo !== undefined && !isSameOriginPath(returnTo)) {
        throw new Error(
          '[Rakomi] returnTo must be a same-origin relative path (starts with a single "/"). ' +
          'Absolute and protocol-relative URLs are not permitted.',
        );
      }

      const authentication = {
        acrValues: options?.acrValues,
        prompt: options?.prompt,
        maxAge: options?.maxAge,
      };
      authenticationRequestParameters(authentication);

      const requestedAt = Math.floor(Date.now() / 1000);
      const { codeVerifier, codeChallenge } = await generatePKCE();
      const state = generateState();
      const nonce = generateNonce();
      const resolvedRedirect = redirectUrl ?? `${window.location.origin}/oauth/callback`;

      try {
        const redir = new URL(resolvedRedirect);
        if (redir.origin !== window.location.origin) {
          throw new Error(
            `[Rakomi] redirectUrl origin (${redir.origin}) must match current origin (${window.location.origin}). ` +
            'Cross-origin redirect URIs are not permitted for public clients.',
          );
        }
      } catch (e) {
        if (e instanceof Error && e.message.includes('Rakomi')) throw e;
      }

      setSessionItem(`rakomi:${clientId}:pkce_verifier`, codeVerifier);
      setSessionItem(oauthStateKey(clientId), state);
      if (returnTo) {
        setSessionItem(`rakomi:${clientId}:return_to`, returnTo);
      }
      setSessionItem(`rakomi:${clientId}:nonce`, pendingNonceEntry(state, nonce));
      if (canonicalResource !== undefined) {
        setSessionItem(`rakomi:${clientId}:resource`, pendingResourceEntry(state, canonicalResource));
      } else {
        removeSessionItem(`rakomi:${clientId}:resource`);
      }
      if (authentication.maxAge != null) {
        setSessionItem(`rakomi:${clientId}:max_age`, pendingMaxAgeEntry(state, authentication.maxAge, requestedAt));
      } else {
        removeSessionItem(`rakomi:${clientId}:max_age`);
      }

      const resolvedEndpoint = await issuerEndpoint(signOutDepsRef.current!.metadata, 'authorizationEndpoint');
      if (!resolvedEndpoint.ok) {
        tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error: resolvedEndpoint.error });
        tm.setSignedOutWithError(resolvedEndpoint.error);
        return { status: 'error', error: resolvedEndpoint.error };
      }

      const authorizeUrl = buildAuthorizeUrl({
        clientId,
        redirectUri: resolvedRedirect,
        state,
        codeChallenge,
        authorizationEndpoint: resolvedEndpoint.url,
        nonce,
        ...(canonicalResource !== undefined ? { resource: canonicalResource } : {}),
        ...(options?.scope !== undefined ? { scope: options.scope } : {}),
        ...authentication,
      });

      window.location.href = authorizeUrl;
      return { status: 'redirect' };
    },
    [clientId, baseUrl, redirectUrl, canonicalResource],
  );

  /**
   * How ending issued tokens went, for the event of the failure that issued them: `issuedTokens` is
   * `ended`, `none` (nothing to end), `not_confirmed` (with `issuedTokensError`, the end's error
   * code) or `pending` (still running when the event was written).
   */
  function endingOf(work: Promise<ServerSignOutOutcome>): { done: Promise<void>; metadata: () => Record<string, unknown> } {
    let outcome: ServerSignOutOutcome | undefined;
    const done = work.then(
      (o) => {
        outcome = o;
      },
      () => {
        outcome = { serverSession: 'not_confirmed', serverError: { code: 'NETWORK_ERROR', message: 'issued_tokens_end_failed' } };
      },
    );
    const metadata = (): Record<string, unknown> => {
      if (outcome === undefined) return { issuedTokens: 'pending' };
      if (outcome.serverSession === 'not_confirmed') return { issuedTokens: 'not_confirmed', issuedTokensError: outcome.serverError.code };
      return { issuedTokens: outcome.serverSession };
    };
    return { done, metadata };
  }

  /**
   * End tokens the server issued that this provider will not keep (a sign-in whose ID token failed,
   * a refresh that outlived its session): left alone they stay valid until they expire. By the
   * session's kind; with none recorded, both ends are tried and either confirms it. A client
   * session's tokens are each revoked (RFC 7009): the refresh token, then the access token.
   */
  async function endIssuedTokens(tokens: OAuthTokenResponse, kind: SessionKind | null): Promise<ServerSignOutOutcome> {
    const deps = signOutDepsRef.current;
    if (!deps || !clientId) return { serverSession: 'none' };
    if (kind === 'client' && !tokens.refresh_token && !tokens.access_token) {
      return { serverSession: 'ended' };
    }
    return endServerSession({
      kind,
      refreshToken: tokens.refresh_token || null,
      accessToken: tokens.access_token || null,
      revokeAccessTokenWithoutRefreshToken: true,
      alsoRevokeAccessToken: true,
      clientId,
      logoutEndpoint: `${baseUrl.replace(/\/$/, '')}/v1/auth/logout`,
      metadata: deps.metadata,
      fetch: sdkFetch,
    });
  }

  const signOutImpl = React.useCallback(async (options?: SignOutOptions): Promise<SignOutResult> => {
    const tm = tokenManagerRef.current;
    if (!tm) return { serverSession: 'none', browserSession: 'not_needed' };
    const deps = signOutDepsRef.current;

    const signOut = tm.beginSignOut();
    let outcome: ServerSignOutOutcome = { serverSession: 'none' };
    let material: Awaited<ReturnType<typeof tm.readSignOutMaterial>>;
    try {
      const lock = await tm.acquireCrossTabLock();
      try {
        material = await tm.readSignOutMaterial();
        await tm.clear();
      } finally {
        lock.release();
      }
      tm['eventLog'].push({ type: 'signed_out', severity: 'info' });
      if (deps) {
        outcome = await endServerSession({
          kind: material.kind,
          refreshToken: material.refreshToken,
          accessToken: material.accessToken,
          unreadable: material.unreadable,
          revokeAccessTokenWithoutRefreshToken: true,
          clientId,
          logoutEndpoint: `${baseUrl.replace(/\/$/, '')}/v1/auth/logout`,
          metadata: deps.metadata,
          fetch: sdkFetch,
        });
      }
      const late = await signOut.settle();
      const alreadyEnded =
        outcome.serverSession === 'ended' && late?.serverSession === 'not_confirmed' && 'message' in late.serverError && late.serverError.message === 'sign_out_http_401';
      if (late !== null && !alreadyEnded && outcome.serverSession !== 'not_confirmed' && late.serverSession !== 'none') outcome = late;
    } finally {
      signOut.end();
    }
    const server: Pick<SignOutResult, 'serverSession' | 'serverError'> =
      outcome.serverSession === 'not_confirmed'
        ? { serverSession: 'not_confirmed', serverError: outcome.serverError }
        : { serverSession: outcome.serverSession };

    if (options?.endBrowserSession === false) return { ...server, browserSession: 'not_requested' };
    if (!material.browserLogin) return { ...server, browserSession: 'not_needed' };
    if (!postLogoutRedirectUrl || typeof window === 'undefined') {
      return { ...server, browserSession: 'not_ended', browserReason: 'post_logout_redirect_url_missing' };
    }
    if (!deps) return { ...server, browserSession: 'not_ended', browserReason: 'discovery_unavailable' };
    let endSessionEndpoint: string | undefined;
    try {
      endSessionEndpoint = (await deps.metadata.get()).endSessionEndpoint;
    } catch (err) {
      const reason = err instanceof SignOutAttemptError && err.message === 'discovery_untrusted' ? 'discovery_untrusted' : 'discovery_unavailable';
      return { ...server, browserSession: 'not_ended', browserReason: reason };
    }
    if (endSessionEndpoint === undefined) {
      return { ...server, browserSession: 'not_ended', browserReason: 'end_session_endpoint_missing' };
    }
    const state = generateLogoutState();
    setSessionItem(logoutStateKey(clientId), state);
    window.location.assign(
      buildEndSessionUrl(endSessionEndpoint, {
        idToken: material.idToken,
        clientId,
        postLogoutRedirectUri: postLogoutRedirectUrl,
        state,
      }),
    );
    return { ...server, browserSession: 'redirecting' };
  }, [clientId, baseUrl, issuer, postLogoutRedirectUrl]);

  tokenManager.signIn = signInImpl;
  tokenManager.signOut = signOutImpl;
  tokenManager.onDiscardedTokens = endIssuedTokens;

  const resolvedRedirect = redirectUrl ?? (typeof window !== 'undefined' ? `${window.location.origin}/oauth/callback` : '');
  const internalsRef = useRef<RakomiInternals | null>(null);
  const brandingJson = props.branding ? JSON.stringify(props.branding) : undefined;
  const prevBrandingJson = internalsRef.current?.brandingOverride ? JSON.stringify(internalsRef.current.brandingOverride) : undefined;
  if (internalsRef.current === null || internalsRef.current.baseUrl !== baseUrl || internalsRef.current.clientId !== clientId || internalsRef.current.redirectUrl !== resolvedRedirect || brandingJson !== prevBrandingJson) {
    internalsRef.current = {
      baseUrl,
      clientId,
      redirectUrl: resolvedRedirect || '',
      brandingOverride: props.branding,
      completeSignIn: async (tokens: OAuthTokenResponse) => {
        const tm = tokenManagerRef.current;
        if (!tm) return;
        if (!(await tm.storeSignIn(tokens, null))) {
          const error = tm.takeSignInFailure();
          tm['eventLog'].push({ type: 'sign_in_failed', severity: 'warning', error });
          tm.setSignedOutWithError(error);
          return;
        }
        tm['eventLog'].push({ type: 'signed_in', severity: 'info' });
      },
      emitEvent: (event) => {
        const tm = tokenManagerRef.current;
        if (!tm) return;
        tm['eventLog'].push(event);
      },
      setPersistence: async (newPersistence: 'session' | 'local') => {
        const tm = tokenManagerRef.current;
        if (!tm) return;
        const newStorage = resolveStorage(newPersistence);
        await tm.setPersistence(newStorage);
      },
    };
  }

  return (
    <RakomiContext.Provider value={authState}>
      <AuthConfigManagerContext.Provider value={configManager}>
        <RakomiLocaleContext.Provider value={props.locale}>
          <RakomiTranslationsContext.Provider value={props.translations}>
            <RakomiColorSchemeContext.Provider value={props.colorScheme}>
              <AppearanceContext.Provider value={props.appearance}>
                <RakomiInternalsContext.Provider value={internalsRef.current}>
                  {children}
                </RakomiInternalsContext.Provider>
              </AppearanceContext.Provider>
            </RakomiColorSchemeContext.Provider>
          </RakomiTranslationsContext.Provider>
        </RakomiLocaleContext.Provider>
      </AuthConfigManagerContext.Provider>
    </RakomiContext.Provider>
  );
}

/**
 * Internal hook — returns raw AuthState.
 * Throws with a descriptive error when used outside a RakomiProvider.
 */
export function useRakomiContext(): AuthState {
  const ctx = useContext(RakomiContext);
  if (ctx === undefined) {
    throw new Error(
      '[Rakomi] useAuth() / useUser() / useSession() must be called inside <RakomiProvider>. ' +
      'Wrap your app (or the component tree) with <RakomiProvider clientId="...">.',
    );
  }
  return ctx;
}

function getSessionItem(key: string): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function setSessionItem(key: string, value: string): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.setItem(key, value);
  } catch {
  }
}

function removeSessionItem(key: string): void {
  if (typeof window === 'undefined') return;
  try {
    window.sessionStorage.removeItem(key);
  } catch {
  }
}

/**
 * Removes the parameters of the authorization response this provider handled from the address bar:
 * `code` or `error` / `error_description` / `error_reason` (the detail Rakomi adds to an error), `state`
 * and `iss` (RFC 6749 §4.1.2, RFC 9207 §2; the issuer sets `iss` on every response, replacing a
 * same-named parameter of the redirect URI). The app's other parameters stay.
 */
function cleanOAuthParams(url: URL): void {
  url.searchParams.delete('code');
  url.searchParams.delete('state');
  url.searchParams.delete('iss');
  url.searchParams.delete('error');
  url.searchParams.delete('error_description');
  url.searchParams.delete('error_reason');
  replaceUrl(url);
}

/**
 * Removes the `state` of a return from the issuer's logout page (OpenID Connect RP-Initiated Logout
 * 1.0 §3: its only parameter) from the address bar; the app's own parameters, an `iss` included, stay.
 */
function cleanLogoutReturnParams(url: URL): void {
  url.searchParams.delete('state');
  replaceUrl(url);
}

function replaceUrl(url: URL): void {
  window.history.replaceState(window.history.state, '', url.toString());
}
