/**
 * RFC 8252 OAuth flow orchestrator for React Native / Expo.
 *
 * system browser ONLY (`expo-web-browser.openAuthSessionAsync`).
 * PKCE S256 mandatory. State 32 bytes, single-use, 60s TTL, constant-time compare.
 * Confused-deputy guard: the callback must be the redirect URI sent (scheme, authority and path).
 * Mix-up defence (RFC 9207): an `iss` in the callback must be the expected issuer, and a callback
 * without one is refused when the issuer's discovery document announces
 * `authorization_response_iss_parameter_supported`, or cannot be read (fail closed).
 *
 * No `WebView` (codebase guard the project lint guards enforces).
 */

import type { AuthError, HttpClient } from '@rakomi/sdk-core';
import {
  buildAuthorizationUrl,
  consumeState,
  discoveryOriginFor,
  exchangeAuthCode,
  generatePkce,
  issuerDiscoveryUrls,
  issueState,
  parseOAuthCallbackError,
  redirectUriShapeError,
} from '@rakomi/sdk-core';

import type { DpopSession } from '../internal/dpop-session.js';
import { isHttpsRedirect } from '../native/https-callback.js';
import type { NativeAuthAdapter } from '../native/types.js';
import { nativeRedirectUriError, redirectMatches } from './native-redirect.js';

export interface StartSocialSignInInput {
  adapter: NativeAuthAdapter;
  http: HttpClient;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  clientId: string;
  redirectUri: string;
  /**
   * The issuer of the app's environment (`<RakomiProvider issuer>`). An `iss` parameter in the
   * callback (RFC 9207) must equal it, on an error response too. Its discovery document is read: when
   * it announces `authorization_response_iss_parameter_supported`, or cannot be read or does not
   * name this issuer, a callback without `iss` is refused.
   */
  expectedIssuer: string;
  provider: string;
  scope?: string;
  acrValues?: string;
  preferEphemeralSession?: boolean;
  /**
 * Optional DPoP binding handle (opt-in at issuance). When supplied, a fresh RFC 9449 proof is
 * attached to the code→token exchange so the server binds `dpop_jkt` to THIS
 * session's native keypair; the SAME `DpopSession` must then be wired into the
 * runtime so every refresh re-presents the bound key. Pass the session
 * `<RakomiProvider>` auto-constructs from `NativeAuthAdapter.dpopProver`.
 *
 * Absent ⇒ a plain Bearer issuance (unchanged behaviour).
 */
  dpopSession?: DpopSession;
}

export type SocialSignInOutcome =
  | {
      ok: true;
      tokens: { access_token: string; refresh_token?: string; id_token?: string; expires_in: number; token_type: string };
    }
  | { ok: false; error: AuthError };

const PKCE_STORAGE_KEY = 'rakomi.oauth.pkce.in-flight';

/**
 * Start a social-provider sign-in. Opens the system browser, waits for the
 * deep-link callback, validates state + scheme, exchanges the code for tokens.
 *
 * Idempotent: only one OAuth ceremony can be in flight per call. Caller must
 * serialize concurrent invocations themselves.
 */
export async function startSocialSignIn(input: StartSocialSignInInput): Promise<SocialSignInOutcome> {
  const { adapter, http } = input;

  const nativeError = nativeRedirectUriError(input.redirectUri);
  if (nativeError !== undefined) {
    return {
      ok: false,
      error: { code: 'INVALID_CONFIG', message: `redirectUri "${input.redirectUri}" cannot return to a native app: ${nativeError}` },
    };
  }
  const redirectUriError = redirectUriShapeError(input.redirectUri);
  if (redirectUriError !== undefined) {
    return {
      ok: false,
      error: { code: 'INVALID_CONFIG', message: `redirectUri "${input.redirectUri}" cannot be registered on an OAuth client: ${redirectUriError}` },
    };
  }

  if (isHttpsRedirect(input.redirectUri) && !(await adapter.browser.supportsHttpsCallback())) {
    return {
      ok: false,
      error: {
        code: 'INVALID_CONFIG',
        message: 'redirect_uri_https_unsupported_os: this OS cannot return a claimed https redirect to the app (iOS 17.4+ and macOS 14.4+ can); use a private-use scheme redirectUri here',
      },
    };
  }

  const pkce = await generatePkce(adapter.crypto);

  const state = await issueState(adapter.crypto, adapter.storage);

  const pkceRecord = JSON.stringify({ codeVerifier: pkce.codeVerifier });
  await adapter.storage.setItem(PKCE_STORAGE_KEY, pkceRecord, { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });

  const authUrl = buildAuthorizationUrl({
    authorizationEndpoint: input.authorizationEndpoint,
    clientId: input.clientId,
    redirectUri: input.redirectUri,
    state: state.state,
    codeChallenge: pkce.codeChallenge,
    codeChallengeMethod: 'S256',
    scope: input.scope,
    provider: input.provider,
    acrValues: input.acrValues,
  });

  const issRequired = issuerRequiresIss(http, input.expectedIssuer, input.tokenEndpoint);

  const result = await adapter.browser.openAuthSession(authUrl, input.redirectUri, {
    preferEphemeralSession: input.preferEphemeralSession ?? true,
  });

  if (result.type !== 'success') {
    await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
    if (result.type === 'cancel') {
      return { ok: false, error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_user_cancelled', description: 'User cancelled the sign-in flow' } };
    }
    if (result.type === 'dismiss') {
      return { ok: false, error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_user_cancelled', description: 'Sign-in dismissed' } };
    }
    if (result.type === 'locked') {
      return { ok: false, error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_locked', description: 'iOS auto-fill locked the auth session' } };
    }
    return { ok: false, error: { code: 'SIGN_IN_FAILED', message: 'unknown browser auth result' } };
  }

  const url = result.url;
  const parsed = parseCallback(url, input.redirectUri, input.expectedIssuer, await issRequired);
  if (!parsed.ok) {
    await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
    return { ok: false, error: parsed.error };
  }

  const stateCheck = await consumeState(adapter.storage, state.storageKey, parsed.state);
  if (!stateCheck.ok) {
    await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
    return {
      ok: false,
      error: {
        code: 'OAUTH_CALLBACK_ERROR',
        oauthError: 'oauth_state_mismatch',
        description: `State validation failed (${stateCheck.reason})`,
      },
    };
  }

  const pkceRecovered = await adapter.storage.getItem(PKCE_STORAGE_KEY);
  await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
  if (!pkceRecovered) {
    return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: 'PKCE verifier missing' } };
  }
  let codeVerifier: string;
  try {
    const parsedPkce = JSON.parse(pkceRecovered) as { codeVerifier?: string };
    if (typeof parsedPkce.codeVerifier !== 'string') throw new TypeError('bad PKCE record');
    codeVerifier = parsedPkce.codeVerifier;
  } catch {
    return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: 'PKCE record corrupted' } };
  }

  let dpopProof: string | undefined;
  if (input.dpopSession) {
    try {
      dpopProof = await input.dpopSession.resolveProof('POST', input.tokenEndpoint);
    } catch (e) {
      return {
        ok: false,
        error: {
          code: 'CODE_EXCHANGE_FAILED',
          message: `DPoP prover unavailable at issuance: ${e instanceof Error ? e.message : 'signer threw'}`,
        },
      };
    }
  }

  const exchange = await exchangeAuthCode({
    http,
    tokenEndpoint: input.tokenEndpoint,
    code: parsed.code,
    codeVerifier,
    redirectUri: input.redirectUri,
    clientId: input.clientId,
    ...(dpopProof !== undefined ? { dpopProof } : {}),
  });
  if (!exchange.ok) return exchange;

  if (input.dpopSession) {
    await input.dpopSession.observeTokenType(exchange.tokens.token_type, dpopProof !== undefined);
  }

  return {
    ok: true,
    tokens: {
      access_token: exchange.tokens.access_token,
      refresh_token: exchange.tokens.refresh_token,
      ...(typeof exchange.tokens.id_token === 'string' ? { id_token: exchange.tokens.id_token } : {}),
      expires_in: exchange.tokens.expires_in,
      token_type: exchange.tokens.token_type,
    },
  };
}

/**
 * Whether a callback without `iss` is refused (RFC 9207): the issuer's discovery document (RFC 8414,
 * then OpenID Connect form) announces `authorization_response_iss_parameter_supported`. A document
 * that cannot be read, or that names another issuer, fails closed (`true`), as in the Swift and
 * Flutter SDKs. A platform-family issuer's document is read from the deployment the token endpoint
 * belongs to (a relative token endpoint is resolved by `http` against its base URL). Never rejects.
 */
async function issuerRequiresIss(http: HttpClient, expectedIssuer: string, tokenEndpoint: string): Promise<boolean> {
  let urls: string[];
  try {
    urls = discoveryUrlsFor(expectedIssuer, tokenEndpoint);
  } catch {
    return true;
  }
  for (const url of urls) {
    let response: Response;
    try {
      response = await http.fetch(url, { method: 'GET', headers: { Accept: 'application/json' } });
    } catch {
      continue;
    }
    if (response.status === 404) continue;
    if (!response.ok) return true;
    const doc = (await response.json().catch(() => null)) as Record<string, unknown> | null;
    if (typeof doc?.['issuer'] !== 'string' || !sameIssuer(doc['issuer'], expectedIssuer)) return true;
    return doc['authorization_response_iss_parameter_supported'] === true;
  }
  return true;
}

function discoveryUrlsFor(issuer: string, tokenEndpoint: string): string[] {
  if (/^https?:\/\//i.test(tokenEndpoint)) {
    return issuerDiscoveryUrls(issuer, discoveryOriginFor(issuer, new URL(tokenEndpoint).origin));
  }
  const urls = issuerDiscoveryUrls(issuer);
  if (discoveryOriginFor(issuer, issuer) === undefined) return urls;
  return urls.map((url) => url.slice(new URL(url).origin.length));
}

/**
 * Parse a callback URL and validate it is the redirect URI the flow sent: scheme, authority and path
 * (confused-deputy guard).
 */
function parseCallback(callbackUrl: string, expectedRedirectUri: string, expectedIssuer: string, issRequired: boolean):
  | { ok: true; code: string; state: string }
  | { ok: false; error: AuthError } {
  if (!redirectMatches(callbackUrl, expectedRedirectUri)) {
    return {
      ok: false,
      error: {
        code: 'OAUTH_CALLBACK_ERROR',
        oauthError: 'oauth_redirect_mismatch',
        description: 'Callback is not the redirect URI the flow sent (scheme, host or path differ; confused-deputy guard)',
      },
    };
  }

  const queryStart = callbackUrl.indexOf('?');
  const query = queryStart >= 0 ? callbackUrl.slice(queryStart + 1) : '';
  const params = new URLSearchParams(query.split('#')[0]);
  if (params.getAll('iss').length > 1) {
    return {
      ok: false,
      error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_state_mismatch', description: 'iss_duplicate' },
    };
  }
  const iss = params.get('iss');
  if (iss !== null ? !sameIssuer(iss, expectedIssuer) : issRequired) {
    return {
      ok: false,
      error: {
        code: 'OAUTH_CALLBACK_ERROR',
        oauthError: 'oauth_state_mismatch',
        description: iss !== null ? 'iss_mismatch' : 'iss_missing',
      },
    };
  }
  const error = params.get('error');
  if (error) {
    return {
      ok: false,
      error: parseOAuthCallbackError(error, params.get('error_description') ?? undefined),
    };
  }
  const code = params.get('code');
  const state = params.get('state');
  if (!code || !state) {
    return {
      ok: false,
      error: {
        code: 'OAUTH_CALLBACK_ERROR',
        oauthError: 'oauth_missing_params',
        description: 'Callback URL missing code or state',
      },
    };
  }
  return { ok: true, code, state };
}

/** RFC 9207 §2.4: simple string comparison; one trailing slash is not a different issuer. */
function sameIssuer(returned: string, expected: string): boolean {
  const expectedTrimmed = expected.trim();
  if (expectedTrimmed === '') return false;
  return returned.replace(/\/$/, '') === expectedTrimmed.replace(/\/$/, '');
}
