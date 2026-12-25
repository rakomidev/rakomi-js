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

import type { AuthError, BuildAuthorizationUrlInput, HttpClient } from '@rakomi/sdk-core';
import { boundRequest } from '@rakomi/sdk-core';
import {
  AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
  authTimeMaxAgeFailure,
  buildAuthorizationUrl,
  consumeState,
  decodeJwtPayload,
  discoveryOriginFor,
  exchangeAuthCode,
  generateNonce,
  generatePkce,
  idTokenNonceMatches,
  InvalidAuthorizationParameterError,
  issuerDiscoveryUrls,
  issueState,
  parseOAuthCallbackError,
  redirectUriShapeError,
} from '@rakomi/sdk-core';

import { withDpopNonceRetry } from '../internal/dpop-http.js';
import type { DpopSession, IssuanceHandle } from '../internal/dpop-session.js';
import { isHttpsOrLocalhost } from '../internal/https-endpoint.js';
import {
  discoveredEndpoint,
  DISCOVERY_UNAVAILABLE,
  type DiscoveryEndpointName,
  readDiscoveryDocument,
} from '../internal/issuer-discovery.js';
import { isHttpsRedirect } from '../native/https-callback.js';
import type { NativeAuthAdapter } from '../native/types.js';
import { nativeRedirectUriError, redirectMatches } from './native-redirect.js';

export interface StartSocialSignInInput {
  adapter: NativeAuthAdapter;
  http: HttpClient;
  /**
   * The authorization endpoint to open. Default: the `authorization_endpoint` of the issuer's
   * discovery document (`expectedIssuer`); never built from the API base URL. When the document
   * cannot be read or trusted, or names none, the sign-in fails before the browser opens.
   */
  authorizationEndpoint?: string;
  /**
   * The token endpoint. Default: the `token_endpoint` of the issuer's discovery document, which is
   * read before the browser opens (a document that cannot be read or trusted fails the sign-in and
   * nothing is sent to a token endpoint). An explicit absolute URL must be https (plain http only
   * on `localhost` / `127.0.0.1`); a relative one is resolved by `http` against its base URL. With
   * `maxAge` it must be absolute, because the `auth_time` check reads the ID token from its
   * response.
   */
  tokenEndpoint?: string;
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
  /**
   * With `openid`, the sign-in sends an OpenID Connect `nonce` (32 random bytes) and the ID token of
   * the code exchange must carry it back (OIDC Core §3.1.3.7); otherwise the outcome is
   * `SIGN_IN_FAILED` (`id_token_missing`, `id_token_nonce_mismatch`, or `id_token_verify_failed`
   * when its `iss`, `aud` or `azp` does not name this issuer and client) and the issued refresh and
   * access tokens are revoked.
   */
  scope?: string;
  /**
   * RFC 8707 resource indicator: the API the access token is for, an absolute `https` URI without a
   * fragment, query or user information, in printable ASCII, at most 2048 bytes (an IDN host is sent
   * in its `xn--` form). The token's `aud` is the exact string sent, so the sign-in sends the
   * canonical form (lower-case host, port 443 and one trailing slash dropped, dot-segments removed)
   * on the authorization request and repeats it in the code exchange; set `<RakomiProvider audience>`
   * to that canonical form (`canonicalResourceIndicator` of `@rakomi/sdk-core` returns it). Anything
   * else, and what is not supported yet (an IP address as host, a path character outside RFC 3986
   * `pchar`), fails the sign-in with `INVALID_CONFIG` before the browser opens.
   */
  resource?: string;
  /**
   * Authentication Context Class References to request (`acr_values`), e.g. `['aal2']` to ask
   * for a second factor. An array is sent space-separated; empty values are not sent.
   */
  acrValues?: string | readonly string[] | null;
  /** OpenID Connect `prompt`, e.g. `'login'` to make the user authenticate again. `null` is not sent. */
  prompt?: string | null;
  /**
   * `max_age` in seconds since the user last authenticated. Rakomi treats `0` like
   * `prompt: 'login'`: the user must sign in during this request; a recent session no longer counts.
   * Must be a non-negative integer, otherwise the sign-in fails with `INVALID_CONFIG` before the
   * browser opens, and so does a `scope` without `openid` (the ID token carries `auth_time`). The ID
   * token of the code exchange must then carry an `auth_time` within `maxAge` (`0` means a sign-in made after the app started the authorization request; the age is counted from that start, not from the code exchange)
   * plus one minute, and not more than one minute in the future; otherwise the outcome is
   * `SIGN_IN_FAILED` (`id_token_auth_time_missing`, `id_token_auth_time_too_old`,
   * `id_token_auth_time_future`, `id_token_missing`, or `id_token_verify_failed` when its `iss`,
   * `aud` or `azp` does not name this issuer and client) and the issued refresh and access tokens
   * are revoked.
   * This check guards the app's own state only: your server checks `auth_time` and `acr` on the
   * token it verifies.
   */
  maxAge?: number | null;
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
  | {
      ok: false;
      error: AuthError;
      /**
       * Set when the sign-in was refused after tokens were issued and an issued token could not be
       * revoked: `INVALID_CONFIG` (`revocation_endpoint_missing`, `revocation_endpoint_insecure`,
       * `discovery_untrusted`) or
       * `NETWORK_ERROR` (`discovery_unavailable`, `revocation_unavailable`). That token then stays
       * valid until it expires.
       */
      revocationError?: AuthError;
    };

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

  try {
    buildAuthorizationUrl(authorizationUrlInput(input, input.authorizationEndpoint ?? input.expectedIssuer, 'state', 'challenge'));
  } catch (e) {
    if (!(e instanceof InvalidAuthorizationParameterError)) throw e;
    if (input.authorizationEndpoint !== undefined || e.parameter !== 'authorizationEndpoint') {
      return { ok: false, error: { code: 'INVALID_CONFIG', message: e.message } };
    }
  }

  if (input.tokenEndpoint !== undefined) {
    const tokenEndpointError = tokenEndpointConfigError(input.tokenEndpoint, input.maxAge != null);
    if (tokenEndpointError !== undefined) {
      return { ok: false, error: { code: 'INVALID_CONFIG', message: tokenEndpointError } };
    }
  }

  const issuerMetadata = readIssuerMetadata(http, input.expectedIssuer, input.tokenEndpoint);
  let authorizationEndpoint = input.authorizationEndpoint;
  let tokenEndpoint = input.tokenEndpoint;
  if (authorizationEndpoint === undefined || tokenEndpoint === undefined) {
    const discovered = (await issuerMetadata).endpoints;
    if (authorizationEndpoint === undefined) {
      if ('error' in discovered.authorization) return { ok: false, error: discovered.authorization.error };
      authorizationEndpoint = discovered.authorization.endpoint;
    }
    if (tokenEndpoint === undefined) {
      if ('error' in discovered.token) return { ok: false, error: discovered.token.error };
      tokenEndpoint = discovered.token.endpoint;
    }
    try {
      buildAuthorizationUrl(authorizationUrlInput(input, authorizationEndpoint, 'state', 'challenge'));
    } catch (e) {
      if (!(e instanceof InvalidAuthorizationParameterError)) throw e;
      return { ok: false, error: { code: 'INVALID_CONFIG', message: e.message } };
    }
  }

  const requestStartedAtSeconds = Math.floor(Date.now() / 1000);
  const pkce = await generatePkce(adapter.crypto);
  const nonce = scopeHasOpenid(input.scope) ? await generateNonce(adapter.crypto) : undefined;

  const state = await issueState(adapter.crypto, adapter.storage);

  const pkceRecord = JSON.stringify({ codeVerifier: pkce.codeVerifier });
  await adapter.storage.setItem(PKCE_STORAGE_KEY, pkceRecord, { keychainAccessible: 'AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY' });

  const authUrl = buildAuthorizationUrl(authorizationUrlInput(input, authorizationEndpoint, state.state, pkce.codeChallenge, nonce));

  const result = await adapter.browser.openAuthSession(authUrl, input.redirectUri, {
    preferEphemeralSession: input.preferEphemeralSession ?? true,
  });

  const discardFlow = async (): Promise<void> => {
    await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
    await adapter.storage.removeItem(state.storageKey).catch(() => undefined);
  };
  if (result.type !== 'success') {
    await discardFlow();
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
  const parsed = parseCallback(url, input.redirectUri, input.expectedIssuer, (await issuerMetadata).issRequired);
  if (parsed.ok === false) {
    await discardFlow();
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
  if (parsed.ok === 'provider_error') {
    await adapter.storage.removeItem(PKCE_STORAGE_KEY).catch(() => undefined);
    return { ok: false, error: parsed.error };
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
      dpopProof = await input.dpopSession.resolveProof('POST', tokenEndpoint);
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
    http: input.dpopSession ? withDpopNonceRetry(http, input.dpopSession) : http,
    tokenEndpoint,
    code: parsed.code,
    codeVerifier,
    redirectUri: input.redirectUri,
    clientId: input.clientId,
    ...(input.resource !== undefined ? { resource: input.resource } : {}),
    ...(dpopProof !== undefined ? { dpopProof } : {}),
  });
  if (!exchange.ok) {
    const carried = 'unusableAnswerRefreshToken' in exchange || 'unusableAnswerAccessToken' in exchange;
    if (!carried) return exchange;
    const revocation = (await issuerMetadata).revocation;
    const refreshError = await revokeToken(http, revocation, exchange.unusableAnswerRefreshToken, 'refresh_token', input.clientId);
    const accessError = await revokeToken(http, revocation, exchange.unusableAnswerAccessToken, 'access_token', input.clientId);
    const revocationError = refreshError ?? accessError;
    return revocationError === undefined ? { ok: false, error: exchange.error } : { ok: false, error: exchange.error, revocationError };
  }

  let issuance: IssuanceHandle | undefined;
  if (input.dpopSession) {
    issuance = input.dpopSession.beginIssuance();
    await input.dpopSession.observeIssuance(issuance, exchange.tokens.access_token, exchange.tokens.token_type, dpopProof !== undefined);
  }

  if (nonce !== undefined || input.maxAge != null) {
    const idToken = typeof exchange.tokens.id_token === 'string' && exchange.tokens.id_token !== '' ? exchange.tokens.id_token : undefined;
    const payload = idToken === undefined ? undefined : decodeJwtPayload(idToken);
    const failure =
      idToken === undefined
        ? 'missing'
        : payload == null || !idTokenNamesThisClient(payload, input.expectedIssuer, input.clientId)
          ? 'verify_failed'
          : nonce !== undefined && !idTokenNonceMatches(payload['nonce'], nonce)
            ? 'nonce_mismatch'
            : input.maxAge == null
              ? undefined
              : authTimeMaxAgeFailure(
                payload['auth_time'],
                input.maxAge,
                requestStartedAtSeconds,
                Math.floor(Date.now() / 1000),
                AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
              );
    if (failure !== undefined) {
      const error: AuthError = { code: 'SIGN_IN_FAILED', message: `id_token_${failure}` };
      if (input.dpopSession && issuance) input.dpopSession.rollbackIssuance(issuance);
      const revocationError = await revokeIssuedToken(http, (await issuerMetadata).revocation, exchange.tokens, input.clientId);
      return revocationError === undefined ? { ok: false, error } : { ok: false, error, revocationError };
    }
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
 * OpenID Connect Core §3.1.3.7 items 2 to 4 on the ID token's claims: `iss` is the expected issuer,
 * `aud` contains this client, and `azp` names this client when `aud` names more than one party
 * (and whenever present), as the token runtime checks them with the signature.
 */
function idTokenNamesThisClient(payload: Record<string, unknown>, expectedIssuer: string, clientId: string): boolean {
  if (typeof payload['iss'] !== 'string' || !sameIssuer(payload['iss'], expectedIssuer)) return false;
  const aud = payload['aud'];
  const audiences = typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud : [];
  if (!audiences.includes(clientId)) return false;
  if ((audiences.length > 1 || 'azp' in payload) && payload['azp'] !== clientId) return false;
  return true;
}

interface IssuerMetadata {
  /** Whether a callback without `iss` is refused (RFC 9207). */
  issRequired: boolean;
  /**
   * The issuer's RFC 7009 `revocation_endpoint` (https, plain http only on localhost), or why there
   * is none to use.
   */
  revocation: { endpoint: string } | { error: AuthError };
  /**
   * The `authorization_endpoint` and `token_endpoint` of the document, or why there is none to use
   * (the document cannot be read or trusted, or names none).
   */
  endpoints: {
    authorization: { endpoint: string } | { error: AuthError };
    token: { endpoint: string } | { error: AuthError };
  };
}

/** The endpoints the sign-in sends a browser or a code to: a document naming one insecurely is refused whole. */
const SIGN_IN_ENDPOINT_FIELDS: readonly DiscoveryEndpointName[] = ['authorization_endpoint', 'token_endpoint'];

/** Whether `scope` asks for an ID token (`openid`). */
function scopeHasOpenid(scope: string | undefined): boolean {
  return (scope ?? '').split(/\s+/).includes('openid');
}

function authorizationUrlInput(
  input: StartSocialSignInInput,
  authorizationEndpoint: string,
  state: string,
  codeChallenge: string,
  nonce?: string,
): BuildAuthorizationUrlInput {
  return {
    ...(nonce !== undefined ? { nonce } : {}),
    authorizationEndpoint,
    clientId: input.clientId,
    redirectUri: input.redirectUri,
    state,
    codeChallenge,
    codeChallengeMethod: 'S256',
    scope: input.scope,
    provider: input.provider,
    acrValues: input.acrValues,
    prompt: input.prompt,
    maxAge: input.maxAge,
    ...(input.resource !== undefined ? { resource: input.resource } : {}),
  };
}

/** Why `tokenEndpoint` cannot be used, or `undefined` when it can. */
function tokenEndpointConfigError(tokenEndpoint: string, maxAgeRequested: boolean): string | undefined {
  if (/^[a-z][a-z0-9+.-]*:/i.test(tokenEndpoint)) {
    return isHttpsOrLocalhost(tokenEndpoint) ? undefined : 'tokenEndpoint must be https (plain http only on localhost)';
  }
  return maxAgeRequested ? 'tokenEndpoint must be an absolute URL when maxAge is set (https, plain http only on localhost)' : undefined;
}

/**
 * Reads the issuer's discovery document (RFC 8414, then OpenID Connect form). A callback without
 * `iss` is refused (RFC 9207) when it announces `authorization_response_iss_parameter_supported`;
 * a document that cannot be read or that names another issuer fails closed (`issRequired: true`),
 * as in the Swift and Flutter SDKs. Its `authorization_endpoint` and `token_endpoint` must be https
 * (plain http only on localhost) or the whole document is refused. A `token_endpoint` or
 * `revocation_endpoint` on another origin than the document (or a `revocation_endpoint` that is not
 * https) is never sent a token: the document is refused whole (`discovery_untrusted`, `iss` required). A platform-family issuer's document is read from
 * the deployment the token endpoint belongs to (a relative token endpoint, or none, is resolved by
 * `http` against its base URL). Never rejects.
 */
async function readIssuerMetadata(http: HttpClient, expectedIssuer: string, tokenEndpoint: string | undefined): Promise<IssuerMetadata> {
  const failed = (error: AuthError): IssuerMetadata => ({
    issRequired: true,
    revocation: { error },
    endpoints: { authorization: { error }, token: { error } },
  });
  let urls: string[];
  try {
    urls = discoveryUrlsFor(expectedIssuer, tokenEndpoint);
  } catch {
    return failed(DISCOVERY_UNAVAILABLE);
  }
  const read = await readDiscoveryDocument(http, expectedIssuer, urls, SIGN_IN_ENDPOINT_FIELDS);
  if (!read.ok) return failed(read.error);
  const doc = read.doc;
  const issRequired = doc['authorization_response_iss_parameter_supported'] === true;
  const endpoints = {
    authorization: discoveredEndpoint(doc, 'authorization_endpoint'),
    token: discoveredEndpoint(doc, 'token_endpoint'),
  };
  const revocation = doc['revocation_endpoint'];
  if (revocation === undefined || revocation === null || revocation === '') {
    return { issRequired, endpoints, revocation: { error: { code: 'INVALID_CONFIG', message: 'revocation_endpoint_missing' } } };
  }
  if (!isHttpsOrLocalhost(revocation)) {
    return { issRequired, endpoints, revocation: { error: { code: 'INVALID_CONFIG', message: 'revocation_endpoint_insecure' } } };
  }
  return { issRequired, endpoints, revocation: { endpoint: revocation } };
}

/**
 * RFC 7009 revocation of the tokens a refused sign-in will not hand out: left alone they would stay
 * valid until they expire. The refresh token (ending it ends the session) and the access token, each
 * with its `token_type_hint`. Returns why one could not be revoked (no usable revocation endpoint, no
 * 2xx answer; the refresh token's reason first), or `undefined` when every issued token was revoked.
 * Never rejects.
 */
async function revokeIssuedToken(
  http: HttpClient,
  revocation: IssuerMetadata['revocation'],
  tokens: { refresh_token?: string; access_token?: string },
  clientId: string,
): Promise<AuthError | undefined> {
  const refreshError = await revokeToken(http, revocation, tokens.refresh_token, 'refresh_token', clientId);
  const accessError = await revokeToken(http, revocation, tokens.access_token, 'access_token', clientId);
  return refreshError ?? accessError;
}

/** RFC 7009 revocation of one token; why it could not be revoked, or `undefined` (also when there is none). Never rejects. */
async function revokeToken(
  http: HttpClient,
  revocation: IssuerMetadata['revocation'],
  token: string | undefined,
  hint: 'refresh_token' | 'access_token',
  clientId: string,
): Promise<AuthError | undefined> {
  if (typeof token !== 'string' || token === '') return undefined;
  if ('error' in revocation) return revocation.error;
  const bound = boundRequest();
  try {
    const response = await bound.guard(
      http.fetch(revocation.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token, token_type_hint: hint, client_id: clientId }).toString(),
        signal: bound.signal,
      }),
    );
    return response.ok ? undefined : { code: 'NETWORK_ERROR', message: 'revocation_unavailable' };
  } catch {
    return { code: 'NETWORK_ERROR', message: 'revocation_unavailable' };
  } finally {
    bound.dispose();
  }
}

function discoveryUrlsFor(issuer: string, tokenEndpoint: string | undefined): string[] {
  if (tokenEndpoint !== undefined && /^https?:\/\//i.test(tokenEndpoint)) {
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
  | { ok: false; error: AuthError }
  | { ok: 'provider_error'; error: AuthError; state: string } {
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
  for (const name of ['state', 'code']) {
    if (params.getAll(name).length > 1) {
      return {
        ok: false,
        error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_state_mismatch', description: `${name}_duplicate` },
      };
    }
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
  const state = params.get('state');
  if (error) {
    if (!state) {
      return {
        ok: false,
        error: { code: 'OAUTH_CALLBACK_ERROR', oauthError: 'oauth_missing_params', description: 'Callback URL missing state' },
      };
    }
    return { ok: 'provider_error', error: parseOAuthCallbackError(error, params.get('error_description') ?? undefined), state };
  }
  const code = params.get('code');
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

/**
 * RFC 9207 §2.4 / RFC 8414 §3.3: simple string comparison, no normalisation — a trailing slash
 * names another issuer.
 */
function sameIssuer(returned: string, expected: string): boolean {
  return expected !== '' && returned === expected;
}
