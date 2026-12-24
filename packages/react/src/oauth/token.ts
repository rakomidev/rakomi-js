/**
 * Browser-safe OAuth token endpoint helpers.
 * No client_secret — public client with PKCE is sole proof.
 *
 * All fetch calls use credentials: 'omit' to prevent accidental cookie leakage
 * and avoid CORS credential conflicts with the Rakomi API's origin-echo configuration.
 */

import {
  browserOfflineBeforeSend,
  isCancelledRefreshResult,
  isRequestNeverSent,
  isSettledRefreshResult,
  parseRetryAfterMs,
  refreshErrorCodeOf,
  refreshOutcomeUnknownError,
  refreshRetryOnceTriggerOf,
  refreshWithOneImmediateRetry,
} from '@rakomi/sdk-core';

import { normalizeNetworkError,sdkFetch } from '../lib/fetch-client.js';
import type { OAuthTokenResponse } from '../types.js';
import { networkError, parseTokenEndpointError, unreadableRefreshResponseError } from './errors.js';

const DEFAULT_BASE_URL = 'https://api.rakomi.com';

type TokenResult =
  | { ok: true; data: OAuthTokenResponse }
  /**
   * `outcomeUnknown`: the server may have rotated the refresh token (a retry did not settle it).
   * `unusableAnswerRefreshToken`: the refresh token of a 2xx the SDK cannot use (no access token),
   * handed back so the caller ends it; unset when the body could not be read at all.
   */
  | {
      ok: false;
      error: import('../types.js').AuthError;
      outcomeUnknown?: true;
      unusableAnswerRefreshToken?: string;
      /** The access token of such an answer, when it carries one: ended too. */
      unusableAnswerAccessToken?: string;
    };

/**
 * Exchange an authorization code for tokens.
 * Public client: no client_secret (PKCE code_verifier is sole proof per RFC 6749 §2.1).
 */
export async function exchangeCode(options: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId: string;
  /** The `token_endpoint` of the issuer's discovery document. */
  tokenEndpoint: string;
  /** The RFC 8707 `resource` the authorization request sent, repeated here (§2.2). */
  resource?: string;
}): Promise<TokenResult> {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: options.code,
    redirect_uri: options.redirectUri,
    client_id: options.clientId,
    code_verifier: options.codeVerifier,
  });
  if (options.resource !== undefined) body.set('resource', options.resource);

  return tokenRequest(
    { url: options.tokenEndpoint, headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body },
    'exchange',
  );
}

/**
 * Refresh an access token using a refresh token.
 * Public client: no client_secret needed (session is bound to client via oauthClientId).
 *
 * A 5xx other than 503 and 521–523, or a transport failure (no response arrived), is retried once,
 * immediately (the server may have rotated the token before failing or before its answer was lost,
 * and hands the rotation back to an identical retry within its window). If
 * that retry does not settle the refresh, the outcome is unknown and the result is a terminal
 * `REFRESH_FAILED` (`reason: 'revoked'`): the session ends and the user signs in again — the
 * token is never presented later.
 */
export async function refreshToken(options: {
  refreshToken: string;
  clientId: string;
  baseUrl?: string;
  /**
   * The `token_endpoint` of the issuer's discovery document, where a client session refreshes.
   * Without it a client session's refresh is refused as `token_endpoint_missing` and nothing is sent.
   */
  tokenEndpoint?: string;
  /**
   * A first-party session (a direct, anonymous, magic-link, code or passkey sign-in): it refreshes at
   * `POST /v1/auth/refresh` (JSON body, the client id as `X-API-Key`), because the token endpoint
   * answers a session bound to no OAuth client `invalid_grant`. Same contract as the native SDKs.
   */
  firstParty?: boolean;
}): Promise<TokenResult> {
  const baseUrl = options.baseUrl ?? DEFAULT_BASE_URL;
  if (options.firstParty !== true && options.tokenEndpoint === undefined) {
    return { ok: false, error: { code: 'INVALID_CONFIG', message: 'token_endpoint_missing' } };
  }
  const request: TokenHttpRequest = options.firstParty === true
    ? {
        url: `${baseUrl}/v1/auth/refresh`,
        headers: { 'Content-Type': 'application/json', 'X-API-Key': options.clientId },
        body: JSON.stringify({ refresh_token: options.refreshToken }),
      }
    : {
        url: options.tokenEndpoint!,
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: options.refreshToken,
          client_id: options.clientId,
        }),
      };

  const outcome = await refreshWithOneImmediateRetry({
    send: () => tokenRequest(request, 'refresh'),
    retryOnceTrigger: refreshRetryOnceTriggerOf,
    isSettled: isSettledRefreshResult,
    cancelled: isCancelledRefreshResult,
  });
  if (outcome.uncertainAfter !== undefined) {
    return { ok: false, error: refreshOutcomeUnknownError(outcome.uncertainAfter), outcomeUnknown: true };
  }
  return outcome.result;
}

/**
 * `context` distinguishes the two callers above (see `parseTokenEndpointError`'s own doc
 * comment for the full rationale): `'exchange'` is a brand-new sign-in with no established
 * session yet, so every failure here — network, malformed response, or a rejected grant — is
 * `CODE_EXCHANGE_FAILED`, never `REFRESH_FAILED`. For `'refresh'`, a transport failure is
 * transient (`'network'`), while a 2xx whose body cannot be read is terminal (`'revoked'` with the
 * 2xx `status`): the server already rotated the refresh token, so it must never be sent again.
 */
/** The HTTP request of a token call: the token endpoint (form body) or /v1/auth/refresh (JSON). */
interface TokenHttpRequest {
  url: string;
  headers: Record<string, string>;
  body: URLSearchParams | string;
}

async function tokenRequest(request: TokenHttpRequest, context: 'exchange' | 'refresh'): Promise<TokenResult> {
  const failure = (message: string, requestNotSent = false): TokenResult =>
    context === 'exchange'
      ? { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message } }
      : { ok: false, error: networkError(message, requestNotSent) };
  const unreadable2xx = (status: number, message: string, rotated?: unknown, access?: unknown): TokenResult => {
    const handBack = {
      ...(typeof rotated === 'string' && rotated !== '' ? { unusableAnswerRefreshToken: rotated } : {}),
      ...(typeof access === 'string' && access !== '' ? { unusableAnswerAccessToken: access } : {}),
    };
    return context === 'exchange'
      ? { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message }, ...handBack }
      : { ok: false, error: unreadableRefreshResponseError(status, message), ...handBack };
  };

  const offlineBeforeSend = browserOfflineBeforeSend();
  let response: Response;
  try {
    response = await sdkFetch(request.url, {
      method: 'POST',
      headers: request.headers,
      body: request.body,
    });
  } catch (err) {
    return failure(normalizeNetworkError(err), isRequestNeverSent(err, offlineBeforeSend));
  }

  let json: unknown;
  try {
    json = await response.json();
  } catch {
    json = undefined;
  }

  if (!response.ok) {
    const code = refreshErrorCodeOf(json);
    const errorBody = {
      ...((typeof json === 'object' && json !== null ? json : {}) as { error?: string; error_description?: string; request_id?: string }),
      ...(code !== undefined ? { error: code } : {}),
    };
    const retryAfterMs = parseRetryAfterMs(response.headers.get('Retry-After'), Date.now());
    return { ok: false, error: parseTokenEndpointError(response.status, errorBody, context, retryAfterMs) };
  }
  if (json === undefined || typeof json !== 'object' || json === null) {
    return unreadable2xx(response.status, 'Invalid JSON response from token endpoint');
  }

  const r = json as Record<string, unknown>;
  if (
    typeof r['access_token'] !== 'string' ||
    r['access_token'].length === 0 ||
    r['access_token'].length > 8192 ||
    typeof r['expires_in'] !== 'number' ||
    typeof r['token_type'] !== 'string'
  ) {
    return unreadable2xx(response.status, 'Invalid token response shape from token endpoint', r['refresh_token'], r['access_token']);
  }

  const data: OAuthTokenResponse = {
    access_token: r['access_token'],
    token_type: r['token_type'],
    expires_in: r['expires_in'],
    ...(typeof r['refresh_token'] === 'string' && r['refresh_token'].length > 0
      ? { refresh_token: r['refresh_token'] }
      : {}),
    ...(context === 'exchange' &&
    typeof r['id_token'] === 'string' &&
    r['id_token'].length > 0 &&
    r['id_token'].length <= 16384
      ? { id_token: r['id_token'] }
      : {}),
  };
  return { ok: true, data };
}
