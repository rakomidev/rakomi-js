/**
 * RFC 6749 §4.1.3 authorization-code → token exchange. Platform-neutral.
 *
 * uses `HttpClient` adapter, never global `fetch`. Returns
 * typed result; never throws.
 */

import { boundRequest, DEFAULT_REFRESH_REQUEST_TIMEOUT_MS, type RequestBound, type RequestBoundOptions } from '../internal/request-bound.js';
import { parseRetryAfterMs } from '../passkeys/errors.js';
import type { HttpClient } from '../types/adapters.js';
import type { OAuthTokenResponse } from '../types/auth.js';
import type { AuthError } from '../types/auth-error.js';
import { parseTokenEndpointError, unreadableRefreshResponseError } from './errors.js';
import { browserOfflineBeforeSend, isRequestNeverSent } from './refresh-retry.js';
import { canonicalResourceIndicator } from './resource.js';

export interface ExchangeAuthCodeInput extends TokenRequestOptions {
  http: HttpClient;
  tokenEndpoint: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId: string;
  /**
   * The RFC 8707 `resource` the authorization request was given, repeated in the token request (§2.2) in
   * its canonical form ({@link canonicalResourceIndicator}), the one `buildAuthorizationUrl` sent. A value
   * it refuses returns `INVALID_CONFIG` (`resource_invalid`) and nothing is sent.
   */
  resource?: string;
  /**
 * Optional RFC 9449 DPoP proof attached as the `DPoP` request header
 * (opt-in at issuance).
 * When the integrator binds a session, a proof is presented at issuance so the
 * server binds `dpop_jkt` to the key it saw here; the SAME key must then sign
 * every refresh proof. Additive + web-safe: the web SDK never sets it.
 */
  dpopProof?: string;
}

export type TokenExchangeResult =
  | { ok: true; tokens: OAuthTokenResponse }
  | {
      ok: false;
      error: AuthError;
      /**
       * RFC 9449 §8 server nonce (from the `DPoP-Nonce` response header) when the
       * failure was a `use_dpop_nonce` challenge — the caller retries ONCE with
       * the nonce echoed into a freshly-signed proof. Additive optional field;
       * unset for non-DPoP refreshes (web ignores it).
       */
      dpopNonce?: string;
      /**
       * `true` when the server rejected the DPoP proof itself (`invalid_dpop_proof`)
       * rather than the refresh token — lets the caller surface the distinct,
       * rollback-actionable `invalid_dpop_proof` class apart from a genuine
       * `invalid_refresh_token`. Additive optional field.
       */
      dpopProofRejected?: boolean;
      /**
       * The refresh token a 2xx refresh answer carried when the answer is otherwise unusable (no
       * `access_token` or `expires_in`): the server rotated to it, so the runtime ends it (RFC 7009
       * revocation) once the session is cleared. Unset when the body could not be read at all.
       */
      unusableAnswerRefreshToken?: string;
      /** The access token such an answer carried, when it carried one: ended too. */
      unusableAnswerAccessToken?: string;
    };

/** What a caller of a token request may pass besides the grant. */
export interface TokenRequestOptions extends RequestBoundOptions {
  /**
   * Ends the call at once; nothing is retried. A request already sent goes on under its own time limit, because the
   * server may have issued tokens by then: see `onAbandonedTokens`. After a refresh that was already sent, the outcome
   * is unknown: never send that refresh token again; the user may have to sign in again.
   */
  signal?: AbortSignal;
  /**
   * Called with the tokens of an answer that came after `signal` had ended the call. Nobody else has them: revoke
   * them (RFC 7009), or they stay valid until they expire. What it throws or rejects with is ignored.
   */
  onAbandonedTokens?: (tokens: AbandonedTokens) => unknown;
}

export interface AbandonedTokens {
  refreshToken?: string;
  accessToken?: string;
}

/** What is known of a request while it runs: the status of an answer that refused the grant or failed. */
interface RequestProgress {
  failedStatus?: number;
}

/**
 * Run one token request for a caller that may cancel. `signal` ends the caller's wait with `cancelled`, never the
 * request: the tokens of an answer that comes later go to `onAbandonedTokens`.
 */
async function releasable(
  input: TokenRequestOptions,
  bound: RequestBound,
  run: (progress: RequestProgress) => Promise<TokenExchangeResult>,
  cancelled: (sent: boolean, failedStatus?: number) => TokenExchangeResult,
): Promise<TokenExchangeResult> {
  const { signal } = input;
  if (signal?.aborted === true) {
    bound.dispose();
    return cancelled(false);
  }
  const progress: RequestProgress = {};
  const send = (): Promise<TokenExchangeResult> => run(progress).finally(() => bound.dispose());
  if (signal === undefined) return send();
  return new Promise((resolve, reject) => {
    let released = false;
    let settled = false;
    const onAbort = (): void => {
      if (settled) return;
      released = true;
      resolve(cancelled(true, progress.failedStatus));
    };
    const settle = (): void => {
      settled = true;
      signal.removeEventListener('abort', onAbort);
    };
    signal.addEventListener('abort', onAbort, { once: true });
    send().then(
      (result) => {
        settle();
        if (!released) {
          resolve(result);
          return;
        }
        const refreshToken = result.ok ? result.tokens.refresh_token : result.unusableAnswerRefreshToken;
        const accessToken = result.ok ? result.tokens.access_token : result.unusableAnswerAccessToken;
        if (!refreshToken && !accessToken) return;
        const tokens = { ...(refreshToken ? { refreshToken } : {}), ...(accessToken ? { accessToken } : {}) };
        new Promise((done) => done(input.onAbandonedTokens?.(tokens))).catch(() => undefined);
      },
      (err: unknown) => {
        settle();
        reject(err);
      },
    );
  });
}

/** The request's own time limit; the caller's signal takes no part in it ({@link releasable}). */
function limitOf(input: TokenRequestOptions): RequestBoundOptions {
  return input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {};
}

export async function exchangeAuthCode(input: ExchangeAuthCodeInput): Promise<TokenExchangeResult> {
  const bound = boundRequest(limitOf(input));
  return releasable(
    input,
    bound,
    () => exchangeAuthCodeBounded(input, bound),
    () => ({ ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: 'request cancelled' } }),
  );
}

async function exchangeAuthCodeBounded(input: ExchangeAuthCodeInput, bound: RequestBound): Promise<TokenExchangeResult> {
  const resource = input.resource === undefined ? undefined : canonicalResourceIndicator(input.resource);
  if (input.resource !== undefined && resource === undefined) {
    return { ok: false, error: { code: 'INVALID_CONFIG', message: 'resource_invalid' } };
  }
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code: input.code,
    code_verifier: input.codeVerifier,
    redirect_uri: input.redirectUri,
    client_id: input.clientId,
  });
  if (resource !== undefined) body.set('resource', resource);
  let response: Response;
  try {
    response = await bound.guard(
      input.http.fetch(input.tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...(input.dpopProof ? { DPoP: input.dpopProof } : {}),
        },
        body,
        signal: bound.signal,
      }),
    );
  } catch (err) {
    return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: err instanceof Error ? err.message : 'fetch failed' } };
  }

  if (!response.ok) {
    let body: { error?: string; error_description?: string; request_id?: string } = {};
    try {
      body = (await bound.guard(response.json())) as { error?: string; error_description?: string; request_id?: string };
    } catch (err) {
      if (bound.signal.aborted) return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: err instanceof Error ? err.message : 'fetch failed' } };
    }
    return { ok: false, error: parseTokenEndpointError(response.status, body, 'exchange') };
  }

  try {
    const tokens = (await bound.guard(response.json())) as OAuthTokenResponse | null;
    if (typeof tokens?.access_token !== 'string' || typeof tokens.expires_in !== 'number') {
      return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: 'malformed token response' }, ...unusableAnswer(tokens) };
    }
    return { ok: true, tokens };
  } catch (err) {
    if (bound.signal.aborted) return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: err instanceof Error ? err.message : 'fetch failed' } };
    return { ok: false, error: { code: 'CODE_EXCHANGE_FAILED', message: 'token response not JSON' } };
  }
}

/**
 * The tokens a 2xx answer the SDK cannot use still carries (any non-empty string, whatever its
 * length: a token too long to be used is still one the server issued), so the caller can end them.
 */
function unusableAnswer(body: unknown): { unusableAnswerRefreshToken?: string; unusableAnswerAccessToken?: string } {
  const carried = typeof body === 'object' && body !== null ? (body as { refresh_token?: unknown; access_token?: unknown }) : {};
  return {
    ...(typeof carried.refresh_token === 'string' && carried.refresh_token !== '' ? { unusableAnswerRefreshToken: carried.refresh_token } : {}),
    ...(typeof carried.access_token === 'string' && carried.access_token !== '' ? { unusableAnswerAccessToken: carried.access_token } : {}),
  };
}

/**
 * The error code of a refresh failure body: the RFC 6749 §5.2 `error`, or the `code` of an
 * RFC 9457 problem document (`POST /v1/auth/refresh`), lower-cased, without an `auth/` prefix —
 * the same reading the Swift and Flutter SDKs apply (`refreshErrorCode`).
 */
export function refreshErrorCodeOf(body: unknown): string | undefined {
  if (typeof body !== 'object' || body === null) return undefined;
  const record = body as Record<string, unknown>;
  const error = record['error'];
  let raw: unknown = typeof error === 'string' ? error : record['code'];
  if (typeof raw !== 'string' && typeof error === 'object' && error !== null) raw = (error as Record<string, unknown>)['code'];
  if (typeof raw !== 'string') return undefined;
  let code = raw.trim().toLowerCase();
  if (code.startsWith('auth/')) code = code.slice('auth/'.length);
  return code === '' ? undefined : code;
}

/**
 * The transport failure of a refresh request: `status` is the answer already received (a 4xx or 5xx whose body
 * could not be read).
 */
function refreshNetworkFailure(message: string, requestNotSent = false, status?: number): AuthError {
  return {
    code: 'REFRESH_FAILED',
    reason: 'network',
    message,
    ...(requestNotSent && { requestNotSent: true }),
    ...(status !== undefined && { status }),
  };
}

/**
 * Refresh-token grant. Used by both web and RN runtimes. A session issued to an OAuth client
 * refreshes at the token endpoint (RFC 6749 §6, `client_id` in the form body); a first-party session
 * (`firstPartyApiKey` set) at `POST /v1/auth/refresh` (JSON `{ refresh_token }`, the publishable key
 * as `X-API-Key`), which is the only endpoint that refreshes a session bound to no OAuth client —
 * the token endpoint answers it `invalid_grant`. Same contract as the Swift and Flutter SDKs.
 * A definitive rejection (`invalid_grant`, a bare 401, …) is `REFRESH_FAILED` + `'revoked'` and
 * the runtime clears the session (server-side reuse-detection already invalidated the family per
 * OAuth 2.1). A 2xx whose body cannot be read (not JSON, or no `access_token` / `expires_in`) is
 * also `REFRESH_FAILED` + `'revoked'` with the 2xx `status`: the server already rotated the
 * token, so it is never sent again. A 5xx, 429, 408 or a transport failure is
 * `REFRESH_FAILED` + `'network'` (with `retryAfterMs` from `Retry-After`) and the session is kept.
 */
export async function refreshAccessToken(input: TokenRequestOptions & {
  http: HttpClient;
  tokenEndpoint: string;
  refreshToken: string;
  clientId: string;
  /**
   * A first-party session: `tokenEndpoint` is then `POST /v1/auth/refresh` and this publishable key
   * travels as `X-API-Key`; `clientId` is not sent.
   */
  firstPartyApiKey?: string;
  /**
   * The platform's connectivity flag read before the send (`true` = the device is offline). A failed send
   * with this set is a request that never left: the token is kept and retried later (see `isRequestNeverSent`).
   * When omitted, the browser flag (`navigator.onLine`) is read before the send.
   */
  offline?: boolean;
  /**
 * Optional RFC 9449 DPoP proof attached as the `DPoP` request header
 * Present for a DPoP-bound session;
 * absent (Bearer) otherwise. Additive + web-safe.
 */
  dpopProof?: string;
}): Promise<TokenExchangeResult> {
  const bound = boundRequest(limitOf(input), DEFAULT_REFRESH_REQUEST_TIMEOUT_MS, DEFAULT_REFRESH_REQUEST_TIMEOUT_MS);
  return releasable(
    input,
    bound,
    (progress) => refreshAccessTokenBounded(input, bound, progress),
    (sent, failedStatus) => {
      const error = refreshNetworkFailure('request cancelled', !sent, failedStatus);
      return { ok: false, error: { ...error, cancelled: true } };
    },
  );
}

async function refreshAccessTokenBounded(
  input: Parameters<typeof refreshAccessToken>[0],
  bound: RequestBound,
  progress: RequestProgress,
): Promise<TokenExchangeResult> {
  const firstParty = input.firstPartyApiKey !== undefined;
  const body = firstParty
    ? JSON.stringify({ refresh_token: input.refreshToken })
    : new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: input.refreshToken,
        client_id: input.clientId,
      });
  const offlineBeforeSend = input.offline ?? browserOfflineBeforeSend();
  let response: Response;
  try {
    response = await bound.guard(
      input.http.fetch(input.tokenEndpoint, {
        method: 'POST',
        headers: {
          'Content-Type': firstParty ? 'application/json' : 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          ...(firstParty ? { 'X-API-Key': input.firstPartyApiKey as string } : {}),
          ...(input.dpopProof ? { DPoP: input.dpopProof } : {}),
        },
        body,
        signal: bound.signal,
      }),
    );
  } catch (err) {
    return {
      ok: false,
      error: refreshNetworkFailure(
        err instanceof Error ? err.message : 'fetch failed',
        isRequestNeverSent(err, offlineBeforeSend),
      ),
    };
  }
  if (!response.ok) {
    progress.failedStatus = response.status;
    let parsed: { error?: string; error_description?: string; request_id?: string } = {};
    try {
      const raw = (await bound.guard(response.json())) as Record<string, unknown> | null;
      const code = refreshErrorCodeOf(raw);
      parsed = { ...(raw as typeof parsed), ...(code !== undefined ? { error: code } : {}) };
    } catch (err) {
      if (bound.signal.aborted) {
        return { ok: false, error: refreshNetworkFailure(err instanceof Error ? err.message : 'fetch failed', false, response.status) };
      }
    }
    const wwwAuth = response.headers.get('WWW-Authenticate') ?? '';
    const wwwError = /\berror="([^"]+)"/.exec(wwwAuth)?.[1];
    const oauthError = parsed.error ?? wwwError;
    const retryAfterMs = parseRetryAfterMs(response.headers.get('Retry-After'), Date.now());
    if (oauthError === 'use_dpop_nonce') {
      const dpopNonceRaw = response.headers.get('DPoP-Nonce');
      const dpopNonce = dpopNonceRaw !== null && dpopNonceRaw.length > 0 ? dpopNonceRaw : undefined;
      const result: { ok: false; error: AuthError; dpopNonce?: string } = {
        ok: false,
        error: parseTokenEndpointError(response.status, parsed),
      };
      if (dpopNonce !== undefined) result.dpopNonce = dpopNonce;
      return result;
    }
    if (oauthError === 'invalid_dpop_proof') {
      return { ok: false, error: parseTokenEndpointError(response.status, parsed), dpopProofRejected: true };
    }
    return { ok: false, error: parseTokenEndpointError(response.status, parsed, 'refresh', retryAfterMs) };
  }
  try {
    const tokens = (await bound.guard(response.json())) as OAuthTokenResponse | null;
    if (typeof tokens?.access_token !== 'string' || typeof tokens.expires_in !== 'number') {
      return {
        ok: false,
        error: unreadableRefreshResponseError(response.status, 'malformed token response'),
        ...unusableAnswer(tokens),
      };
    }
    return { ok: true, tokens };
  } catch (err) {
    if (bound.signal.aborted) {
      return { ok: false, error: refreshNetworkFailure(err instanceof Error ? err.message : 'fetch failed') };
    }
    return { ok: false, error: unreadableRefreshResponseError(response.status, 'token response not JSON') };
  }
}
