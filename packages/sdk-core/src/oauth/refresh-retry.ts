/**
 * Refresh-failure classification and retry timing — platform-neutral.
 *
 * One definition shared by the web and React Native runtimes, so both SDKs agree on which
 * `POST /oauth/token` refresh failures end a session and which only delay it:
 *
 * - **Definitive** (the session is over; clear it, never retry): a 4xx carrying an RFC 6749 §5.2
 *   `error` of `invalid_grant`, `invalid_token`, `unauthorized_client` or `invalid_client` (on a refresh
 *   the client was revoked, deactivated or deleted), or one of the API's own session-ending codes
 *   ({@link DEFINITIVE_OAUTH_ERRORS}) — except a code rejecting the publishable key, which is a
 *   configuration error that keeps the session. `access_denied` (not a token-endpoint error) and a
 *   bare 401 without an OAuth error body (a proxy or gateway answer) say nothing about the refresh
 *   token: the session is kept and the error is surfaced, never retried. Also a 2xx whose body the SDK
 *   cannot read: the server already rotated the refresh token, and presenting it again would be a
 *   reuse that revokes every session of the user.
 * - **Retry once, now** ({@link isRefreshRetryOnceStatus}): a 5xx other than 503 and 521–523, or a
 *   transport failure (no response arrived). The server may have rotated the refresh token before
 *   it failed or before its answer was lost, and it hands a lost rotation back
 *   only to an identical retry (same client, same network address and user agent, same DPoP key)
 *   within 10 seconds of the rotation. So the refresh is sent once more, immediately, and only
 *   while the first answer arrived within {@link REFRESH_RETRY_ONCE_DEADLINE_MS}. If that retry is
 *   not a success or a definitive rejection, the outcome of the first request is unknown: the
 *   refresh token is dropped, the access token serves until it expires, then the session ends
 *   locally. The token is never presented later — after the window, a rotated token presented
 *   again revokes every session of the user.
 *   {@link refreshWithOneImmediateRetry} implements this for every runtime.
 * - **Transient** (keep the session, retry with backoff): a 503, 521, 522 or 523 (the request did not
 *   reach a server that could rotate the token), or a 429 or 408 (whatever the body). A retry
 *   re-presents the same refresh token; the server did not accept it, so it is still valid.
 */

import type { AuthError } from '../types/auth-error.js';

/** Base backoff delays between refresh attempts. The budget is one retry per entry. */
export const REFRESH_RETRY_BASE_DELAYS_MS: readonly number[] = [2000, 8000, 30000];

/**
 * Upper bound on a server-supplied `Retry-After` (RFC 9110 §10.2.3). A longer value is honoured
 * up to this cap, so a misconfigured or hostile server cannot park a session indefinitely.
 */
export const MAX_REFRESH_RETRY_AFTER_MS = 120_000;

/** Jitter band applied to each base delay: ±20 %, so clients that failed together do not retry in lockstep. */
const JITTER_FRACTION = 0.2;

const DEFINITIVE_OAUTH_ERRORS: ReadonlySet<string> = new Set([
  'invalid_grant',
  'invalid_token',
  'unauthorized_client',
  'invalid_client',
  'invalid_refresh_token',
  'refresh_expired',
  'session_expired',
  'session_max_lifetime',
  'session_inactive',
  'token_reuse_detected',
  'race_condition_detected',
  'user_blocked',
  'pending_parental_consent',
  'account_deletion_pending',
]);

/**
 * THE ONE RULE for a refresh whose answer may have been lost — the same in every Rakomi client SDK
 * (docs: SDK "A refresh whose answer was lost", `sdk/session-and-tokens-lost-answer`):
 *
 * 1. **The request provably never left** (no connection was made: the device is offline before the send, DNS failure,
 *    connection refused, network unreachable): keep the session and the refresh token, mark it stale, retry later
 *    with the SAME token ({@link isRequestNeverSent}). Not a sign-out. A bare browser `fetch` `TypeError` is NOT proof.
 * 2. **Sent, answer lost** (timeout after send, reset, an unreadable 5xx or gateway answer): send the SAME token once
 *    more, at once, inside the server's 10 s lost-response window ({@link refreshWithOneImmediateRetry}). If that
 *    is lost too the token is presumed consumed: never present it again; the current access token serves until it
 *    expires, then the session ends locally.
 * 3. **The server answered** with a 503 (and `Retry-After`), 521-523, 429, 408 or any error other than
 *    `invalid_grant`: the token was not consumed by that answer; keep it and retry later with backoff.
 *    `invalid_grant` (RFC 6749 §5.2) ends the session, as do the API's own session-ending codes.
 * 4. **A 2xx whose body cannot be read**: the server rotated the token; it is never presented again.
 */

/**
 * Error codes (undici/Node `cause.code`) that prove no request was written. A code that can also come after the request
 * (`ECONNRESET`, `ETIMEDOUT`, `UND_ERR_SOCKET`, an OpenSSL `ERR_SSL_*`) is no proof and stays a lost answer.
 */
const NEVER_SENT_ERROR_CODES: ReadonlySet<string> = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'UND_ERR_CONNECT_TIMEOUT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'ERR_TLS_CERT_ALTNAME_INVALID',
]);

/** No route to the server: proof only from `connect`, because an open connection can report it too, after the request was written. */
const NO_ROUTE_CODES: ReadonlySet<string> = new Set(['ENETUNREACH', 'EHOSTUNREACH']);

/**
 * The browser's connectivity flag (`navigator.onLine === false`), to be read BEFORE a send and passed to
 * {@link isRequestNeverSent}. `false` where the runtime has no such flag.
 */
export function browserOfflineBeforeSend(): boolean {
  return (globalThis as { navigator?: { onLine?: boolean } }).navigator?.onLine === false;
}

/**
 * `true` when a `fetch` rejection proves the request never left (rule 1). `offlineBeforeSend` is the platform's
 * connectivity flag read BEFORE the send (React Native NetInfo, {@link browserOfflineBeforeSend}); it is never read
 * here: a flag read after the failure says nothing about the send, since a network that drops mid-flight turns the
 * flag off after the request was written. Without that flag a bare `TypeError` ("Failed to fetch") proves nothing,
 * and neither does a timeout or a reset: the server may have received the request.
 */
export function isRequestNeverSent(err: unknown, offlineBeforeSend = false): boolean {
  const name = (err as { name?: unknown } | null)?.name;
  if (name === 'TimeoutError' || name === 'AbortError') return false;
  if (offlineBeforeSend) return true;
  let current: unknown = err;
  for (let depth = 0; depth < 4 && typeof current === 'object' && current !== null; depth += 1) {
    const e = current as { code?: unknown; syscall?: unknown; cause?: unknown; errors?: unknown };
    if (typeof e.code === 'string' && NEVER_SENT_ERROR_CODES.has(e.code)) return true;
    if (typeof e.code === 'string' && e.syscall === 'connect' && NO_ROUTE_CODES.has(e.code)) return true;
    if (Array.isArray(e.errors) && e.errors.length > 0 && e.errors.every((x) => isRequestNeverSent(x, false))) return true;
    current = e.cause;
  }
  return false;
}

/** `true` for an HTTP status that says "try again later": any 5xx, 429 Too Many Requests, 408 Request Timeout. */
export function isTransientStatus(status: number): boolean {
  return status >= 500 || status === 429 || status === 408;
}

/**
 * `true` for an error code that rejects the publishable key a first-party refresh carries
 * (`missing_api_key`, `invalid_api_key`, `api_key_disabled`, `api_key_expired`, …), not the
 * refresh token: the app is misconfigured, and the session on the server is untouched.
 */
export function isApiKeyRejection(oauthError: string | undefined): boolean {
  return oauthError !== undefined && oauthError.includes('api_key');
}

/**
 * `true` when a refresh-grant rejection means the session is over: the server answered with a
 * non-transient 4xx naming the grant (RFC 6749 §5.2 `invalid_grant`), the client or the session as gone.
 * Not definitive, so the session is kept: `access_denied`, a bare 401 without an error code (a proxy or gateway answer), a 403 without a
 * session-ending code, and a 401 that rejects the publishable key ({@link isApiKeyRejection}).
 */
export function isDefinitiveRefreshRejection(status: number, oauthError: string | undefined): boolean {
  if (status < 400 || status >= 500 || isTransientStatus(status)) return false;
  if (isApiKeyRejection(oauthError)) return false;
  return oauthError !== undefined && DEFINITIVE_OAUTH_ERRORS.has(oauthError);
}

/**
 * `true` for a refresh failure status after which the server may already have rotated the
 * refresh token: any 5xx except 503 (Service Unavailable) and 521–523 (the origin was down,
 * timed out on connect, or unreachable — the request never reached it).
 */
export function isRefreshRetryOnceStatus(status: number): boolean {
  if (status < 500 || status > 599) return false;
  return status !== 503 && !(status >= 521 && status <= 523);
}

/**
 * How long after sending the first refresh its 5xx answer may arrive for the SDK still to retry.
 * The server keeps a lost rotation for 10 seconds; the margin covers the retry's own trip.
 */
export const REFRESH_RETRY_ONCE_DEADLINE_MS = 8000;

/**
 * What made the first refresh worth one immediate retry: the HTTP status of a
 * {@link isRefreshRetryOnceStatus} answer, or `'network'` when no response arrived.
 */
export type RefreshRetryOnceTrigger = number | 'network';

/** Outcome of {@link refreshWithOneImmediateRetry}. */
export interface RefreshRetryOnceOutcome<R> {
  /** The result to act on: the retry's result when one was sent, else the first. */
  result: R;
  /**
   * Set when the refresh outcome is unknown: the first request failed this way and no retry settled
   * it. End the session and sign in again; never present the refresh token again.
   */
  uncertainAfter?: RefreshRetryOnceTrigger;
  /** `true` when a second request was sent. */
  retried: boolean;
}

/**
 * Milliseconds since this call: the larger of the wall clock's and the monotonic clock's answer. The wall clock can be
 * set back and the monotonic one can stop while a device sleeps; either alone could allow a retry the server
 * already treats as reuse.
 */
function elapsedSince(now: () => number): () => number {
  const monotonic = (): number => (typeof performance === 'undefined' ? 0 : performance.now());
  const startedAt = now();
  const startedMonotonic = monotonic();
  return () => Math.max(now() - startedAt, monotonic() - startedMonotonic);
}

/**
 * Send a refresh, and after a {@link isRefreshRetryOnceStatus} failure or a transport failure send it
 * once more, immediately — never later and never a third time.
 *
 * `send` performs one complete refresh attempt (including a DPoP proof with a fresh `jti` from the
 * same key, and any nonce retry). `retryOnceTrigger` returns the {@link RefreshRetryOnceTrigger} when a
 * result is a retry-once failure, else `undefined`. A result `cancelled` marks as the caller's own
 * cancellation is not retried but, once sent, still leaves the outcome unknown. The retry is sent only while the first failure
 * arrived within {@link REFRESH_RETRY_ONCE_DEADLINE_MS}. `isSettled` says whether a result is final: a success or a
 * definitive rejection (for example `invalid_grant`). Anything else after the retry — another 5xx, a
 * 503, a 429, a transport failure — leaves the outcome unknown.
 */
export async function refreshWithOneImmediateRetry<R>(input: {
  send: () => Promise<R>;
  retryOnceTrigger: (result: R) => RefreshRetryOnceTrigger | undefined;
  isSettled: (result: R) => boolean;
  /**
   * `true` when the caller cancelled the request. A cancellation after the send leaves the outcome
   * unknown (the server may have rotated the token) but is never answered with a second request.
   * Required, so no caller can leave it out and turn its own cancellation into a second request
   * (use {@link isCancelledRefreshResult} for an `AuthError` result).
   */
  cancelled: (result: R) => boolean;
  now?: () => number;
}): Promise<RefreshRetryOnceOutcome<R>> {
  const elapsed = elapsedSince(input.now ?? Date.now);
  const first = await input.send();
  const trigger = input.retryOnceTrigger(first);
  if (trigger === undefined) return { result: first, retried: false };
  if (input.cancelled(first)) return { result: first, uncertainAfter: trigger, retried: false };
  if (elapsed() > REFRESH_RETRY_ONCE_DEADLINE_MS) {
    return { result: first, uncertainAfter: trigger, retried: false };
  }
  const second = await input.send();
  if (input.isSettled(second)) return { result: second, retried: true };
  return { result: second, uncertainAfter: trigger, retried: true };
}

/**
 * {@link refreshWithOneImmediateRetry} classifiers for a refresh result shaped
 * `{ ok: true, … } | { ok: false, error: AuthError }`: the retry-once trigger of a failed result — a
 * {@link isRefreshRetryOnceStatus} status, or `'network'` for a transport failure (a `'network'`
 * refresh failure without a status).
 */
export function refreshRetryOnceTriggerOf(result: { ok: boolean; error?: AuthError }): RefreshRetryOnceTrigger | undefined {
  const error = result.ok ? undefined : result.error;
  if (error?.code !== 'REFRESH_FAILED' || error.reason !== 'network') return undefined;
  if (error.requestNotSent === true) return undefined;
  if (error.status === undefined) return 'network';
  return isRefreshRetryOnceStatus(error.status) ? error.status : undefined;
}

/** `true` for a refresh failure the caller's own `signal` caused (the `cancelled` hook of `refreshWithOneImmediateRetry`). */
export function isCancelledRefreshResult(result: { ok: boolean; error?: AuthError }): boolean {
  const error = result.ok ? undefined : result.error;
  return error?.code === 'REFRESH_FAILED' && error.cancelled === true;
}

/** A refresh result that needs no retry: a success, or a rejection that ends the session. */
export function isSettledRefreshResult(result: { ok: boolean; error?: AuthError }): boolean {
  if (result.ok) return true;
  const error = result.error;
  return error?.code === 'REFRESH_FAILED' && (error.reason === 'revoked' || error.reason === 'expired');
}

/** Uniform `[0, 1)` from the platform CSPRNG; `0.5` (no jitter) where none is available. */
function defaultRandom(): number {
  const c = (globalThis as { crypto?: { getRandomValues?: (a: Uint32Array) => Uint32Array } }).crypto;
  if (typeof c?.getRandomValues !== 'function') return 0.5;
  const buf = new Uint32Array(1);
  c.getRandomValues(buf);
  return buf[0]! / 0x1_0000_0000;
}

/**
 * Delay before refresh retry number `attempt` (0-based), or `undefined` when the budget is spent.
 *
 * The delay is the jittered base backoff, raised to the server's `Retry-After` when that is longer
 * (capped at {@link MAX_REFRESH_RETRY_AFTER_MS}).
 */
export function refreshRetryDelayMs(
  attempt: number,
  retryAfterMs?: number,
  random: () => number = defaultRandom,
): number | undefined {
  const base = REFRESH_RETRY_BASE_DELAYS_MS[attempt];
  if (base === undefined) return undefined;
  const jittered = Math.round(base * (1 - JITTER_FRACTION + 2 * JITTER_FRACTION * random()));
  if (retryAfterMs === undefined || !Number.isFinite(retryAfterMs) || retryAfterMs <= 0) return jittered;
  return Math.max(jittered, Math.min(retryAfterMs, MAX_REFRESH_RETRY_AFTER_MS));
}
