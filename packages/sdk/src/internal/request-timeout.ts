
/** Default limit of a request to the issuer (code exchange, token exchange, device authorization, CIBA). */
export const ISSUER_REQUEST_TIMEOUT_MS = 10_000;

/**
 * Default limit of a refresh-token grant. Below the 8-second deadline of the one immediate retry
 * (REFRESH_RETRY_ONCE_DEADLINE_MS): a refresh that timed out after the server rotated the token is
 * then retried inside the 10 seconds the server keeps the lost rotation, instead of ending as
 * `auth/refresh_outcome_unknown`.
 */
export const REFRESH_REQUEST_TIMEOUT_MS = 6_000;

/** The largest limit `setTimeout` and `AbortSignal.timeout` take (2^31 - 1 ms, about 24.8 days). */
export const MAX_REQUEST_TIMEOUT_MS = 2_147_483_647;

/** `true` for a limit the SDK uses: a finite number from 1 to 2147483647. */
export function isValidRequestTimeoutMs(timeoutMs: unknown): timeoutMs is number {
  return typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs >= 1 && timeoutMs <= MAX_REQUEST_TIMEOUT_MS;
}

/**
 * The limit to use: the caller's when it is a finite number from 1 to 2147483647, otherwise `fallbackMs`.
 * `maxMs` caps it (a refresh-token grant: a longer limit would put the first send past the window of the
 * one immediate retry, and the retry would land after the server has stopped keeping the lost rotation).
 */
export function requestTimeoutMs(timeoutMs: number | undefined, fallbackMs: number, maxMs: number = MAX_REQUEST_TIMEOUT_MS): number {
  return Math.min(isValidRequestTimeoutMs(timeoutMs) ? timeoutMs : fallbackMs, maxMs);
}

export interface RequestSignal {
  /** Pass to `fetch`: aborts on the time limit or on the caller's signal, whichever comes first. */
  signal: AbortSignal;
  /** The limit in milliseconds. */
  timeoutMs: number;
  /** `true` once the caller's own signal aborted (a cancellation, not a timeout). */
  cancelledByCaller: () => boolean;
  /** `true` once the time limit passed. */
  timedOut: () => boolean;
}

/** A signal for one request to the issuer: the time limit, joined with the caller's signal when given. */
export function requestSignal(callerSignal: AbortSignal | undefined, timeoutMs: number): RequestSignal {
  const timeout = AbortSignal.timeout(timeoutMs);
  return {
    signal: callerSignal === undefined ? timeout : AbortSignal.any([callerSignal, timeout]),
    timeoutMs,
    cancelledByCaller: () => callerSignal?.aborted === true,
    timedOut: () => timeout.aborted,
  };
}
