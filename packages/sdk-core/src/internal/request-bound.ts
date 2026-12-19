/**
 * A total time bound and a cancellation hook for one request that carries a credential, an
 * authorization code or a token to an issuer endpoint. Platform-neutral: no `AbortSignal.any` or
 * `AbortSignal.timeout` (Hermes lacks them), only a controller, a timer and listeners.
 */

/** Default total time for one token-endpoint (or revocation) request: connect, response and body. */
export const DEFAULT_TOKEN_REQUEST_TIMEOUT_MS = 10_000;

/**
 * Default total time for a refresh-token grant. Shorter than the 8 s window in which the one
 * immediate retry runs (`REFRESH_RETRY_ONCE_DEADLINE_MS`), so a timed-out first send still gets its
 * retry inside the 10 s the server keeps a lost rotation.
 */
export const DEFAULT_REFRESH_REQUEST_TIMEOUT_MS = 6_000;

/** The largest delay `setTimeout` takes (2^31 - 1 ms); a larger one fires at once. */
export const MAX_REQUEST_TIMEOUT_MS = 2_147_483_647;

/** What a caller may pass to bound or cancel a token-endpoint request. */
export interface RequestBoundOptions {
  /** Total time for the request, connect through body, in milliseconds (1 to 2147483647; anything else is the default). Default 10 000; a refresh-token grant is limited to 6 000 whatever the value. */
  timeoutMs?: number;
  /** Cancels the request. A cancellation is not retried by the SDK. */
  signal?: AbortSignal;
}

export interface RequestBound {
  /** Passed to the HTTP client; aborts on timeout or on the caller's cancellation. */
  readonly signal: AbortSignal;
  /**
   * Settles with `promise`, or rejects as soon as the bound fires: a client that ignores `signal`
   * still cannot hold the caller past the deadline.
   */
  guard<T>(promise: Promise<T>): Promise<T>;
  /** `true` when the caller's own signal ended the request (not the timeout). */
  cancelledByCaller(): boolean;
  /** Stops the timer and detaches the listeners. Idempotent. */
  dispose(): void;
}

function timeoutError(): Error {
  return Object.assign(new Error('request timed out'), { name: 'TimeoutError' });
}

function abortError(): Error {
  return Object.assign(new Error('request cancelled'), { name: 'AbortError' });
}

/**
 * `maxTimeoutMs` caps a caller's `timeoutMs` (a refresh-token grant: a longer limit would put the first
 * send past the window of the one immediate retry).
 */
export function boundRequest(
  options: RequestBoundOptions = {},
  defaultTimeoutMs = DEFAULT_TOKEN_REQUEST_TIMEOUT_MS,
  maxTimeoutMs = MAX_REQUEST_TIMEOUT_MS,
): RequestBound {
  const requested =
    options.timeoutMs !== undefined &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs >= 1 &&
    options.timeoutMs <= MAX_REQUEST_TIMEOUT_MS
      ? options.timeoutMs
      : defaultTimeoutMs;
  const timeoutMs = Math.min(requested, maxTimeoutMs);
  const controller = new AbortController();
  let callerAborted = false;
  const caller = options.signal;
  const onCaller = (): void => {
    callerAborted = true;
    if (!controller.signal.aborted) controller.abort(abortError());
  };
  const timer = setTimeout(() => {
    if (!controller.signal.aborted) controller.abort(timeoutError());
  }, timeoutMs);
  if (caller !== undefined) {
    if (caller.aborted) onCaller();
    else caller.addEventListener('abort', onCaller, { once: true });
  }
  const dispose = (): void => {
    clearTimeout(timer);
    caller?.removeEventListener('abort', onCaller);
  };
  return {
    signal: controller.signal,
    guard<T>(promise: Promise<T>): Promise<T> {
      const { signal } = controller;
      if (signal.aborted) {
        promise.catch(() => undefined);
        return Promise.reject(signal.reason ?? abortError());
      }
      return new Promise<T>((resolve, reject) => {
        const onAbort = (): void => reject(signal.reason ?? abortError());
        signal.addEventListener('abort', onAbort, { once: true });
        promise.then(
          (value) => {
            signal.removeEventListener('abort', onAbort);
            resolve(value);
          },
          (err: unknown) => {
            signal.removeEventListener('abort', onAbort);
            reject(err);
          },
        );
      });
    },
    cancelledByCaller: () => callerAborted,
    dispose,
  };
}
