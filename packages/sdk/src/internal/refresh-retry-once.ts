
/**
 * `true` for a refresh failure status after which the server may already have rotated the
 * refresh token: any 5xx except 503 and 521–523 (the request never reached a server that could).
 */
export function isRefreshRetryOnceStatus(status: number): boolean {
  if (status < 500 || status > 599) return false;
  return status !== 503 && !(status >= 521 && status <= 523);
}

/** The codes of `@rakomi/sdk-core`'s set of the same name; see there why each is a proof. */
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
 * `true` when a `fetch` rejection proves the request never left (connection refused or timed out, host not
 * found, network unreachable, the server's certificate refused): the refresh token was not presented, so the failure is not an unknown outcome and the caller may
 * present the same token again later. A timeout, a reset or a bare `fetch failed` is no proof. Mirrors
 * `isRequestNeverSent` of `@rakomi/sdk-core` (the server runtime has no connectivity flag).
 */
export function isRequestNeverSent(err: unknown): boolean {
  const name = (err as { name?: unknown } | null)?.name;
  if (name === 'TimeoutError' || name === 'AbortError') return false;
  let current: unknown = err;
  for (let depth = 0; depth < 4 && typeof current === 'object' && current !== null; depth += 1) {
    const e = current as { code?: unknown; syscall?: unknown; cause?: unknown; errors?: unknown };
    if (typeof e.code === 'string' && NEVER_SENT_ERROR_CODES.has(e.code)) return true;
    if (typeof e.code === 'string' && e.syscall === 'connect' && NO_ROUTE_CODES.has(e.code)) return true;
    if (Array.isArray(e.errors) && e.errors.length > 0 && e.errors.every((x) => isRequestNeverSent(x))) return true;
    current = e.cause;
  }
  return false;
}

/**
 * How long after sending the first refresh its 5xx answer may arrive for the SDK still to retry.
 * The server keeps a lost rotation for 10 seconds; the margin covers the retry's own trip.
 */
export const REFRESH_RETRY_ONCE_DEADLINE_MS = 8000;

/** What made the first refresh worth one immediate retry: a retry-once HTTP status, or `'network'` (no response). */
export type RefreshRetryOnceTrigger = number | 'network';

export interface RefreshRetryOnceOutcome<R> {
  result: R;
  /** Set when the outcome is unknown: the first request failed this way and no retry settled it. */
  uncertainAfter?: RefreshRetryOnceTrigger;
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
 * Send a refresh, and after a retry-once failure send it once more, immediately — never later and
 * never a third time. Anything after the retry that is not settled leaves the outcome unknown.
 */
export async function refreshWithOneImmediateRetry<R>(input: {
  send: () => Promise<R>;
  retryOnceTrigger: (result: R) => RefreshRetryOnceTrigger | undefined;
  isSettled: (result: R) => boolean;
  /**
   * `true` when the caller cancelled the request: never answered with a second request; once sent, the outcome is
   * unknown. Required, as in `@rakomi/sdk-core`.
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
