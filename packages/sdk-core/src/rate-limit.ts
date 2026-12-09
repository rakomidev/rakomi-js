/**
 * A 429 from the public auth endpoints (sign-in code or link requests, password sign-in, register, …).
 *
 * The API answers a rate-limit hit with an RFC 9457 problem whose `details.retryAfter` is the number
 * of seconds until a new request is accepted, plus a `Retry-After` header with the same value. The
 * header is read first; the body field is the source when the header is unreadable (for example a
 * cross-origin response that does not expose it). When neither is present `retryAfterMs` is absent —
 * the SDK never invents a backoff. A 429 with code `ratelimit/resend_cooldown` (a sign-in code was requested for the
 * same address moments ago; the one sent stays valid) carries `reason: 'resend_cooldown'`.
 */

import { RATE_LIMIT_ERRORS } from './_inlined-symbols.js';

import { extractRequestId } from './internal/request-id.js';
import { parseRetryAfterMs } from './passkeys/errors.js';
import type { AuthError } from './types/auth-error.js';

/** Builds the `RATE_LIMITED` error from a 429 response body and its `Retry-After` header value. */
export function rateLimitedError(
  body: unknown,
  retryAfterHeader: string | null | undefined,
  now: number = Date.now(),
): Extract<AuthError, { code: 'RATE_LIMITED' }> {
  const b = body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  const details = b['details'] && typeof b['details'] === 'object' ? (b['details'] as Record<string, unknown>) : {};
  const seconds = details['retryAfter'];
  const fromBody =
    typeof seconds === 'number' && Number.isFinite(seconds) && seconds >= 0 ? Math.round(seconds * 1000) : undefined;
  const retryAfterMs = parseRetryAfterMs(retryAfterHeader, now) ?? fromBody;
  const message = typeof b['detail'] === 'string' ? b['detail'] : 'Too many requests. Try again later.';
  const requestId = extractRequestId(body);
  const resendCooldown = b['code'] === RATE_LIMIT_ERRORS.RESEND_COOLDOWN;
  return {
    code: 'RATE_LIMITED',
    message,
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
    ...(requestId ? { requestId } : {}),
    ...(resendCooldown ? { reason: 'resend_cooldown' as const } : {}),
  };
}
