/**
 * The ID token's `auth_time` against the `max_age` an authorization request carried (OpenID Connect
 * Core §3.1.2.1 and §3.1.3.7). Pure — the caller passes the current time.
 */

/**
 * How recent a sign-in Rakomi accepts for `max_age=0` (and `prompt=login`), in seconds. The
 * authorization server treats `max_age=0` as a 5-minute window, so a client that checked `0`
 * literally would refuse every sign-in that window lets through.
 */
export const MAX_AGE_ZERO_WINDOW_SECONDS = 300;

/**
 * Clock tolerance on the ID token's `auth_time`, in seconds, both ways: a sign-in may be up to this
 * much older than `max_age` allows, and `auth_time` up to this much in the future. Every Rakomi SDK
 * uses the same value.
 */
export const AUTH_TIME_CLOCK_TOLERANCE_SECONDS = 60;

/**
 * Why an ID token fails the `max_age` check: no numeric `auth_time`, one older than `maxAge` plus
 * the tolerance, or one later than now plus the tolerance.
 */
export type AuthTimeMaxAgeFailure = 'auth_time_missing' | 'auth_time_too_old' | 'auth_time_future';

/**
 * Checks an ID token's `auth_time` claim against the `maxAge` (seconds) the authorization request
 * carried. When `max_age` was requested, `auth_time` must be present (OIDC Core §3.1.2.1), not
 * older than `maxAge` plus `toleranceSeconds` (§3.1.3.7), and not later than `nowSeconds` plus
 * `toleranceSeconds`. `maxAge` `0` is read as {@link MAX_AGE_ZERO_WINDOW_SECONDS}, the window the
 * server applies to it.
 *
 * Returns the failure, or `undefined` when the claim satisfies the request.
 */
export function authTimeMaxAgeFailure(
  authTime: unknown,
  maxAge: number,
  nowSeconds: number,
  toleranceSeconds: number = AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
): AuthTimeMaxAgeFailure | undefined {
  if (typeof authTime !== 'number' || !Number.isFinite(authTime)) return 'auth_time_missing';
  const bound = maxAge === 0 ? MAX_AGE_ZERO_WINDOW_SECONDS : maxAge;
  if (authTime > nowSeconds + toleranceSeconds) return 'auth_time_future';
  return authTime < nowSeconds - bound - toleranceSeconds ? 'auth_time_too_old' : undefined;
}
