/**
 * The ID token's `auth_time` against the `max_age` an authorization request carried (OpenID Connect
 * Core §3.1.2.1 and §3.1.3.7). Pure — the caller passes the time the authorization request started
 * and the current time.
 */

/**
 * Clock tolerance on the ID token's `auth_time`, in seconds, both ways: a sign-in may be up to this
 * much older than `max_age` allows (counted from the start of the authorization request), and
 * `auth_time` up to this much in the future. Every Rakomi SDK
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
 * older than `maxAge` plus `toleranceSeconds` before `requestStartedAtSeconds` (§3.1.3.7), and not
 * later than `nowSeconds` plus `toleranceSeconds`. `requestStartedAtSeconds` is the time (epoch
 * seconds) the app started the authorization request, not the time of the code exchange: a user
 * who takes minutes on the sign-in or consent screen still passes. `maxAge` is read literally:
 * `0` means the sign-in happened after the request started, so `auth_time` may be at most the
 * tolerance before it.
 *
 * Returns the failure, or `undefined` when the claim satisfies the request.
 */
export function authTimeMaxAgeFailure(
  authTime: unknown,
  maxAge: number,
  requestStartedAtSeconds: number,
  nowSeconds: number,
  toleranceSeconds: number = AUTH_TIME_CLOCK_TOLERANCE_SECONDS,
): AuthTimeMaxAgeFailure | undefined {
  if (typeof authTime !== 'number' || !Number.isFinite(authTime)) return 'auth_time_missing';
  if (authTime > nowSeconds + toleranceSeconds) return 'auth_time_future';
  return authTime < requestStartedAtSeconds - maxAge - toleranceSeconds ? 'auth_time_too_old' : undefined;
}
