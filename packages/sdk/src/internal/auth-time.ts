
/** How recent a sign-in Rakomi accepts for `max_age=0`, in seconds (the server's window for `0`). */
export const MAX_AGE_ZERO_WINDOW_SECONDS = 300;

/** Clock tolerance on `auth_time`, in seconds, both ways. Every Rakomi SDK uses the same value. */
export const AUTH_TIME_CLOCK_TOLERANCE_SECONDS = 60;

export type AuthTimeMaxAgeFailure = 'auth_time_missing' | 'auth_time_too_old' | 'auth_time_future';

/** The failure of `authTime` against `maxAge` at `nowSeconds`, or `undefined` when it satisfies it. */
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
