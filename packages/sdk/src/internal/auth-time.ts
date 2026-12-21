
/** Clock tolerance on `auth_time`, in seconds, both ways. Every Rakomi SDK uses the same value. */
export const AUTH_TIME_CLOCK_TOLERANCE_SECONDS = 60;

export type AuthTimeMaxAgeFailure = 'auth_time_missing' | 'auth_time_too_old' | 'auth_time_future';

/**
 * The failure of `authTime` against `maxAge` for a request started at `requestStartedAtSeconds`
 * (checked at `nowSeconds`), or `undefined` when it satisfies it.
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

/** Whether `value` is a usable time in epoch seconds: a finite, non-negative number. */
export function isEpochSeconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}
