/**
 * The `max_age` a redirect sign-in asked for, remembered across the redirect (sessionStorage) and
 * bound to that sign-in's `state`: a value left by an interrupted sign-in never applies to a later
 * one, which carries another `state`.
 */

/** The stored form of `maxAge` for the sign-in whose `state` is `state`. */
export function pendingMaxAgeEntry(state: string, maxAge: number): string {
  return JSON.stringify({ state, maxAge });
}

/**
 * The `max_age` the sign-in with `state` asked for: `undefined` when no entry is stored or the
 * entry names another sign-in's `state`; `'invalid'` when an entry is stored but cannot be read
 * (not JSON, not an object, no string `state`) or is this sign-in's but its value is not a
 * non-negative safe integer. The caller refuses an `'invalid'` sign-in rather than skip the check.
 */
export function pendingMaxAgeFor(raw: string | null, state: string): number | undefined | 'invalid' {
  if (raw === null) return undefined;
  let entry: unknown;
  try {
    entry = JSON.parse(raw);
  } catch {
    return 'invalid';
  }
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return 'invalid';
  const { state: entryState, maxAge } = entry as { state?: unknown; maxAge?: unknown };
  if (typeof entryState !== 'string') return 'invalid';
  if (entryState !== state) return undefined;
  return typeof maxAge === 'number' && Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : 'invalid';
}
