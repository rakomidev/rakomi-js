/**
 * The `max_age` and the `nonce` a redirect sign-in sent, remembered across the redirect
 * (sessionStorage) and bound to that sign-in's `state`.
 *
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

/** The stored form of the `nonce` the sign-in whose `state` is `state` sent. */
export function pendingNonceEntry(state: string, nonce: string): string {
  return JSON.stringify({ state, nonce });
}

/**
 * The `nonce` the sign-in with `state` sent, or `'invalid'` when none can be read for it: no entry,
 * an entry that is not JSON or names another sign-in's `state`, or an empty value. Every redirect
 * sign-in stores one, so the caller refuses an `'invalid'` sign-in.
 */
export function pendingNonceFor(raw: string | null, state: string): string | 'invalid' {
  if (raw === null) return 'invalid';
  let entry: unknown;
  try {
    entry = JSON.parse(raw);
  } catch {
    return 'invalid';
  }
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return 'invalid';
  const { state: entryState, nonce } = entry as { state?: unknown; nonce?: unknown };
  if (entryState !== state || typeof nonce !== 'string' || nonce.length === 0) return 'invalid';
  return nonce;
}
