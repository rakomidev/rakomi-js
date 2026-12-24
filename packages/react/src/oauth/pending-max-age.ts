/**
 * The `max_age` and the `nonce` a redirect sign-in sent, remembered across the redirect
 * (sessionStorage) and bound to that sign-in's `state`.
 *
 * The `max_age` a redirect sign-in asked for, remembered across the redirect (sessionStorage) and
 * bound to that sign-in's `state`: a value left by an interrupted sign-in never applies to a later
 * one, which carries another `state`.
 */

/** A sign-in's `max_age` and the time (epoch seconds) its authorization request started. */
export interface PendingMaxAge {
  maxAge: number;
  requestedAt: number;
}

/**
 * The stored form of `maxAge` for the sign-in whose `state` is `state`, with `requestedAt`, the
 * time (epoch seconds) the authorization request started: the ID token's `auth_time` is counted
 * from it, not from the time of the code exchange.
 */
export function pendingMaxAgeEntry(state: string, maxAge: number, requestedAt: number): string {
  return JSON.stringify({ state, maxAge, requestedAt });
}

/**
 * The `max_age` the sign-in with `state` asked for: `undefined` when no entry is stored or the
 * entry names another sign-in's `state`; `'invalid'` when an entry is stored but cannot be read
 * (not JSON, not an object, no string `state`) or is this sign-in's but its value is not a
 * non-negative safe integer or it carries no request start time (no fallback to the current time). The caller refuses an `'invalid'` sign-in rather than skip the check.
 */
export function pendingMaxAgeFor(raw: string | null, state: string): PendingMaxAge | undefined | 'invalid' {
  if (raw === null) return undefined;
  let entry: unknown;
  try {
    entry = JSON.parse(raw);
  } catch {
    return 'invalid';
  }
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return 'invalid';
  const { state: entryState, maxAge, requestedAt } = entry as { state?: unknown; maxAge?: unknown; requestedAt?: unknown };
  if (typeof entryState !== 'string') return 'invalid';
  if (entryState !== state) return undefined;
  if (typeof maxAge !== 'number' || !Number.isSafeInteger(maxAge) || maxAge < 0) return 'invalid';
  if (typeof requestedAt !== 'number' || !Number.isSafeInteger(requestedAt) || requestedAt < 0) return 'invalid';
  return { maxAge, requestedAt };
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

/** The stored form of the RFC 8707 `resource` (canonical) the sign-in whose `state` is `state` sent. */
export function pendingResourceEntry(state: string, resource: string): string {
  return JSON.stringify({ state, resource });
}

/**
 * The `resource` the sign-in with `state` sent, or `'invalid'` when none can be read for it: no
 * entry, an entry that is not JSON or names another sign-in's `state`, or an empty value. The caller
 * asks only when the provider is configured with a resource, so every such sign-in stored one, and
 * refuses an `'invalid'` sign-in rather than exchanging its code without the resource.
 */
export function pendingResourceFor(raw: string | null, state: string): string | 'invalid' {
  if (raw === null) return 'invalid';
  let entry: unknown;
  try {
    entry = JSON.parse(raw);
  } catch {
    return 'invalid';
  }
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return 'invalid';
  const { state: entryState, resource } = entry as { state?: unknown; resource?: unknown };
  if (entryState !== state || typeof resource !== 'string' || resource.length === 0) return 'invalid';
  return resource;
}
