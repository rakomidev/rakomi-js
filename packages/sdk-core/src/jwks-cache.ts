/**
 * JWKS cache — fetch-once + TTL, backed by `jose.createLocalJWKSet` for offline verification.
 *
 * RN runtime needs a way to verify JWT signatures without a network
 * round-trip on every call. Web `@rakomi/react` does this via the platform's `crypto.subtle`
 * + `jose.createRemoteJWKSet`. RN doesn't always have a stable `crypto.subtle` (Hermes), but
 * jose's web-api build runs cleanly because we run RN with the @noble polyfill chain in the
 * Expo adapter.
 *
 * Design:
 * - Pure data layer: a `JwksCache` is created with a fetcher (the SDK injects one that uses
 * the `HttpClient` adapter so SSRF guards apply) and a TTL.
 * - Cache hit path is in-memory only — no storage. Persistence (across cold-starts,
 * "offline-stale" path) is handled by the runtime via `KeyValueStore` + `deriveTenantStorageKey`.
 * - `getKeySet` returns the localJWKSet function jose expects (`(protectedHeader, token) => Key`).
 * - `withKeyRotationRetry` runs a verification against the key set and, when it fails only because
 *   the token's `kid` is not in the cached set (a key rotated since the last fetch), refreshes once and
 *   retries. A refresh started this way happens at most once per cooldown window, so a stream of tokens
 *   carrying never-seen `kid`s cannot turn the verifier into a JWKS request amplifier. Same algorithm as
 *   `@rakomi/node`'s `JwksCache.getKey`: a fresh cache with an unknown `kid` refreshes only if no
 *   refresh was attempted within the last 30 s; otherwise it fails with the original "no matching key".
 *
 * Algorithm allowlist at the key-import boundary, not only at a caller's `jwtVerify` site: only
 * keys accepted by `isAcceptableSigningJwk` (an allowed `alg` on the key itself, a matching key
 * type, `use` absent or `sig`) ever reach the local key set. jose then selects a key only when the
 * token header's `alg` equals that key's `alg`, so the algorithm comes from the key record, never
 * from the token alone. A key missing `alg` is dropped, not defaulted.
 */

import { createLocalJWKSet, errors, type JSONWebKeySet, type JWK } from 'jose';

import { isAcceptableSigningJwk, isRsaSignatureInRange } from './signing-algorithms.js';

export interface JwksDocument {
  keys: JWK[];
}

type JoseKeyResolver = ReturnType<typeof createLocalJWKSet>;

/**
 * The key resolver handed to `jose.jwtVerify`. Only the call signature of jose's own resolver: from 6.3 that one also
 * carries a `jwks` member, which this resolver does not have.
 */
export type JwksKeyResolver = (...args: Parameters<JoseKeyResolver>) => ReturnType<JoseKeyResolver>;

/**
 * Narrow a fetched JWKS document to the keys allowed to verify a signature. The ORIGINAL
 * (unfiltered) document is still what callers persist/see via `peek()`/`onFetched` — only the
 * resolver handed to `jose.jwtVerify` is built from the narrowed set.
 */
function signingKeys(document: JwksDocument): JSONWebKeySet {
  return { keys: document.keys.filter((k) => isAcceptableSigningJwk(k)) } as JSONWebKeySet;
}

/**
 * The key resolver of a JWKS document. It refuses an RSA signature that is not below the modulus of its key: jose leaves
 * that check to WebCrypto, and WebKit does not make it.
 */
function keyResolver(document: JwksDocument): JwksKeyResolver {
  const { keys } = signingKeys(document);
  const local = createLocalJWKSet({ keys });
  return async (header, token) => {
    const rsaKeys = keys.filter((k) => k.kty === 'RSA' && k.alg === header?.alg && (header?.kid === undefined || k.kid === header.kid));
    if (token !== undefined && rsaKeys.some((k) => !isRsaSignatureInRange(token.signature, k))) {
      throw new errors.JWSSignatureVerificationFailed();
    }
    return local(header, token);
  };
}

export interface JwksCacheOptions {
  /** Time-to-live for cached JWKS in milliseconds. Default: 24h. Clamped to ≤7d. */
  ttlMs?: number;
  /** Fetcher returning a fresh JWKS document. */
  fetchJwks: () => Promise<JwksDocument>;
  /** Optional preload (e.g. from KeyValueStore on cold-start). */
  initial?: { document: JwksDocument; fetchedAt: number };
  /** Optional sink invoked on every fresh fetch (used by runtime to persist to KV). */
  onFetched?: (document: JwksDocument, fetchedAt: number) => void;
  /** Time source — injected for tests. Default: Date.now. */
  now?: () => number;
}

/**
 * Minimum time between two refreshes when the only failure is an unknown `kid`. Matches
 * `@rakomi/node`'s `UNKNOWN_KID_REFRESH_COOLDOWN_MS`. A rotated key is picked up by the first
 * unknown-`kid` verification after the window, or at the next TTL expiry.
 */
export const UNKNOWN_KID_REFRESH_COOLDOWN_MS = 30_000;

/**
 * A token names a key the cached set does not hold, and the set could not be fetched again (offline, an
 * outage): the keys are unavailable, which says nothing about the token. `cause` is the fetch failure.
 * A caller treats it as a network failure, never as a refusal (a key rotated during an outage would
 * otherwise end the session).
 */
export class JwksUnavailableError extends Error {
  constructor(cause: unknown) {
    super('jwks_unavailable', { cause });
    this.name = 'JwksUnavailableError';
  }
}

/** jose's "no key in the set matches the token's protected header" error. */
function isNoMatchingKey(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: unknown }).code === 'ERR_JWKS_NO_MATCHING_KEY';
}

const MAX_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export interface JwksCache {
  /** Resolve a key resolver compatible with `jose.jwtVerify`. Refreshes if stale. */
  getKeySet(): Promise<JwksKeyResolver>;
  /** Last fetched document (or null if never fetched). */
  peek(): { document: JwksDocument; fetchedAt: number } | null;
  /** Force-refresh on next call. */
  invalidate(): void;
  /**
   * Run `verify` with the current key set. If it fails only because no cached key matches the token
   * (`ERR_JWKS_NO_MATCHING_KEY`, typically a key rotated since the last fetch), refresh once and retry,
   * unless a refresh was already attempted within the unknown-`kid` cooldown. A refresh that fails
   * throws {@link JwksUnavailableError} (the keys are unavailable, not the token refused); any other
   * error, or a second "no matching key", is returned to the caller as-is.
   */
  withKeyRotationRetry<T>(verify: (keySet: JwksKeyResolver) => Promise<T>): Promise<T>;
}

export function createJwksCache(options: JwksCacheOptions): JwksCache {
  const ttl = Math.min(options.ttlMs ?? 24 * 60 * 60 * 1000, MAX_TTL_MS);
  const now = options.now ?? Date.now;

  let cached: { document: JwksDocument; fetchedAt: number; resolver: JwksKeyResolver } | null = null;
  let inFlight: Promise<JwksKeyResolver> | null = null;
  let lastRefreshAttemptAt: number | null = null;
  let lastRefreshFailure: { error: unknown } | null = null;

  if (options.initial) {
    cached = {
      document: options.initial.document,
      fetchedAt: options.initial.fetchedAt,
      resolver: keyResolver(options.initial.document),
    };
  }

  async function refresh(): Promise<JwksKeyResolver> {
    if (inFlight) return inFlight;
    lastRefreshAttemptAt = now();
    inFlight = (async () => {
      let document: JwksDocument;
      try {
        document = await options.fetchJwks();
      } catch (error) {
        lastRefreshFailure = { error };
        throw error;
      }
      lastRefreshFailure = null;
      const fetchedAt = now();
      const resolver = keyResolver(document);
      cached = { document, fetchedAt, resolver };
      options.onFetched?.(document, fetchedAt);
      return resolver;
    })().finally(() => {
      inFlight = null;
    });
    return inFlight;
  }

  async function getKeySet(): Promise<JwksKeyResolver> {
    if (cached && now() - cached.fetchedAt < ttl) return cached.resolver;
    try {
      return await refresh();
    } catch (err) {
      if (cached) return cached.resolver;
      throw err;
    }
  }

  return {
    getKeySet,
    async withKeyRotationRetry(verify) {
      const keySet = await getKeySet();
      try {
        return await verify(keySet);
      } catch (err) {
        if (!isNoMatchingKey(err)) throw err;
        if (lastRefreshAttemptAt !== null && now() - lastRefreshAttemptAt < UNKNOWN_KID_REFRESH_COOLDOWN_MS) {
          if (lastRefreshFailure !== null) throw new JwksUnavailableError(lastRefreshFailure.error);
          throw err;
        }
        let fresh: JwksKeyResolver;
        try {
          fresh = await refresh();
        } catch (fetchError) {
          throw new JwksUnavailableError(fetchError);
        }
        return verify(fresh);
      }
    },
    peek() {
      return cached ? { document: cached.document, fetchedAt: cached.fetchedAt } : null;
    },
    invalidate() {
      cached = null;
    },
  };
}
