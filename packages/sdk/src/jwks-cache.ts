import type { CryptoKey as JoseCryptoKey } from 'jose';
import { importJWK } from 'jose';

import { JWKS_FETCH_FAILED, JWKS_INVALID_RESPONSE, JWKS_NO_MATCHING_KEY } from './errors.js';
import { resolveIssuerJwksUri } from './internal/issuer-jwks.js';
import { type AllowedSigningAlgorithm, isAcceptableSigningJwk } from './internal/signing-algorithms.js';
import type { SdkError } from './types.js';

interface JwkEntry {
  kid: string;
  key: JoseCryptoKey;
  alg: AllowedSigningAlgorithm;
}

/** A verification key together with the algorithm its key record is bound to. */
export interface ResolvedKey {
  key: JoseCryptoKey;
  alg: AllowedSigningAlgorithm;
}

/**
 * Where a {@link JwksCache} reads keys from: an explicit JWKS document URL, or an issuer whose
 * discovery document names its `jwks_uri`.
 */
export type JwksSource = { jwksUrl: string } | { issuer: string; discoveryOrigin?: string };

interface CacheState {
  jwksUrl: string;
  keys: JwkEntry[];
  revocationEpoch: number | null;
  fetchedAt: number;
  maxAge: number;
  /** Seconds past `maxAge` for which the set may still be served when a refresh fails. */
  staleIfError: number;
}

const DEFAULT_MAX_AGE = 3600;
/** Upper bound for `max-age` and `stale-if-error` taken from the response, in seconds. */
const MAX_CACHE_SECONDS = 3600;
/**
 * Grace period when the response names no `stale-if-error` (RFC 5861 §4): a key set that cannot be
 * refreshed is served for at most this long past its `max-age`, then verification fails with the
 * fetch error. A response with `stale-if-error=0` allows none. Keys and the revocation epoch are
 * never served past `max-age + stale-if-error`.
 */
const DEFAULT_STALE_IF_ERROR = 300;
/** Back-off after consecutive failed refreshes: 1 s, doubling, at most 60 s. */
const BACKOFF_BASE_MS = 1000;
const BACKOFF_MAX_MS = 60_000;
/** A JWKS document larger than this is refused (64 KiB). */
const MAX_JWKS_BODY_BYTES = 64 * 1024;
/**
 * Minimum time between two refreshes triggered by an unknown `kid` while the cache is still fresh.
 * Without it every token carrying a new, never-seen `kid` forces a network fetch, so a stream of
 * forged tokens turns the verifier into a JWKS request amplifier. A genuinely rotated key is picked
 * up by the first unknown-kid lookup after the window (or on the next max-age expiry).
 */
const UNKNOWN_KID_REFRESH_COOLDOWN_MS = 30_000;

type CacheResult<T> = { ok: true; data: T } | { ok: false; error: SdkError };

export class JwksCache {
  private cache: CacheState | null = null;
  private refreshPromise: Promise<CacheResult<void>> | null = null;
  private lastRefreshAttemptAt: number | null = null;
  private consecutiveFailures = 0;
  private nextAttemptAt = 0;
  private lastError: SdkError | null = null;
  private readonly source: JwksSource;

  constructor(source: JwksSource) {
    this.source = source;
  }

  /** A cache reading the JWKS document at exactly `jwksUrl` (a proxy or mirror is legitimate). */
  static fromJwksUrl(jwksUrl: string): JwksCache {
    return new JwksCache({ jwksUrl });
  }

  /**
   * A cache reading the keys of `issuer`: the `jwks_uri` is taken from the issuer's discovery
   * document on every refresh, so keys of any other issuer are never in this set. `discoveryOrigin`
   * fetches that document from another origin; its `issuer` must still match exactly.
   */
  static forIssuer(issuer: string, discoveryOrigin?: string): JwksCache {
    return new JwksCache(discoveryOrigin === undefined ? { issuer } : { issuer, discoveryOrigin });
  }

  /**
   * Get the revocation epoch from the last JWKS response.
   * Returns null if no revocation has occurred or JWKS hasn't been fetched yet.
   */
  getRevocationEpoch(): number | null {
    if (!this.cache || !this.isUsable()) return null;
    return this.cache.revocationEpoch ?? null;
  }

  async getKey(kid: string): Promise<CacheResult<ResolvedKey>> {
    if (this.cache && !this.isExpired()) {
      const entry = this.cache.keys.find((k) => k.kid === kid);
      if (entry) {
        return { ok: true, data: { key: entry.key, alg: entry.alg } };
      }
      if (
        this.lastRefreshAttemptAt !== null &&
        Date.now() - this.lastRefreshAttemptAt < UNKNOWN_KID_REFRESH_COOLDOWN_MS
      ) {
        return { ok: false, error: JWKS_NO_MATCHING_KEY() };
      }
    }

    const refreshResult = Date.now() < this.nextAttemptAt && this.lastError
      ? { ok: false as const, error: this.lastError }
      : await this.refresh();
    if (!refreshResult.ok && !(this.cache && this.isUsable())) {
      return refreshResult;
    }

    const entry = this.cache?.keys.find((k) => k.kid === kid);
    if (!entry) {
      return { ok: false, error: JWKS_NO_MATCHING_KEY() };
    }

    return { ok: true, data: { key: entry.key, alg: entry.alg } };
  }

  async refresh(): Promise<CacheResult<void>> {
    if (this.refreshPromise) {
      return this.refreshPromise;
    }

    this.lastRefreshAttemptAt = Date.now();
    this.refreshPromise = this.doRefresh().then((result) => {
      if (result.ok) {
        this.consecutiveFailures = 0;
        this.nextAttemptAt = 0;
        this.lastError = null;
      } else {
        this.consecutiveFailures += 1;
        this.nextAttemptAt =
          Date.now() + Math.min(BACKOFF_BASE_MS * 2 ** (this.consecutiveFailures - 1), BACKOFF_MAX_MS);
        this.lastError = result.error;
      }
      return result;
    });
    try {
      return await this.refreshPromise;
    } finally {
      this.refreshPromise = null;
    }
  }

  private isExpired(): boolean {
    if (!this.cache) return true;
    const elapsed = (Date.now() - this.cache.fetchedAt) / 1000;
    return elapsed >= this.cache.maxAge;
  }

  /** True while the cached set may still be served: inside `max-age + stale-if-error`. */
  private isUsable(): boolean {
    if (!this.cache) return false;
    const elapsed = (Date.now() - this.cache.fetchedAt) / 1000;
    return elapsed < this.cache.maxAge + this.cache.staleIfError;
  }

  private async resolveJwksUrl(): Promise<string> {
    if ('jwksUrl' in this.source) return this.source.jwksUrl;
    return resolveIssuerJwksUri(this.source.issuer, this.source.discoveryOrigin);
  }

  private async doRefresh(): Promise<CacheResult<void>> {
    let jwksUrl: string;
    try {
      jwksUrl = await this.resolveJwksUrl();
    } catch (err) {
      return { ok: false, error: JWKS_FETCH_FAILED(err instanceof Error ? err.message : 'Discovery failed') };
    }

    let response: Response;
    try {
      response = await fetch(jwksUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
    } catch (err) {
      const detail = err instanceof Error
        ? (err.name === 'TimeoutError' ? 'Request timeout' : err.message)
        : 'Network error';
      return { ok: false, error: JWKS_FETCH_FAILED(detail) };
    }

    if (!response.ok) {
      return { ok: false, error: JWKS_FETCH_FAILED(`HTTP ${response.status}`) };
    }

    let body: unknown;
    try {
      const text = await readBodyCapped(response, MAX_JWKS_BODY_BYTES);
      if (text === null) return { ok: false, error: JWKS_INVALID_RESPONSE() };
      body = JSON.parse(text);
    } catch {
      return { ok: false, error: JWKS_INVALID_RESPONSE() };
    }

    if (
      !body ||
      typeof body !== 'object' ||
      !('keys' in body) ||
      !Array.isArray((body as Record<string, unknown>).keys)
    ) {
      return { ok: false, error: JWKS_INVALID_RESPONSE() };
    }

    const bodyObj = body as { keys: Array<Record<string, unknown>>; revocation_epoch?: unknown };
    const jwks = bodyObj.keys;

    let revocationEpoch: number | null = null;
    if (typeof bodyObj.revocation_epoch === 'number' && Number.isInteger(bodyObj.revocation_epoch) && bodyObj.revocation_epoch > 0) {
      revocationEpoch = bodyObj.revocation_epoch;
    }

    const entries: JwkEntry[] = [];
    const material = new Map<string, Set<string>>();
    const acceptable = jwks.filter(isAcceptableSigningJwk);
    for (const jwk of acceptable) {
      const kid = jwk.kid as string;
      const fingerprint = JSON.stringify([jwk.kty, jwk.alg, jwk.crv, jwk.n, jwk.e, jwk.x, jwk.y]);
      material.set(kid, (material.get(kid) ?? new Set<string>()).add(fingerprint));
    }
    const seen = new Set<string>();
    for (const jwk of acceptable) {
      const kid = jwk.kid as string;
      if ((material.get(kid)?.size ?? 0) > 1 || seen.has(kid)) continue;
      seen.add(kid);
      const alg = jwk.alg as AllowedSigningAlgorithm;
      try {
        const key = await importJWK(jwk, alg);
        if (!(key instanceof Uint8Array)) {
          entries.push({ kid, key, alg });
        }
      } catch {
      }
    }

    const cacheControl = response.headers.get('Cache-Control');
    const maxAge = parseCacheControlMaxAge(cacheControl);
    const staleIfError = parseCacheControlStaleIfError(cacheControl);

    this.cache = {
      jwksUrl,
      keys: entries,
      revocationEpoch,
      fetchedAt: Date.now(),
      maxAge,
      staleIfError,
    };

    return { ok: true, data: undefined };
  }
}

function parseCacheControlMaxAge(header: string | null): number {
  if (!header) return DEFAULT_MAX_AGE;
  const match = header.match(/max-age=(\d+)/);
  if (!match?.[1]) return DEFAULT_MAX_AGE;
  const value = parseInt(match[1], 10);
  return Number.isFinite(value) && value > 0 ? Math.min(value, MAX_CACHE_SECONDS) : DEFAULT_MAX_AGE;
}

/** `stale-if-error` (RFC 5861 §4) in seconds, capped; absent or unparsable gives the default bound. */
function parseCacheControlStaleIfError(header: string | null): number {
  const match = header?.match(/stale-if-error=(\d+)/);
  if (!match?.[1]) return DEFAULT_STALE_IF_ERROR;
  const value = parseInt(match[1], 10);
  return Number.isFinite(value) && value >= 0 ? Math.min(value, MAX_CACHE_SECONDS) : DEFAULT_STALE_IF_ERROR;
}

/** The body as text, or `null` when it is larger than `limit` bytes. Never buffers more than `limit` + one chunk. */
async function readBodyCapped(response: Response, limit: number): Promise<string | null> {
  const declared = Number(response.headers.get('Content-Length'));
  if (Number.isFinite(declared) && declared > limit) return null;
  if (!response.body) {
    const text = await response.text();
    return new TextEncoder().encode(text).byteLength > limit ? null : text;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}
