// SPDX-License-Identifier: MIT
// Copyright (c) CRE8EVE Sp. z o.o.

import type { DpopJtiHook } from '../types.js';

/** Upper bound on remembered proofs; past it the store refuses (fail closed) rather than forget. */
export const MEMORY_JTI_STORE_MAX_ENTRIES = 100_000;

/**
 * Upper bound on remembered proofs of one key (`jkt`), a tenth of the store: one client signing
 * proofs as fast as it can fills its own share and is refused, while other keys still pass.
 */
export const MEMORY_JTI_STORE_MAX_ENTRIES_PER_KEY = 10_000;

/** Thrown when the store, or one key's share of it, holds its maximum of unexpired proofs; the verifier refuses the request. */
export class MemoryJtiStoreFullError extends Error {
  constructor(message = 'DPoP replay store is full') {
    super(message);
    this.name = 'MemoryJtiStoreFullError';
  }
}

/** Seconds between sweeps of expired entries. */
const SWEEP_INTERVAL_SECONDS = 60;

/**
 * Build a replay hook that remembers each `jkt` + `jti` until the proof's `expiresAt`. Returns
 * `false` for a pair it has already seen and that has not expired. When it holds `maxEntries`
 * unexpired proofs, or `maxEntriesPerKey` of one `jkt`, it throws, so the request is refused
 * (`replay_check_unavailable`).
 */
export function createMemoryJtiStore(
  maxEntries: number = MEMORY_JTI_STORE_MAX_ENTRIES,
  maxEntriesPerKey: number = MEMORY_JTI_STORE_MAX_ENTRIES_PER_KEY,
): DpopJtiHook {
  const seen = new Map<string, number>();
  const perKey = new Map<string, number>();
  let nextSweepAt = 0;
  let lastFullSweepAt = -1;

  const sweep = (now: number): void => {
    for (const [key, expiresAt] of seen) {
      if (expiresAt < now) {
        seen.delete(key);
        const jkt = key.slice(0, key.indexOf(':'));
        const count = (perKey.get(jkt) ?? 1) - 1;
        if (count > 0) perKey.set(jkt, count);
        else perKey.delete(jkt);
      }
    }
  };

  return (jti, { jkt, expiresAt }) => {
    const now = Math.floor(Date.now() / 1000);
    const keyFull = (): boolean => (perKey.get(jkt) ?? 0) >= maxEntriesPerKey;
    if (now >= nextSweepAt) {
      sweep(now);
      nextSweepAt = now + SWEEP_INTERVAL_SECONDS;
    } else if ((seen.size >= maxEntries || keyFull()) && lastFullSweepAt !== now) {
      lastFullSweepAt = now;
      sweep(now);
    }
    const key = `${jkt}:${jti}`;
    const known = seen.get(key);
    if (known !== undefined && known >= now) return false;
    if (known === undefined) {
      if (seen.size >= maxEntries) throw new MemoryJtiStoreFullError();
      if (keyFull()) throw new MemoryJtiStoreFullError('DPoP replay store is full for this key');
      perKey.set(jkt, (perKey.get(jkt) ?? 0) + 1);
    }
    seen.set(key, expiresAt);
    return true;
  };
}
