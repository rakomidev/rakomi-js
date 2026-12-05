// SPDX-License-Identifier: MIT
// Copyright (c) CRE8EVE Sp. z o.o.

import type { DpopJtiHook } from '../types.js';

/** Upper bound on remembered proofs; past it the store refuses (fail closed) rather than forget. */
export const MEMORY_JTI_STORE_MAX_ENTRIES = 100_000;

/** Thrown when the store holds its maximum of unexpired proofs; the verifier refuses the request. */
export class MemoryJtiStoreFullError extends Error {
  constructor() {
    super('DPoP replay store is full');
    this.name = 'MemoryJtiStoreFullError';
  }
}

/** Seconds between sweeps of expired entries. */
const SWEEP_INTERVAL_SECONDS = 60;

/**
 * Build a replay hook that remembers each `jkt` + `jti` until the proof's `expiresAt`. Returns
 * `false` for a pair it has already seen and that has not expired. When it holds `maxEntries`
 * unexpired proofs it throws, so the request is refused (`replay_check_unavailable`).
 */
export function createMemoryJtiStore(maxEntries: number = MEMORY_JTI_STORE_MAX_ENTRIES): DpopJtiHook {
  const seen = new Map<string, number>();
  let nextSweepAt = 0;
  let lastFullSweepAt = -1;

  const sweep = (now: number): void => {
    for (const [key, expiresAt] of seen) {
      if (expiresAt < now) seen.delete(key);
    }
  };

  return (jti, { jkt, expiresAt }) => {
    const now = Math.floor(Date.now() / 1000);
    if (now >= nextSweepAt) {
      sweep(now);
      nextSweepAt = now + SWEEP_INTERVAL_SECONDS;
    } else if (seen.size >= maxEntries && lastFullSweepAt !== now) {
      lastFullSweepAt = now;
      sweep(now);
    }
    const key = `${jkt}:${jti}`;
    const known = seen.get(key);
    if (known !== undefined && known >= now) return false;
    if (known === undefined && seen.size >= maxEntries) {
      throw new MemoryJtiStoreFullError();
    }
    seen.set(key, expiresAt);
    return true;
  };
}
