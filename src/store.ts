// SPDX-License-Identifier: Apache-2.0
/**
 * In-memory idempotency cache keyed on `webhook-id`. Anthropic retries a failed
 * connection attempt once with the SAME webhook-id, so returning the cached
 * verdict keeps a retry consistent with the original and avoids re-scanning.
 *
 * This is a bounded LRU-ish map (insertion-order eviction). It is deliberately
 * process-local: a production deployment that needs cross-instance dedup or
 * durable verdict records should back this with a shared store.
 */

import type { Verdict } from "./types.ts";

export interface StoredVerdict {
  verdict: Verdict;
  at: number;
}

export interface VerdictStore {
  get(webhookId: string): Verdict | undefined;
  set(webhookId: string, verdict: Verdict): void;
  size(): number;
}

export function createVerdictStore(
  maxEntries = 10_000,
  nowMs: () => number = () => Date.now(),
): VerdictStore {
  const map = new Map<string, StoredVerdict>();

  return {
    get(webhookId) {
      const hit = map.get(webhookId);
      return hit?.verdict;
    },
    set(webhookId, verdict) {
      if (map.has(webhookId)) map.delete(webhookId);
      map.set(webhookId, { verdict, at: nowMs() });
      while (map.size > maxEntries) {
        const oldest = map.keys().next().value;
        if (oldest === undefined) break;
        map.delete(oldest);
      }
    },
    size: () => map.size,
  };
}
