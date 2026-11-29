/**
 * The freshness contract (spec §10).
 *
 * Freshness is a dynamic verdict computed from live signals — API
 * health, connection state, and internal error reports — never a fixed
 * TTL. If a feed is not fresh, alarm-grade readers treat its state as
 * UNKNOWN, never as "all quiet": an empty result from a dead feed is
 * the one output this system must never produce.
 *
 * Three states:
 *  - 'fresh': a sync succeeded within the feed's dynamic window.
 *  - 'stale': no recent success, but no evidence of a system problem.
 *             The honest reading is "unknown".
 *  - 'down':  positive evidence of a system-health problem (revoked
 *             connection, unhealthy API, repeated consecutive
 *             failures). Maps to the read contract's SOMETHING_WORSE.
 */

import type { HealthSignals } from './types.js';
import { RECONCILIATION_BASE_MS, RECONCILIATION_JITTER_MS } from './jitter.js';

export type FreshnessState = 'fresh' | 'stale' | 'down';

export interface FreshnessVerdict {
  state: FreshnessState;
  /** Machine-readable reasons for the verdict, for health surfaces. */
  reasons: string[];
  /** Age of the last successful sync in ms, or null if never synced. */
  lastSuccessAgeMs: number | null;
}

/** Consecutive failures at or above this count read as a system problem. */
export const FAILURE_DOWN_THRESHOLD = 3;

/**
 * The dynamic freshness window for a feed: twice the expected cadence
 * (one missed cycle is tolerated) plus one full reconciliation cycle
 * including its jitter (a dropped push is caught within the hour, so a
 * feed can be legitimately quiet for that long).
 */
export function freshnessWindowMs(signals: HealthSignals): number {
  return signals.expectedCadenceMs * 2 + RECONCILIATION_BASE_MS + RECONCILIATION_JITTER_MS;
}

export function computeFreshness(signals: HealthSignals, now: number): FreshnessVerdict {
  const reasons: string[] = [];
  const lastSuccessAgeMs =
    signals.lastSuccessfulSyncAt === null ? null : now - signals.lastSuccessfulSyncAt;

  if (signals.connectionState === 'revoked') {
    reasons.push('connection-revoked');
  }
  if (!signals.apiHealthy) {
    reasons.push('api-unhealthy');
  }
  if (signals.consecutiveFailures >= FAILURE_DOWN_THRESHOLD) {
    reasons.push('consecutive-failures');
  }
  if (reasons.length > 0) {
    return { state: 'down', reasons, lastSuccessAgeMs };
  }

  if (lastSuccessAgeMs === null) {
    // Never synced: unknown, not "all quiet" — and not fresh.
    return { state: 'stale', reasons: ['never-synced'], lastSuccessAgeMs };
  }
  if (lastSuccessAgeMs <= freshnessWindowMs(signals)) {
    return { state: 'fresh', reasons: ['within-window'], lastSuccessAgeMs };
  }
  return { state: 'stale', reasons: ['window-exceeded'], lastSuccessAgeMs };
}
