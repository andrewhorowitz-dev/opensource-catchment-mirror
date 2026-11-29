/**
 * Jittered hourly reconciliation (spec §10.3).
 *
 * Each instance reconciles at least hourly, but "hourly" is jittered:
 * the next refresh is scheduled at 60 minutes ± a random 5 minutes, so
 * instances never wake in lockstep and never burst Google or Pub/Sub on
 * the hour.
 */

export const RECONCILIATION_BASE_MS = 60 * 60 * 1000;
export const RECONCILIATION_JITTER_MS = 5 * 60 * 1000;

/**
 * Delay until the next reconciliation, in milliseconds:
 * RECONCILIATION_BASE_MS ± up to RECONCILIATION_JITTER_MS.
 *
 * `rng` is injectable for tests; it must return values in [0, 1).
 * rng() = 0 yields exactly base − jitter; rng() → 1 yields base + jitter.
 */
export function nextReconciliationDelayMs(rng: () => number = Math.random): number {
  const unit = Math.min(Math.max(rng(), 0), 1);
  return RECONCILIATION_BASE_MS + (unit * 2 - 1) * RECONCILIATION_JITTER_MS;
}
