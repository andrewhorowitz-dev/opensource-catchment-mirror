/**
 * The sync circuit breaker — a reusable, framework-independent
 * state machine for automatic work (fleet principle, Dec 8, 2026):
 *
 *   Anything not literally manually triggered — scheduled,
 *   signal-driven, or otherwise automatic — must never retry
 *   unboundedly. It backs off, escalates, and self-pauses.
 *
 * This module is the policy + transitions only: pure functions over
 * a small state record, with an injectable clock-free design (the
 * caller passes `now`) and an injectable RNG for jitter. The
 * AccountCoordinator persists the state in the account's Durable
 * Object storage, so every trigger path that reaches the account
 * sees the same state; the Durable Object enforces the gate at the
 * single choke point all sync paths pass through.
 *
 * Why this exists: on Dec 2–8, 2026 the mail collector retried
 * failing syncs ~63–87 times per hour per account for ~150 hours
 * (10,006 and 14,532 recorded failures on two accounts). There was
 * no backoff and no breaker anywhere: the queue consumer retried
 * every throw, the hourly alarm never looked at the failure count,
 * and read fills piled on. The penalty the upstream API imposed
 * only clears after a genuine zero-attempt window, so unbounded
 * retrying actively prevented recovery. This breaker is the fix:
 * attempts space out exponentially, and past the threshold the
 * account pauses ITSELF and says so on the health surface.
 *
 * The state carries codes, counts, and timestamps only — never
 * message content, never error text (spec §10: health surfaces
 * carry state and error classes, not payloads).
 */

/** Machine-readable code for the tripped state (watcher marker). */
export const CIRCUIT_OPEN_CODE = 'circuit-open';

/** Machine-readable reason recorded when the breaker trips. */
export const TRIP_REASON_CONSECUTIVE_FAILURES = 'consecutive-failure-threshold';

export interface BreakerPolicy {
  /** Consecutive failures at which the breaker trips open. */
  failureThreshold: number;
  /** Delay after the first consecutive failure, in ms. */
  backoffBaseMs: number;
  /** Growth factor applied per additional consecutive failure. */
  backoffFactor: number;
  /** Ceiling on the backoff delay, in ms. */
  backoffMaxMs: number;
  /** How long the breaker stays open before one probe is allowed. */
  cooldownMs: number;
  /** Growth factor applied to the cooldown per failed probe. */
  cooldownFactor: number;
  /** Ceiling on the cooldown, in ms. */
  cooldownMaxMs: number;
}

/**
 * The fleet defaults for sync work. At these values a failing
 * account attempts at most ~5 times in the first ~15 minutes
 * (1m, 2m, 4m, 8m backoff), then self-pauses for 6 hours; a failed
 * probe doubles the pause (12h, then the 24h ceiling).
 */
export const DEFAULT_BREAKER_POLICY: BreakerPolicy = {
  failureThreshold: 5,
  backoffBaseMs: 60_000,
  backoffFactor: 2,
  backoffMaxMs: 30 * 60_000,
  cooldownMs: 6 * 60 * 60_000,
  cooldownFactor: 2,
  cooldownMaxMs: 24 * 60 * 60_000,
};

export type BreakerSkipReason = 'backoff' | 'circuit-open';

export interface BreakerState {
  /** 'closed' = attempts flow (subject to backoff); 'open' = self-paused. */
  status: 'closed' | 'open';
  /** Consecutive failures at the last recording. */
  consecutiveFailures: number;
  /**
   * Epoch ms before which a new attempt is deferred — the backoff
   * deadline while closed, the cooldown/probe-lease deadline while
   * open. 0 means no deferral.
   */
  nextAttemptAt: number;
  /** Epoch ms the breaker last tripped open; null while closed. */
  trippedAt: number | null;
  /** Machine-readable trip reason code; null while closed. */
  tripReason: string | null;
  /** Lifetime count of trips (survives resets and successes). */
  tripCount: number;
  /** Failed probes since the current trip (drives cooldown growth). */
  failedProbes: number;
  /** Epoch ms of the most recent gated (skipped) attempt, or null. */
  lastSkippedAt: number | null;
  /** Why the most recent gated attempt was skipped, or null. */
  lastSkipReason: BreakerSkipReason | null;
}

export function initialBreakerState(): BreakerState {
  return {
    status: 'closed',
    consecutiveFailures: 0,
    nextAttemptAt: 0,
    trippedAt: null,
    tripReason: null,
    tripCount: 0,
    failedProbes: 0,
    lastSkippedAt: null,
    lastSkipReason: null,
  };
}

/**
 * The nominal backoff delay after `consecutiveFailures` failures:
 * base × factor^(n−1), capped. Jitter is applied separately so the
 * nominal curve stays exactly testable.
 */
export function nominalBackoffMs(consecutiveFailures: number, policy: BreakerPolicy): number {
  if (consecutiveFailures <= 0) return 0;
  const grown = policy.backoffBaseMs * Math.pow(policy.backoffFactor, consecutiveFailures - 1);
  return Math.min(grown, policy.backoffMaxMs);
}

/**
 * Equal jitter (the AWS shape): half the nominal delay is fixed,
 * half is uniform in [0, nominal/2). Spreads retries from many
 * accounts/paths without ever exceeding the nominal delay.
 * `rng` must return values in [0, 1).
 */
export function jitteredBackoffMs(
  consecutiveFailures: number,
  policy: BreakerPolicy,
  rng: () => number = Math.random,
): number {
  const nominal = nominalBackoffMs(consecutiveFailures, policy);
  const unit = Math.min(Math.max(rng(), 0), 1);
  return Math.floor(nominal / 2 + unit * (nominal / 2));
}

/** The cooldown for the current open period, grown per failed probe. */
export function cooldownMs(failedProbes: number, policy: BreakerPolicy): number {
  const grown = policy.cooldownMs * Math.pow(policy.cooldownFactor, Math.max(failedProbes, 0));
  return Math.min(grown, policy.cooldownMaxMs);
}

/**
 * Record a failed attempt. `consecutiveFailures` is the caller's
 * authoritative count after this failure (the coordinator's health
 * signals own it). Transitions:
 *  - closed, below threshold → stay closed, defer by the backoff.
 *  - closed, at threshold → trip open: record the trip time and the
 *    reason code, defer by the cooldown.
 *  - open (this failure was the half-open probe) → stay open, count
 *    the failed probe, defer by the escalated cooldown.
 */
export function applyFailure(
  state: BreakerState,
  consecutiveFailures: number,
  now: number,
  policy: BreakerPolicy,
  rng: () => number = Math.random,
): BreakerState {
  if (state.status === 'open') {
    const failedProbes = state.failedProbes + 1;
    return {
      ...state,
      consecutiveFailures,
      failedProbes,
      nextAttemptAt: now + cooldownMs(failedProbes, policy),
    };
  }
  if (consecutiveFailures >= policy.failureThreshold) {
    return {
      ...state,
      status: 'open',
      consecutiveFailures,
      trippedAt: now,
      tripReason: TRIP_REASON_CONSECUTIVE_FAILURES,
      tripCount: state.tripCount + 1,
      failedProbes: 0,
      nextAttemptAt: now + cooldownMs(0, policy),
    };
  }
  return {
    ...state,
    consecutiveFailures,
    nextAttemptAt: now + jitteredBackoffMs(consecutiveFailures, policy, rng),
  };
}

/** Record a successful attempt: the breaker closes and clears. */
export function applySuccess(state: BreakerState): BreakerState {
  return {
    ...initialBreakerState(),
    tripCount: state.tripCount,
  };
}

/**
 * Operator reset: back to the initial state, keeping only the
 * lifetime trip count as history. The caller is responsible for
 * also zeroing its own failure counter (the coordinator does).
 */
export function applyReset(state: BreakerState): BreakerState {
  return {
    ...initialBreakerState(),
    tripCount: state.tripCount,
  };
}

export type GateDecision =
  | { allowed: true; probe: boolean }
  | { allowed: false; reason: BreakerSkipReason; retryAt: number };

/**
 * May an automatic attempt start now?
 *  - open and the cooldown has not elapsed → skip ('circuit-open').
 *  - open and the cooldown HAS elapsed → allow exactly one probe;
 *    the caller must immediately follow with applyProbeStart so no
 *    second path can also slip through.
 *  - closed but still inside the backoff window → skip ('backoff').
 *  - otherwise → allow (not a probe).
 */
export function gateDecision(state: BreakerState, now: number): GateDecision {
  if (state.status === 'open') {
    if (now >= state.nextAttemptAt) return { allowed: true, probe: true };
    return { allowed: false, reason: 'circuit-open', retryAt: state.nextAttemptAt };
  }
  if (now >= state.nextAttemptAt) return { allowed: true, probe: false };
  return { allowed: false, reason: 'backoff', retryAt: state.nextAttemptAt };
}

/**
 * Lease taken when a probe is allowed: the next-attempt deadline
 * moves out by the current cooldown, so a concurrent path skips
 * instead of doubling the probe. If the probe's outcome is never
 * recorded (the process died mid-attempt), the lease simply
 * expires at the same cadence a failed probe would have retried —
 * the breaker heals itself, it never wedges shut.
 */
export function applyProbeStart(state: BreakerState, now: number, policy: BreakerPolicy): BreakerState {
  return {
    ...state,
    nextAttemptAt: now + cooldownMs(state.failedProbes, policy),
  };
}
