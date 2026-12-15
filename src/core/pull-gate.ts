/**
 * The per-feed pull gate (Dec 15, 2026 — Phase 1 of the strict
 * mirror ruling; damage control for the Firestore read burn).
 *
 * The defect this closes: the collation scheduler paces pulls
 * that pass through its gate, but a pull ATTEMPT's cadence was
 * anchored on admission stamps and success/failure recordings
 * that not every path made — so a miss with no failure on record
 * read as unknown state and the next reader, timer fire, or
 * stream re-probed immediately. Against a Google-side rate
 * limit (andrewhorowitz3, rateLimitExceeded), every re-probe
 * spent the very quota that was exhausted: the system was
 * rate-limiting itself, continuously.
 *
 * The rule (Andrew, Dec 15, 2026): WITHOUT a push notification,
 * an account/feed is probed at most once per probe interval
 * (one hour at the configured default). A push notification
 * admits a pull at any time (the collation window still paces
 * those). The gate therefore keeps, per feed, in the account
 * Object's own state:
 *
 *   - lastAttemptAt — stamped when an attempt is ADMITTED,
 *     before the pull runs, so the cadence holds even when the
 *     attempt records no failure (a crash, a gate-denied engine
 *     skip, a partial result): the attempt stamp alone sets
 *     nextRetryAt one interval out.
 *   - lastFailureAt + lastFailure (class/code only) +
 *     consecutiveFailures — the failure record, with
 *     nextRetryAt = the failure time + one interval.
 *   - lastSuccessAt — a success clears the failure run and sets
 *     the next routine probe one interval out, like any attempt.
 *
 * This module is policy + transitions only, in the collation
 * module's shape: pure functions over a small state record. The
 * AccountCoordinator persists the records in Durable Object
 * storage; the account Object consults the gate at every point
 * a feed pull is about to run (reader fills, the collation
 * alarm's sync legs, direct /sync kinds) — no path reaches the
 * upstream API around it.
 */

import type { FeedId } from './types.js';

/** The failure marker the gate records: class/code only, never a message. */
export interface PullFailureMark {
  /** The error's class name (e.g. GmailApiError). */
  class: string;
  /** The machine code (e.g. rateLimitExceeded), when the error carries one. */
  code?: string;
  /** quota | auth | transient (§10.7 classes). */
  failureClass: 'quota' | 'auth' | 'transient';
}

/** One feed's pull-discipline record, persisted in the account Object. */
export interface FeedPullState {
  /** Epoch ms of the last ADMITTED pull attempt, or null when none has run. */
  lastAttemptAt: number | null;
  /** Epoch ms of the last successful pull, or null. */
  lastSuccessAt: number | null;
  /** Epoch ms of the last failed pull, or null. */
  lastFailureAt: number | null;
  /** The last failure's marker, or null when the last attempt did not fail. */
  lastFailure: PullFailureMark | null;
  /** Consecutive failed pulls since the last success. */
  consecutiveFailures: number;
  /**
   * Epoch ms before which no PROBE (notification-less) pull may
   * run for this feed. Set by every admitted attempt — success,
   * failure, or neither recorded — to the attempt time plus one
   * probe interval. Null only before the first attempt.
   */
  nextRetryAt: number | null;
}

export const EMPTY_FEED_PULL_STATE: FeedPullState = {
  lastAttemptAt: null,
  lastSuccessAt: null,
  lastFailureAt: null,
  lastFailure: null,
  consecutiveFailures: 0,
  nextRetryAt: null,
};

export type PullGateDecision =
  | { allowed: true; via: 'notification' | 'probe' | 'first' }
  | { allowed: false; reason: 'probe-cadence'; retryAt: number };

/**
 * May a pull for this feed start now? A pending push
 * notification admits at any time (notification-driven pulls are
 * the push channel working as designed; the collation window
 * still paces them). Without one, the pull is a probe, and a
 * probe is admitted only when the standing cadence allows: no
 * attempt on record (the first probe), or the next-retry time
 * the last attempt set has arrived.
 */
export function pullGateDecision(
  state: FeedPullState,
  now: number,
  opts: { notificationPending: boolean },
): PullGateDecision {
  if (opts.notificationPending) return { allowed: true, via: 'notification' };
  if (state.nextRetryAt === null) return { allowed: true, via: 'first' };
  if (now >= state.nextRetryAt) return { allowed: true, via: 'probe' };
  return { allowed: false, reason: 'probe-cadence', retryAt: state.nextRetryAt };
}

/**
 * Stamp an admitted attempt. This runs BEFORE the pull: the
 * cadence it sets (next probe one interval out) holds whatever
 * the attempt's outcome — including an outcome nobody records.
 * A notification-driven attempt also moves nextRetryAt: the
 * probe measures from the last attempt, not from the last
 * probe, exactly as the collation probe anchors on the last
 * pull (Dec 14, 2026 ruling).
 */
export function applyPullAttempt(
  state: FeedPullState,
  now: number,
  probeIntervalMs: number,
): FeedPullState {
  return { ...state, lastAttemptAt: now, nextRetryAt: now + probeIntervalMs };
}

/** Record a failed pull: the failure marker lands, the run count climbs, the next probe is one interval out. */
export function applyPullFailure(
  state: FeedPullState,
  now: number,
  probeIntervalMs: number,
  failure: PullFailureMark,
): FeedPullState {
  return {
    ...state,
    lastAttemptAt: state.lastAttemptAt ?? now,
    lastFailureAt: now,
    lastFailure: failure,
    consecutiveFailures: state.consecutiveFailures + 1,
    nextRetryAt: now + probeIntervalMs,
  };
}

/** Record a successful pull: the failure run clears; the next routine probe is one interval out. */
export function applyPullSuccess(state: FeedPullState, now: number, probeIntervalMs: number): FeedPullState {
  return {
    ...state,
    lastAttemptAt: state.lastAttemptAt ?? now,
    lastSuccessAt: now,
    consecutiveFailures: 0,
    nextRetryAt: now + probeIntervalMs,
  };
}

/** The pull-gate view carried on health: every feed's record, verbatim. */
export type PullGateView = Record<FeedId, FeedPullState>;
