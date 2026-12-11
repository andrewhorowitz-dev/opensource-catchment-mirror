/**
 * The collation scheduler — a reusable, framework-independent
 * state machine for timer-driven pulls (Dec 11, 2026).
 *
 * Pulls are timer-driven per account: change notifications
 * (Pub/Sub pushes, read demand) COLLECT, and the account's timer
 * fires at the current collation window and makes ONE pull
 * covering everything since the cursor. The window is the
 * account's adaptive cadence:
 *
 *   - It starts at a floor (10s): notifications always collate
 *     for at least that long before a pull.
 *   - Each FAILED pull adds a penalty step that grows
 *     geometrically over consecutive failures (+30s, +60s,
 *     +120s, … at the defaults): errors space attempts out
 *     instead of hammering the upstream API, faster the longer
 *     the failure run lasts. A good pull resets the run.
 *   - Each successful OR empty pull subtracts the recovery step
 *     (−10s), never below the floor: the step-down is slow, there
 *     is no snap-back to the floor on a single success.
 *   - When the window reaches the pause threshold (7200s —
 *     double the one-hour cursor cap), the account PAUSES: no
 *     pulls at all. The pause lifts itself after the pause
 *     duration (3600s) and the window returns to the floor —
 *     UNLESS an operator has set a manual hold, which overrides
 *     auto-resume until the operator releases it.
 *   - Each timer fire adds a random jitter (0..jitterMax) so
 *     accounts never align on the upstream API.
 *
 * Every window change is recorded in a bounded log (kind, from,
 * to, timestamp — codes and counts only, never content), so a
 * climbing window is visible after the fact on the health
 * surface, never silent.
 *
 * This module is the policy + transitions only: pure functions
 * over a small state record, with the caller passing `now` and
 * an injectable RNG. The AccountCoordinator persists the state
 * in the account's Durable Object storage; the Durable Object
 * enforces the gate at the same choke point every sync path
 * passes through. Since the circuit breaker's removal (Dec 11,
 * 2026, §10.4) the collation window is the ONLY failure-backoff
 * mechanism: its geometric error step spaces failed attempts,
 * its auto-pause is the self-pause, and it paces ALL pulls,
 * successful ones included. The one-hour cursor cap (§3.1) is a
 * separate, independent bound: no pull ever reaches back more
 * than the cap, whatever the window size.
 */

export interface CollationPolicy {
  /** Minimum collation window: notifications collect at least this long. */
  floorMs: number;
  /** Added to the window on the first consecutive failed pull. */
  errorStepMs: number;
  /**
   * Growth ratio of the error step over consecutive failures:
   * the n-th consecutive failure adds
   * errorStepMs × errorGrowthRatio^(n−1). A ratio of 1 keeps
   * the step flat.
   */
  errorGrowthRatio: number;
  /** Subtracted from the window per successful or empty pull. */
  recoveryStepMs: number;
  /** Window at/above which the account auto-pauses. */
  pauseAtMs: number;
  /** How long an auto-pause lasts before the account resumes itself. */
  pauseDurationMs: number;
  /** Each timer fire adds a uniform random delay in [0, jitterMaxMs). */
  jitterMaxMs: number;
}

/**
 * The designed defaults (Dec 11, 2026): a 10-second floor, an
 * error step that doubles per consecutive error (+30s, +60s,
 * +120s, …), −10s per good pull, pause at 2 hours, resume after
 * 1 hour, up to 5 seconds of jitter. A deployment may override
 * any of them with the CM_COLLATE_* Worker vars (src/host/
 * config.ts); an absent or unparseable var falls back to these.
 */
export const DEFAULT_COLLATION_POLICY: CollationPolicy = {
  floorMs: 10_000,
  errorStepMs: 30_000,
  errorGrowthRatio: 2,
  recoveryStepMs: 10_000,
  pauseAtMs: 7_200_000,
  pauseDurationMs: 3_600_000,
  jitterMaxMs: 5_000,
};

export interface CollationState {
  /** The current collation window: one pull per window. */
  windowMs: number;
  /**
   * Epoch ms before which the next pull may not start — the end
   * of the current collation window. 0 means a pull is due.
   */
  nextPullAt: number;
  /**
   * Epoch ms at which an auto-pause lifts, or null when the
   * account is not auto-paused. Set when the window reaches the
   * pause threshold; the account resumes itself at this time
   * unless a manual hold is set.
   */
  pausedUntil: number | null;
  /**
   * The operator's manual hold: while set, no pulls run and an
   * elapsed auto-pause does NOT resume the account. Set and
   * released only through the operator routes.
   */
  manualHold: boolean;
  /**
   * Epoch ms of the last full reconciliation (watch renewal +
   * sync + retention trim), or null when none has run yet. The
   * collation timer subsumes the hourly reconciliation cadence:
   * a fire runs the full reconciliation when it is due and a
   * plain sync otherwise (§10.3/§10.5).
   */
  lastReconcileAt: number | null;
  /**
   * Consecutive failed pulls since the last successful or
   * empty pull (or since a pause-resume reset the climb). It
   * drives the geometric error step: the n-th consecutive
   * failure adds errorStepMs × errorGrowthRatio^(n−1).
   * Optional because states persisted before the growth change
   * carry no count; transitions treat an absent count as 0.
   */
  consecutiveErrors?: number;
}

export function initialCollationState(policy: CollationPolicy = DEFAULT_COLLATION_POLICY): CollationState {
  return {
    windowMs: policy.floorMs,
    nextPullAt: 0,
    pausedUntil: null,
    manualHold: false,
    lastReconcileAt: null,
    consecutiveErrors: 0,
  };
}

/** One recorded window/pause/hold transition. Codes and counts only. */
export interface CollationLogEntry {
  /** Epoch ms of the transition. */
  at: number;
  kind: 'window-up' | 'window-down' | 'pause-start' | 'pause-resume' | 'hold-on' | 'hold-off';
  /** Window before the transition (for pause/hold entries: the window at the time). */
  fromMs: number;
  /** Window after the transition. */
  toMs: number;
}

/** Cap on the retained transition log (most recent wins). */
export const COLLATION_LOG_LIMIT = 50;

/**
 * Record a successful or empty pull: the window steps DOWN by
 * the recovery step, never below the floor, and the next pull
 * is due one (new) window from now. Success and empty are the
 * same outcome class here by design — both prove the upstream
 * is answering and the account is caught up. Either also
 * resets the consecutive-error count to zero.
 */
export function applyPullSuccess(
  state: CollationState,
  now: number,
  policy: CollationPolicy,
): { state: CollationState; entries: CollationLogEntry[] } {
  const windowMs = Math.max(policy.floorMs, state.windowMs - policy.recoveryStepMs);
  const entries: CollationLogEntry[] = [];
  if (windowMs !== state.windowMs) {
    entries.push({ at: now, kind: 'window-down', fromMs: state.windowMs, toMs: windowMs });
  }
  // A good pull ends the failure run: the next failure starts
  // again at the base error step.
  return { state: { ...state, windowMs, consecutiveErrors: 0, nextPullAt: now + windowMs }, entries };
}

/**
 * Record a failed pull: the window steps UP by the error step
 * for this failure's position in the consecutive-failure run —
 * the n-th consecutive failure adds
 * errorStepMs × errorGrowthRatio^(n−1), so at the defaults the
 * steps are +30s, +60s, +120s, +240s, … — and the next pull is
 * due one (new) window from now — unless the step reaches the
 * pause threshold, in which case the account auto-pauses for
 * the pause duration instead.
 */
export function applyPullFailure(
  state: CollationState,
  now: number,
  policy: CollationPolicy,
): { state: CollationState; entries: CollationLogEntry[] } {
  const consecutiveErrors = (state.consecutiveErrors ?? 0) + 1;
  const stepMs = Math.round(policy.errorStepMs * Math.pow(policy.errorGrowthRatio, consecutiveErrors - 1));
  const windowMs = state.windowMs + stepMs;
  const entries: CollationLogEntry[] = [
    { at: now, kind: 'window-up', fromMs: state.windowMs, toMs: windowMs },
  ];
  if (windowMs >= policy.pauseAtMs && state.pausedUntil === null) {
    entries.push({ at: now, kind: 'pause-start', fromMs: windowMs, toMs: windowMs });
    return {
      state: {
        ...state,
        windowMs,
        consecutiveErrors,
        nextPullAt: now + windowMs,
        pausedUntil: now + policy.pauseDurationMs,
      },
      entries,
    };
  }
  return { state: { ...state, windowMs, consecutiveErrors, nextPullAt: now + windowMs }, entries };
}

export type CollationGateDecision =
  | { allowed: true; resumed: boolean }
  | { allowed: false; reason: 'collating' | 'auto-pause' | 'manual-hold'; retryAt: number | null };

/**
 * May a pull start now? The decision may itself transition the
 * state: an auto-pause whose duration has elapsed (and which no
 * manual hold overrides) RESUMES here — the window returns to
 * the floor and the pull is due immediately. The caller must
 * persist the returned state whenever `entries` is non-empty.
 */
export function collationGateDecision(
  state: CollationState,
  now: number,
  policy: CollationPolicy,
): { decision: CollationGateDecision; state: CollationState; entries: CollationLogEntry[] } {
  if (state.manualHold) {
    return {
      decision: { allowed: false, reason: 'manual-hold', retryAt: null },
      state,
      entries: [],
    };
  }
  if (state.pausedUntil !== null) {
    if (now < state.pausedUntil) {
      return {
        decision: { allowed: false, reason: 'auto-pause', retryAt: state.pausedUntil },
        state,
        entries: [],
      };
    }
    // The pause has been served: resume. The window returns to
    // the floor — the pause WAS the penalty for the climb, and
    // keeping a ≥pause-threshold window would re-pause the
    // account in spirit for far longer than the designed pause.
    // The consecutive-error count resets with it, for the same
    // reason: keeping the count would hand the first post-pause
    // failure a full-climb step and re-pause the account at
    // once.
    const resumed: CollationState = {
      ...state,
      windowMs: policy.floorMs,
      nextPullAt: 0,
      pausedUntil: null,
      consecutiveErrors: 0,
    };
    return {
      decision: { allowed: true, resumed: true },
      state: resumed,
      entries: [{ at: now, kind: 'pause-resume', fromMs: state.windowMs, toMs: policy.floorMs }],
    };
  }
  if (now < state.nextPullAt) {
    return {
      decision: { allowed: false, reason: 'collating', retryAt: state.nextPullAt },
      state,
      entries: [],
    };
  }
  return { decision: { allowed: true, resumed: false }, state, entries: [] };
}

/** Set or release the operator's manual hold. */
export function applyManualHold(
  state: CollationState,
  hold: boolean,
  now: number,
): { state: CollationState; entries: CollationLogEntry[] } {
  if (state.manualHold === hold) return { state, entries: [] };
  return {
    state: { ...state, manualHold: hold },
    entries: [{ at: now, kind: hold ? 'hold-on' : 'hold-off', fromMs: state.windowMs, toMs: state.windowMs }],
  };
}

/**
 * The jitter added to one timer fire: uniform in
 * [0, jitterMaxMs). `rng` must return values in [0, 1) and is
 * injectable for tests.
 */
export function collationJitterMs(policy: CollationPolicy, rng: () => number = Math.random): number {
  const unit = Math.min(Math.max(rng(), 0), 1);
  return Math.floor(unit * policy.jitterMaxMs);
}

/**
 * Delay until the next timer fire for a pull that is due one
 * window from now: the window itself plus one jitter sample, so
 * no two accounts ever fire in lockstep.
 */
export function nextCollationFireDelayMs(
  windowMs: number,
  policy: CollationPolicy,
  rng: () => number = Math.random,
): number {
  return windowMs + collationJitterMs(policy, rng);
}
