/**
 * The collation scheduler — a reusable, framework-independent
 * state machine for notification-gated pulls (Dec 11, 2026).
 *
 * Pulls are NOT timer-driven anymore; the timer only ever ASKS.
 * A pull — any Gmail history/list/get call — happens per account
 * only when one of two things is true:
 *
 *   1. NOTIFICATION. At least one Pub/Sub change notification for
 *      the account arrived since the last pull. Notifications
 *      collate down to one — the earliest unconsumed arrival is
 *      the pending marker — because one pull covers everything
 *      since the cursor, however many notifications announced it.
 *   2. PROBE. The time since the last pull — the last moment
 *      the sync cursors advanced — reaches the probe interval:
 *      if Pub/Sub has gone quiet — dead watch, dropped pushes —
 *      the account still checks in once per probe interval
 *      instead of never. "If the cursor is over an hour old,
 *      check regardless." The anchor is the cursor's age
 *      against now, NEVER notification arrivals (Dec 14, 2026
 *      ruling): an arrival is evidence the push channel lives,
 *      not that data moved, and anchoring the probe on arrivals
 *      let every notification push a stalled account's recovery
 *      an hour further out — the probe slid forever and the
 *      account never healed.
 *
 * No notification and no probe due means the timer fire does
 * nothing external at all: there is no reason to make the call.
 * (The hourly reconciliation's non-sync legs — watch renewal and
 * the retention trim — are exempt by design: watches must not
 * expire, and the trim touches only the cache. Only the
 * reconciliation's Gmail sync leg obeys this gate.)
 *
 * The collation window paces the pulls that DO happen, and it IS
 * the pause — there is no separate pause state:
 *
 *   - It starts at a floor (10s): a pull never runs more often
 *     than the window allows, so notifications always collate
 *     for at least that long.
 *   - Each FAILED pull adds a penalty step that grows
 *     geometrically over consecutive failures (+30s, +45s,
 *     +67.5s, … at the defaults): errors space attempts out
 *     instead of hammering the upstream API, faster the longer
 *     the failure run lasts. A good pull resets the run.
 *   - Each successful OR empty pull subtracts a recovery step
 *     that grows geometrically over consecutive successes
 *     (−15s, −18s, −21.6s, … at the defaults), never below the
 *     floor: the step-down mirrors the step-up's logic at a
 *     gentler ratio, so a short success run still earns little,
 *     while a sustained run walks the window back down instead
 *     of grinding at a flat step. A failed pull resets the run.
 *   - The window is CAPPED at the max window (7200s). The
 *     penalty itself has no separate cap — it is bounded only
 *     because the window it feeds cannot pass the max. A window
 *     sitting at the max simply means the next callback does
 *     not happen for that long; that IS the pause, so there is
 *     no pause state, no pause duration, and no resume
 *     transition to model.
 *   - An operator's manual hold stops all pulls outright until
 *     the operator releases it.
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
 * its cap is the longest pause, and it paces ALL pulls,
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
  /** Subtracted from the window on the first consecutive successful or empty pull. */
  recoveryStepMs: number;
  /**
   * Growth ratio of the recovery step over consecutive
   * successes: the n-th consecutive success subtracts
   * recoveryStepMs × recoveryGrowthRatio^(n−1). The mirror of
   * errorGrowthRatio, at a gentler default (1.2 against 1.5):
   * the window climbs fast and comes down slower, but a
   * sustained success run still accelerates the descent instead
   * of grinding at the flat base step. A ratio of 1 keeps the
   * step flat (the pre-ratio behavior).
   */
  recoveryGrowthRatio: number;
  /**
   * The longest window the account can ever reach: failed pulls
   * step the window up toward it and never past it. The capped
   * window IS the pause — no separate pause state exists.
   */
  maxWindowMs: number;
  /**
   * The probe interval: at or over this long since the last
   * pull (the last advance of the sync cursors), a pull runs
   * regardless of notifications. Notification arrivals never
   * extend it (Dec 14, 2026 ruling).
   */
  probeAfterMs: number;
  /** Each timer fire adds a uniform random delay in [0, jitterMaxMs). */
  jitterMaxMs: number;
}

/**
 * The designed defaults (Dec 11, 2026): a 10-second floor, an
 * error step that grows by 1.5 per consecutive error (+30s,
 * +45s, +67.5s, …), a recovery step that grows by 1.2 per
 * consecutive good pull (−15s, −18s, −21.6s, …; the ratio set
 * Dec 14, 2026), a 2-hour max window (the longest pause), a
 * 1-hour probe interval, up to 5 seconds of jitter. At the
 * configuration surface each value's unit follows its scale:
 * seconds for the sub-minute knobs, hours for the max window
 * and the probe interval.
 * A deployment may override any of them with the CM_COLLATE_*
 * Worker vars (src/host/config.ts); an absent or unparseable
 * var falls back to these.
 */
export const DEFAULT_COLLATION_POLICY: CollationPolicy = {
  floorMs: 10_000,
  errorStepMs: 30_000,
  errorGrowthRatio: 1.5,
  recoveryStepMs: 15_000,
  recoveryGrowthRatio: 1.2,
  maxWindowMs: 7_200_000,
  probeAfterMs: 3_600_000,
  jitterMaxMs: 5_000,
};

export interface CollationState {
  /** The current collation window: one pull per window. */
  windowMs: number;
  /**
   * Epoch ms before which the next pull may not start — the end
   * of the current collation window. 0 means the window has
   * elapsed (a pull is due as far as the window is concerned).
   */
  nextPullAt: number;
  /**
   * The operator's manual hold: while set, no pulls run at all.
   * Set and released only through the operator routes.
   */
  manualHold: boolean;
  /**
   * Epoch ms of the last full reconciliation (watch renewal +
   * sync + retention trim), or null when none has run yet. The
   * hourly reconciliation cadence rides the same timer: a fire
   * runs the reconciliation's non-sync legs when they fall due
   * (§10.3/§10.5).
   */
  lastReconcileAt: number | null;
  /**
   * Consecutive failed pulls since the last successful or
   * empty pull. It drives the geometric error step: the n-th
   * consecutive failure adds errorStepMs × errorGrowthRatio^(n−1).
   * Optional because states persisted before the growth change
   * carry no count; transitions treat an absent count as 0.
   */
  consecutiveErrors?: number;
  /**
   * Consecutive successful or empty pulls since the last
   * failed pull. It drives the geometric recovery step: the
   * n-th consecutive success subtracts
   * recoveryStepMs × recoveryGrowthRatio^(n−1). Optional for
   * the same reason as consecutiveErrors: states persisted
   * before the ratio change carry no count, and transitions
   * treat an absent count as 0.
   */
  consecutiveSuccesses?: number;
  /**
   * Epoch ms of the EARLIEST notification that arrived since
   * the last pull, or null when no notification is pending.
   * Notifications collate down to this one marker: later
   * arrivals while one is pending do not move it, and an
   * admitted pull clears it (the pull covers everything the
   * notifications announced). Optional because states persisted
   * before notification gating carry no marker; readers treat
   * an absent marker as null.
   */
  pendingNotificationAt?: number | null;
  /**
   * Epoch ms of the most recent notification arrival, or null
   * when none has ever been recorded. Retained as a record (it
   * rides the health surface); since the Dec 14, 2026 ruling it
   * no longer anchors the probe — the probe measures from the
   * last pull alone, so arrivals cannot extend it. Optional
   * for the same pre-gating reason as above.
   */
  lastNotificationAt?: number | null;
  /**
   * Epoch ms of the most recent admitted pull (attempted,
   * whatever its outcome), or null when no pull has run yet.
   * Optional for the same pre-gating reason as above.
   */
  lastPullAt?: number | null;
  /**
   * Epoch ms of the admitted pull whose outcome has not yet
   * been recorded, or null when every admitted pull has
   * settled. Set at gate admission (the same transition that
   * stamps lastPullAt) and cleared by both recordings
   * (applyPullSuccess / applyPullFailure). A marker still
   * standing long after admission means the pull's invocation
   * died before its recording could run — the timeout /
   * isolate-kill class — and the next contact settles it as a
   * failed pull (see unsettledPullDue and
   * AccountCoordinator.settleUnsettledPull). Optional because
   * states persisted before the marker existed carry none;
   * readers treat an absent marker as null.
   */
  pullOutstandingAt?: number | null;
}

export function initialCollationState(policy: CollationPolicy = DEFAULT_COLLATION_POLICY): CollationState {
  return {
    windowMs: policy.floorMs,
    nextPullAt: 0,
    manualHold: false,
    lastReconcileAt: null,
    consecutiveErrors: 0,
    consecutiveSuccesses: 0,
    pendingNotificationAt: null,
    lastNotificationAt: null,
    lastPullAt: null,
    pullOutstandingAt: null,
  };
}

/** One recorded window/hold transition. Codes and counts only. */
export interface CollationLogEntry {
  /** Epoch ms of the transition. */
  at: number;
  kind: 'window-up' | 'window-down' | 'hold-on' | 'hold-off';
  /** Window before the transition (for hold entries: the window at the time). */
  fromMs: number;
  /** Window after the transition. */
  toMs: number;
}

/** Cap on the retained transition log (most recent wins). */
export const COLLATION_LOG_LIMIT = 50;

/**
 * Record a notification arrival: the most-recent-arrival stamp
 * always moves; the pending marker keeps the EARLIEST
 * unconsumed arrival (notifications collate down to one). No
 * log entry: an arrival is not a window transition, and arrivals
 * can be frequent.
 */
export function applyNotification(
  state: CollationState,
  now: number,
): { state: CollationState; entries: CollationLogEntry[] } {
  return {
    state: {
      ...state,
      lastNotificationAt: now,
      pendingNotificationAt: state.pendingNotificationAt ?? now,
    },
    entries: [],
  };
}

/**
 * The anchor of the probe interval: the last admitted pull —
 * the moment the sync cursors last advanced. Notification
 * arrivals NEVER move it (Dec 14, 2026 ruling): an arrival
 * proves the push channel lives, not that data moved, and the
 * pre-ruling anchor (the later of the last pull and the last
 * notification) let a steady stream of arrivals slide a
 * stalled account's probe an hour out per arrival, forever.
 * No pull on record (a fresh or pre-gating state) anchors at
 * the epoch, which makes the probe due — a new account checks
 * in rather than waiting for a first notification that may
 * never come.
 */
export function probeAnchorAt(state: CollationState): number {
  return state.lastPullAt ?? 0;
}

/** Epoch ms at which the probe next comes due for this state. */
export function probeDueAt(state: CollationState, policy: CollationPolicy): number {
  return probeAnchorAt(state) + policy.probeAfterMs;
}

/** True when the cursor's age against now reaches the probe interval. */
export function probeDue(state: CollationState, now: number, policy: CollationPolicy): boolean {
  return now - probeAnchorAt(state) >= policy.probeAfterMs;
}

/**
 * True when an admitted pull's outcome was never recorded and
 * the admission is older than one probe interval. The bound is
 * deliberately far beyond any live pull: the whole-pull
 * deadline (§7, default 600s) caps a leg at minutes, so a
 * marker this old cannot belong to a pull still running — its
 * invocation died (timeout abort, isolate kill) before the
 * recording could run, and the failure exists nowhere in the
 * recorded state. The next contact settles it through the
 * ordinary failure recording (class `unsettled-pull`), which
 * steps the window and clears the marker.
 */
export function unsettledPullDue(state: CollationState, now: number, policy: CollationPolicy): boolean {
  const outstanding = state.pullOutstandingAt ?? null;
  return outstanding !== null && now - outstanding >= policy.probeAfterMs;
}

/**
 * Record a successful or empty pull: the window steps DOWN by
 * the recovery step for this success's position in the
 * consecutive-success run — the n-th consecutive success
 * subtracts recoveryStepMs × recoveryGrowthRatio^(n−1), so at
 * the defaults the steps are −15s, −18s, −21.6s, −25.92s, … —
 * never below the floor, and the next pull is due one (new)
 * window from now. Success and empty are the same outcome
 * class here by design — both prove the upstream is answering
 * and the account is caught up. Either also resets the
 * consecutive-error count to zero: a good pull ends the
 * failure run, and the next failure starts again at the base
 * error step.
 */
export function applyPullSuccess(
  state: CollationState,
  now: number,
  policy: CollationPolicy,
): { state: CollationState; entries: CollationLogEntry[] } {
  const consecutiveSuccesses = (state.consecutiveSuccesses ?? 0) + 1;
  const stepMs = Math.round(policy.recoveryStepMs * Math.pow(policy.recoveryGrowthRatio, consecutiveSuccesses - 1));
  const windowMs = Math.max(policy.floorMs, state.windowMs - stepMs);
  const entries: CollationLogEntry[] = [];
  if (windowMs !== state.windowMs) {
    entries.push({ at: now, kind: 'window-down', fromMs: state.windowMs, toMs: windowMs });
  }
  return {
    state: { ...state, windowMs, consecutiveErrors: 0, consecutiveSuccesses, nextPullAt: now + windowMs, pullOutstandingAt: null },
    entries,
  };
}

/**
 * Record a failed pull: the window steps UP by the error step
 * for this failure's position in the consecutive-failure run —
 * the n-th consecutive failure adds
 * errorStepMs × errorGrowthRatio^(n−1), so at the defaults the
 * steps are +30s, +45s, +67.5s, +101.25s, … — and the next pull
 * is due one (new) window from now. The step is bounded only by
 * the max window: the window stops at the cap and never passes
 * it, and a failure at the cap leaves the window where it is
 * (the capped window is the pause; there is nothing further to
 * escalate to).
 */
export function applyPullFailure(
  state: CollationState,
  now: number,
  policy: CollationPolicy,
): { state: CollationState; entries: CollationLogEntry[] } {
  const consecutiveErrors = (state.consecutiveErrors ?? 0) + 1;
  const stepMs = Math.round(policy.errorStepMs * Math.pow(policy.errorGrowthRatio, consecutiveErrors - 1));
  const windowMs = Math.min(state.windowMs + stepMs, policy.maxWindowMs);
  const entries: CollationLogEntry[] = [];
  if (windowMs !== state.windowMs) {
    entries.push({ at: now, kind: 'window-up', fromMs: state.windowMs, toMs: windowMs });
  }
  // A failed pull ends the success run: the next success starts
  // again at the base recovery step.
  return {
    state: { ...state, windowMs, consecutiveErrors, consecutiveSuccesses: 0, nextPullAt: now + windowMs, pullOutstandingAt: null },
    entries,
  };
}

export type CollationGateDecision =
  | { allowed: true }
  | { allowed: false; reason: 'collating' | 'manual-hold' | 'no-notification'; retryAt: number | null };

/**
 * May a pull start now? Checks, in order: the operator's manual
 * hold; the collation window; then the notification gate — a
 * pull needs a pending notification or a due probe, and
 * anything else is not a reason to make an external call.
 *
 * An ADMITTED pull transitions the state: it consumes the
 * pending notification (the pull covers everything it
 * announced), stamps the pull time, which re-anchors the
 * probe interval, and sets the outstanding-pull marker the
 * pull's outcome recording must clear. A standing marker is
 * KEPT, never re-stamped: the marker names the oldest
 * admission whose outcome was never recorded, so the
 * unsettled-pull settle (unsettledPullDue) ages from the
 * first unrecorded pull no matter how often later admissions
 * occur — re-stamping on every admission starved the settle
 * on any account admitted more often than the probe interval
 * (the Dec 26, 2026 fourpshot wedge: admissions 45 minutes
 * apart against a one-hour bound, so the marker never aged
 * out and the settle never fired). The caller must persist the returned state
 * whenever it differs. A denied pull transitions nothing and
 * records no failure — the notifications simply keep
 * collecting, or the silence keeps accumulating toward the
 * probe.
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
  if (now < state.nextPullAt) {
    return {
      decision: { allowed: false, reason: 'collating', retryAt: state.nextPullAt },
      state,
      entries: [],
    };
  }
  if ((state.pendingNotificationAt ?? null) === null && !probeDue(state, now, policy)) {
    return {
      decision: { allowed: false, reason: 'no-notification', retryAt: probeDueAt(state, policy) },
      state,
      entries: [],
    };
  }
  return {
    decision: { allowed: true },
    state: {
      ...state,
      pendingNotificationAt: null,
      lastPullAt: now,
      pullOutstandingAt: state.pullOutstandingAt ?? now,
    },
    entries: [],
  };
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
