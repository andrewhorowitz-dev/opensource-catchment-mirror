/**
 * The whole-pull watchdog (Dec 15, 2026, §10.4).
 *
 * Every external call the collector makes is already bounded by
 * the per-call HTTP timeout (src/core/http.ts), but nothing
 * bounded a whole PULL: a pull is many calls plus in-Object
 * coordination, and a single never-settling step anywhere in it
 * — a parked promise chain, a poison input — left the pull
 * neither completing nor failing. On Dec 15, 2026 a fourpshot
 * pull admitted at 18:15:24Z did exactly that: the account's
 * Durable Object sat frozen for ~1 hour, no failure recorded,
 * no re-arm landing, until an unrelated redeploy cleared it.
 *
 * The watchdog bounds the pull-shaped legs — the collation
 * alarm's sync legs, the /sync route's engine legs, and the
 * reader read-fills — with one deadline for the whole leg
 * (CM_PULL_DEADLINE_SECONDS, default 10 minutes). On expiry the
 * leg's caller sees a TimeoutError and records it through the
 * ordinary failure path: the collation window steps, the
 * failure lands in the health signals, and the alarm's finally
 * re-arms — the cadence survives the outcome, and a repeated
 * expiry backs off geometrically like any transient failure
 * instead of spinning.
 *
 * The watchdog does not cancel the leg: a promise cannot be
 * cancelled. The abandoned leg keeps running in the background
 * and its late settlement is swallowed here — its outcome was
 * already recorded at expiry, and a late rejection must never
 * surface as an unhandled rejection on top of it. What the
 * deadline buys is that the WAITING path (the alarm handler,
 * the /sync route, the read) always completes, so the Object
 * is never held hostage by one leg again.
 */

/** The designed whole-pull deadline: 10 minutes. */
export const DEFAULT_PULL_DEADLINE_MS = 600_000;

/**
 * The error a leg's caller sees when the watchdog expires.
 * Named `TimeoutError` so the failure recording classifies it
 * exactly like a per-call timeout (class TimeoutError,
 * transient — src/core/sync-error.ts): the record names the
 * failure shape without inventing a new vocabulary for it.
 */
export class PullDeadlineError extends Error {
  constructor(readonly deadlineMs: number) {
    super(`pull exceeded its whole-pull deadline of ${deadlineMs}ms`);
    this.name = 'TimeoutError';
  }
}

/**
 * Await `leg`, rejecting with PullDeadlineError if it has not
 * settled within `deadlineMs`. A leg that settles in time —
 * fulfilled or rejected — passes its own outcome through
 * untouched; the deadline only ever fires on a leg that is
 * still running when it expires.
 */
export async function withPullDeadline<T>(leg: Promise<T>, deadlineMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new PullDeadlineError(deadlineMs)), deadlineMs);
  });
  try {
    return await Promise.race([leg, deadline]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    // Swallow the abandoned leg's late rejection (see the
    // module comment): when the leg won the race this handler
    // is a no-op beside the await above; when it lost, this is
    // the only handler its rejection will ever meet.
    leg.catch(() => {});
  }
}
