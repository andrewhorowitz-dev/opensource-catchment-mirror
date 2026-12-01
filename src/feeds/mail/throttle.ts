/**
 * Per-user burst throttling (spec §3.1, §8.4).
 *
 * Gmail's binding quota is the per-user per-second burst limit
 * (~250 quota units/s), not daily volume. Fetches are concurrency-
 * capped at 10 and paced by a simple token bucket so a sync can never
 * burst past the per-user budget.
 */

/** Gmail's approximate per-user burst budget, quota units per second. */
export const GMAIL_BURST_UNITS_PER_SECOND = 250;

/**
 * The rate the token bucket refills at. 100 units/s, not the
 * headline 250: the per-second figure is not the only window
 * Google enforces — at a 200/s refill, a re-baseline's first
 * minute spends the 250-unit burst plus ~12,000 refilled units
 * and still trips the limiter (live capture, Nov 30, 2026:
 * messagesList 403, reason rateLimitExceeded, with pacing live).
 * 100/s keeps every window — second, minute, and the burst
 * arithmetic — comfortably inside the budget, at the cost of a
 * slower (bounded, hourly-cadence) re-baseline.
 */
export const GMAIL_PACE_UNITS_PER_SECOND = 100;

/** Concurrency cap for message fetches (§3.1: batch or cap at ≤10). */
export const MAX_FETCH_CONCURRENCY = 10;

/**
 * A token bucket that paces quota spend (the pacing half of this
 * module's design — the concurrency cap alone does NOT bound the
 * rate: 10 in-flight requests completing every ~200 ms is
 * 50 requests/s ≈ 250 units/s sustained, which trips the per-user
 * limiter mid-sync; Nov 30, 2026 sync fault, third capture).
 *
 * The bucket starts full (one burst-budget worth of units), refills
 * at GMAIL_PACE_UNITS_PER_SECOND, and acquire() waits — via the
 * injectable sleep — until the requested units have accumulated.
 * Concurrent acquirers are served in arrival order: each computes
 * its wait from the same ledger, so waits stack rather than race.
 */
export class TokenBucket {
  private units: number;
  private lastRefillAt: number;
  private readonly capacity: number;
  private readonly refillPerSecond: number;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(opts?: {
    capacity?: number;
    refillPerSecond?: number;
    now?: () => number;
    sleep?: (ms: number) => Promise<void>;
  }) {
    this.capacity = opts?.capacity ?? GMAIL_BURST_UNITS_PER_SECOND;
    this.refillPerSecond = opts?.refillPerSecond ?? GMAIL_PACE_UNITS_PER_SECOND;
    this.now = opts?.now ?? Date.now;
    this.sleep = opts?.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.units = this.capacity;
    this.lastRefillAt = this.now();
  }

  private refill(): void {
    const t = this.now();
    const elapsedMs = t - this.lastRefillAt;
    if (elapsedMs <= 0) return;
    this.units = Math.min(this.capacity, this.units + (elapsedMs / 1000) * this.refillPerSecond);
    this.lastRefillAt = t;
  }

  /** Wait until `cost` units are available, then spend them. */
  async acquire(cost: number): Promise<void> {
    for (;;) {
      this.refill();
      if (this.units >= cost) {
        this.units -= cost;
        return;
      }
      const deficit = cost - this.units;
      const waitMs = Math.max(1, Math.ceil((deficit / this.refillPerSecond) * 1000));
      await this.sleep(waitMs);
    }
  }
}

/** A counting semaphore with FIFO waiters. */
export class Semaphore {
  private available: number;
  private readonly waiters: (() => void)[] = [];

  constructor(permits: number) {
    this.available = permits;
  }

  async acquire(): Promise<void> {
    if (this.available > 0) {
      this.available--;
      return;
    }
    await new Promise<void>((resolve) => this.waiters.push(resolve));
  }

  release(): void {
    const next = this.waiters.shift();
    if (next) next();
    else this.available++;
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }
}

/**
 * Run `fn` over `items` with at most `limit` invocations in flight.
 * Results preserve input order.
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const semaphore = new Semaphore(limit);
  return Promise.all(items.map((item) => semaphore.run(() => fn(item))));
}
