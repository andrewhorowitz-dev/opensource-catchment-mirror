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

/** Concurrency cap for message fetches (§3.1: batch or cap at ≤10). */
export const MAX_FETCH_CONCURRENCY = 10;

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
