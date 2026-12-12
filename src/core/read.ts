/**
 * The read contract, implemented (spec §11).
 *
 * Callers see one interface and no layers. Every read is served from
 * the cache; a caller never reads the bottom layer (Google) directly,
 * and values found by a bottom-layer pull land in the cache first —
 * the caller is then served from there. A fill makes a read slower,
 * never different in shape. Concurrent misses for one account collapse
 * into a single fill.
 *
 * Outcomes: an answer, or a thrown ReadContractError whose code is
 * WORK_IN_PROGRESS (fill underway; retry soon) or SOMETHING_WORSE
 * (system-health problem; retry later). Never a fake or empty answer.
 */

import type { CachedItem, FeedId } from './types.js';
import type { AccountCoordinator } from './coordinator.js';
import { somethingWorse, workInProgress } from './errors.js';

export interface ReadServiceDeps {
  coordinator: AccountCoordinator;
  /**
   * Trigger a fill (sync) for the account+feed. Injected: production
   * wiring runs the sync directly; tests inject fakes. Must resolve
   * when the fill has landed its results in the cache.
   */
  fill: (feed: FeedId) => Promise<void>;
  /** How long a read waits for an in-flight fill before timing out. */
  timeoutMs?: number;
  /** Injectable sleep, for tests. */
  sleep?: (ms: number) => Promise<void>;
  /** Poll interval while waiting for a fill. */
  pollMs?: number;
  now?: () => number;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_POLL_MS = 50;

export class ReadService {
  private readonly inflight = new Map<FeedId, Promise<void>>();
  private readonly timeoutMs: number;
  private readonly pollMs: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(private readonly deps: ReadServiceDeps) {
    this.timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.pollMs = deps.pollMs ?? DEFAULT_POLL_MS;
    this.sleep = deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = deps.now ?? Date.now;
  }

  /** Start a fill if none is in flight for this feed; returns the shared promise. */
  private startFill(feed: FeedId): Promise<void> {
    const existing = this.inflight.get(feed);
    if (existing) return existing;
    const p = this.deps.fill(feed).finally(() => {
      this.inflight.delete(feed);
    });
    this.inflight.set(feed, p);
    return p;
  }

  /**
   * Read the caller's own cached items for a feed, per the contract.
   * Throws ReadContractError (WORK_IN_PROGRESS | SOMETHING_WORSE).
   */
  async read(feed: FeedId): Promise<CachedItem[]> {
    const { coordinator } = this.deps;

    const verdict = await coordinator.freshness();
    if (verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }

    const cached = await coordinator.getWindow(feed);
    if (verdict.state === 'fresh' && cached.length > 0) {
      return cached;
    }

    // A fill is needed. Concurrent misses collapse into one fill.
    const fillPromise = this.startFill(feed);
    let fillFailed = false;
    void fillPromise.catch(() => {
      fillFailed = true;
    });

    const deadline = this.now() + this.timeoutMs;
    for (;;) {
      await this.sleep(this.pollMs);
      const nowVerdict = await coordinator.freshness();
      if (nowVerdict.state === 'down') {
        throw somethingWorse(`feed ${feed} went down during fill: ${nowVerdict.reasons.join(', ')}`);
      }
      const items = await coordinator.getWindow(feed);
      if (items.length > 0 && nowVerdict.state === 'fresh') {
        return items;
      }
      if (fillFailed) {
        throw somethingWorse(`fill for feed ${feed} failed`);
      }
      if (this.now() >= deadline) {
        throw workInProgress(`fill for feed ${feed} is still in flight`);
      }
    }
  }
}
