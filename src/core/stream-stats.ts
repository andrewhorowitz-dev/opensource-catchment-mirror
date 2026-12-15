/**
 * Stream observability counters (§11.2, Dec 12, 2026 addition).
 *
 * The streaming read's own operational state — how many streams
 * an account Object has served, how each one ended, and how many
 * followers are open right now — carried on the health surface
 * (§10) so the operator can watch the stream layer the way the
 * freshness verdict lets them watch sync. COUNTS ONLY: no client
 * IDs, no token material, no watermarks, no content — the section
 * discloses that streams happened and how they ended, nothing
 * about who held them or what they carried. Per the health
 * surface's standing rule, no durations are measured: state and
 * counts, never timings.
 *
 * The account Object owns its streams (the follow registry lives
 * there), so the counters live there too. Cumulative counters
 * persist in Object storage and survive restarts; the active-
 * follower count is the live in-memory registry — a follower
 * whose Object instance died is gone with it, so the live count
 * is the truth by construction.
 *
 * Counting discipline: exactly one counting point per stream.
 * The transport (stream-response.ts) reports the stream's single
 * termination — a done with its truthful reason, a reconnect
 * offer, or the slow-consumer drop — through one callback, and
 * this tracker folds that report into the buckets. `error/<code>`
 * reasons group into the single `error` bucket: health answers
 * "did streams fail?", and the specific code stays on the
 * stream's own terminal event, where the consumer saw it.
 */

import type { KeyValueStorage } from './coordinator.js';
import { FEED_IDS, type FeedId } from './types.js';

/** The done reasons with their own buckets (§11.2's vocabulary, minus error). */
export type StreamDoneBucket =
  | 'complete'
  | 'revoked'
  | 'service-off'
  | 'key-rotated'
  | 'paused'
  | 'mirror-incomplete'
  | 'error';

/** Why a follow's reconnect offer was issued (§11.2). */
export type StreamReconnectBucket = 'bound' | 'token-expired';

/** One feed's stream counters, as carried on the health surface. */
export interface StreamFeedStats {
  /** Follow streams open right now (the live registry; never persisted). */
  activeFollowers: number;
  /** Streams opened since the counters began (cumulative, persisted). */
  served: number;
  /** Terminal dones by reason; `error/<code>` reasons group into `error`. */
  done: Record<StreamDoneBucket, number>;
  /** Reconnect offers issued, by reason. */
  reconnect: Record<StreamReconnectBucket, number>;
}

/** The health surface's per-account streams section: one entry per feed. */
export type AccountStreamStats = Record<FeedId, StreamFeedStats>;

/**
 * The transport's single terminal report for one stream: the
 * outcome and the reason the terminal event carried. A dropped
 * (stalled) consumer is its own outcome — its stream ended with
 * the best-effort `closing` courtesy, not a done — and folds
 * into the `error` bucket here.
 */
export interface StreamTerminalEvent {
  outcome: 'done' | 'reconnect' | 'dropped';
  reason: string;
}

/** The persisted shape: cumulative counters only (activeFollowers is live). */
type PersistedFeedStats = Omit<StreamFeedStats, 'activeFollowers'>;
type PersistedStreamStats = Record<FeedId, PersistedFeedStats>;

const STORAGE_KEY = 'cmStreamStats';

function emptyPersistedFeedStats(): PersistedFeedStats {
  return {
    served: 0,
    done: { complete: 0, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, 'mirror-incomplete': 0, error: 0 },
    reconnect: { bound: 0, 'token-expired': 0 },
  };
}

function emptyPersistedStats(): PersistedStreamStats {
  const out = {} as PersistedStreamStats;
  for (const feed of FEED_IDS) out[feed] = emptyPersistedFeedStats();
  return out;
}

/**
 * Fold a stored record back into the full shape: feeds or buckets
 * a record predates read as zero, so a counter record written by
 * an older build never breaks the surface.
 */
function normalizePersisted(raw: unknown): PersistedStreamStats {
  const out = emptyPersistedStats();
  if (typeof raw !== 'object' || raw === null) return out;
  const record = raw as Record<string, unknown>;
  for (const feed of FEED_IDS) {
    const f = record[feed];
    if (typeof f !== 'object' || f === null) continue;
    const src = f as Record<string, unknown>;
    const target = out[feed];
    if (typeof src.served === 'number') target.served = src.served;
    const done = src.done as Record<string, unknown> | undefined;
    if (done) {
      for (const key of Object.keys(target.done) as StreamDoneBucket[]) {
        if (typeof done[key] === 'number') target.done[key] = done[key] as number;
      }
    }
    const reconnect = src.reconnect as Record<string, unknown> | undefined;
    if (reconnect) {
      for (const key of Object.keys(target.reconnect) as StreamReconnectBucket[]) {
        if (typeof reconnect[key] === 'number') target.reconnect[key] = reconnect[key] as number;
      }
    }
  }
  return out;
}

/** Which bucket a terminal report lands in. */
function terminalBucket(event: StreamTerminalEvent): { kind: 'done'; bucket: StreamDoneBucket } | { kind: 'reconnect'; bucket: StreamReconnectBucket } {
  if (event.outcome === 'reconnect') {
    return { kind: 'reconnect', bucket: event.reason === 'token-expired' ? 'token-expired' : 'bound' };
  }
  if (event.outcome === 'dropped') return { kind: 'done', bucket: 'error' };
  switch (event.reason) {
    case 'complete':
    case 'revoked':
    case 'service-off':
    case 'key-rotated':
    case 'paused':
    case 'mirror-incomplete':
      return { kind: 'done', bucket: event.reason };
    default:
      // 'error/<code>' — and anything unrecognized — groups as error.
      return { kind: 'done', bucket: 'error' };
  }
}

/**
 * One account Object's stream counters. Writes serialize through
 * a promise chain: streams terminate from detached producers, and
 * two endings must never lose each other's increment to a
 * read-modify-write race.
 */
export class StreamStatsTracker {
  private readonly active = new Map<FeedId, number>();
  private persisted: PersistedStreamStats | null = null;
  private chain: Promise<void> = Promise.resolve();

  constructor(private readonly storage: KeyValueStorage) {}

  private enqueue(fn: () => Promise<void>): Promise<void> {
    const run = this.chain.then(fn, fn);
    // The chain itself never rejects, so one failed write cannot
    // wedge every later count behind it.
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async load(): Promise<PersistedStreamStats> {
    if (!this.persisted) {
      this.persisted = normalizePersisted(await this.storage.get(STORAGE_KEY));
    }
    return this.persisted;
  }

  /**
   * A stream opened for this feed (after the pre-stream refusal
   * point — a refused request never opened a stream and is never
   * counted). Follow streams join the live follower registry.
   */
  async open(feed: FeedId, follow: boolean): Promise<void> {
    if (follow) this.active.set(feed, (this.active.get(feed) ?? 0) + 1);
    await this.enqueue(async () => {
      const stats = await this.load();
      stats[feed].served++;
      await this.storage.put(STORAGE_KEY, stats);
    });
  }

  /**
   * The stream's single terminal report (from the transport's
   * onTerminal). Folds into the persisted buckets; a follow
   * leaves the live registry.
   */
  async terminal(feed: FeedId, follow: boolean, event: StreamTerminalEvent): Promise<void> {
    if (follow) {
      const current = this.active.get(feed) ?? 0;
      if (current > 0) this.active.set(feed, current - 1);
    }
    const bucket = terminalBucket(event);
    await this.enqueue(async () => {
      const stats = await this.load();
      if (bucket.kind === 'done') stats[feed].done[bucket.bucket]++;
      else stats[feed].reconnect[bucket.bucket]++;
      await this.storage.put(STORAGE_KEY, stats);
    });
  }

  /** The health section: persisted counters + the live follower counts. */
  async snapshot(): Promise<AccountStreamStats> {
    await this.enqueue(async () => {
      await this.load();
    });
    const stats = this.persisted as PersistedStreamStats;
    const out = {} as AccountStreamStats;
    for (const feed of FEED_IDS) {
      out[feed] = {
        activeFollowers: this.active.get(feed) ?? 0,
        served: stats[feed].served,
        done: { ...stats[feed].done },
        reconnect: { ...stats[feed].reconnect },
      };
    }
    return out;
  }
}
