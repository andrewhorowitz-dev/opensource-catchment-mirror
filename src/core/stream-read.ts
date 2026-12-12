/**
 * The point-in-time streaming read (spec §11, Dec 12, 2026 addition).
 *
 * The §11 read contract stays exactly as it was: POST /read answers
 * all-or-nothing — the caller's full cached window for a feed, or one
 * of the two distinguishable errors. This service is the SECOND
 * delivery shape beside it, for consumers that want the changes since
 * a point in time rather than the whole window: a mail digest that
 * only needs the last day, a travel scan that only needs this week's
 * calendar changes.
 *
 * A stream delivers every cached item of the feed whose
 * `sourceUpdatedAt` is strictly after the caller's watermark —
 * creations and updates alike, calendar tombstones included (a
 * deletion after the watermark must reach the consumer; the tombstone
 * payload stays content-free, §9.2). Delivery order is cache-first:
 * what the cache already holds streams immediately; if the feed needs
 * a fill, the fill runs and its newly landed matching items stream as
 * they land. The stream is the wait — there is no WORK_IN_PROGRESS
 * response on this path; that outcome exists only if the fill is
 * still in flight when the fill timeout (§11's 10s discipline)
 * expires, and it then arrives as the stream's terminal error, never
 * as a silent close.
 *
 * The terminal watermark: `done` carries the maximum
 * `sourceUpdatedAt` among the items this stream delivered (or the
 * caller's own watermark when nothing was delivered — it never moves
 * backwards). It is emitted only after any fill has completed and a
 * final sweep of the window has run, so every item the cache held
 * above the caller's watermark at that moment has been delivered.
 * Storing it as the next call's `since` is therefore safe; consumers
 * dedupe by item id, the same discipline the mail readers already
 * keep, which makes boundary re-delivery harmless.
 *
 * FOLLOW MODE (opt-in, `follow: true` on the request): after
 * catch-up, the stream does not close. It reports `caught-up` with
 * the current watermark and stays open, pushing each new matching
 * item as syncs and fills land it, with keepalive beats while idle.
 * The follow is bounded: at FOLLOW_MAX_MS the stream sends a
 * terminal `reconnect` event carrying the watermark and closes
 * gracefully — the consumer reopens with that watermark and loses
 * nothing. A follower that stops reading is dropped by the
 * transport's stall discipline (see stream-response.ts), never
 * buffered for without bound; the watermark makes the drop lossless.
 *
 * THIN MODE (opt-in, `thin: true`): each item is projected to its
 * metadata/scheduling fields server-side before framing (thin.ts) —
 * the full item never crosses the wire, and a thin consumer never
 * receives body text at all. Envelope, watermark, and dedupe are
 * unchanged; the option composes with follow.
 *
 * Error discipline mirrors §11 exactly: a down feed refuses BEFORE
 * the stream opens (the caller gets the plain HTTP error, via
 * preflight); anything that fails after the stream opens is the
 * stream's terminal error event. A stream never just ends and looks
 * complete.
 */

import type { AccountCoordinator } from './coordinator.js';
import { somethingWorse, workInProgress } from './errors.js';
import { projectThinItem } from './thin.js';
import type { CachedItem, FeedId } from './types.js';

/** Where a stream's deliveries go; the transport formats them. */
export interface StreamSink {
  /** One delivered item, in delivery order. */
  item(item: CachedItem): void | Promise<void>;
  /** A keepalive beat while a fill is in flight and nothing landed. */
  keepalive(): void | Promise<void>;
  /** Follow mode: catch-up is complete; the stream stays open at this watermark. */
  caughtUp?(watermark: number): void | Promise<void>;
  /**
   * Follow mode: the lifetime bound is reached and the stream is
   * about to close — the consumer reopens with this watermark.
   */
  reconnect?(watermark: number): void | Promise<void>;
}

export interface StreamReadDeps {
  coordinator: AccountCoordinator;
  /** Trigger a fill (sync) for the feed — the same fill /read uses. */
  fill: (feed: FeedId) => Promise<void>;
  /** How long a stream waits on a fill before erroring (§11: 10s). */
  timeoutMs?: number;
  /** Poll interval while a fill is in flight. */
  pollMs?: number;
  /** Poll interval while following (the cache is only re-swept). */
  followPollMs?: number;
  /** Idle interval after which a follow sends a keepalive beat. */
  followHeartbeatMs?: number;
  /** A follow's bounded lifetime, closed with a reconnect event. */
  followMaxMs?: number;
  /** Injectable sleep, for tests. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_POLL_MS = 50;

/** A follow's bounded lifetime: 30 minutes, then a graceful reconnect. */
export const FOLLOW_MAX_MS = 30 * 60_000;
/** Idle follows beat at least this often, so NAT/proxies keep the connection. */
export const FOLLOW_HEARTBEAT_MS = 20_000;
/** How often a follow re-sweeps the window for newly landed items. */
export const FOLLOW_POLL_MS = 1000;

export type StreamOutcome = 'done' | 'reconnect';

export class StreamReadService {
  private readonly inflight = new Map<FeedId, Promise<void>>();
  private readonly timeoutMs: number;
  private readonly pollMs: number;
  private readonly followPollMs: number;
  private readonly followHeartbeatMs: number;
  private readonly followMaxMs: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(private readonly deps: StreamReadDeps) {
    this.timeoutMs = deps.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.pollMs = deps.pollMs ?? DEFAULT_POLL_MS;
    this.followPollMs = deps.followPollMs ?? FOLLOW_POLL_MS;
    this.followHeartbeatMs = deps.followHeartbeatMs ?? FOLLOW_HEARTBEAT_MS;
    this.followMaxMs = deps.followMaxMs ?? FOLLOW_MAX_MS;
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
   * The pre-stream check: throws ReadContractError (SOMETHING_WORSE)
   * when the feed is down, so the caller can refuse with the plain
   * HTTP contract before any stream opens. Mirrors the first step of
   * ReadService.read.
   */
  async preflight(feed: FeedId): Promise<void> {
    const verdict = await this.deps.coordinator.freshness();
    if (verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }
  }

  /**
   * Stream the feed's changes since `since` (epoch ms; items with
   * sourceUpdatedAt strictly after it) into the sink, then resolve
   * with the terminal watermark and how the stream ended ('done', or
   * 'reconnect' for a follow that reached its lifetime bound).
   * Throws ReadContractError on a down feed, a failed fill
   * (SOMETHING_WORSE), or a fill that outlives the timeout
   * (WORK_IN_PROGRESS) — after the stream has opened, the transport
   * turns the throw into the terminal error event.
   */
  async stream(
    feed: FeedId,
    since: number,
    sink: StreamSink,
    opts: { follow?: boolean; thin?: boolean } = {},
  ): Promise<{ watermark: number; outcome: StreamOutcome }> {
    const { coordinator } = this.deps;

    const verdict = await coordinator.freshness();
    if (verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }

    const emitted = new Map<string, number>();
    let watermark = since;
    /**
     * Deliver every window item above the watermark that has not
     * been delivered at its current version. Returns how many items
     * this sweep sent and the window size it saw.
     */
    const sweep = async (): Promise<{ sent: number; windowSize: number }> => {
      const items = await coordinator.getWindow(feed);
      let sent = 0;
      for (const item of items) {
        if (item.sourceUpdatedAt <= since) continue;
        if (emitted.get(item.id) === item.sourceUpdatedAt) continue;
        emitted.set(item.id, item.sourceUpdatedAt);
        if (item.sourceUpdatedAt > watermark) watermark = item.sourceUpdatedAt;
        // Thin mode projects server-side, before framing: the full
        // item never reaches the sink (thin.ts). Watermark and
        // dedupe arithmetic run on the original item either way.
        await sink.item(opts.thin ? projectThinItem(item) : item);
        sent++;
      }
      return { sent, windowSize: items.length };
    };

    const first = await sweep();
    // The /read fill discipline, unchanged: a fresh cache with
    // anything in it answers as it stands; anything else fills.
    if (!(verdict.state === 'fresh' && first.windowSize > 0)) {
      const fillPromise = this.startFill(feed);
      let fillSettled = false;
      let fillFailed = false;
      void fillPromise.then(
        () => {
          fillSettled = true;
        },
        () => {
          fillSettled = true;
          fillFailed = true;
        },
      );

      const deadline = this.now() + this.timeoutMs;
      for (;;) {
        await this.sleep(this.pollMs);
        const nowVerdict = await coordinator.freshness();
        if (nowVerdict.state === 'down') {
          throw somethingWorse(`feed ${feed} went down during fill: ${nowVerdict.reasons.join(', ')}`);
        }
        const { sent } = await sweep();
        if (fillSettled) {
          if (fillFailed) {
            throw somethingWorse(`fill for feed ${feed} failed`);
          }
          break;
        }
        if (this.now() >= deadline) {
          throw workInProgress(`fill for feed ${feed} is still in flight`);
        }
        if (sent === 0) await sink.keepalive();
      }
    }

    if (!opts.follow) {
      return { watermark, outcome: 'done' };
    }

    // FOLLOW: catch-up is complete. Report it, then stay open and
    // push what lands, until the bounded lifetime expires.
    await sink.caughtUp?.(watermark);
    const followStart = this.now();
    let lastBeat = followStart;
    for (;;) {
      await this.sleep(this.followPollMs);
      const followVerdict = await coordinator.freshness();
      if (followVerdict.state === 'down') {
        throw somethingWorse(`feed ${feed} went down while following: ${followVerdict.reasons.join(', ')}`);
      }
      const { sent } = await sweep();
      const nowT = this.now();
      if (sent > 0) lastBeat = nowT;
      if (nowT - followStart >= this.followMaxMs) {
        await sink.reconnect?.(watermark);
        return { watermark, outcome: 'reconnect' };
      }
      if (nowT - lastBeat >= this.followHeartbeatMs) {
        await sink.keepalive();
        lastBeat = nowT;
      }
    }
  }
}
