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
 * The follow is bounded: at FOLLOW_MAX_MS — or at the caller's
 * session bound (the client token's expiry, §11.2) when that comes
 * first — the stream sends a terminal `reconnect` event and closes
 * gracefully. The event is a HANDOVER, not a resubscription: it
 * carries the watermark (the position) and a reason ('bound' |
 * 'token-expired' — whether a fresh authenticate is needed first),
 * everything the consumer needs to resubscribe; whether and when
 * to resubscribe is the consumer's own decision, and a resubscribe
 * is always from the carried watermark, never from the beginning
 * (the only from-the-beginning case is a brand-new consumer with
 * no stored watermark). A follower that stops reading is dropped
 * by the transport's stall discipline (see stream-response.ts),
 * never buffered for without bound; the watermark makes the drop
 * lossless.
 *
 * SERVICE-SIDE ENDINGS (§11.2): when the caller supplies an
 * ending probe, every sweep runs it before pushing. A service
 * ending stops the stream at the next push with the terminal
 * `done` event, the truthful reason ('revoked' | 'service-off' |
 * 'key-rotated'), and the watermark of what was actually
 * delivered: delivered items stand, but the done carries NO
 * resubscribe keys (no reconnect offer, no chaining clientId).
 * In follow mode that done — rather than caught-up/reconnect —
 * is itself the signature that the service ended the stream.
 *
 * THIN MODE (opt-in, `thin: true`): each item is projected to its
 * metadata/scheduling fields server-side before framing (thin.ts) —
 * the full item never crosses the wire, and a thin consumer never
 * receives body text at all. Envelope, watermark, and dedupe are
 * unchanged; the option composes with follow.
 *
 * TIERED READ (§11.3, Dec 14, 2026): the sweeps above read the
 * coordinator's recent-events buffer — the hot tier. The buffer
 * keeps a per-feed coverage floor (coordinator.getBufferFloor):
 * the point above which it vouches every applied item is still
 * held. A request whose watermark is at or above the floor is
 * served from the buffer alone — the durable store is not read
 * at all. Below the floor (an older watermark, a cold buffer),
 * the catch-up additionally sweeps the durable store once,
 * through the injected durableRead, merging by the same dedupe
 * map; a follow's tail stays buffer-only. Freshness stays the
 * contract it already was: the verdict gates the stream before
 * it opens, a stale account triggers the one collapsed fill
 * (through the sync gate, so collation paces it — never a retry
 * loop), and a failed fill ends the stream with the truthful
 * error reason and the watermark of what was actually
 * delivered — labeled, never a silent completion. The health
 * signals the reader jobs' gap rule reads (lastSuccessfulSyncAt,
 * lastPullAt, the freshness verdict) are untouched by the tiers.
 *
 * TERMINAL DISCIPLINE (§11.2): a stream never ends without the
 * truthful reason on its terminal event. Catch-up streams end
 * `done` with reason 'complete' — and a non-follow stream opened
 * with a valid token runs to that completion even if the token
 * expires during delivery (expiry is judged only at the next
 * request; there is no reconnect concept outside follow mode).
 * A stream cut short by a failure ends `done` with reason
 * 'error/<code>' and the delivered watermark — the reason is what
 * keeps it from masquerading as a completion. Follow streams end
 * with the reconnect offer (above) or, on revocation, the
 * done/'revoked'. Error discipline mirrors §11 exactly for the
 * pre-stream phase: a down feed refuses BEFORE the stream opens
 * (the caller gets the plain HTTP error, via preflight).
 */

import type { AccountCoordinator, SyncPauseState } from './coordinator.js';
import { somethingWorse, workInProgress } from './errors.js';
import { projectThinItem } from './thin.js';
import type { CachedItem, FeedId } from './types.js';

/**
 * Why a follow stream ended (§11.2): the follow bound was
 * reached, or the client token whose lifetime caps the session
 * expired first. The reason rides the terminal reconnect event
 * as part of the resubscribe OFFER — the protocol never
 * resubscribes anyone; it hands the consumer the watermark and
 * this reason, and whether and when to resubscribe is the
 * consumer's own deliberate act. A 'bound' offer needs nothing
 * more: the token may still be valid, so resubscribing is
 * reopening with the same token + watermark. A 'token-expired'
 * offer additionally carries the clientId to present as
 * previousClientId, so the re-authentication mints a token
 * chained to the same session. A resubscribe is always from
 * the carried watermark, never from the beginning (the only
 * from-the-beginning case is a brand-new consumer with no
 * stored watermark).
 */
export type FollowEndReason = 'bound' | 'token-expired';

/** Where a stream's deliveries go; the transport formats them. */
export interface StreamSink {
  /** One delivered item, in delivery order. */
  item(item: CachedItem): void | Promise<void>;
  /** A keepalive beat while a fill is in flight and nothing landed. */
  keepalive(): void | Promise<void>;
  /** Follow mode: catch-up is complete; the stream stays open at this watermark. */
  caughtUp?(watermark: number): void | Promise<void>;
  /**
   * Follow mode: the follow is ending and the stream is about
   * to close — the terminal reconnect OFFER, carrying the
   * watermark, the reason ('bound' | 'token-expired'), and, on
   * 'token-expired' only, the clientId to chain the next
   * authenticate to this session. The protocol never
   * resubscribes anyone; the consumer decides.
   */
  reconnect?(watermark: number, reason: FollowEndReason, clientId?: string): void | Promise<void>;
}

export interface StreamReadDeps {
  coordinator: AccountCoordinator;
  /** Trigger a fill (sync) for the feed — the same fill /read uses. */
  fill: (feed: FeedId) => Promise<void>;
  /**
   * The durable-store fallback read (§11.3): the feed's full
   * durable item list, swept only when the request's watermark
   * sits below the recent-events buffer's coverage floor for
   * the feed — the one case where the buffer alone cannot
   * vouch for completeness. A covered request never calls it:
   * zero durable-store reads. Absent → no fallback is wired
   * and the buffer is the only source (the pre-§11.3 behavior,
   * kept for embedders that wire no durable store).
   */
  durableRead?: (feed: FeedId) => Promise<CachedItem[]>;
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

/**
 * A service-side ending (§11.2): the service itself ends an
 * established stream, always as done with the truthful reason —
 * 'revoked' (the client or its reader was revoked, or the
 * reader's ID changed, which invalidates its tokens
 * identically), 'service-off' (ingestion or this feed was
 * switched off), or 'key-rotated' (the service key pair changed
 * under an encrypted stream, which cannot continue under the
 * old pair).
 */
export type SessionEnding = 'revoked' | 'service-off' | 'key-rotated';

/**
 * How a stream ended, in full: the outcome, and the truthful
 * reason the terminal `done` event carries (§11.2) — 'complete'
 * (ran to the end), a SessionEnding, or, for a follow's
 * reconnect offer, the FollowEndReason. A failure after the
 * stream opens never reaches this shape: it throws, and the
 * transport renders the terminal done with reason
 * 'error/<code>' and the watermark of what was actually
 * delivered — a stream never ends without the truthful reason
 * on its done.
 */
export interface StreamResult {
  watermark: number;
  outcome: StreamOutcome;
  reason: 'complete' | SessionEnding | FollowEndReason | 'paused';
  /**
   * The pause detail, present when the reason is 'paused'
   * (§10.7): the hard-class code that engaged the pause and
   * when — rendered onto the terminal done event so a consumer
   * can present "paused since <time>" without a second call.
   */
  pause?: SyncPauseState;
}

/**
 * Internal control flow: the service is ending the stream for
 * the carried reason; stop delivering and end as done with it.
 * Never crosses the module boundary as an error.
 */
class SessionEndStop extends Error {
  constructor(readonly ending: SessionEnding) {
    super(`session ending: ${ending}`);
    this.name = 'SessionEndStop';
  }
}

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
   * ReadService.read. A paused account (§10.7) never refuses here:
   * the stream itself serves the buffer and ends done/'paused', so
   * a paused account cannot surface as repeated pre-stream 500s.
   */
  async preflight(feed: FeedId): Promise<void> {
    if ((await this.deps.coordinator.getSyncPause()) !== null) return;
    const verdict = await this.deps.coordinator.freshness();
    if (verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }
  }

  /**
   * Stream the feed's changes since `since` (epoch ms; items with
   * sourceUpdatedAt strictly after it) into the sink, then resolve
   * with the terminal watermark and how the stream ended (see
   * StreamResult). Throws ReadContractError on a down feed, a
   * failed fill (SOMETHING_WORSE), or a fill that outlives the
   * timeout (WORK_IN_PROGRESS) — after the stream has opened, the
   * transport turns the throw into the terminal done with reason
   * 'error/<code>', never a false completion.
   *
   * A NON-follow stream has no session bound at all: opened with
   * a valid token, it runs to completion even if the token
   * expires during delivery — expiry is judged only at the next
   * request. The followUntilMs bound applies to follows only.
   */
  async stream(
    feed: FeedId,
    since: number,
    sink: StreamSink,
    opts: {
      follow?: boolean;
      thin?: boolean;
      followUntilMs?: number;
      /**
       * The clientId the stream was opened under (§11.2): carried
       * on a 'token-expired' reconnect offer as the chaining key
       * for the consumer's next authenticate.
       */
      sessionClientId?: string;
      /**
       * Service-side ending probe (§11.2): checked before every
       * push sweep; a returned reason ends the stream where it
       * stands — terminal done with that reason, the delivered
       * watermark, no resubscribe keys. Supplied by the account
       * Object from the client record, the deployment config, and
       * (for encrypted streams) the deposited key pair.
       */
      sessionEnding?: () => Promise<SessionEnding | undefined>;
    } = {},
  ): Promise<StreamResult> {
    const { coordinator } = this.deps;

    // The hard-class pause (§10.7) is consulted before the down
    // verdict: a paused account may also read as down (its
    // failure count crossed the freshness threshold before the
    // pause stopped the pulls), and the pause outcome — serve
    // the buffer, end done/'paused' — is the truthful one; the
    // down refusal would surface as repeated 500s instead.
    const pause = await coordinator.getSyncPause();
    const verdict = await coordinator.freshness();
    if (!pause && verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }

    const checkEnding = async (): Promise<void> => {
      if (!opts.sessionEnding) return;
      const ending = await opts.sessionEnding();
      if (ending) throw new SessionEndStop(ending);
    };

    const emitted = new Map<string, number>();
    let watermark = since;
    /**
     * Deliver every window item above the watermark that has not
     * been delivered at its current version. Returns how many items
     * this sweep sent and the window size it saw. The session
     * check runs first: a revoked client receives nothing further,
     * not even the items already sitting in the window.
     */
    const sweep = async (): Promise<{ sent: number; windowSize: number }> => {
      await checkEnding();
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

    // The tiered read (§11.3): the buffer's coverage floor for
    // this feed decides whether the buffer alone can vouch for
    // this request. At or above the floor it can — the durable
    // store is never read. Below it (an older watermark, or a
    // cold buffer whose floor is +Infinity), completeness needs
    // the durable store too, and sweepDurable merges it in —
    // once, at catch-up; a follow's tail is buffer-only, since
    // every newly applied item lands in the buffer first and
    // the catch-up leaves the watermark current. The dedupe map
    // is shared, so an item held in both stores is delivered
    // once, at its newest version seen.
    const bufferCovered =
      this.deps.durableRead === undefined || since >= (await coordinator.getBufferFloor(feed));
    let fellThrough = false;
    const sweepDurable = async (): Promise<void> => {
      if (bufferCovered || !this.deps.durableRead) return;
      // The fall-through (§11.3): this request's completeness
      // needed the durable store — count it, once per request
      // (the durable sweep runs once, at catch-up).
      fellThrough = true;
      await coordinator.recordBufferOutcome(feed, 'fall-through');
      // No ending probe here, deliberately: the durable sweep is
      // part of catch-up's tail, which the ending discipline has
      // never probed (the buffer sweeps bracket the fill, and a
      // follow's push sweeps probe before every push). Probing
      // here would let an ending that lands during catch-up
      // consume the follow's caught-up marker — the ending
      // belongs to the follow phase, where the next sweep ends
      // the stream with its reason, as §11.2 specifies.
      const items = await this.deps.durableRead(feed);
      for (const item of items) {
        if (item.feed !== feed) continue;
        if (item.sourceUpdatedAt <= since) continue;
        if (emitted.get(item.id) === item.sourceUpdatedAt) continue;
        emitted.set(item.id, item.sourceUpdatedAt);
        if (item.sourceUpdatedAt > watermark) watermark = item.sourceUpdatedAt;
        await sink.item(opts.thin ? projectThinItem(item) : item);
      }
    };

    try {
      const first = await sweep();
      if (pause) {
        // Paused (§10.7): the buffer sweep above is all the
        // stream serves — no fill (a fill spends the resource
        // the pause protects) and no durable sweep (it spends
        // Firestore reads for the same reason) — and the stream
        // ends done with the truthful reason, follow or not: a
        // follow has nothing to wait for until an operator
        // resumes the account. Buffer-served by construction.
        await coordinator.recordBufferOutcome(feed, 'served');
        return { watermark, outcome: 'done', reason: 'paused', pause };
      }
      // The /read fill discipline, unchanged: a fresh cache with
      // anything in it answers as it stands; anything else fills.
      let fillStarted = false;
      if (!(verdict.state === 'fresh' && first.windowSize > 0)) {
        fillStarted = !this.inflight.has(feed);
        const fillPromise = this.startFill(feed);
        if (fillStarted) await coordinator.recordBufferOutcome(feed, 'fill');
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

      // Catch-up completes with the durable sweep when the
      // buffer could not vouch for this watermark (§11.3): after
      // any fill has settled, so the durable read sees the
      // freshest durable state, and before the terminal done —
      // or the follow's caught-up — so the delivered watermark
      // covers everything both tiers held above the caller's.
      await sweepDurable();

      // The buffer scoreboard (§11.3): a request that neither
      // filled nor fell through was served entirely from the
      // buffer — count it once, here at catch-up completion
      // (a follow's tail sweeps are the same request, not new
      // ones).
      if (!fillStarted && !fellThrough) {
        await coordinator.recordBufferOutcome(feed, 'served');
      }

      if (!opts.follow) {
        return { watermark, outcome: 'done', reason: 'complete' };
      }

      // FOLLOW: catch-up is complete. Report it, then stay open and
      // push what lands, until the bounded lifetime expires. The
      // bound is the earlier of the follow's own lifetime and the
      // caller's session bound (§11.2: the client token's expiry —
      // every read happens inside a live token's lifetime); the
      // stream ends with the reconnect offer, its reason naming
      // which bound bound. A service-side ending lands earlier
      // still: the per-sweep ending probe stops the stream as
      // done with its reason (the SessionEndStop catch below).
      await sink.caughtUp?.(watermark);
      const followStart = this.now();
      const followDeadline = Math.min(
        followStart + this.followMaxMs,
        opts.followUntilMs ?? Number.POSITIVE_INFINITY,
      );
      // Which bound binds decides the reconnect reason (§11.2): a
      // token expiry at or before the follow's own bound is the
      // token's cut; anything later is the follow bound's.
      const followEndReason: FollowEndReason =
        (opts.followUntilMs ?? Number.POSITIVE_INFINITY) <= followStart + this.followMaxMs
          ? 'token-expired'
          : 'bound';
      let lastBeat = followStart;
      for (;;) {
        await this.sleep(this.followPollMs);
        const followVerdict = await coordinator.freshness();
        if (followVerdict.state === 'down') {
          throw somethingWorse(`feed ${feed} went down while following: ${followVerdict.reasons.join(', ')}`);
        }
        // The bound is checked BEFORE the sweep: nothing is pushed
        // at or past the deadline — least of all past the token's
        // expiry, since every read happens inside a live token's
        // lifetime. What the sweep would have delivered is covered
        // by the handed-over watermark on any resubscribe.
        const nowT = this.now();
        if (nowT >= followDeadline) {
          await sink.reconnect?.(
            watermark,
            followEndReason,
            followEndReason === 'token-expired' ? opts.sessionClientId : undefined,
          );
          return { watermark, outcome: 'reconnect', reason: followEndReason };
        }
        const { sent } = await sweep();
        if (sent > 0) lastBeat = nowT;
        if (nowT - lastBeat >= this.followHeartbeatMs) {
          await sink.keepalive();
          lastBeat = nowT;
        }
      }
    } catch (err) {
      if (err instanceof SessionEndStop) {
        return { watermark, outcome: 'done', reason: err.ending };
      }
      throw err;
    }
  }
}
