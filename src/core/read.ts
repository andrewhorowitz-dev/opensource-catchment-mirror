/**
 * The read contract, implemented (spec §11, as amended by §11.4
 * and by the bounded-read amendment, board 999).
 *
 * Callers see one interface and no layers. Every read is served
 * from the account Object's MIRROR — the complete Durable Object
 * clone of the account's Firestore item set (§11.4). A read NEVER
 * touches Firestore: there is no fall-through and no read-side
 * fill in this path at all. Freshness is the pull machinery's
 * business (the collation schedule and push notifications pace
 * the pulls, exactly as before); a read answers with what the
 * mirror holds and the freshness verdict names how current that
 * is — labeled, never silent.
 *
 * Outcomes: an answer, or a thrown ReadContractError whose code
 * is SOMETHING_WORSE (the feed is down, or the mirror cannot
 * vouch for the feed — unestablished or mid-rebuild). Never a
 * fake or empty answer dressed as completeness: an unestablished
 * mirror refuses rather than answering an empty set as if it
 * were the account's data. (WORK_IN_PROGRESS survives in the
 * error vocabulary for the stream's fill wait, §11.1; this path
 * no longer produces it, because this path no longer fills.)
 *
 * BOUNDED ANSWERS (board 999): a read no longer enumerates the
 * mirror into one array. openRead runs the gates below and then
 * hands back the mirror's one-at-a-time iteration (optionally
 * resumed from a cursor, optionally filtered per item); the
 * caller cuts the answer into a page with the bounded writer
 * (bounded-read.ts), which serializes per item into a stream
 * under hard item/byte budgets and labels a filled page
 * truncated with its resume cursor. The gates are unchanged —
 * only the enumeration is bounded.
 */

import type { CachedItem, FeedId } from './types.js';
import type { AccountCoordinator } from './coordinator.js';
import { somethingWorse } from './errors.js';
import {
  decodeReadCursor,
  filterReadItems,
  type ReadFilters,
} from './bounded-read.js';

export interface ReadServiceDeps {
  coordinator: AccountCoordinator;
  /**
   * Retained for wiring compatibility: the fill the read paths
   * used to trigger (§11.3) no longer exists on this path —
   * reads never pull. The dep is accepted and ignored so the
   * Object's wiring (which still builds the fill for the stream
   * service's freshness discipline) does not change shape.
   */
  fill?: (feed: FeedId) => Promise<void>;
  timeoutMs?: number;
  sleep?: (ms: number) => Promise<void>;
  pollMs?: number;
  now?: () => number;
}

export interface ReadRequest {
  /**
   * The resume cursor a previous bounded answer handed back:
   * iteration resumes strictly after the item it names. A
   * cursor this contract did not issue is refused
   * (SOMETHING_WORSE) — never guessed at, never ignored.
   */
  cursor?: string;
  /** Contract filters, applied per item during iteration. */
  filters?: ReadFilters;
}

export class ReadService {
  constructor(private readonly deps: ReadServiceDeps) {}

  /**
   * Open a read of the caller's own mirrored items for a feed,
   * per the contract: run the gates, then return the bounded
   * item source for the caller to page from (bounded-read.ts).
   * The gates throw ReadContractError (SOMETHING_WORSE) before
   * any item is served; once this returns, items flow.
   */
  async openRead(feed: FeedId, req: ReadRequest = {}): Promise<AsyncIterable<CachedItem>> {
    const { coordinator } = this.deps;

    let afterId: string | undefined;
    if (req.cursor !== undefined) {
      afterId = decodeReadCursor(req.cursor);
      if (afterId === undefined) {
        throw somethingWorse('the read cursor is not one this contract issued — refusing to guess');
      }
    }
    const source = (): AsyncIterable<CachedItem> => {
      const iterated = coordinator.mirrorIterate(feed, { afterId });
      return req.filters ? filterReadItems(iterated, req.filters) : iterated;
    };

    // The hard-class pause (§10.7): while the account's sync is
    // paused, the mirror is served as it stands — the labeled
    // staleness rides the health surface's pause record — and an
    // unestablished mirror answers the truthful SOMETHING_WORSE
    // naming the pause, so consumers present "paused" instead of
    // retrying into repeated failures.
    const pause = await coordinator.getSyncPause();
    if (pause) {
      const state = await coordinator.getMirrorState(feed);
      if (state.coverageStart !== null) {
        await coordinator.recordBufferOutcome(feed, 'served');
        return source();
      }
      const signals = await coordinator.getSignals();
      throw somethingWorse(
        `feed ${feed} sync is paused (${pause.code}) since ${pause.since}; ` +
          `data as of ${signals.lastSuccessfulSyncAt ?? 'never'} — pulls resume only by operator action`,
      );
    }

    // A rebuild in flight (§11.4) owns the mirror: it is being
    // re-copied and vouches for nothing until it verifies. The
    // refusal names the rebuild — the reader is never handed a
    // half-copied mirror as if it were complete.
    if (await coordinator.rebuildActive()) {
      throw somethingWorse(
        `feed ${feed} mirror rebuild is in progress — the mirror vouches for nothing until it verifies`,
      );
    }

    const verdict = await coordinator.freshness();
    if (verdict.state === 'down') {
      throw somethingWorse(`feed ${feed} is down: ${verdict.reasons.join(', ')}`);
    }

    // The mirror-completeness gate (§11.4): a feed whose mirror
    // was never established (no rebuild has run for it) cannot be
    // answered — an empty answer would be silence-as-data. The
    // refusal records the backfill signal: the mirror wants the
    // operator rebuild, and the health surface shows the signal.
    const state = await coordinator.getMirrorState(feed);
    if (state.coverageStart === null) {
      await coordinator.recordBackfillSignal(feed, 0, 'mirror-unestablished');
      throw somethingWorse(
        `feed ${feed} mirror is not established — the operator rebuild has not run for this account`,
      );
    }

    await coordinator.recordBufferOutcome(feed, 'served');
    return source();
  }

  /**
   * The whole answer as one array — the pre-999 shape, kept for
   * callers whose mirrors are small by construction (the test
   * suites). It drains openRead, so the gates are identical; it
   * is NOT a serving path: on a large mirror the array is the
   * memory the bounded writer exists to avoid, and the Object's
   * /read route never calls this.
   */
  async read(feed: FeedId, req: ReadRequest = {}): Promise<CachedItem[]> {
    const items: CachedItem[] = [];
    for await (const item of await this.openRead(feed, req)) items.push(item);
    return items;
  }
}
