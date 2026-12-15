/**
 * The read contract, implemented (spec §11, as amended by §11.4).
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
 */

import type { CachedItem, FeedId } from './types.js';
import type { AccountCoordinator } from './coordinator.js';
import { somethingWorse } from './errors.js';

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

export class ReadService {
  constructor(private readonly deps: ReadServiceDeps) {}

  /**
   * Read the caller's own mirrored items for a feed, per the
   * contract. Throws ReadContractError (SOMETHING_WORSE).
   */
  async read(feed: FeedId): Promise<CachedItem[]> {
    const { coordinator } = this.deps;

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
        const items = await coordinator.mirrorList(feed);
        await coordinator.recordBufferOutcome(feed, 'served');
        return items;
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

    const items = await coordinator.mirrorList(feed);
    await coordinator.recordBufferOutcome(feed, 'served');
    return items;
  }
}
