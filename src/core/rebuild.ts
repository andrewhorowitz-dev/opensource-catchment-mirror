/**
 * The mirror rebuild (§11.4, Dec 15, 2026) — the ONLY Firestore
 * item-read path left in the system, and an operator command,
 * never an automatic one.
 *
 * Andrew's design: the rebuild is a deliberate, bounded,
 * resumable operation. Invoking it (the operator route) pauses
 * the account — pulls stop, because the rebuild owns the mirror
 * while it works — then each invocation advances the copy by at
 * most `passItemCap` items (the Dec 15 fairness rule: bounded
 * work per pass, progress persisted, rotation across feeds so
 * no feed's copy can monopolize the rebuild). When every feed is
 * copied, a verification pass compares the mirror against
 * Firestore — per feed: the item count and a content hash over
 * (id, sourceUpdatedAt) pairs — and records the verdict in the
 * mirror state, where the health surface shows it. Only a
 * verified rebuild unpauses the account; a failed verification
 * or a failed pass leaves the account paused with the failure
 * on record, for the operator to see and act on.
 *
 * One-time by design: after a rebuild establishes the mirror,
 * write-through (§11.4, mirror-writer.ts) keeps it exact, and
 * Object restarts restore the mirror from Object storage — no
 * re-copy is ever needed for a restart.
 *
 * Bounded memory (Dec 15, 2026 fix): a copy pass NEVER loads a
 * whole feed into the Object. The first live rebuilds stalled
 * deterministically a few passes in: the pass listed the entire
 * feed from Firestore into the isolate, and once the feed's
 * parsed form crossed the isolate memory limit the runtime
 * reset the Object mid-pass — the request died before any
 * state (including a failure record) could be persisted, so
 * every retry failed at the same frontier with the standing
 * state unchanged. The copy now pages the durable set in small
 * chunks (keyset pagination on the document name) and banks
 * the frontier into the rebuild state after EVERY chunk, so
 * peak memory is one chunk and a pass that dies mid-flight
 * leaves its progress — not just its starting point — behind.
 * Verification likewise gathers only (id, sourceUpdatedAt)
 * pairs, in bounded chunks on the durable side and one item at
 * a time on the mirror side.
 *
 * Interrupted passes are state too: a pass stamps
 * `passInFlightAt` into the rebuild state when it starts and
 * clears it when it ends. A pass that finds the stamp still
 * standing knows its predecessor died mid-flight (an isolate
 * reset records nothing) and records the interruption —
 * `interruptedPasses` incremented, `failure` set to
 * 'pass-interrupted' — before resuming the copy from the
 * banked frontier. A stall is therefore always observable on
 * the health surface, never a silent freeze.
 */

import { FEED_IDS, type AccountId, type CachedItem, type FeedId, type TenantId } from './types.js';
import type { AccountCoordinator, RebuildState } from './coordinator.js';
import type { TenantStore } from '../store/firestore.js';

/** Default per-pass item cap for a rebuild copy pass. */
export const REBUILD_PASS_ITEM_CAP = 250;

/**
 * Items fetched from the durable store per chunk inside one
 * copy pass. The chunk is the pass's peak durable-side memory:
 * the frontier is banked after each chunk, so a mid-pass death
 * loses at most one chunk of copying.
 */
export const REBUILD_COPY_CHUNK = 50;

/** Durable items paged per chunk while gathering verification pairs. */
const VERIFY_PAGE = 100;

export interface RebuildDeps {
  coordinator: AccountCoordinator;
  /** The durable store — read ONLY here (and by purge), nowhere else. */
  store: TenantStore;
  tenantId: TenantId;
  accountId: AccountId;
  /** Items copied per pass; the fairness bound. */
  passItemCap?: number;
  now?: () => number;
}

/** One item's verification fingerprint input. */
export interface ItemPair {
  id: string;
  sourceUpdatedAt: number;
}

/** A stable content hash over a set of (id, sourceUpdatedAt) pairs. */
export function feedPairsHash(pairs: readonly ItemPair[]): string {
  const sorted = pairs
    .map((p) => `${p.id}@${p.sourceUpdatedAt}`)
    .sort((a, b) => a.localeCompare(b));
  // FNV-1a over the joined pairs — a comparison fingerprint, not
  // a security hash; equality is all it is ever asked to decide.
  let hash = 0x811c9dc5;
  const text = sorted.join('|');
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

/** A stable content hash over a feed's (id, sourceUpdatedAt) set. */
export function feedSetHash(items: readonly CachedItem[]): string {
  return feedPairsHash(items);
}

export interface RebuildPassResult {
  state: RebuildState;
  /** Items copied by THIS pass. */
  copiedThisPass: number;
  /** True when the rebuild reached a terminal phase in this pass. */
  done: boolean;
}

export class MirrorRebuild {
  private readonly cap: number;
  private readonly now: () => number;

  constructor(private readonly deps: RebuildDeps) {
    this.cap = deps.passItemCap ?? REBUILD_PASS_ITEM_CAP;
    this.now = deps.now ?? Date.now;
  }

  /**
   * Begin a rebuild: pause the account (the rebuild state IS the
   * pause — the sync gate and the alarm consult it) and reset the
   * copy frontier. Any previous mirror content is dropped: the
   * rebuild re-establishes the mirror from Firestore wholesale,
   * so a half-copied or drifted mirror never mixes with the new
   * copy. Coverage claims reset with it — until the rebuild
   * verifies, the mirror vouches for nothing.
   */
  async begin(): Promise<RebuildState> {
    const { coordinator } = this.deps;
    await coordinator.mirrorClear();
    const state: RebuildState = {
      phase: 'copying',
      startedAt: this.now(),
      updatedAt: this.now(),
      // Rotation order: every feed gets its pass in turn.
      pendingFeeds: [...FEED_IDS],
      frontierId: null,
      copiedItems: 0,
      verification: null,
      failure: null,
      passInFlightAt: null,
      interruptedPasses: 0,
    };
    await coordinator.putRebuildState(state);
    return state;
  }

  /**
   * Advance the rebuild by one bounded pass. Safe to call
   * repeatedly: each call copies at most the cap, persists the
   * frontier after every chunk, and — when the last feed's copy
   * completes — runs the verification in the same call. A call
   * on a completed or failed rebuild is a no-op returning the
   * standing state.
   */
  async advance(): Promise<RebuildPassResult> {
    const { coordinator } = this.deps;
    let state = await coordinator.getRebuildState();
    if (!state) {
      state = await this.begin();
    }
    if (state.phase === 'complete' || state.phase === 'failed') {
      return { state, copiedThisPass: 0, done: true };
    }
    // A predecessor pass that died mid-flight (an isolate reset
    // records nothing — not even a failure) leaves its in-flight
    // stamp standing. Record the interruption before this pass
    // starts: the stall becomes observable state, and the copy
    // below resumes from the banked frontier.
    if (state.passInFlightAt != null) {
      state = {
        ...state,
        interruptedPasses: (state.interruptedPasses ?? 0) + 1,
        failure: 'pass-interrupted',
      };
    }
    state = { ...state, passInFlightAt: this.now(), updatedAt: this.now() };
    await coordinator.putRebuildState(state);
    try {
      if (state.phase === 'copying') {
        let copied = 0;
        while (state.pendingFeeds.length > 0 && copied < this.cap) {
          const feed = state.pendingFeeds[0]!;
          // One bounded chunk of the feed's durable items,
          // resuming strictly after the frontier — a chunk
          // boundary never re-copies or skips, and the whole
          // feed is never in memory at once.
          const page = await this.copyPage(
            feed,
            state.frontierId,
            Math.min(REBUILD_COPY_CHUNK, this.cap - copied),
          );
          for (const item of page.items) {
            await coordinator.mirrorPut(item);
            state.frontierId = item.id;
            copied++;
            state.copiedItems++;
          }
          if (page.exhausted) {
            // Feed fully copied: stamp the rebuild time and
            // rotate to the next. Coverage is NOT stamped here:
            // while the rebuild is in flight the mirror vouches
            // for nothing (the read paths refuse or answer
            // incomplete), and the coverage claim is made only
            // by the verification below, once the copy is proven
            // exact.
            const feedState = await coordinator.getMirrorState(feed);
            await coordinator.putMirrorState(feed, {
              ...feedState,
              lastRebuildAt: this.now(),
            });
            state.pendingFeeds = state.pendingFeeds.slice(1);
            state.frontierId = null;
          }
          // Bank the chunk: the frontier and count reached are
          // persisted NOW, so a pass that dies mid-flight leaves
          // its progress behind for the next pass to resume
          // from — not merely its starting point.
          state.updatedAt = this.now();
          await coordinator.putRebuildState(state);
        }
        state = { ...state, passInFlightAt: null, updatedAt: this.now() };
        if (state.pendingFeeds.length === 0) {
          state = { ...state, phase: 'verifying' };
          await coordinator.putRebuildState(state);
          return await this.verify(state);
        }
        await coordinator.putRebuildState(state);
        return { state, copiedThisPass: copied, done: false };
      }
      // phase === 'verifying' (a prior pass landed here without finishing)
      return await this.verify({ ...state, passInFlightAt: null });
    } catch (err) {
      const failed: RebuildState = {
        ...state,
        phase: 'failed',
        passInFlightAt: null,
        updatedAt: this.now(),
        failure: err instanceof Error ? err.name : 'unknown',
      };
      await coordinator.putRebuildState(failed);
      return { state: failed, copiedThisPass: 0, done: true };
    }
  }

  /**
   * One bounded chunk of one feed's durable items after the
   * frontier, plus whether the feed is exhausted. Pages the
   * store by keyset when the store can page (the production
   * path — the whole feed never enters memory); falls back to
   * the full listing for stores without paging (test doubles),
   * still chunking what the pass copies and banks.
   */
  private async copyPage(
    feed: FeedId,
    frontierId: string | null,
    want: number,
  ): Promise<{ items: CachedItem[]; exhausted: boolean }> {
    const { store, tenantId, accountId } = this.deps;
    if (store.listByAccountAfter) {
      const items = await store.listByAccountAfter(tenantId, accountId, feed, frontierId, want);
      return { items, exhausted: items.length < want };
    }
    const durable = (await store.listByAccount(tenantId, accountId, feed)).sort(
      (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    const remaining = durable.filter((item) => frontierId === null || item.id > frontierId);
    const items = remaining.slice(0, want);
    return { items, exhausted: items.length >= remaining.length };
  }

  /** One feed's durable (id, sourceUpdatedAt) pairs, paged in bounded chunks. */
  private async durablePairs(feed: FeedId): Promise<ItemPair[]> {
    const { store, tenantId, accountId } = this.deps;
    if (store.listByAccountAfter) {
      const out: ItemPair[] = [];
      let after: string | null = null;
      for (;;) {
        const page = await store.listByAccountAfter(tenantId, accountId, feed, after, VERIFY_PAGE);
        for (const item of page) out.push({ id: item.id, sourceUpdatedAt: item.sourceUpdatedAt });
        if (page.length < VERIFY_PAGE) return out;
        after = page[page.length - 1]!.id;
      }
    }
    const durable = await store.listByAccount(tenantId, accountId, feed);
    return durable.map((item) => ({ id: item.id, sourceUpdatedAt: item.sourceUpdatedAt }));
  }

  /**
   * The verification pass: per feed, the mirror must hold exactly
   * the durable set — same count, same (id, sourceUpdatedAt)
   * fingerprint. The verdict lands in each feed's mirror state
   * AND the rebuild record; only an all-feeds-ok verdict
   * completes the rebuild (and thereby unpauses the account).
   */
  private async verify(state: RebuildState): Promise<RebuildPassResult> {
    const { coordinator } = this.deps;
    let allOk = true;
    const details: string[] = [];
    for (const feed of FEED_IDS) {
      const durablePairs = await this.durablePairs(feed);
      const mirroredPairs = await coordinator.mirrorPairs(feed);
      const ok =
        durablePairs.length === mirroredPairs.length &&
        feedPairsHash(durablePairs) === feedPairsHash(mirroredPairs);
      if (!ok) {
        allOk = false;
        details.push(`${feed}: firestore=${durablePairs.length} mirror=${mirroredPairs.length}`);
      }
      const feedState = await coordinator.getMirrorState(feed);
      await coordinator.putMirrorState(feed, {
        ...feedState,
        // A verified wholesale copy vouches from the epoch: the
        // mirror holds every item Firestore holds for this feed,
        // so any watermark — a from-scratch consumer's 0
        // included — is covered. A failed feed keeps its null
        // coverage: it vouches for nothing.
        ...(ok ? { coverageStart: 0 } : {}),
        verification: {
          at: this.now(),
          ok,
          firestoreCount: durablePairs.length,
          mirrorCount: mirroredPairs.length,
        },
      });
    }
    const next: RebuildState = {
      ...state,
      phase: allOk ? 'complete' : 'failed',
      passInFlightAt: null,
      updatedAt: this.now(),
      verification: {
        at: this.now(),
        ok: allOk,
        detail: allOk ? 'mirror matches Firestore on every feed' : details.join('; '),
      },
      failure: allOk ? null : 'verification-mismatch',
    };
    await coordinator.putRebuildState(next);
    return { state: next, copiedThisPass: 0, done: true };
  }
}
