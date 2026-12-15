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
 */

import { FEED_IDS, type AccountId, type CachedItem, type FeedId, type TenantId } from './types.js';
import type { AccountCoordinator, RebuildState } from './coordinator.js';
import type { TenantStore } from '../store/firestore.js';

/** Default per-pass item cap for a rebuild copy pass. */
export const REBUILD_PASS_ITEM_CAP = 250;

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

/** A stable content hash over a feed's (id, sourceUpdatedAt) set. */
export function feedSetHash(items: readonly CachedItem[]): string {
  const pairs = items
    .map((i) => `${i.id}@${i.sourceUpdatedAt}`)
    .sort((a, b) => a.localeCompare(b));
  // FNV-1a over the joined pairs — a comparison fingerprint, not
  // a security hash; equality is all it is ever asked to decide.
  let hash = 0x811c9dc5;
  const text = pairs.join('|');
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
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
    };
    await coordinator.putRebuildState(state);
    return state;
  }

  /**
   * Advance the rebuild by one bounded pass. Safe to call
   * repeatedly: each call copies at most the cap, persists the
   * frontier, and — when the last feed's copy completes — runs
   * the verification in the same call. A call on a completed or
   * failed rebuild is a no-op returning the standing state.
   */
  async advance(): Promise<RebuildPassResult> {
    const { coordinator, store, tenantId, accountId } = this.deps;
    let state = await coordinator.getRebuildState();
    if (!state) {
      state = await this.begin();
    }
    if (state.phase === 'complete' || state.phase === 'failed') {
      return { state, copiedThisPass: 0, done: true };
    }
    try {
      if (state.phase === 'copying') {
        let copied = 0;
        while (state.pendingFeeds.length > 0 && copied < this.cap) {
          const feed = state.pendingFeeds[0]!;
          // The feed's durable items, in ID order — the frontier
          // resumes strictly after the last copied ID, so a pass
          // boundary never re-copies or skips.
          const durable = (await store.listByAccount(tenantId, accountId, feed)).sort(
            (a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
          );
          const remaining = durable.filter(
            (item) => state.frontierId === null || item.id > state.frontierId,
          );
          const slice = remaining.slice(0, this.cap - copied);
          for (const item of slice) {
            await coordinator.mirrorPut(item);
            state.frontierId = item.id;
            copied++;
            state.copiedItems++;
          }
          if (slice.length < remaining.length) break; // cap reached mid-feed
          // Feed fully copied: stamp the rebuild time and rotate
          // to the next. Coverage is NOT stamped here: while the
          // rebuild is in flight the mirror vouches for nothing
          // (the read paths refuse or answer incomplete), and
          // the coverage claim is made only by the verification
          // below, once the copy is proven exact.
          const feedState = await coordinator.getMirrorState(feed);
          await coordinator.putMirrorState(feed, {
            ...feedState,
            lastRebuildAt: this.now(),
          });
          state.pendingFeeds = state.pendingFeeds.slice(1);
          state.frontierId = null;
        }
        state.updatedAt = this.now();
        if (state.pendingFeeds.length === 0) {
          state.phase = 'verifying';
          await coordinator.putRebuildState(state);
          return await this.verify(state);
        }
        await coordinator.putRebuildState(state);
        return { state, copiedThisPass: copied, done: false };
      }
      // phase === 'verifying' (a prior pass landed here without finishing)
      return await this.verify(state);
    } catch (err) {
      const failed: RebuildState = {
        ...state,
        phase: 'failed',
        updatedAt: this.now(),
        failure: err instanceof Error ? err.name : 'unknown',
      };
      await coordinator.putRebuildState(failed);
      return { state: failed, copiedThisPass: 0, done: true };
    }
  }

  /**
   * The verification pass: per feed, the mirror must hold exactly
   * the durable set — same count, same (id, sourceUpdatedAt)
   * fingerprint. The verdict lands in each feed's mirror state
   * AND the rebuild record; only an all-feeds-ok verdict
   * completes the rebuild (and thereby unpauses the account).
   */
  private async verify(state: RebuildState): Promise<RebuildPassResult> {
    const { coordinator, store, tenantId, accountId } = this.deps;
    let allOk = true;
    const details: string[] = [];
    for (const feed of FEED_IDS) {
      const durable = await store.listByAccount(tenantId, accountId, feed);
      const mirrored = await coordinator.mirrorList(feed);
      const ok =
        durable.length === mirrored.length && feedSetHash(durable) === feedSetHash(mirrored);
      if (!ok) {
        allOk = false;
        details.push(`${feed}: firestore=${durable.length} mirror=${mirrored.length}`);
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
          firestoreCount: durable.length,
          mirrorCount: mirrored.length,
        },
      });
    }
    const next: RebuildState = {
      ...state,
      phase: allOk ? 'complete' : 'failed',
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
