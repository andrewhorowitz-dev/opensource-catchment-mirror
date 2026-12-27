/**
 * The mail feed module (spec §3.1) — Phase 1's feed.
 *
 * Mechanics implemented here, against the injected GmailClient:
 *  - Watch registration scoped to the INBOX, renewed before its
 *    7-day expiry (a daily renewal job calls ensureWatch).
 *  - Incremental sync via users.history.list from the stored
 *    historyId, fetching only new/changed messages; Gmail deletion
 *    and label events are applied as first-class sync operations (§9.2).
 *  - A message that 404s at fetch time (deleted or expunged between
 *    the history event and the fetch) is tombstoned — applied as a
 *    deletion and recorded on the coordinator — never an abort:
 *    one poisoned message must not block the account's cursor.
 *  - A stale historyId (404) triggers a bounded re-anchor
 *    (§9.3 as amended by the one-hour pull cap): the cursor is
 *    re-anchored one hour back and the pull covers only that
 *    hour. Never a literal full-history re-sync.
 *  - THE ONE-HOUR PULL CAP: no pull, on any path (push-triggered,
 *    hourly reconciliation, read fill, reset/recovery), ever
 *    reaches back more than one hour. When the stored cursor's
 *    position is more than an hour old, the sync re-anchors to
 *    one hour back instead of pulling the accumulated span; the
 *    skipped span is recorded on the result (SyncResult.skip)
 *    and the host audit-logs it (§8.3) — a miss is visible after
 *    the fact, never silent. The reset paths (no stored cursor,
 *    history 404) anchor the same way: a reset never lands the
 *    cursor older than one hour, by construction — the anchor is
 *    derived from the last hour's mail, or is the current
 *    profile historyId when the hour is empty.
 *  - Fetches are concurrency-capped (§3.1, throttle.ts).
 */

import type { CachedItem } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';
import { HistoryNotFoundError, type GmailClient, type GmailMessage, type HistoryRecord, type WatchState } from './gmail-client.js';
import { MAX_FETCH_CONCURRENCY, mapWithConcurrency } from './throttle.js';

export const MAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'] as const;

/**
 * The one-hour pull cap: the widest window any single pull may
 * cover, on any path. A cursor whose position is older than this
 * is never pulled from — the sync re-anchors to one hour back
 * and pulls only that hour. This is the DEFAULT; a deployment
 * overrides it with CM_CURSOR_MAX_AGE_HOURS (wired through
 * MailModuleDeps.maxPullWindowMs by the host).
 */
export const MAX_PULL_WINDOW_MS = 60 * 60 * 1000;

/** The listing query that bounds the anchor search to the pull window. */
export function anchorQueryFor(windowStartMs: number): string {
  return `after:${Math.floor(windowStartMs / 1000)}`;
}

/**
 * How many of the window's oldest listed messages to try when
 * deriving the anchor, walking from the oldest toward newer, in
 * case the oldest has already been expunged by the time it is
 * fetched. The walk is sequential single fetches — bounded and
 * cheap — and any anchor it lands on is inside the window.
 */
const ANCHOR_CANDIDATE_LIMIT = 10;

/** Renew a watch when it has less than this long left to live. */
export const WATCH_RENEWAL_MARGIN_MS = 24 * 60 * 60 * 1000;

/**
 * Fetch/write sub-batch size for one history window (Dec 26,
 * 2026): the fetch wave runs in chunks of this many messages,
 * and each chunk is written through before the next is
 * fetched, so the full payloads held at once stay bounded by
 * the chunk — never by the window (up to the 150-record pull
 * ceiling of format=full payloads, the retention half of the
 * isolate memory-limit kill).
 */
export const FETCH_WRITE_SUB_BATCH = 25;

export interface MailModuleDeps {
  client: GmailClient;
  store: TenantStore;
  coordinator: AccountCoordinator;
  /** The Pub/Sub topic the watch publishes to (operator wiring). */
  topicName: string;
  now?: () => number;
  /** The pull cap in ms; defaults to MAX_PULL_WINDOW_MS (one hour). */
  maxPullWindowMs?: number;
}

export class MailModule implements FeedModule {
  readonly id = 'mail' as const;
  readonly scopes = MAIL_SCOPES;
  private watchState: WatchState | null = null;
  private readonly now: () => number;
  private readonly maxPullWindowMs: number;

  constructor(private readonly deps: MailModuleDeps) {
    this.now = deps.now ?? Date.now;
    this.maxPullWindowMs = deps.maxPullWindowMs ?? MAX_PULL_WINDOW_MS;
  }

  /**
   * Register the INBOX watch if none is live, or renew it when it is
   * within the renewal margin of its 7-day expiry. Re-calling
   * users.watch replaces the registration (§3.1).
   */
  /** Stop the Gmail watch (revocation path, Compliance C-F4). */
  async stopWatch(): Promise<void> {
    await this.deps.client.stopWatch();
    this.watchState = null;
  }

  async ensureWatch(): Promise<WatchState> {
    if (
      this.watchState !== null &&
      this.watchState.expiration - this.now() > WATCH_RENEWAL_MARGIN_MS
    ) {
      return this.watchState;
    }
    this.watchState = await this.deps.client.watch(this.deps.topicName);
    // The watch's historyId is NEVER adopted as the sync cursor: the
    // cursor advances only through sync/re-baseline. Adopting it here
    // would silently skip the bounded re-baseline a fresh bind needs
    // (§9.3) — and, on renewal, any changes between the stored cursor
    // and the watch's current position.
    return this.watchState;
  }

  private toCachedItem(ctx: FeedContext, msg: GmailMessage): CachedItem {
    return {
      id: msg.id,
      tenantId: ctx.tenantId,
      accountId: ctx.accountId,
      feed: 'mail',
      ingestionClass: 'google',
      sourceCreatedAt: msg.internalDate,
      sourceUpdatedAt: msg.internalDate,
      payload: msg.payload,
    };
  }

  /**
   * Sync one account from its stored historyId. Applies adds, updates,
   * and deletions. Falls back to the one-hour re-anchor when the
   * stored cursor is gone, when Gmail 404s it, or when its position
   * is more than an hour old (the one-hour pull cap).
   */
  async sync(ctx: FeedContext): Promise<SyncResult> {
    const { client } = this.deps;
    const cursor = await this.consumeCursor(ctx);
    if (cursor.kind === 'rebaselined') return cursor.result;
    let history;
    try {
      history = await client.historyList(cursor.historyId);
    } catch (err) {
      if (err instanceof HistoryNotFoundError) {
        return this.rebaseline(ctx, cursor.historyId);
      }
      throw err;
    }

    return this.applyHistory(ctx, history, { rebaselined: false });
  }

  /**
   * Consume the stored cursor for a pull — the one place a stored
   * cursor is ever read in order to pull from it. The one-hour
   * pull cap is a PRECONDITION of consumption, enforced here
   * before the cursor is handed to any pull (§3.1): a cursor
   * whose position is more than the cap behind is never pulled
   * from — consumption re-anchors to one hour back instead, the
   * skip is recorded on the returned result (the host audit-logs
   * it, §8.3), and the caller pulls nothing this cycle. A missing
   * cursor takes the same re-anchor path as a reset. Shaping the
   * cap as this precondition — rather than a step a call path
   * reaches only when everything before it succeeded — is what
   * makes "no pull ever operates on a stale cursor" a property
   * of the consumption point itself (Dec 11, 2026).
   */
  private async consumeCursor(
    ctx: FeedContext,
  ): Promise<{ kind: 'pull'; historyId: string } | { kind: 'rebaselined'; result: SyncResult }> {
    const { coordinator } = this.deps;
    const cursors = await coordinator.getCursors();
    if (cursors.historyId === undefined) {
      return { kind: 'rebaselined', result: await this.rebaseline(ctx) };
    }
    // The one-hour pull cap is enforced against the cursor's
    // as-of stamp (the coordinator stamps every cursor write).
    // A cursor stored before stamps shipped carries none: adopt
    // it as current on first sight — this same call stamps it —
    // and pull normally. Every cursor written from then on
    // carries its stamp, so the adoption can only ever apply to
    // a pre-stamp cursor, never to a measurably stale one.
    let cursorAt = await coordinator.getHistoryIdAt();
    if (cursorAt === undefined) {
      await coordinator.advanceCursors('mail', { historyId: cursors.historyId });
      cursorAt = this.now();
    }
    if (this.now() - cursorAt > this.maxPullWindowMs) {
      return {
        kind: 'rebaselined',
        result: await this.reanchor(ctx, 'stale-cursor', cursors.historyId),
      };
    }
    return { kind: 'pull', historyId: cursors.historyId };
  }

  /**
   * Apply one history window: fetch the named messages, upsert
   * them, apply deletions (including fetch-time tombstones), and
   * advance the cursor to the window's end.
   */
  private async applyHistory(
    ctx: FeedContext,
    history: { records: HistoryRecord[]; historyId: string },
    opts: { rebaselined: boolean; skip?: SyncResult['skip'] },
  ): Promise<SyncResult> {
    const { coordinator } = this.deps;
    return coordinator.serialize(() => this.applyHistoryLocked(ctx, history, opts));
  }

  /** applyHistory without the lock — call ONLY inside serialize(). */
  private async applyHistoryLocked(
    ctx: FeedContext,
    history: { records: HistoryRecord[]; historyId: string },
    opts: { rebaselined: boolean; skip?: SyncResult['skip'] },
  ): Promise<SyncResult> {
    const { coordinator, store, client } = this.deps;
    let upserted = 0;
    let deleted = 0;
    const upsertIds = new Set<string>();
    const deleteIds = new Set<string>();
    for (const record of history.records) {
      for (const m of record.messagesAdded) upsertIds.add(m.id);
      for (const m of record.labelsChanged) upsertIds.add(m.id);
      for (const m of record.messagesDeleted) deleteIds.add(m.id);
    }

    const tombstonedIds: string[] = [];
    if (upsertIds.size > 0) {
      const ids = [...upsertIds];
      // Fetch under the concurrency cap (§3.1): the cap counts
      // in-flight HTTP requests, so it is applied per message —
      // chunking ids into batches of the cap and running the
      // batches concurrently under the same cap would multiply
      // out to cap² (100) requests in flight and trip Gmail's
      // per-user burst quota (403 rateLimitExceeded on the first
      // fetch wave — the second half of the Nov 30, 2026 fault).
      //
      // The wave runs in fetch/write sub-batches
      // (FETCH_WRITE_SUB_BATCH): fetch one sub-batch, write it
      // through, drop it, fetch the next — so retained full
      // payloads are bounded by the sub-batch, not the window
      // (Dec 26, 2026: retaining the whole window's payloads
      // until every fetch finished was half of the isolate
      // memory-limit kill, and it also meant an expired pull
      // kept a window's worth of writes queued behind it).
      for (let i = 0; i < ids.length; i += FETCH_WRITE_SUB_BATCH) {
        const subBatch = ids.slice(i, i + FETCH_WRITE_SUB_BATCH);
        const fetched = await mapWithConcurrency(subBatch, MAX_FETCH_CONCURRENCY, (id) =>
          client.getMessages([id]),
        );
        for (const result of fetched) {
          for (const msg of result.messages) {
            const item = this.toCachedItem(ctx, msg);
            await store.putItem(ctx.tenantId, item);
            await coordinator.applyChangeLocked({ kind: 'update', item });
            upserted++;
          }
          tombstonedIds.push(...result.notFoundIds);
        }
      }
    }
    // Tombstones: an ID the history window names but the source
    // now 404s was deleted or expunged between the history event
    // and the fetch. It is gone, so it takes the deletion path
    // below like any messagesDeleted ID — never an abort. Before
    // this, the fetch threw and the cursor never advanced, so
    // every later sync replayed the same window and died on the
    // same ID (the Dec 3, 2026 poison-message block).
    for (const id of tombstonedIds) deleteIds.add(id);
    for (const id of deleteIds) {
      if (await store.deleteItem(ctx.tenantId, 'mail', id)) deleted++;
      const existing = (await coordinator.getWindow('mail')).find((i) => i.id === id);
      if (existing) {
        await coordinator.applyChangeLocked({ kind: 'delete', item: existing });
      }
    }

    await coordinator.recordTombstonesLocked(tombstonedIds);
    await coordinator.advanceCursorsLocked('mail', { historyId: history.historyId });
    await coordinator.recordSyncSuccess();
    return {
      feed: 'mail' as const,
      upserted,
      deleted,
      rebaselined: opts.rebaselined,
      ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      ...(opts.skip ? { skip: opts.skip } : {}),
    };
  }

  /**
   * The reset path (§9.3 as amended by the one-hour pull cap):
   * entered when there is no stored cursor or Gmail 404s it.
   * A reset is a re-anchor — it lands at most one hour back, by
   * construction, exactly like a stale-cursor skip.
   */
  async rebaseline(ctx: FeedContext, oldHistoryId?: string): Promise<SyncResult> {
    return this.reanchor(ctx, 'reset', oldHistoryId);
  }

  /**
   * Re-anchor the cursor to one hour back and pull only that
   * hour. The span between the old cursor's position and the
   * window start is skipped — and recorded on the result's skip
   * field, which the host audit-logs (§8.3).
   */
  private async reanchor(
    ctx: FeedContext,
    reason: NonNullable<SyncResult['skip']>['reason'],
    oldHistoryId?: string,
  ): Promise<SyncResult> {
    const { coordinator } = this.deps;
    return coordinator.serialize(() => this.reanchorLocked(ctx, reason, oldHistoryId));
  }

  /** reanchor without the lock — call ONLY inside serialize(). */
  private async reanchorLocked(
    ctx: FeedContext,
    reason: NonNullable<SyncResult['skip']>['reason'],
    oldHistoryId?: string,
  ): Promise<SyncResult> {
    const { coordinator, client } = this.deps;
    const windowEnd = this.now();
    const windowStart = windowEnd - this.maxPullWindowMs;
    const anchor = await this.resolveHourAnchor(windowStart);
    const skip: SyncResult['skip'] = {
      reason,
      ...(oldHistoryId !== undefined ? { oldHistoryId } : {}),
      newHistoryId: anchor,
      windowStart,
      windowEnd,
    };
    await coordinator.advanceCursorsLocked('mail', { historyId: anchor }, { rebaseline: true });
    let history;
    try {
      history = await client.historyList(anchor);
    } catch (err) {
      if (err instanceof HistoryNotFoundError) {
        // The anchor was derived from live data a moment ago; if
        // Gmail still 404s it, fall back to the current profile
        // position — an empty pull, still recorded as a skip.
        const profile = await client.profileHistoryId();
        await coordinator.advanceCursorsLocked('mail', { historyId: profile }, { rebaseline: true });
        await coordinator.recordSyncSuccess();
        return {
          feed: 'mail' as const,
          upserted: 0,
          deleted: 0,
          rebaselined: true,
          skip: { ...skip, newHistoryId: profile },
        };
      }
      throw err;
    }
    return this.applyHistoryLocked(ctx, history, { rebaselined: true, skip });
  }

  /**
   * Derive the anchor for one hour back from Gmail data: list the
   * window's messages (bounded by the client's listing cap), walk
   * from the oldest toward newer until one resolves, and take the
   * position just before its historyId — so the pull that follows
   * covers that message's arrival and everything after it, and
   * nothing older than the window. When the hour is empty (or no
   * candidate resolves), the anchor is the current profile
   * historyId: the pull covers nothing, and the cursor is at now.
   */
  private async resolveHourAnchor(windowStart: number): Promise<string> {
    const { client } = this.deps;
    const listing = await client.messagesList(anchorQueryFor(windowStart));
    // messages.list returns newest first, so the window's oldest
    // messages are at the tail.
    const candidates = listing.messages.slice(-ANCHOR_CANDIDATE_LIMIT).reverse();
    for (const { id } of candidates) {
      const { messages } = await client.getMessages([id]);
      const found = messages[0];
      if (!found) continue;
      let h: bigint;
      try {
        h = BigInt(found.historyId);
      } catch {
        continue; // an unusable historyId on one candidate is not fatal
      }
      return (h > 0n ? h - 1n : h).toString();
    }
    return client.profileHistoryId();
  }

  /**
   * Operator cursor re-baseline to NOW: adopt the mailbox's current
   * profile historyId as the sync cursor through the §8.3
   * re-baseline path, WITHOUT listing or fetching any messages and
   * without touching the cache. This is the fresh-start resume
   * primitive: after a long ingestion pause, the stored cursor
   * points at the start of the pause window, so the next ordinary
   * sync (or the §9.3 re-anchor) would backfill it.
   * Adopting the current historyId first makes the next sync start
   * from this moment — it requests only what arrives afterwards.
   * Deliberately records no sync success/failure: no sync ran.
   */
  async rebaselineCursorToNow(): Promise<{ historyId: string }> {
    const { coordinator, client } = this.deps;
    const historyId = await client.profileHistoryId();
    await coordinator.advanceCursors('mail', { historyId }, { rebaseline: true });
    return { historyId };
  }

}
