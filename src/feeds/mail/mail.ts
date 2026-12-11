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
 *    one poisoned ID must not block the account's cursor.
 *  - A stale historyId (404) triggers a BOUNDED re-baseline:
 *    messages.list with newer_than:30d reconciled against the cache
 *    in both directions (§9.3), then adoption of the newest
 *    historyId. Never a literal full-history re-sync.
 *  - Fetches are concurrency-capped (§3.1, throttle.ts).
 */

import type { CachedItem } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';
import { HistoryNotFoundError, type GmailClient, type GmailMessage, type WatchState } from './gmail-client.js';
import { MAX_FETCH_CONCURRENCY, mapWithConcurrency } from './throttle.js';

export const MAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'] as const;

/** The bounded re-baseline window query (§3.1, §9.3). */
export const REBASELINE_QUERY = 'newer_than:30d';

/** Renew a watch when it has less than this long left to live. */
export const WATCH_RENEWAL_MARGIN_MS = 24 * 60 * 60 * 1000;

export interface MailModuleDeps {
  client: GmailClient;
  store: TenantStore;
  coordinator: AccountCoordinator;
  /** The Pub/Sub topic the watch publishes to (operator wiring). */
  topicName: string;
  now?: () => number;
}

export class MailModule implements FeedModule {
  readonly id = 'mail' as const;
  readonly scopes = MAIL_SCOPES;
  private watchState: WatchState | null = null;
  private readonly now: () => number;

  constructor(private readonly deps: MailModuleDeps) {
    this.now = deps.now ?? Date.now;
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
   * and deletions; falls back to a bounded re-baseline on 404.
   */
  async sync(ctx: FeedContext): Promise<SyncResult> {
    const { coordinator, store, client } = this.deps;
    const cursors = await coordinator.getCursors();
    if (cursors.historyId === undefined) {
      return this.rebaseline(ctx);
    }
    let history;
    try {
      history = await client.historyList(cursors.historyId);
    } catch (err) {
      if (err instanceof HistoryNotFoundError) {
        return this.rebaseline(ctx);
      }
      throw err;
    }

    return coordinator.serialize(async () => {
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
        const fetched = await mapWithConcurrency(ids, MAX_FETCH_CONCURRENCY, (id) =>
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
        rebaselined: false,
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      };
    });
  }

  /**
   * Bounded re-baseline (§9.3): list the last 30 days, upsert what the
   * window contains, delete cached in-window items the source no
   * longer returns, and adopt the newest historyId. Items outside the
   * window are governed by the retention ceilings (§13.2).
   */
  async rebaseline(ctx: FeedContext): Promise<SyncResult> {
    const { coordinator, store, client } = this.deps;
    return coordinator.serialize(() => this.rebaselineLocked(ctx));
  }

  /**
   * Operator cursor re-baseline to NOW: adopt the mailbox's current
   * profile historyId as the sync cursor through the §8.3
   * re-baseline path, WITHOUT listing or fetching any messages and
   * without touching the cache. This is the fresh-start resume
   * primitive: after a long ingestion pause, the stored cursor
   * points at the start of the pause window, so the next ordinary
   * sync (or the §9.3 window re-baseline) would backfill it.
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

  private async rebaselineLocked(ctx: FeedContext): Promise<SyncResult> {
    const { coordinator, store, client } = this.deps;
    const listing = await client.messagesList(REBASELINE_QUERY);
    const liveIds = new Set(listing.messages.map((m) => m.id));

    let upserted = 0;
    const tombstonedIds: string[] = [];
    if (listing.messages.length > 0) {
      const ids = listing.messages.map((m) => m.id);
      // Per-message fetch under the cap, as in sync() — the cap
      // counts in-flight HTTP requests (see the note there).
      const fetched = await mapWithConcurrency(ids, MAX_FETCH_CONCURRENCY, (id) =>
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
    // Tombstones: listed a moment ago but already 404 at fetch —
    // the message is gone, so it is NOT live: removing it from
    // liveIds lets the reconcile below delete any cached in-window
    // copy, exactly as for a ghost the listing no longer returns.
    for (const id of tombstonedIds) liveIds.delete(id);

    const windowStart = this.now() - 30 * 24 * 60 * 60 * 1000;
    let deleted = 0;
    const cached = await store.listByAccount(ctx.tenantId, ctx.accountId, 'mail');
    for (const item of cached) {
      if (item.sourceCreatedAt >= windowStart && !liveIds.has(item.id)) {
        if (await store.deleteItem(ctx.tenantId, 'mail', item.id)) deleted++;
        await coordinator.applyChangeLocked({ kind: 'delete', item });
      }
    }

    await coordinator.recordTombstonesLocked(tombstonedIds);
    await coordinator.advanceCursorsLocked('mail', { historyId: listing.historyId }, { rebaseline: true });
    await coordinator.recordSyncSuccess();
    return {
      feed: 'mail' as const,
      upserted,
      deleted,
      rebaselined: true,
      ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
    };
  }
}
