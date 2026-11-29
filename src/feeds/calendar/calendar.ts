/**
 * The calendar feed module (spec §3.2) — Phase 2's feed.
 *
 * Mechanics encoded here:
 *  - Push notifications are headers-only. The initial `sync` handshake
 *    is answered 200 with NO parsing of any body (§3.2).
 *  - Notifications are hints only (§8.1): a notification says THAT a
 *    resource changed, never what to fetch; truth is pulled with the
 *    stored syncToken.
 *  - Incremental sync uses the per-calendar syncToken. A stale token
 *    (HTTP 410 Gone) triggers a bounded re-sync over a time window,
 *    adopting the final nextSyncToken.
 *  - Channel IDs are high-entropy bearer secrets, verified against the
 *    stored registration before anything is enqueued (§8.2). Unknown
 *    channels are treated as probing.
 */

import type { CachedItem } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';

export const CALENDAR_SCOPES = ['https://www.googleapis.com/auth/calendar.readonly'] as const;

export class SyncTokenGoneError extends Error {
  constructor() {
    super('syncToken is no longer valid (410 Gone): a bounded re-sync is required');
    this.name = 'SyncTokenGoneError';
  }
}

export interface CalendarEvent {
  id: string;
  calendarId: string;
  status: 'confirmed' | 'cancelled';
  updated: number;
  start: number;
  end: number;
  payload: unknown;
}

export interface CalendarClient {
  /** One incremental page. Throws SyncTokenGoneError on 410. */
  eventsList(
    calendarId: string,
    syncToken: string,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }>;
  /** Bounded full listing over a time window, for re-sync after 410. */
  eventsListWindow(
    calendarId: string,
    timeMin: number,
    timeMax: number,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }>;
}

export interface ChannelRegistration {
  channelId: string;
  resourceId: string;
  calendarId: string;
  /** Epoch ms when the channel expires (TTL at most ~30 days, §3.2). */
  expiration: number;
}

export type NotificationVerdict =
  | { action: 'ack-handshake' }
  | { action: 'enqueue-sync'; calendarId: string }
  | { action: 'reject-probing' };

/** The bounded re-sync window after a 410: ±30 days around now. */
export const RESYNC_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

export class CalendarModule implements FeedModule {
  readonly id = 'calendar' as const;
  readonly scopes = CALENDAR_SCOPES;

  constructor(
    private readonly deps: {
      client: CalendarClient;
      store: TenantStore;
      coordinator: AccountCoordinator;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  /**
   * Handle a push notification. The `sync` handshake is acked without
   * parsing; other notifications are verified against the stored
   * channel registration before a sync is enqueued.
   */
  handleNotification(
    headers: { channelId?: string; resourceId?: string; resourceState?: string },
    registration: ChannelRegistration | undefined,
  ): NotificationVerdict {
    if (headers.resourceState === 'sync') {
      return { action: 'ack-handshake' };
    }
    if (
      registration === undefined ||
      headers.channelId !== registration.channelId ||
      headers.resourceId !== registration.resourceId
    ) {
      return { action: 'reject-probing' };
    }
    return { action: 'enqueue-sync', calendarId: registration.calendarId };
  }

  private toCachedItem(ctx: FeedContext, ev: CalendarEvent): CachedItem {
    return {
      id: ev.id,
      tenantId: ctx.tenantId,
      accountId: ctx.accountId,
      feed: 'calendar',
      ingestionClass: 'google',
      sourceCreatedAt: ev.start,
      sourceUpdatedAt: ev.updated,
      sourceEndAt: ev.end,
      payload: ev.payload,
    };
  }

  /** Sync one calendar for one account, handling 410 via bounded re-sync. */
  async syncCalendar(ctx: FeedContext, calendarId: string, syncToken: string): Promise<SyncResult> {
    const { client, store, coordinator } = this.deps;
    let page: { events: CalendarEvent[]; nextSyncToken: string };
    let rebaselined = false;
    try {
      page = await client.eventsList(calendarId, syncToken);
    } catch (err) {
      if (!(err instanceof SyncTokenGoneError)) throw err;
      const now = this.now();
      page = await client.eventsListWindow(calendarId, now - RESYNC_WINDOW_MS, now + RESYNC_WINDOW_MS);
      rebaselined = true;
    }

    let upserted = 0;
    let deleted = 0;
    for (const ev of page.events) {
      if (ev.status === 'cancelled') {
        // Deletion propagation (§9.2): cancelled events leave the cache.
        if (await store.deleteItem(ctx.tenantId, 'calendar', ev.id)) deleted++;
        continue;
      }
      const item = this.toCachedItem(ctx, ev);
      await store.putItem(ctx.tenantId, item);
      upserted++;
    }
    await coordinator.advanceCursors('calendar', { syncToken: page.nextSyncToken }, { rebaseline: rebaselined });
    await coordinator.recordSyncSuccess();
    return { feed: 'calendar', upserted, deleted, rebaselined };
  }
}
