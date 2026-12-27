import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import {
  CalendarModule,
  SyncTokenGoneError,
  type CalendarClient,
  type ChannelRegistration,
} from '../src/feeds/calendar/calendar.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';
import { TasksModule, type TasksClient } from '../src/feeds/tasks/tasks.js';
import {
  NotesModule,
  PageTokenStaleError,
  type DriveClient,
} from '../src/feeds/notes/notes.js';
import { makeItem, NOW } from './helpers.js';

const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };

function coordinator() {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
}

describe('calendar module', () => {
  const registration: ChannelRegistration = {
    channelId: 'chan-abc',
    resourceId: 'res-1',
    calendarId: 'cal-1',
    expiration: NOW + 30 * 24 * 60 * 60 * 1000,
  };

  function stubClient(overrides: Partial<CalendarClient> = {}): CalendarClient {
    return {
      calendarList: async () => [{ id: 'cal-1', primary: true }],
      eventsList: async () => ({ events: [], nextSyncToken: 't' }),
      eventsListWindow: async () => ({ events: [], nextSyncToken: 't' }),
      watch: async () => ({ resourceId: 'res-1', expiration: NOW + 30 * 24 * 60 * 60 * 1000 }),
      stopChannel: async () => {},
      ...overrides,
    };
  }

  function calendarModule(client: CalendarClient) {
    const store = new InMemoryTenantStore();
    return new CalendarModule({
      client,
      store,
      stateStore: new InMemoryCalendarStateStore(),
      coordinator: coordinator(),
      mirrorIds: async (feed) =>
        (await store.listByAccount('tenant-1', 'sub-123', feed)).map((item) => item.id),
      mirrorGet: async (feed, id) => store.getItem('tenant-1', feed, id),
      now: () => NOW,
    });
  }

  it('acks the initial sync handshake without parsing or enqueueing', () => {
    const mod = calendarModule(stubClient());
    expect(mod.handleNotification({ resourceState: 'sync' }, undefined)).toEqual({
      action: 'ack-handshake',
    });
  });

  it('rejects notifications from unknown channels as probing', () => {
    const mod = calendarModule(stubClient());
    expect(
      mod.handleNotification({ channelId: 'forged', resourceId: 'res-1', resourceState: 'exists' }, registration),
    ).toEqual({ action: 'reject-probing' });
    expect(
      mod.handleNotification({ channelId: 'chan-abc', resourceId: 'res-1', resourceState: 'exists' }, undefined),
    ).toEqual({ action: 'reject-probing' });
  });

  it('enqueues a sync for a verified channel notification', () => {
    const mod = calendarModule(stubClient());
    expect(
      mod.handleNotification({ channelId: 'chan-abc', resourceId: 'res-1', resourceState: 'exists' }, registration),
    ).toEqual({ action: 'enqueue-sync', calendarId: 'cal-1' });
  });

  it('a stale syncToken (410) triggers a bounded re-sync and cancelled events land as tombstones', async () => {
    const store = new InMemoryTenantStore();
    const stateStore = new InMemoryCalendarStateStore();
    // A live copy of the event is already cached under its
    // composite ID, and the calendar's stored token has gone stale.
    await store.putItem('tenant-1', makeItem('calendar', { id: 'cal-1:ev-gone' }));
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-1',
      syncToken: 'stale-token',
    });
    const client = stubClient({
      eventsList: async () => {
        throw new SyncTokenGoneError();
      },
      eventsListWindow: async () => ({
        events: [
          {
            id: 'ev-gone',
            calendarId: 'cal-1',
            status: 'cancelled' as const,
            updated: NOW,
            start: NOW,
            end: NOW + 3600_000,
            payload: { id: 'ev-gone', status: 'cancelled', summary: 'Secret title', description: 'private notes' },
          },
          { id: 'ev-live', calendarId: 'cal-1', status: 'confirmed' as const, updated: NOW, start: NOW, end: NOW + 3600_000, payload: {} },
        ],
        nextSyncToken: 'fresh-token',
      }),
    });
    const mod = new CalendarModule({ client, store, stateStore, coordinator: coordinator(), mirrorIds: async (feed) => (await store.listByAccount('tenant-1', 'sub-123', feed)).map((item) => item.id), mirrorGet: async (feed, id) => store.getItem('tenant-1', feed, id), now: () => NOW });
    const { result } = await mod.syncCalendar(CTX, 'cal-1');
    expect(result).toEqual({
      feed: 'calendar',
      upserted: 1,
      deleted: 0,
      rebaselined: true,
      tombstonedIds: ['ev-gone'],
    });
    // The cancelled event's cached copy is REPLACED by a
    // content-free tombstone: the deletion is recorded, and no
    // title, description, or other content survives in the cache.
    const tombstone = await store.getItem('tenant-1', 'calendar', 'cal-1:ev-gone');
    expect(tombstone).toBeDefined();
    expect((tombstone?.payload as { status?: string }).status).toBe('cancelled');
    expect(JSON.stringify(tombstone?.payload)).not.toContain('Secret title');
    expect(JSON.stringify(tombstone?.payload)).not.toContain('private notes');
    expect(await store.getItem('tenant-1', 'calendar', 'cal-1:ev-live')).toBeDefined();
    // The re-sync adopted the window listing's final syncToken.
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(state?.syncToken).toBe('fresh-token');
  });
});

describe('tasks module', () => {
  it('polls with showDeleted=true and applies deletions (no ghosts)', async () => {
    const store = new InMemoryTenantStore();
    await store.putItem('tenant-1', makeItem('tasks', { id: 'ghost-task' }));
    let seenOpts: { updatedMin: string; showDeleted: boolean } | undefined;
    const client: TasksClient = {
      listTasks: async (opts) => {
        seenOpts = opts;
        return {
          tasks: [
            { id: 'ghost-task', title: 'deleted elsewhere', updated: NOW, deleted: true, payload: {} },
            { id: 'kept-task', title: 'still here', updated: NOW, payload: {} },
          ],
        };
      },
    };
    const mod = new TasksModule({ client, store, coordinator: coordinator(), now: () => NOW });
    const result = await mod.poll(CTX, '2026-11-29T00:00:00.000Z');
    expect(seenOpts?.showDeleted).toBe(true);
    expect(result).toEqual({ feed: 'tasks', upserted: 1, deleted: 1, rebaselined: false });
    expect(await store.getItem('tenant-1', 'tasks', 'ghost-task')).toBeUndefined();
    expect(await store.getItem('tenant-1', 'tasks', 'kept-task')).toBeDefined();
  });
});

describe('notes module', () => {
  it('filters Drive changes to the notes corpus and propagates removals', async () => {
    const store = new InMemoryTenantStore();
    await store.putItem('tenant-1', makeItem('notes', { id: 'note-gone' }));
    const client: DriveClient = {
      changesList: async () => ({
        changes: [
          { fileId: 'sheet-1', removed: false, file: { id: 'sheet-1', mimeType: 'application/vnd.google-apps.spreadsheet', createdTime: NOW, modifiedTime: NOW, payload: {} } },
          { fileId: 'doc-1', removed: false, file: { id: 'doc-1', mimeType: 'application/vnd.google-apps.document', createdTime: NOW, modifiedTime: NOW, payload: {} } },
          { fileId: 'note-gone', removed: true },
        ],
        newStartPageToken: 'tok-2',
      }),
      getStartPageToken: async () => 'tok-fresh',
    };
    const mod = new NotesModule({ client, store, coordinator: coordinator() });
    const result = await mod.sync(CTX, 'tok-1');
    expect(result.upserted).toBe(1);
    expect(result.deleted).toBe(1);
    expect(await store.getItem('tenant-1', 'notes', 'doc-1')).toBeDefined();
    expect(await store.getItem('tenant-1', 'notes', 'sheet-1')).toBeUndefined();
    expect(await store.getItem('tenant-1', 'notes', 'note-gone')).toBeUndefined();
  });

  it('a stale startPageToken (410) fetches a fresh token and flags the delta audit', async () => {
    let tokenCalls = 0;
    const client: DriveClient = {
      changesList: async (token: string) => {
        if (token === 'stale') throw new PageTokenStaleError();
        return { changes: [], newStartPageToken: 'tok-3' };
      },
      getStartPageToken: async () => {
        tokenCalls++;
        return 'tok-fresh';
      },
    };
    const mod = new NotesModule({ client, store: new InMemoryTenantStore(), coordinator: coordinator() });
    const result = await mod.sync(CTX, 'stale');
    expect(tokenCalls).toBe(1);
    expect(result.auditRequired).toBe(true);
    expect(result.rebaselined).toBe(true);
  });
});
