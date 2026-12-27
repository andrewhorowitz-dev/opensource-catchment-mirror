/**
 * Calendar module behavior (Phase 2, spec §3.2): calendar
 * selection, per-calendar sync state, the initial window sync,
 * incremental pulls, channel registration/renewal/stop, and
 * per-calendar failure isolation.
 */

import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';
import {
  CalendarModule,
  PushNotSupportedError,
  SyncTokenGoneError,
  classifyCalendar,
  type CalendarClient,
  type CalendarEvent,
} from '../src/feeds/calendar/calendar.js';
import type { CachedItem } from '../src/core/types.js';
import { NOW } from './helpers.js';

const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };
const DAY = 24 * 60 * 60 * 1000;

function coordinator() {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
}

function ev(id: string, calendarId: string, overrides: Partial<CalendarEvent> = {}): CalendarEvent {
  return {
    id,
    calendarId,
    status: 'confirmed',
    updated: NOW,
    start: NOW + DAY,
    end: NOW + DAY + 3600_000,
    payload: { id, summary: `event ${id}` },
    ...overrides,
  };
}

function stubClient(overrides: Partial<CalendarClient> = {}): CalendarClient {
  return {
    calendarList: async () => [{ id: 'cal-primary', primary: true, summary: 'Main' }],
    eventsList: async () => ({ events: [], nextSyncToken: 'tok-next' }),
    eventsListWindow: async () => ({ events: [], nextSyncToken: 'tok-window' }),
    watch: async () => ({ resourceId: 'res-new', expiration: NOW + 30 * DAY }),
    stopChannel: async () => {},
    ...overrides,
  };
}

function makeModule(
  client: CalendarClient,
  extra: { excludedCalendarNames?: string[]; noPushCalendarNames?: string[]; windowBackMs?: number; windowForwardMs?: number; feedState?: 'on' | 'hold' | 'off'; passMaxCalendars?: number; includedCalendarIds?: readonly string[] | (() => Promise<readonly string[] | undefined>) } = {},
) {
  const store = new InMemoryTenantStore();
  const stateStore = new InMemoryCalendarStateStore();
  const mod = new CalendarModule({
    client,
    store,
    stateStore,
    coordinator: coordinator(),
    mirrorIds: async (feed) =>
      (await store.listByAccount('tenant-1', 'sub-123', feed)).map((item) => item.id),
    mirrorGet: async (feed, id) => store.getItem('tenant-1', feed, id),
    now: () => NOW,
    newChannelId: () => 'chan-fixed',
    ...(extra.excludedCalendarNames ? { excludedCalendarNames: extra.excludedCalendarNames } : {}),
    ...(extra.noPushCalendarNames ? { noPushCalendarNames: extra.noPushCalendarNames } : {}),
    ...(extra.windowBackMs !== undefined ? { windowBackMs: extra.windowBackMs } : {}),
    ...(extra.windowForwardMs !== undefined ? { windowForwardMs: extra.windowForwardMs } : {}),
    ...(extra.feedState ? { feedState: extra.feedState } : {}),
    ...(extra.passMaxCalendars !== undefined ? { passMaxCalendars: extra.passMaxCalendars } : {}),
    ...(extra.includedCalendarIds !== undefined ? { includedCalendarIds: extra.includedCalendarIds } : {}),
  });
  return { mod, store, stateStore };
}

describe('calendar module sync', () => {
  it('an initial sync with no stored token uses the window listing and adopts its token', async () => {
    let windowArgs: { timeMin: number; timeMax: number } | undefined;
    const client = stubClient({
      eventsList: async () => {
        throw new Error('eventsList must not run without a stored token');
      },
      eventsListWindow: async (calendarId, timeMin, timeMax) => {
        windowArgs = { timeMin, timeMax };
        return { events: [ev('e1', calendarId)], nextSyncToken: 'tok-window' };
      },
    });
    const { mod, store, stateStore } = makeModule(client);
    const sync = await mod.syncCalendar(CTX, 'cal-primary');
    expect(sync.result).toEqual({ feed: 'calendar', upserted: 1, deleted: 0, rebaselined: true });
    expect(sync.rebaselineReason).toBe('initial');
    // The window is bounded: 30 days either side of now (§3.2).
    expect(windowArgs).toEqual({ timeMin: NOW - 30 * DAY, timeMax: NOW + 30 * DAY });
    expect(await store.getItem('tenant-1', 'calendar', 'cal-primary:e1')).toBeDefined();
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-primary');
    expect(state?.syncToken).toBe('tok-window');
  });

  it('a window sync honors the configured back and forward edges', async () => {
    let windowArgs: { timeMin: number; timeMax: number } | undefined;
    const client = stubClient({
      eventsListWindow: async (_calendarId, timeMin, timeMax) => {
        windowArgs = { timeMin, timeMax };
        return { events: [], nextSyncToken: 'tok-window' };
      },
    });
    const { mod } = makeModule(client, { windowBackMs: 30 * DAY, windowForwardMs: 365 * DAY });
    const sync = await mod.syncCalendar(CTX, 'cal-primary');
    expect(sync.rebaselineReason).toBe('initial');
    // Andrew's setting (Dec 12, 2026): 30 days back, up to a year forward.
    expect(windowArgs).toEqual({ timeMin: NOW - 30 * DAY, timeMax: NOW + 365 * DAY });
  });

  it('a 410 re-sync uses the configured window too', async () => {
    let windowArgs: { timeMin: number; timeMax: number } | undefined;
    const client = stubClient({
      eventsList: async () => {
        throw new SyncTokenGoneError();
      },
      eventsListWindow: async (_calendarId, timeMin, timeMax) => {
        windowArgs = { timeMin, timeMax };
        return { events: [], nextSyncToken: 'tok-fresh' };
      },
    });
    const { mod, stateStore } = makeModule(client, {
      windowBackMs: 10 * DAY,
      windowForwardMs: 90 * DAY,
    });
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-primary',
      syncToken: 'tok-stale',
    });
    const sync = await mod.syncCalendar(CTX, 'cal-primary');
    expect(sync.rebaselined).toBe(true);
    expect(sync.rebaselineReason).toBe('sync-token-gone');
    expect(windowArgs).toEqual({ timeMin: NOW - 10 * DAY, timeMax: NOW + 90 * DAY });
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-primary');
    expect(state?.syncToken).toBe('tok-fresh');
  });

  it('an incremental sync uses the stored token and applies updates', async () => {
    let seenToken: string | undefined;
    const client = stubClient({
      eventsList: async (_calendarId, syncToken) => {
        seenToken = syncToken;
        return { events: [ev('e1', 'cal-primary')], nextSyncToken: 'tok-2' };
      },
      eventsListWindow: async () => {
        throw new Error('window listing must not run when a token exists');
      },
    });
    const { mod, stateStore } = makeModule(client);
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-primary',
      syncToken: 'tok-1',
    });
    const sync = await mod.syncCalendar(CTX, 'cal-primary');
    expect(seenToken).toBe('tok-1');
    expect(sync.result).toEqual({ feed: 'calendar', upserted: 1, deleted: 0, rebaselined: false });
    expect(sync.rebaselineReason).toBeUndefined();
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-primary');
    expect(state?.syncToken).toBe('tok-2');
  });

  it('one calendar failing does not stop the others, and the failure still surfaces', async () => {
    const client = stubClient({
      calendarList: async () => [
        { id: 'cal-primary', primary: true, summary: 'Main' },
        { id: 'cal-other', primary: false, summary: 'Other' },
      ],
      eventsListWindow: async (calendarId) => {
        if (calendarId === 'cal-primary') throw new Error('primary exploded');
        return { events: [ev('e9', calendarId)], nextSyncToken: 't' };
      },
    });
    const { mod, store } = makeModule(client);
    await expect(mod.syncAccount(CTX)).rejects.toThrow('primary exploded');
    expect(await store.getItem('tenant-1', 'calendar', 'cal-other:e9')).toBeDefined();
  });
});

describe('calendar selection (Dec 15, 2026)', () => {
  const RICH_LIST = [
    { id: 'cal-primary', primary: true, summary: 'Main', accessRole: 'owner' },
    { id: 'cal-family', primary: false, summary: 'Family', accessRole: 'owner' },
    { id: 'cal-shared', primary: false, summary: 'Shared', accessRole: 'writer' },
    { id: 'cal-bands', primary: false, summary: 'WOHS Bands', accessRole: 'reader' },
    { id: 'cal-holidays', primary: false, summary: 'Holidays', accessRole: 'freeBusyReader' },
  ];
  const ALL_IDS = ['cal-bands', 'cal-family', 'cal-holidays', 'cal-primary', 'cal-shared'];

  function richClient(synced: string[]) {
    return stubClient({
      calendarList: async () => RICH_LIST,
      eventsListWindow: async (calendarId) => {
        synced.push(calendarId);
        return { events: [], nextSyncToken: 't' };
      },
    });
  }

  it('selects every calendar on the list, read-only reference calendars included', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(richClient(synced), { passMaxCalendars: 99 });
    const outcome = await mod.syncAccount(CTX);
    expect(synced.sort()).toEqual(ALL_IDS);
    expect(outcome.selectionWarnings).toBeUndefined();
  });

  it('an exclusion by name removes the named calendar', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(richClient(synced), { excludedCalendarNames: ['Family'], passMaxCalendars: 99 });
    const outcome = await mod.syncAccount(CTX);
    expect(synced.sort()).toEqual(['cal-bands', 'cal-holidays', 'cal-primary', 'cal-shared']);
    expect(outcome.selectionWarnings).toBeUndefined();
  });

  it('exclusion names match trimmed and case-insensitively', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(richClient(synced), { excludedCalendarNames: [' family '], passMaxCalendars: 99 });
    await mod.syncAccount(CTX);
    expect(synced.sort()).toEqual(['cal-bands', 'cal-holidays', 'cal-primary', 'cal-shared']);
  });

  it('naming the primary in the exclusions is ignored, and the guard reports itself', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(richClient(synced), { excludedCalendarNames: ['Main'] });
    const outcome = await mod.syncAccount(CTX);
    expect(synced).toContain('cal-primary');
    expect(outcome.selectionWarnings).toEqual([
      { kind: 'primary-exclusion-ignored', name: 'Main', calendarId: 'cal-primary' },
    ]);
  });

  it('an exclusion by name removes a read-only reference calendar too', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(richClient(synced), { excludedCalendarNames: ['WOHS Bands'], passMaxCalendars: 99 });
    const outcome = await mod.syncAccount(CTX);
    expect(synced.sort()).toEqual(['cal-family', 'cal-holidays', 'cal-primary', 'cal-shared']);
    expect(outcome.selectionWarnings).toBeUndefined();
  });

  it('an exclusion naming no calendar at all reports as unmatched', async () => {
    const { mod } = makeModule(richClient([]), { excludedCalendarNames: ['Famly'] });
    const outcome = await mod.syncAccount(CTX);
    expect(outcome.selectionWarnings).toEqual([{ kind: 'exclusion-unmatched', name: 'Famly' }]);
  });

  it('planSelection resolves names against the list it is handed, on every call', () => {
    const { mod } = makeModule(stubClient(), { excludedCalendarNames: ['Family'] });
    const before = mod.planSelection(RICH_LIST);
    expect(before.selected.map((e) => e.id).sort()).toEqual([
      'cal-bands',
      'cal-holidays',
      'cal-primary',
      'cal-shared',
    ]);
    // A rename on the account is picked up by the next pass: the
    // same configured name now matches nothing and reports.
    const renamed = RICH_LIST.map((e) => (e.id === 'cal-family' ? { ...e, summary: 'Household' } : e));
    const after = mod.planSelection(renamed);
    expect(after.selected.map((e) => e.id).sort()).toEqual(ALL_IDS);
    expect(after.warnings).toEqual([{ kind: 'exclusion-unmatched', name: 'Family' }]);
  });

  it('calendarCoverage reports every calendar with its effective status', async () => {
    const { mod } = makeModule(richClient([]), { excludedCalendarNames: ['Family', 'Nope'] });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.calendars).toEqual([
      { calendarId: 'cal-primary', name: 'Main', accessRole: 'owner', accessClass: 'writable', primary: true, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'included-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
      { calendarId: 'cal-family', name: 'Family', accessRole: 'owner', accessClass: 'writable', primary: false, status: 'excluded', coverageStatus: 'excluded', classDisposition: 'included-by-class', pushStatus: 'not-collected', cachedEventCount: 0, pushUnsupported: false },
      { calendarId: 'cal-shared', name: 'Shared', accessRole: 'writer', accessClass: 'writable', primary: false, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'included-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
      { calendarId: 'cal-bands', name: 'WOHS Bands', accessRole: 'reader', accessClass: 'shared-read', primary: false, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'included-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
      { calendarId: 'cal-holidays', name: 'Holidays', accessRole: 'freeBusyReader', accessClass: 'reference', primary: false, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'skipped-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
    ]);
    expect(coverage.warnings).toEqual([{ kind: 'exclusion-unmatched', name: 'Nope' }]);
  });

  it('calendarCoverage counts cached events by streaming the mirror one item at a time', async () => {
    // The Dec 26, 2026 streaming contract: coverage enumerates
    // ids, then reads ONE item per id — never a whole-feed
    // payload array (the unbounded enumeration is the isolate
    // memory-limit kill).
    const items = new Map<string, CachedItem>();
    const seed = (id: string, status?: string) =>
      items.set(id, {
        id,
        tenantId: 'tenant-1',
        accountId: 'sub-123',
        feed: 'calendar',
        ingestionClass: 'google',
        sourceCreatedAt: NOW,
        sourceUpdatedAt: NOW,
        payload: status === undefined ? {} : { status },
      });
    seed('cal-primary:ev1', 'confirmed');
    seed('cal-primary:ev2', 'cancelled');
    seed('cal-primary:ev3');
    seed('cal-shared:ev1', 'confirmed');
    const getCalls: string[] = [];
    const mod = new CalendarModule({
      client: stubClient({
        calendarList: async () => [
          { id: 'cal-primary', primary: true, summary: 'Main' },
          { id: 'cal-shared', primary: false, summary: 'Shared' },
        ],
      }),
      store: new InMemoryTenantStore(),
      stateStore: new InMemoryCalendarStateStore(),
      coordinator: coordinator(),
      mirrorIds: async () => [...items.keys()],
      mirrorGet: async (_feed, id) => {
        getCalls.push(id);
        return items.get(id);
      },
      now: () => NOW,
      newChannelId: () => 'chan-fixed',
    });
    const coverage = await mod.calendarCoverage(CTX);
    const counts = new Map(coverage.calendars.map((c) => [c.calendarId, c.cachedEventCount]));
    // Tombstones (cancelled) are not events; the rest count.
    expect(counts.get('cal-primary')).toBe(2);
    expect(counts.get('cal-shared')).toBe(1);
    // Exactly one read per enumerated id — the streaming shape.
    expect(getCalls.sort()).toEqual([...items.keys()].sort());
  });

  it('calendarCoverage reports not-collecting for selected calendars when the feed state is off', async () => {
    const { mod } = makeModule(richClient([]), { excludedCalendarNames: ['Family'], feedState: 'off' });
    const coverage = await mod.calendarCoverage(CTX);
    // 'mirrored' must be impossible for an off feed: selection
    // still applies (Family stays excluded), but nothing the
    // feed would collect may claim to be mirrored, and no
    // calendar may claim polling coverage it is not getting.
    expect(coverage.calendars.map((c) => [c.calendarId, c.status, c.pushUnsupported])).toEqual([
      ['cal-primary', 'not-collecting', false],
      ['cal-family', 'excluded', false],
      ['cal-shared', 'not-collecting', false],
      ['cal-bands', 'not-collecting', false],
      ['cal-holidays', 'not-collecting', false],
    ]);
  });

  it('calendarCoverage reports not-collecting when the feed state is hold', async () => {
    const { mod } = makeModule(richClient([]), { feedState: 'hold' });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.calendars.every((c) => c.status === 'not-collecting')).toBe(true);
    expect(coverage.calendars.some((c) => c.status === 'mirrored')).toBe(false);
  });

  it('calendarCoverage reports mirrored when the feed state is explicitly on', async () => {
    const { mod } = makeModule(richClient([]), { feedState: 'on' });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.calendars.every((c) => c.status === 'mirrored')).toBe(true);
  });

  it('classifyCalendar separates reference (never writable) from shared-read (grantable)', () => {
    const entry = (id: string, accessRole: string, primary = false) => ({ id, primary, summary: 'X', accessRole });
    // Writable now.
    expect(classifyCalendar(entry('a@b.com', 'owner'))).toBe('writable');
    expect(classifyCalendar(entry('cal-x', 'writer'))).toBe('writable');
    // Super public: Google's own browse calendars — never
    // writable, no push, Google-curated.
    expect(classifyCalendar(entry('en.usa#holiday@group.v.calendar.google.com', 'reader'))).toBe('super-public');
    expect(classifyCalendar(entry('en.judaism#holiday@group.v.calendar.google.com', 'reader'))).toBe('super-public');
    // Reference: never writable — subscribed feed, resource,
    // free/busy-only.
    expect(classifyCalendar(entry('abc@import.calendar.google.com', 'reader'))).toBe('reference');
    expect(classifyCalendar(entry('corp.com_123@resource.calendar.google.com', 'reader'))).toBe('reference');
    expect(classifyCalendar(entry('cal-x', 'freeBusyReader'))).toBe('reference');
    // Shared read: another party's calendar — write is grantable.
    expect(classifyCalendar(entry('alexis@example.com', 'reader'))).toBe('shared-read');
    expect(classifyCalendar(entry('k9l4est824fppe779si4okn1a0@group.calendar.google.com', 'reader'))).toBe('shared-read');
  });

  it('calendarCoverage marks the primary mirrored even when it is named in the exclusions', async () => {
    const { mod } = makeModule(richClient([]), { excludedCalendarNames: ['Main'] });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.calendars.find((c) => c.calendarId === 'cal-primary')?.status).toBe('mirrored');
    expect(coverage.warnings).toEqual([
      { kind: 'primary-exclusion-ignored', name: 'Main', calendarId: 'cal-primary' },
    ]);
  });

  it('ensureChannels registers channels for the selected calendars only and reports warnings', async () => {
    const { mod } = makeModule(richClient([]), { excludedCalendarNames: ['Family', 'Nope'] });
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome.registered.sort()).toEqual([
      'cal-bands',
      'cal-holidays',
      'cal-primary',
      'cal-shared',
    ]);
    expect(outcome.selectionWarnings).toEqual([{ kind: 'exclusion-unmatched', name: 'Nope' }]);
  });
});

describe('calendar include lists (Dec 27, 2026)', () => {
  const LIST = [
    { id: 'cal-primary', primary: true, summary: 'Main', accessRole: 'owner' },
    { id: 'cal-family', primary: false, summary: 'Family', accessRole: 'owner' },
    { id: 'cal-shared', primary: false, summary: 'Shared', accessRole: 'writer' },
    { id: 'cal-bands', primary: false, summary: 'WOHS Bands', accessRole: 'reader' },
    { id: 'cal-holidays', primary: false, summary: 'Holidays', accessRole: 'freeBusyReader' },
  ];

  function listClient(synced: string[]) {
    return stubClient({
      calendarList: async () => LIST,
      eventsListWindow: async (calendarId) => {
        synced.push(calendarId);
        return { events: [], nextSyncToken: 't' };
      },
    });
  }

  it('planSelection under a list selects exactly the listed IDs and reports every unlisted calendar', () => {
    const { mod } = makeModule(stubClient(), {});
    const plan = mod.planSelection(LIST, ['cal-family', 'cal-primary']);
    expect(plan.selected.map((e) => e.id)).toEqual(['cal-primary', 'cal-family']);
    expect(plan.warnings).toEqual([
      { kind: 'calendar-not-included', calendarId: 'cal-shared', name: 'Shared' },
      { kind: 'calendar-not-included', calendarId: 'cal-bands', name: 'WOHS Bands' },
      { kind: 'calendar-not-included', calendarId: 'cal-holidays', name: 'Holidays' },
    ]);
  });

  it('planSelection reports a listed ID that matches no calendar as include-unmatched', () => {
    const { mod } = makeModule(stubClient(), {});
    const plan = mod.planSelection(LIST, ['cal-primary', 'cal-ghost']);
    expect(plan.selected.map((e) => e.id)).toEqual(['cal-primary']);
    expect(plan.warnings).toContainEqual({ kind: 'include-unmatched', calendarId: 'cal-ghost' });
  });

  it('the list governs over the name exclusions: a listed calendar an exclusion names still syncs', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(listClient(synced), {
      excludedCalendarNames: ['Family'],
      includedCalendarIds: ['cal-family'],
      passMaxCalendars: 99,
    });
    await mod.syncAccount(CTX);
    expect(synced).toEqual(['cal-family']);
  });

  it('the primary carries no privilege under a list: unlisted, it is not selected', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(listClient(synced), {
      includedCalendarIds: ['cal-shared'],
      passMaxCalendars: 99,
    });
    const outcome = await mod.syncAccount(CTX);
    expect(synced).toEqual(['cal-shared']);
    expect(outcome.selectionWarnings).toContainEqual({
      kind: 'calendar-not-included',
      calendarId: 'cal-primary',
      name: 'Main',
    });
  });

  it('an explicitly empty list selects nothing and reports every calendar as not-included', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(listClient(synced), { includedCalendarIds: [], passMaxCalendars: 99 });
    const outcome = await mod.syncAccount(CTX);
    expect(synced).toEqual([]);
    expect(outcome.selectionWarnings).toHaveLength(LIST.length);
    expect(
      outcome.selectionWarnings?.every((w) => w.kind === 'calendar-not-included'),
    ).toBe(true);
  });

  it('the resolver form resolves the account list on the pass', async () => {
    const synced: string[] = [];
    const { mod } = makeModule(listClient(synced), {
      includedCalendarIds: async () => ['cal-bands'],
      passMaxCalendars: 99,
    });
    await mod.syncAccount(CTX);
    expect(synced).toEqual(['cal-bands']);
  });

  it('a calendar on one account\u2019s list and not another\u2019s is collected only for the first (the Family rule)', async () => {
    // The Dec 27, 2026 seed shape: Family is listed for the
    // primary account only; the other accounts' lists omit
    // it, so the same registry calendar collects for one
    // account and reports not-included for the other.
    const syncedA: string[] = [];
    const a = makeModule(listClient(syncedA), {
      includedCalendarIds: ['cal-primary', 'cal-family'],
      passMaxCalendars: 99,
    });
    await a.mod.syncAccount(CTX);
    expect(syncedA.sort()).toEqual(['cal-family', 'cal-primary']);

    const syncedB: string[] = [];
    const b = makeModule(listClient(syncedB), {
      includedCalendarIds: ['cal-primary'],
      passMaxCalendars: 99,
    });
    const outcomeB = await b.mod.syncAccount(CTX);
    expect(syncedB).toEqual(['cal-primary']);
    expect(outcomeB.selectionWarnings).toContainEqual({
      kind: 'calendar-not-included',
      calendarId: 'cal-family',
      name: 'Family',
    });
  });

  it('calendarCoverage under a list echoes the list and flags each entry onIncludeList', async () => {
    const { mod } = makeModule(listClient([]), { includedCalendarIds: ['cal-primary', 'cal-family'] });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.includeList).toEqual({ calendarIds: ['cal-primary', 'cal-family'] });
    const byId = new Map(coverage.calendars.map((c) => [c.calendarId, c]));
    expect(byId.get('cal-primary')).toMatchObject({ status: 'mirrored', onIncludeList: true });
    expect(byId.get('cal-family')).toMatchObject({ status: 'mirrored', onIncludeList: true });
    expect(byId.get('cal-shared')).toMatchObject({ status: 'excluded', onIncludeList: false });
    expect(coverage.warnings).toContainEqual({
      kind: 'calendar-not-included',
      calendarId: 'cal-bands',
      name: 'WOHS Bands',
    });
  });

  it('calendarCoverage without a list carries no includeList surface', async () => {
    const { mod } = makeModule(listClient([]), {});
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.includeList).toBeUndefined();
    expect(coverage.calendars.every((c) => c.onIncludeList === undefined)).toBe(true);
  });

  it('ensureChannels under a list registers channels for listed calendars only', async () => {
    const { mod } = makeModule(listClient([]), { includedCalendarIds: ['cal-primary', 'cal-shared'] });
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome.registered.sort()).toEqual(['cal-primary', 'cal-shared']);
  });
});

describe('calendar module channels', () => {
  it('registers a channel when none is stored', async () => {
    const watched: { calendarId: string; channelId: string; address: string }[] = [];
    const client = stubClient({
      watch: async (calendarId, channelId, address) => {
        watched.push({ calendarId, channelId, address });
        return { resourceId: 'res-9', expiration: NOW + 30 * DAY };
      },
    });
    const { mod, stateStore } = makeModule(client);
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome).toEqual({ registered: ['cal-primary'], renewed: [], kept: [] });
    expect(watched).toEqual([
      { calendarId: 'cal-primary', channelId: 'chan-fixed', address: 'https://collector.invalid/calendar/notify' },
    ]);
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-primary');
    expect(state?.channel).toEqual({
      channelId: 'chan-fixed',
      resourceId: 'res-9',
      calendarId: 'cal-primary',
      expiration: NOW + 30 * DAY,
    });
  });

  it('a push-unsupported calendar is recorded pull-only and does not fail the pass', async () => {
    let importWatchAttempts = 0;
    const client = stubClient({
      calendarList: async () => [
        { id: 'cal-primary', primary: true, summary: 'Main' },
        { id: 'cal-import', summary: 'School ICS', primary: false },
      ],
      watch: async (calendarId) => {
        if (calendarId === 'cal-import') {
          importWatchAttempts += 1;
          throw new PushNotSupportedError();
        }
        return { resourceId: 'res-9', expiration: NOW + 30 * DAY };
      },
    });
    const { mod, stateStore } = makeModule(client);
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome.registered).toEqual(['cal-primary']);
    expect(outcome.pullOnly).toEqual(['cal-import']);
    // The refusal is learned: the marker is persisted in the
    // calendar's sync state...
    const learned = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-import');
    expect(learned?.pushUnsupported).toBe(true);
    // ...and the next pass never attempts a watch for it again.
    const second = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(second.pullOnly).toEqual(['cal-import']);
    expect(importWatchAttempts).toBe(1);
  });

  it('a host pre-marked calendar is pull-only without a watch attempt and without persisting a marker', async () => {
    let watchAttempts = 0;
    const client = stubClient({
      calendarList: async () => [
        { id: 'cal-primary', primary: true, summary: 'Main' },
        { id: 'cal-import', summary: 'School ICS', primary: false },
      ],
      watch: async () => {
        watchAttempts += 1;
        return { resourceId: 'res-9', expiration: NOW + 30 * DAY };
      },
    });
    const { mod, stateStore } = makeModule(client, { noPushCalendarNames: ['school ics'] });
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome.registered).toEqual(['cal-primary']);
    expect(outcome.pullOnly).toEqual(['cal-import']);
    expect(watchAttempts).toBe(1); // the primary only
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-import');
    expect(state?.pushUnsupported).toBeUndefined();
  });

  it('calendarCoverage reports pushUnsupported from the learned marker and the host pre-marks', async () => {
    const client = stubClient({
      calendarList: async () => [
        { id: 'cal-primary', primary: true, summary: 'Main' },
        { id: 'cal-import', summary: 'School ICS', primary: false },
        { id: 'cal-feed', summary: 'Team Feed', primary: false },
        { id: 'en.usa#holiday@group.v.calendar.google.com', summary: 'Holidays in United States', primary: false, accessRole: 'reader' },
      ],
    });
    const { mod, stateStore } = makeModule(client, { noPushCalendarNames: ['Team Feed'] });
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-import',
      pushUnsupported: true,
    });
    const coverage = await mod.calendarCoverage(CTX);
    expect(coverage.calendars.find((c) => c.calendarId === 'cal-import')?.pushUnsupported).toBe(true);
    expect(coverage.calendars.find((c) => c.calendarId === 'cal-feed')?.pushUnsupported).toBe(true);
    expect(coverage.calendars.find((c) => c.calendarId === 'cal-primary')?.pushUnsupported).toBe(false);
    const holidays = coverage.calendars.find((c) => c.calendarId.includes('#holiday'));
    expect(holidays?.accessClass).toBe('super-public');
    expect(holidays?.pushUnsupported).toBe(true);
  });

  it('a super-public calendar never gets a watch attempt and reports pull-only', async () => {
    const watched: string[] = [];
    const client = stubClient({
      calendarList: async () => [
        { id: 'cal-primary', primary: true, summary: 'Main' },
        { id: 'en.usa#holiday@group.v.calendar.google.com', summary: 'Holidays in United States', primary: false, accessRole: 'reader' },
      ],
      watch: async (calendarId) => {
        watched.push(calendarId);
        return { resourceId: 'res-9', expiration: NOW + 30 * DAY };
      },
    });
    const { mod } = makeModule(client);
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome.registered).toEqual(['cal-primary']);
    expect(outcome.pullOnly).toEqual(['en.usa#holiday@group.v.calendar.google.com']);
    expect(watched).toEqual(['cal-primary']);
  });

  it('renews a channel inside the margin and stops the old one', async () => {
    const stopped: { channelId: string; resourceId: string }[] = [];
    const client = stubClient({
      stopChannel: async (channelId, resourceId) => {
        stopped.push({ channelId, resourceId });
      },
    });
    const { mod, stateStore } = makeModule(client);
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-primary',
      syncToken: 'tok-keep',
      channel: {
        channelId: 'chan-old',
        resourceId: 'res-old',
        calendarId: 'cal-primary',
        expiration: NOW + 3 * DAY, // inside the 7-day renewal margin
      },
    });
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome).toEqual({ registered: [], renewed: ['cal-primary'], kept: [] });
    expect(stopped).toEqual([{ channelId: 'chan-old', resourceId: 'res-old' }]);
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-primary');
    expect(state?.channel?.channelId).toBe('chan-fixed');
    // Renewal never disturbs the sync cursor.
    expect(state?.syncToken).toBe('tok-keep');
  });

  it('leaves a healthy channel untouched', async () => {
    let watchCalls = 0;
    const client = stubClient({
      watch: async () => {
        watchCalls++;
        return { resourceId: 'res-x', expiration: NOW + 30 * DAY };
      },
    });
    const { mod, stateStore } = makeModule(client);
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-primary',
      channel: {
        channelId: 'chan-healthy',
        resourceId: 'res-healthy',
        calendarId: 'cal-primary',
        expiration: NOW + 20 * DAY, // outside the renewal margin
      },
    });
    const outcome = await mod.ensureChannels(CTX, 'https://collector.invalid/calendar/notify');
    expect(outcome).toEqual({ registered: [], renewed: [], kept: ['cal-primary'] });
    expect(watchCalls).toBe(0);
  });

  it('stopChannels stops every channel and clears the stored state', async () => {
    const stopped: string[] = [];
    const client = stubClient({
      stopChannel: async (channelId) => {
        stopped.push(channelId);
      },
    });
    const { mod, stateStore } = makeModule(client);
    for (const calendarId of ['cal-primary', 'cal-other']) {
      await stateStore.putCalendarState({
        tenantId: 'tenant-1',
        accountId: 'sub-123',
        calendarId,
        channel: { channelId: `chan-${calendarId}`, resourceId: 'res', calendarId, expiration: NOW + DAY },
      });
    }
    await mod.stopChannels(CTX);
    expect(stopped.sort()).toEqual(['chan-cal-other', 'chan-cal-primary']);
    expect(await stateStore.listCalendarStates('tenant-1', 'sub-123')).toEqual([]);
  });
});
