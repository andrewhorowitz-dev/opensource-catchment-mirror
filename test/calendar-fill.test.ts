/**
 * Bounded, fair calendar sync passes (Dec 15, 2026, §3.2 —
 * Andrew's rule: sync passes carry limits even in
 * rebuild/baseline, and scheduling is fair across accounts
 * and calendars).
 *
 * The failure these tests pin: passes used to list every
 * selected calendar in list order, whole listings at once,
 * adopting the sync token only at the end — so a pass that
 * died mid-list (a heavy two-year window) left NO progress
 * behind, the next pass restarted at the head of the list,
 * died at the same calendar, and the calendars behind it
 * starved forever (fourpshot, Dec 15, 2026: the frontier
 * stuck at WOHS Bands, 16 calendars uncollected).
 *
 * The shape pinned here instead: a per-pass calendar cap, a
 * per-calendar page budget, page-by-page application with
 * the frontier persisted in the calendar's sync state, and
 * a rotation cursor so every calendar gets a turn before
 * any calendar gets a second one. Budget exhaustion is
 * skip-and-resume — never a failure.
 */

import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';
import {
  CalendarModule,
  SyncTokenGoneError,
  type CalendarClient,
  type CalendarEvent,
} from '../src/feeds/calendar/calendar.js';
import { NOW } from './helpers.js';

const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };
const DAY = 24 * 60 * 60 * 1000;

function coordinator() {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
}

function ev(id: string, calendarId: string): CalendarEvent {
  return {
    id,
    calendarId,
    status: 'confirmed',
    updated: NOW,
    start: NOW + DAY,
    end: NOW + DAY + 3600_000,
    payload: { id, summary: `event ${id}` },
  };
}

/** Pages of events for one calendar: page i is pages[i]. */
type PageScript = Record<string, CalendarEvent[][]>;

interface PagingHooks {
  /** Every calendar a pass worked, in order (window page or incremental). */
  worked?: string[];
  /** Set to make the NEXT fetch presenting this page token throw 410, once. */
  killNextFetchOfToken?: { calendarId: string; pageToken: string };
  goneThrows?: { count: number };
}

/**
 * A calendar client whose window listings page for real:
 * page i of a calendar's script returns its events and the
 * continuation token String(i + 1); the last page returns
 * nextSyncToken `tok-<calendarId>-final` instead.
 */
function pagingClient(
  calendars: { id: string; primary?: boolean; summary?: string }[],
  pages: PageScript,
  hooks: PagingHooks = {},
): CalendarClient {
  return {
    calendarList: async () => calendars.map((c) => ({ primary: false, ...c })),
    eventsList: async (calendarId) => {
      hooks.worked?.push(calendarId);
      return { events: [], nextSyncToken: `tok-${calendarId}-next` };
    },
    eventsListWindow: async () => {
      throw new Error('the fill must page via eventsListWindowPage when the client offers it');
    },
    eventsListWindowPage: async (calendarId, _timeMin, _timeMax, pageToken) => {
      hooks.worked?.push(calendarId);
      if (
        hooks.killNextFetchOfToken !== undefined &&
        hooks.killNextFetchOfToken.calendarId === calendarId &&
        hooks.killNextFetchOfToken.pageToken === pageToken
      ) {
        hooks.killNextFetchOfToken = undefined;
        if (hooks.goneThrows) hooks.goneThrows.count += 1;
        throw new SyncTokenGoneError();
      }
      const script = pages[calendarId] ?? [];
      const index = pageToken === undefined ? 0 : Number(pageToken);
      const events = script[index] ?? [];
      if (index >= script.length - 1) {
        return { events, nextSyncToken: `tok-${calendarId}-final` };
      }
      return { events, nextPageToken: String(index + 1) };
    },
    watch: async () => ({ resourceId: 'res-new', expiration: NOW + 30 * DAY }),
    stopChannel: async () => {},
  };
}

function makeModule(
  client: CalendarClient,
  bounds: { passMaxCalendars?: number; fillPageBudget?: number } = {},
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
    ...bounds,
  });
  return { mod, store, stateStore };
}

const ONE_CAL = [{ id: 'cal-1', primary: true, summary: 'Main' }];

describe('calendar fill — bounded window listing', () => {
  it('a baseline fill applies one page at a time and persists its frontier when the page budget runs out', async () => {
    const pages: PageScript = {
      'cal-1': [[ev('e1', 'cal-1'), ev('e2', 'cal-1')], [ev('e3', 'cal-1'), ev('e4', 'cal-1')], [ev('e5', 'cal-1')]],
    };
    const { mod, store, stateStore } = makeModule(pagingClient(ONE_CAL, pages), {
      fillPageBudget: 2,
    });
    const sync = await mod.syncCalendar(CTX, 'cal-1');
    // The budget ran out mid-listing: not a failure, not a
    // rebaseline — an in-progress fill.
    expect(sync.rebaselined).toBe(false);
    expect(sync.fillIncomplete).toBe(true);
    expect(sync.result.upserted).toBe(4);
    // The frontier persisted: the frozen window, the next
    // page's token, and the counts — and NO sync token yet,
    // so the baseline does not read as established.
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(state?.syncToken).toBeUndefined();
    expect(state?.fillInProgress).toEqual({
      timeMin: NOW - 30 * DAY,
      timeMax: NOW + 30 * DAY,
      nextPageToken: '2',
      appliedEvents: 4,
      pagesApplied: 2,
      startedAt: NOW,
      updatedAt: NOW,
      reason: 'initial',
    });
    // Pages 1–2 are in the cache; page 3 is not yet.
    expect(await store.getItem('tenant-1', 'calendar', 'cal-1:e4')).toBeDefined();
    expect(await store.getItem('tenant-1', 'calendar', 'cal-1:e5')).toBeUndefined();
  });

  it('a later pass resumes the persisted fill and adopts the sync token when the listing completes', async () => {
    const pages: PageScript = {
      'cal-1': [[ev('e1', 'cal-1')], [ev('e2', 'cal-1')], [ev('e3', 'cal-1')]],
    };
    const { mod, store, stateStore } = makeModule(pagingClient(ONE_CAL, pages), {
      fillPageBudget: 1,
    });
    const first = await mod.syncCalendar(CTX, 'cal-1');
    expect(first.fillIncomplete).toBe(true);
    const second = await mod.syncCalendar(CTX, 'cal-1');
    expect(second.fillIncomplete).toBe(true);
    const third = await mod.syncCalendar(CTX, 'cal-1');
    // The completing pass reports the rebaseline, with the
    // reason the fill was started under three passes ago.
    expect(third.fillIncomplete).toBeUndefined();
    expect(third.rebaselined).toBe(true);
    expect(third.rebaselineReason).toBe('initial');
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(state?.syncToken).toBe('tok-cal-1-final');
    expect(state?.fillInProgress ?? undefined).toBeUndefined();
    for (const id of ['e1', 'e2', 'e3']) {
      expect(await store.getItem('tenant-1', 'calendar', `cal-1:${id}`)).toBeDefined();
    }
    // And the next sync is an ordinary incremental from the
    // adopted token.
    const fourth = await mod.syncCalendar(CTX, 'cal-1');
    expect(fourth.rebaselined).toBe(false);
    expect(fourth.fillIncomplete).toBeUndefined();
  });

  it('budget exhaustion is not a failure: the pass resolves, the heavy calendar is left in progress, and the calendars behind it still land', async () => {
    const calendars = [
      { id: 'cal-heavy', primary: true, summary: 'Heavy' },
      { id: 'cal-a', summary: 'A' },
      { id: 'cal-b', summary: 'B' },
    ];
    const pages: PageScript = {
      'cal-heavy': [[ev('h1', 'cal-heavy')], [ev('h2', 'cal-heavy')], [ev('h3', 'cal-heavy')], [ev('h4', 'cal-heavy')], [ev('h5', 'cal-heavy')]],
      'cal-a': [[ev('a1', 'cal-a')]],
      'cal-b': [[ev('b1', 'cal-b')]],
    };
    const { mod, store, stateStore } = makeModule(pagingClient(calendars, pages), {
      passMaxCalendars: 3,
      fillPageBudget: 2,
    });
    // The Dec 15 failure shape, inverted: the heavy calendar
    // heads the list, and the pass still completes for the
    // calendars behind it — resolving, never throwing.
    const outcome = await mod.syncAccount(CTX);
    expect(outcome.fillIncomplete).toBe(true);
    expect(outcome.perCalendar).toEqual([
      { calendarId: 'cal-heavy', rebaselined: false, fillIncomplete: true },
      { calendarId: 'cal-a', rebaselined: true, rebaselineReason: 'initial' },
      { calendarId: 'cal-b', rebaselined: true, rebaselineReason: 'initial' },
    ]);
    expect(await store.getItem('tenant-1', 'calendar', 'cal-a:a1')).toBeDefined();
    expect(await store.getItem('tenant-1', 'calendar', 'cal-b:b1')).toBeDefined();
    // The heavy calendar advanced by exactly its budget and
    // holds its frontier — it did not restart, and it did
    // not fail.
    const heavy = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-heavy');
    expect(heavy?.fillInProgress?.pagesApplied).toBe(2);
    expect(heavy?.fillInProgress?.nextPageToken).toBe('2');
    expect(heavy?.syncToken).toBeUndefined();
  });

  it('a 410 on a resumed page restarts that calendar\u2019s window listing instead of failing', async () => {
    const pages: PageScript = {
      'cal-1': [[ev('e1', 'cal-1')], [ev('e2', 'cal-1')]],
    };
    const hooks: PagingHooks = { goneThrows: { count: 0 } };
    const { mod, store, stateStore } = makeModule(pagingClient(ONE_CAL, pages, hooks), {
      fillPageBudget: 1,
    });
    const first = await mod.syncCalendar(CTX, 'cal-1');
    expect(first.fillIncomplete).toBe(true);
    // Google invalidates the stored page token before the
    // next pass: presenting it answers 410, once.
    hooks.killNextFetchOfToken = { calendarId: 'cal-1', pageToken: '1' };
    const second = await mod.syncCalendar(CTX, 'cal-1');
    // The listing restarted from its first page within the
    // same pass (the restart spends budget, the re-listed
    // first page lands), and the fill is still in progress —
    // not failed.
    expect(hooks.goneThrows?.count).toBe(1);
    expect(second.fillIncomplete).toBe(true);
    const mid = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(mid?.fillInProgress?.nextPageToken).toBe('1');
    expect(mid?.fillInProgress?.pagesApplied).toBe(1);
    // The restarted listing completes on the next pass.
    const third = await mod.syncCalendar(CTX, 'cal-1');
    expect(third.rebaselined).toBe(true);
    expect(third.rebaselineReason).toBe('initial');
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(state?.syncToken).toBe('tok-cal-1-final');
    expect(await store.getItem('tenant-1', 'calendar', 'cal-1:e2')).toBeDefined();
  });

  it('coverage reports fillProgress for a mid-baseline calendar and never calls it collected', async () => {
    const pages: PageScript = {
      'cal-1': [[ev('e1', 'cal-1'), ev('e2', 'cal-1')], [ev('e3', 'cal-1')]],
    };
    const { mod } = makeModule(pagingClient(ONE_CAL, pages), { fillPageBudget: 1 });
    await mod.syncCalendar(CTX, 'cal-1');
    const coverage = await mod.calendarCoverage(CTX);
    const entry = coverage.calendars.find((c) => c.calendarId === 'cal-1');
    // Events ARE in the cache already — and the calendar
    // still does not claim 'collected': its baseline is not
    // established until the fill completes.
    expect(entry?.cachedEventCount).toBe(2);
    expect(entry?.coverageStatus).toBe('not-yet-collected');
    expect(entry?.fillProgress).toEqual({
      appliedEvents: 2,
      pagesApplied: 1,
      startedAt: NOW,
      updatedAt: NOW,
    });
  });
});

describe('calendar fill — fair rotation', () => {
  it('the per-pass cap bounds calendars worked per pass and the rotation cursor advances the frontier', async () => {
    const calendars = [1, 2, 3, 4, 5, 6].map((n) => ({
      id: `cal-${n}`,
      primary: n === 1,
      summary: `Cal ${n}`,
    }));
    const pages: PageScript = Object.fromEntries(
      calendars.map((c) => [c.id, [[ev(`e-${c.id}`, c.id)]]]),
    );
    const worked: string[] = [];
    const { mod, stateStore } = makeModule(
      pagingClient(calendars, pages, { worked }),
      { passMaxCalendars: 2 },
    );
    // Pass 1 works the head of the list; the cursor records
    // where it stopped.
    worked.length = 0;
    await mod.syncAccount(CTX);
    expect([...new Set(worked)]).toEqual(['cal-1', 'cal-2']);
    expect(await stateStore.getSyncRotation('tenant-1', 'sub-123')).toEqual({
      lastWorkedCalendarId: 'cal-2',
    });
    // Pass 2 resumes AFTER the cursor — no repeats until
    // every calendar has had a turn.
    worked.length = 0;
    await mod.syncAccount(CTX);
    expect([...new Set(worked)]).toEqual(['cal-3', 'cal-4']);
    worked.length = 0;
    await mod.syncAccount(CTX);
    expect([...new Set(worked)]).toEqual(['cal-5', 'cal-6']);
    expect(await stateStore.getSyncRotation('tenant-1', 'sub-123')).toEqual({
      lastWorkedCalendarId: 'cal-6',
    });
    // Pass 4 wraps to the head: the first calendars get their
    // second turn only now that every calendar has had one.
    worked.length = 0;
    await mod.syncAccount(CTX);
    expect([...new Set(worked)]).toEqual(['cal-1', 'cal-2']);
  });

  it('a calendar that fails still spends its turn, so it cannot hold the head of the list hostage', async () => {
    const calendars = [
      { id: 'cal-bad', primary: true, summary: 'Bad' },
      { id: 'cal-good', summary: 'Good' },
    ];
    const base = pagingClient(calendars, { 'cal-good': [[ev('g1', 'cal-good')]] });
    const client: CalendarClient = {
      ...base,
      eventsListWindowPage: async (calendarId, timeMin, timeMax, pageToken) => {
        if (calendarId === 'cal-bad') throw new Error('bad calendar exploded');
        return base.eventsListWindowPage!(calendarId, timeMin, timeMax, pageToken);
      },
    };
    const { mod, store, stateStore } = makeModule(client, { passMaxCalendars: 1 });
    // Pass 1: the bad calendar fails (and the failure still
    // surfaces, per the isolation discipline) — and its turn
    // is spent.
    await expect(mod.syncAccount(CTX)).rejects.toThrow('bad calendar exploded');
    expect(await stateStore.getSyncRotation('tenant-1', 'sub-123')).toEqual({
      lastWorkedCalendarId: 'cal-bad',
    });
    // Pass 2 rotates past it: the good calendar syncs.
    const outcome = await mod.syncAccount(CTX);
    expect(outcome.perCalendar).toEqual([
      { calendarId: 'cal-good', rebaselined: true, rebaselineReason: 'initial' },
    ]);
    expect(await store.getItem('tenant-1', 'calendar', 'cal-good:g1')).toBeDefined();
  });
});

describe('calendar fill — window-widening catch-up', () => {
  it('a catch-up fill is budget-bounded, keeps the stored token while it runs, and adopts the new token on completion', async () => {
    const pages: PageScript = {
      'cal-1': [[ev('w1', 'cal-1')], [ev('w2', 'cal-1')]],
    };
    const { mod, stateStore } = makeModule(pagingClient(ONE_CAL, pages), {
      fillPageBudget: 1,
    });
    await stateStore.putCalendarState({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      calendarId: 'cal-1',
      syncToken: 'tok-old',
    });
    // First cycle: one page of the catch-up lands; the fill
    // is in progress and the outcome says so — and the old
    // token is STILL the record's token (the chain is never
    // discarded mid-catch-up).
    const first = await mod.syncWindowCatchup(CTX);
    expect(first.fillIncomplete).toBe(true);
    expect(first.perCalendar).toEqual([
      { calendarId: 'cal-1', rebaselined: false, fillIncomplete: true },
    ]);
    const mid = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(mid?.syncToken).toBe('tok-old');
    expect(mid?.fillInProgress?.reason).toBe('window-widened');
    // Second cycle: the fill completes and the window
    // listing's token is adopted.
    const second = await mod.syncWindowCatchup(CTX);
    expect(second.fillIncomplete).toBeUndefined();
    expect(second.perCalendar).toEqual([
      { calendarId: 'cal-1', rebaselined: true, rebaselineReason: 'window-widened' },
    ]);
    const state = await stateStore.getCalendarState('tenant-1', 'sub-123', 'cal-1');
    expect(state?.syncToken).toBe('tok-cal-1-final');
    expect(state?.fillInProgress ?? undefined).toBeUndefined();
  });
});
