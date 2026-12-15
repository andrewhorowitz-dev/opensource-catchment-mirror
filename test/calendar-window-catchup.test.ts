/**
 * Window-widening catch-up (Dec 12, 2026, §3.2): when a
 * configured calendar window edge — CM_CALENDAR_WINDOW_BACK_DAYS
 * or CM_CALENDAR_WINDOW_FORWARD_DAYS — WIDENS past the edges an
 * account was last applied at, each token-holding calendar of
 * the account gets ONE catch-up window sync covering the new
 * full window. Without it, events that already existed,
 * unchanged, inside the newly widened band would never reach
 * the cache: incremental syncToken syncs carry no time bound
 * but only report changes made after the token was issued.
 *
 * The applied edges persist per account alongside the calendar
 * applied feed-state record (§19's discipline, reused): the
 * engine compares configured vs applied on every calendar
 * cycle; a widening runs the catch-up and then updates the
 * record; a narrowing or an unchanged window triggers nothing;
 * a failed catch-up leaves the record stale so the next cycle
 * retries it. An absent record reads as the module's default
 * edges (30/30) — the window every pre-record token was issued
 * under — and is established on first sight.
 *
 * The catch-up is a window sync through the module's existing
 * window path: the stored syncToken is never discarded — the
 * window sync's final nextSyncToken is adopted, and incremental
 * sync continues from it (the token-chain test below pins the
 * hand-off). A calendar with no stored token was never
 * baselined and is untouched by this path.
 */

import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { GoogleOAuthClient, MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { CALENDAR_SCOPES } from '../src/feeds/calendar/calendar.js';
import { MAIL_SCOPES } from '../src/feeds/mail/mail.js';
import { buildAccountEngine } from '../src/host/engine.js';
import { configFromEnv, type CollectorEnv } from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const SUB = 'sub-1';
const NOW = Date.now();
const DAY = 24 * 60 * 60 * 1000;
const BOTH_SCOPES: string[] = [...MAIL_SCOPES, ...CALENDAR_SCOPES];
const PRIMARY = 'cal-primary';
const EXTRA = 'cal-extra';

/** Fake Gmail transport (the calendar tests never drive it; the engine wires it regardless). */
function makeGmailFetch() {
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url.includes('/users/me/watch')) return json({ historyId: '100', expiration: String(NOW + 7 * DAY) });
    if (url.includes('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
    return json({});
  }) as typeof fetch;
  return { fetchFn };
}

interface WindowCall {
  calendarId: string;
  timeMin: string;
  timeMax: string;
}

/**
 * Fake Calendar transport with two calendars and instrumented
 * list calls. A window call (timeMin, no syncToken) returns one
 * event and a fresh `wtok-<cal>-<n>` token; an incremental call
 * returns no events and a token derived from the one it was
 * handed, so tests can trace the token chain across a catch-up.
 * `failWindowOnce` makes the next window call for a calendar
 * answer 500, once.
 */
function makeCalendarFetch() {
  const windowCalls: WindowCall[] = [];
  const incrementalCalls: { calendarId: string; token: string }[] = [];
  const windowSeq = new Map<string, number>();
  const failWindowOnce = new Set<string>();
  const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    if (url.includes('/channels/stop')) return new Response(null, { status: 204 });
    if (url.includes('/events/watch')) {
      return json({ resourceId: 'res-cal', expiration: String(NOW + 30 * DAY) });
    }
    if (url.includes('/calendarList')) {
      return json({
        items: [
          { id: PRIMARY, primary: true, summary: 'Main', accessRole: 'owner' },
          { id: EXTRA, primary: false, summary: 'Extra', accessRole: 'owner' },
        ],
      });
    }
    const m = url.match(/\/calendars\/([^/]+)\/events/);
    if (m) {
      const calendarId = decodeURIComponent(m[1]!);
      const params = new URL(url).searchParams;
      const syncToken = params.get('syncToken');
      if (syncToken !== null) {
        incrementalCalls.push({ calendarId, token: syncToken });
        return json({ items: [], nextSyncToken: `itok(${syncToken})` });
      }
      if (failWindowOnce.delete(calendarId)) {
        return json({ error: { errors: [{ reason: 'internal' }], status: 'INTERNAL' } }, 500);
      }
      const seq = (windowSeq.get(calendarId) ?? 0) + 1;
      windowSeq.set(calendarId, seq);
      windowCalls.push({
        calendarId,
        timeMin: params.get('timeMin') ?? '',
        timeMax: params.get('timeMax') ?? '',
      });
      return json({
        items: [
          {
            id: `ev-${calendarId}-${seq}`,
            status: 'confirmed',
            summary: 'Window event',
            created: new Date(NOW - 1000).toISOString(),
            updated: new Date(NOW - 1000).toISOString(),
            start: { dateTime: new Date(NOW + 3600_000).toISOString() },
            end: { dateTime: new Date(NOW + 2 * 3600_000).toISOString() },
          },
        ],
        nextSyncToken: `wtok-${calendarId}-${seq}`,
      });
    }
    return json({ items: [] });
  }) as typeof fetch;
  return { fetchFn, windowCalls, incrementalCalls, failWindowOnce };
}

/** One account's world: shared stores, with engines built per env (a var flip = a fresh engine). */
async function makeWorld() {
  const gmail = makeGmailFetch();
  const calendar = makeCalendarFetch();
  const storage = new MemoryStorage();
  const coordinator = new AccountCoordinator(TENANT, SUB, storage);
  const registry = new MemoryAccountRegistry();
  await registry.putAccount({
    tenantId: TENANT,
    accountId: SUB,
    email: 'fourpshot@gmail.com',
    status: 'bound',
    feeds: ['mail'],
    grantedScopes: BOTH_SCOPES,
  });
  const calendarStateStore = new InMemoryCalendarStateStore();
  const tenantStore = new InMemoryTenantStore();
  const audit = new MemoryAuditLog();

  async function buildEngine(env: Partial<CollectorEnv>) {
    const cfg = configFromEnv({
      CM_TENANT_ID: TENANT,
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_HOSTNAME: 'collector.example.com',
      CM_CALENDAR_STATE: 'on',
      ...env,
    });
    const vault = new TokenVault({
      store: new MemoryTokenRecordStore(),
      kekBase64: KEK,
      exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
    });
    await vault.putRefreshToken(TENANT, SUB, 'rt-seed');
    const oauth = new GoogleOAuthClient({
      clientId: 'client-1',
      clientSecret: 's',
      redirectUri: 'https://collector.example.com/oauth/callback',
      http: {
        async tokenRequest() { return { access_token: 'a', expires_in: 3600 }; },
        async userinfo() { return { sub: SUB, email: 'fourpshot@gmail.com', email_verified: true }; },
      },
    });
    return buildAccountEngine({
      cfg,
      tenantId: TENANT,
      accountId: SUB,
      coordinator,
      stores: { tenantStore, audit, registry, calendarStateStore },
      vault,
      oauth,
      retentionPolicy: {},
      fetchFn: gmail.fetchFn,
      calendarFetchFn: calendar.fetchFn,
    });
  }

  return { buildEngine, calendarStateStore, tenantStore, audit, calendar };
}

/**
 * Collection is a full sweep (Dec 15, 2026), so both fake
 * calendars are cached with no exclusions configured — the
 * env is the plain default.
 */
const BOTH_ENV: Partial<CollectorEnv> = {};

/** Baseline both calendars under the default 30/30 window and confirm the applied record. */
async function baselineBoth(w: Awaited<ReturnType<typeof makeWorld>>) {
  const engine = await w.buildEngine(BOTH_ENV);
  await engine.syncCalendar();
  expect(w.calendar.windowCalls.map((c) => c.calendarId).sort()).toEqual([EXTRA, PRIMARY].sort());
  expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
    backDays: 30,
    forwardDays: 30,
  });
  w.calendar.windowCalls.length = 0;
  w.calendar.incrementalCalls.length = 0;
  return engine;
}

describe('window-widening catch-up', () => {
  it('widening the forward edge triggers exactly one catch-up window sync per token-holding calendar', async () => {
    const w = await makeWorld();
    await baselineBoth(w);
    const engine = await w.buildEngine({ ...BOTH_ENV, CM_CALENDAR_WINDOW_FORWARD_DAYS: '365' });
    await engine.syncCalendar();
    // Exactly one window call per token-holding calendar, over
    // the new full window (30 back + 365 forward).
    expect(w.calendar.windowCalls).toHaveLength(2);
    expect(w.calendar.windowCalls.map((c) => c.calendarId).sort()).toEqual([EXTRA, PRIMARY].sort());
    for (const call of w.calendar.windowCalls) {
      expect(Date.parse(call.timeMax) - Date.parse(call.timeMin)).toBe(395 * DAY);
    }
    // The applied record updated to the configured edges, and
    // each catch-up re-baseline was audit-logged with its reason.
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 365,
    });
    const rebaselines = (await w.audit.list(TENANT)).filter(
      (e) => e.type === 'rebaseline' && e.detail?.reason === 'window-widened',
    );
    expect(rebaselines.map((e) => e.detail?.calendarId).sort()).toEqual([EXTRA, PRIMARY].sort());
    // Exactly one: the next cycle at the same configuration
    // runs no further window sync.
    w.calendar.windowCalls.length = 0;
    await engine.syncCalendar();
    expect(w.calendar.windowCalls).toEqual([]);
  });

  it('widening the back edge triggers exactly one catch-up window sync per token-holding calendar', async () => {
    const w = await makeWorld();
    await baselineBoth(w);
    const engine = await w.buildEngine({ ...BOTH_ENV, CM_CALENDAR_WINDOW_BACK_DAYS: '90' });
    await engine.syncCalendar();
    expect(w.calendar.windowCalls).toHaveLength(2);
    expect(w.calendar.windowCalls.map((c) => c.calendarId).sort()).toEqual([EXTRA, PRIMARY].sort());
    for (const call of w.calendar.windowCalls) {
      expect(Date.parse(call.timeMax) - Date.parse(call.timeMin)).toBe(120 * DAY);
    }
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 90,
      forwardDays: 30,
    });
    w.calendar.windowCalls.length = 0;
    await engine.syncCalendar();
    expect(w.calendar.windowCalls).toEqual([]);
  });

  it('narrowing an edge triggers no catch-up', async () => {
    const w = await makeWorld();
    // Baseline under a wide forward edge (the first cycle stamps
    // the record at the configured edges; the baselines are the
    // only window calls).
    const wide = await w.buildEngine({ ...BOTH_ENV, CM_CALENDAR_WINDOW_FORWARD_DAYS: '365' });
    await wide.syncCalendar();
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 365,
    });
    w.calendar.windowCalls.length = 0;
    const narrowed = await w.buildEngine({ ...BOTH_ENV, CM_CALENDAR_WINDOW_FORWARD_DAYS: '90' });
    await narrowed.syncCalendar();
    expect(w.calendar.windowCalls).toEqual([]);
    // The record is untouched: narrowing triggers nothing.
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 365,
    });
  });

  it('an unchanged window triggers no catch-up', async () => {
    const w = await makeWorld();
    await baselineBoth(w);
    const engine = await w.buildEngine(BOTH_ENV);
    await engine.syncCalendar();
    expect(w.calendar.windowCalls).toEqual([]);
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 30,
    });
  });

  it('a failed catch-up leaves the applied record stale and the next cycle retries it', async () => {
    const w = await makeWorld();
    await baselineBoth(w);
    const engine = await w.buildEngine({ ...BOTH_ENV, CM_CALENDAR_WINDOW_FORWARD_DAYS: '365' });
    w.calendar.failWindowOnce.add(EXTRA);
    await expect(engine.syncCalendar()).rejects.toThrow();
    // The record was NOT updated — the widening is still due.
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 30,
    });
    // The retry runs the whole catch-up (the calendar that
    // succeeded in the failed cycle window-syncs again — the
    // feed-state transition retry discipline) and lands it.
    await engine.syncCalendar();
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 365,
    });
    // And it is done: no third round of window syncs.
    w.calendar.windowCalls.length = 0;
    await engine.syncCalendar();
    expect(w.calendar.windowCalls).toEqual([]);
  });

  it('a calendar without a stored syncToken is untouched by the catch-up path', async () => {
    const w = await makeWorld();
    // Baseline the primary only (the extra is excluded by name
    // in these engines, so it holds no state at all).
    const first = await w.buildEngine({ CM_CALENDAR_EXCLUDE_NAMES: 'Extra' });
    await first.syncCalendar();
    expect(await w.calendarStateStore.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 30,
    });
    // Give the extra calendar a stored state with NO syncToken
    // (a registration remnant, never baselined).
    await w.calendarStateStore.putCalendarState({ tenantId: TENANT, accountId: SUB, calendarId: EXTRA });
    w.calendar.windowCalls.length = 0;
    w.calendar.incrementalCalls.length = 0;
    const engine = await w.buildEngine({
      CM_CALENDAR_EXCLUDE_NAMES: 'Extra',
      CM_CALENDAR_WINDOW_FORWARD_DAYS: '365',
    });
    await engine.syncCalendar();
    // The catch-up window-synced the token-holding primary only;
    // the tokenless calendar saw no list call of either kind
    // (it is not selected in this engine either, so the cycle's
    // own sync leaves it alone as well).
    expect(w.calendar.windowCalls.map((c) => c.calendarId)).toEqual([PRIMARY]);
    expect(w.calendar.incrementalCalls.map((c) => c.calendarId)).toEqual([PRIMARY]);
    const extraState = await w.calendarStateStore.getCalendarState(TENANT, SUB, EXTRA);
    expect(extraState?.syncToken).toBeUndefined();
  });

  it('the catch-up continues the syncToken chain: the next incremental sync uses the token the window sync returned', async () => {
    const w = await makeWorld();
    const first = await w.buildEngine({ CM_CALENDAR_EXCLUDE_NAMES: 'Extra' });
    await first.syncCalendar();
    const baseline = await w.calendarStateStore.getCalendarState(TENANT, SUB, PRIMARY);
    expect(baseline?.syncToken).toBe(`wtok-${PRIMARY}-1`);
    w.calendar.windowCalls.length = 0;
    w.calendar.incrementalCalls.length = 0;
    const engine = await w.buildEngine({
      CM_CALENDAR_EXCLUDE_NAMES: 'Extra',
      CM_CALENDAR_WINDOW_FORWARD_DAYS: '365',
    });
    await engine.syncCalendar();
    // The catch-up ran one window sync, whose returned token
    // replaced the stored one…
    expect(w.calendar.windowCalls.map((c) => c.calendarId)).toEqual([PRIMARY]);
    // …and the same cycle's incremental sync was handed THAT
    // token — never the pre-catch-up one — so the chain runs
    // baseline token → window token → incremental token,
    // unbroken.
    expect(w.calendar.incrementalCalls).toEqual([
      { calendarId: PRIMARY, token: `wtok-${PRIMARY}-2` },
    ]);
    const after = await w.calendarStateStore.getCalendarState(TENANT, SUB, PRIMARY);
    expect(after?.syncToken).toBe(`itok(wtok-${PRIMARY}-2)`);
  });
});

describe('calendar coverage (health surface, Dec 15, 2026)', () => {
  it('reports every calendar with its effective status from the live list and config', async () => {
    const w = await makeWorld();
    const engine = await w.buildEngine({});
    const coverage = await engine.calendarCoverage();
    expect(coverage?.calendars).toEqual([
      { calendarId: PRIMARY, name: 'Main', accessRole: 'owner', accessClass: 'writable', primary: true, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'included-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
      { calendarId: EXTRA, name: 'Extra', accessRole: 'owner', accessClass: 'writable', primary: false, status: 'mirrored', coverageStatus: 'not-yet-collected', classDisposition: 'included-by-class', pushStatus: 'push', cachedEventCount: 0, pushUnsupported: false },
    ]);
    expect(coverage?.warnings).toEqual([]);
    const excluding = await w.buildEngine({ CM_CALENDAR_EXCLUDE_NAMES: 'Extra' });
    const trimmed = await excluding.calendarCoverage();
    expect(trimmed?.calendars.find((c) => c.calendarId === EXTRA)?.status).toBe('excluded');
    expect(trimmed?.calendars.find((c) => c.calendarId === PRIMARY)?.status).toBe('mirrored');
  });
});

describe('applied window record — in-memory store', () => {
  it('the applied window record round-trips through the in-memory store and purges with the account', async () => {
    const store = new InMemoryCalendarStateStore();
    expect(await store.getAppliedCalendarWindow(TENANT, SUB)).toBeUndefined();
    await store.putAppliedCalendarWindow(TENANT, SUB, { backDays: 30, forwardDays: 365 });
    expect(await store.getAppliedCalendarWindow(TENANT, SUB)).toEqual({
      backDays: 30,
      forwardDays: 365,
    });
    // The record is account-level: it never appears as a
    // calendar state, and another account does not see it.
    expect(await store.listCalendarStates(TENANT, SUB)).toEqual([]);
    expect(await store.getAppliedCalendarWindow(TENANT, 'sub-2')).toBeUndefined();
    await store.purgeAccount(TENANT, SUB);
    expect(await store.getAppliedCalendarWindow(TENANT, SUB)).toBeUndefined();
  });
});
