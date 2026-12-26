/**
 * Feed-state variables (Dec 12, 2026, §19): CM_MAIL_STATE and
 * CM_CALENDAR_STATE are the operative switch for each feed's
 * sync, pull, and renewal legs — 'on' runs the feed, 'hold'
 * stops new pulls while keeping the feed's registrations warm
 * (mail keeps collating notifications, its watch stays renewed;
 * calendar channels stay renewed), and 'off' stops the feed
 * fully. Reads serve the cache in every state.
 *
 * Pinned here: the never-throws parsing and its defaults (mail
 * 'on', calendar 'off' — the behavior that predates the vars);
 * the engine gating per state for both feeds; the fail-closed
 * calendar scope rule under state 'on' (§14.4 — an account whose
 * recorded grantedScopes lack calendar.readonly skips cleanly);
 * and that the registry record's feeds list plays no part —
 * every account seeded below carries feeds ['mail'] only, as a
 * bind leaves it, and calendar still runs on the var alone.
 *
 * Transitions: the engine persists the last-applied state per
 * feed per account (mail in the coordinator, calendar in the
 * calendar-state store) and, on any cycle where the configured
 * var differs, runs the difference's actions once and updates
 * the record. The transition tests below flip the var by
 * building a fresh engine over the same world — exactly what
 * the next cycle after a dashboard flip sees.
 */

import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { GoogleOAuthClient, MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';
import { AccountCoordinator, EMPTY_MIRROR_FEED_STATE, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { ReadService } from '../src/core/read.js';
import { CALENDAR_SCOPES } from '../src/feeds/calendar/calendar.js';
import { MAIL_SCOPES } from '../src/feeds/mail/mail.js';
import { buildAccountEngine } from '../src/host/engine.js';
import { configFromEnv, type CollectorEnv } from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';
import { makeItem } from './helpers.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const SUB = 'sub-1';
const NOW = Date.now();
const BOTH_SCOPES: string[] = [...MAIL_SCOPES, ...CALENDAR_SCOPES];

/** Fake Gmail transport: profile, one anchor message, a watch endpoint. */
function makeGmailFetch() {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url.includes('/users/me/watch')) {
      return json({ historyId: '100', expiration: String(NOW + 7 * 86400_000) });
    }
    if (url.includes('/users/me/stop')) return json({});
    if (url.includes('/users/me/history')) return json({ history: [], historyId: '100' });
    if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'm-1' }] });
    if (url.includes('/users/me/messages/m-1')) {
      return json({ id: 'm-1', historyId: '100', internalDate: String(NOW - 1000), labelIds: ['INBOX'] });
    }
    if (url.includes('/users/me/profile')) return json({ historyId: '100', messagesTotal: 1 });
    return json({});
  }) as typeof fetch;
  return { fetchFn, calls };
}

/** Fake Calendar transport: one primary calendar with one upcoming event. */
function makeCalendarFetch() {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    if (url.includes('/channels/stop')) return new Response(null, { status: 204 });
    if (url.includes('/events/watch')) {
      return json({ resourceId: 'res-cal', expiration: String(NOW + 30 * 86400_000) });
    }
    if (url.includes('/calendarList')) {
      return json({ items: [{ id: 'cal-primary', primary: true, summary: 'Main' }] });
    }
    if (url.includes('/calendars/cal-primary/events')) {
      if (url.includes('syncToken=')) return json({ items: [], nextSyncToken: 'ctok-2' });
      return json({
        items: [
          {
            id: 'ev-1',
            status: 'confirmed',
            summary: 'Team standup',
            created: new Date(NOW - 1000).toISOString(),
            updated: new Date(NOW - 1000).toISOString(),
            start: { dateTime: new Date(NOW + 3600_000).toISOString() },
            end: { dateTime: new Date(NOW + 2 * 3600_000).toISOString() },
          },
        ],
        nextSyncToken: 'ctok-1',
      });
    }
    return json({ items: [] });
  }) as typeof fetch;
  return { fetchFn, calls };
}

/**
 * One account's world: shared stores, coordinator, and fake
 * transports, with engines built over it per env — so a test
 * can flip a CM_*_STATE var mid-scenario (a fresh engine over
 * the same world is exactly what the next cycle after a
 * dashboard flip sees).
 */
async function makeWorld(grantedScopes: string[] | undefined) {
  const gmail = makeGmailFetch();
  const calendar = makeCalendarFetch();
  const storage = new MemoryStorage();
  const coordinator = new AccountCoordinator(TENANT, SUB, storage);
  const registry = new MemoryAccountRegistry();
  // A bound account as the Dec 1, 2026 re-consent left it: the
  // feeds list says mail only (it is informational now); what the
  // account may do is decided by the vars plus this grant record.
  await registry.putAccount({
    tenantId: TENANT,
    accountId: SUB,
    email: 'fourpshot@gmail.com',
    status: 'bound',
    feeds: ['mail'],
    ...(grantedScopes ? { grantedScopes } : {}),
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

  return {
    buildEngine,
    coordinator,
    storage,
    calendarStateStore,
    tenantStore,
    audit,
    gmailCalls: gmail.calls,
    calendarCalls: calendar.calls,
  };
}

async function buildHarness(env: Partial<CollectorEnv>, grantedScopes: string[] | undefined) {
  const world = await makeWorld(grantedScopes);
  const engine = await world.buildEngine(env);
  return { ...world, engine };
}

describe('feed-state config parsing', () => {
  it('CM_MAIL_STATE parses on, hold, and off; absent falls back to on', () => {
    expect(configFromEnv({}).mailState).toBe('on');
    expect(configFromEnv({ CM_MAIL_STATE: 'on' }).mailState).toBe('on');
    expect(configFromEnv({ CM_MAIL_STATE: 'hold' }).mailState).toBe('hold');
    expect(configFromEnv({ CM_MAIL_STATE: 'off' }).mailState).toBe('off');
  });

  it('CM_CALENDAR_STATE parses on, hold, and off; absent falls back to off', () => {
    expect(configFromEnv({}).calendarState).toBe('off');
    expect(configFromEnv({ CM_CALENDAR_STATE: 'on' }).calendarState).toBe('on');
    expect(configFromEnv({ CM_CALENDAR_STATE: 'hold' }).calendarState).toBe('hold');
    expect(configFromEnv({ CM_CALENDAR_STATE: 'off' }).calendarState).toBe('off');
  });

  it('an unrecognized value falls back to the feed default — parsing never throws', () => {
    expect(configFromEnv({ CM_MAIL_STATE: 'paused' }).mailState).toBe('on');
    expect(configFromEnv({ CM_MAIL_STATE: '' }).mailState).toBe('on');
    expect(configFromEnv({ CM_CALENDAR_STATE: 'enabled' }).calendarState).toBe('off');
    expect(configFromEnv({ CM_CALENDAR_STATE: '2' }).calendarState).toBe('off');
  });

  it('values are trimmed and case-insensitive', () => {
    expect(configFromEnv({ CM_MAIL_STATE: ' Hold ' }).mailState).toBe('hold');
    expect(configFromEnv({ CM_CALENDAR_STATE: 'ON' }).calendarState).toBe('on');
  });
});

describe('feed-state engine gating — mail', () => {
  it('on: syncMail pulls through the Gmail transport', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'on' }, BOTH_SCOPES);
    await h.engine.syncMail();
    expect(h.gmailCalls.some((u) => u.includes('/users/me/profile'))).toBe(true);
  });

  it('hold: syncMail returns zeroes and makes no Gmail call', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'hold' }, BOTH_SCOPES);
    const result = await h.engine.syncMail();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(h.gmailCalls).toEqual([]);
  });

  it('off: syncMail returns zeroes and makes no Gmail call', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'off' }, BOTH_SCOPES);
    const result = await h.engine.syncMail();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(h.gmailCalls).toEqual([]);
  });

  it('hold: ensureWatch still renews the watch (the notification stream stays alive)', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'hold' }, BOTH_SCOPES);
    await h.engine.ensureWatch();
    expect(h.gmailCalls.some((u) => u.includes('/users/me/watch'))).toBe(true);
  });

  it('off: ensureWatch makes no Gmail call', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'off' }, BOTH_SCOPES);
    await h.engine.ensureWatch();
    expect(h.gmailCalls).toEqual([]);
  });

  it('hold: reconcile renews the watch but pulls nothing', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'hold' }, BOTH_SCOPES);
    const result = await h.engine.reconcile();
    expect(result.upserted).toBe(0);
    expect(h.gmailCalls.some((u) => u.includes('/users/me/watch'))).toBe(true);
    expect(h.gmailCalls.some((u) => u.includes('/users/me/profile'))).toBe(false);
    expect(h.gmailCalls.some((u) => u.includes('/users/me/history'))).toBe(false);
    expect(h.gmailCalls.some((u) => u.includes('/users/me/messages'))).toBe(false);
  });

  it('off: reconcile makes no Gmail call at all', async () => {
    const h = await buildHarness({ CM_MAIL_STATE: 'off' }, BOTH_SCOPES);
    const result = await h.engine.reconcile();
    expect(result.upserted).toBe(0);
    expect(h.gmailCalls).toEqual([]);
  });
});

describe('feed-state engine gating — calendar', () => {
  it('on with the scope granted: syncCalendar syncs the primary calendar (registry feeds list plays no part)', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'on' }, BOTH_SCOPES);
    const result = await h.engine.syncCalendar();
    expect(result.upserted).toBe(1);
    expect(h.calendarCalls.some((u) => u.includes('/calendars/cal-primary/events'))).toBe(true);
  });

  it('hold: syncCalendar returns zeroes and makes no Calendar call', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'hold' }, BOTH_SCOPES);
    const result = await h.engine.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(h.calendarCalls).toEqual([]);
  });

  it('off: syncCalendar returns zeroes and makes no Calendar call', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'off' }, BOTH_SCOPES);
    const result = await h.engine.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(h.calendarCalls).toEqual([]);
  });

  it('on without the recorded scope: syncCalendar skips cleanly — zeroes, no Calendar call, no throw', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'on' }, [...MAIL_SCOPES]);
    const result = await h.engine.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(h.calendarCalls).toEqual([]);
  });

  it('hold: ensureCalendarChannels still registers channels (state stays warm)', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'hold' }, BOTH_SCOPES);
    await h.engine.ensureCalendarChannels();
    expect(h.calendarCalls.some((u) => u.includes('/events/watch'))).toBe(true);
    const state = await h.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(state?.channel).toBeDefined();
  });

  it('off: ensureCalendarChannels makes no Calendar call', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'off' }, BOTH_SCOPES);
    await h.engine.ensureCalendarChannels();
    expect(h.calendarCalls).toEqual([]);
  });

  it('on without the recorded scope: ensureCalendarChannels registers nothing', async () => {
    const h = await buildHarness({ CM_CALENDAR_STATE: 'on' }, [...MAIL_SCOPES]);
    await h.engine.ensureCalendarChannels();
    expect(h.calendarCalls).toEqual([]);
    const state = await h.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(state?.channel).toBeUndefined();
  });
});

describe('feed-state reads', () => {
  it('a fresh cached mail item is served in every mail state, with no Gmail call', async () => {
    for (const state of ['on', 'hold', 'off'] as const) {
      const h = await buildHarness({ CM_MAIL_STATE: state }, BOTH_SCOPES);
      // §11.4: the read serves the mirror — seed it directly
      // (the mirror is established; coverage from the epoch).
      await h.coordinator.putMirrorState('mail', {
        ...EMPTY_MIRROR_FEED_STATE,
        coverageStart: 0,
      });
      await h.coordinator.mirrorPut(
        makeItem('mail', { id: 'm-cached', tenantId: TENANT, accountId: SUB }),
      );
      await h.coordinator.recordSyncSuccess();
      const reader = new ReadService({
        coordinator: h.coordinator,
        fill: async (feed) => {
          if (feed === 'mail') await h.engine.syncMail();
        },
      });
      const items = await reader.read('mail');
      expect(items.map((i) => i.id)).toEqual(['m-cached']);
      expect(h.gmailCalls).toEqual([]);
    }
  });
});

describe('feed-state transitions — calendar', () => {
  it('off→on (first enablement, no applied record): initial window sync and channel registration run', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    const result = await engine.syncCalendar();
    expect(result.upserted).toBe(1);
    // The initial sync is the window sync: its events call
    // carries no syncToken.
    const eventsCalls = w.calendarCalls.filter((u) => u.includes('/calendars/cal-primary/events?'));
    expect(eventsCalls.length).toBeGreaterThan(0);
    expect(eventsCalls.every((u) => !u.includes('syncToken='))).toBe(true);
    // Channels register as part of the transition.
    expect(w.calendarCalls.some((u) => u.includes('/events/watch'))).toBe(true);
    const state = await w.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(state?.channel).toBeDefined();
    expect(state?.syncToken).toBe('ctok-1');
    // The applied record updated to the configured state.
    expect(await w.calendarStateStore.getAppliedFeedState(TENANT, SUB)).toBe('on');
  });

  it('a state change is detected once: the next cycle syncs incrementally and registers nothing new', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.calendarStateStore.putAppliedFeedState(TENANT, SUB, 'off');
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    await engine.syncCalendar();
    expect(await w.calendarStateStore.getAppliedFeedState(TENANT, SUB)).toBe('on');
    const callsAfterTransition = w.calendarCalls.length;
    const result = await engine.syncCalendar();
    expect(result.upserted).toBe(0);
    const later = w.calendarCalls.slice(callsAfterTransition);
    // Incremental: the events call carries the stored token, and
    // the transition's channel registration does not repeat.
    expect(later.some((u) => u.includes('syncToken=ctok-1'))).toBe(true);
    expect(later.some((u) => u.includes('/events/watch'))).toBe(false);
  });

  it('on→off: channels are stopped and the sync state is kept for resume', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const on = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    await on.ensureCalendarChannels();
    const before = await w.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(before?.channel).toBeDefined();
    expect(before?.syncToken).toBe('ctok-1');
    const off = await w.buildEngine({ CM_CALENDAR_STATE: 'off' });
    const result = await off.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(w.calendarCalls.some((u) => u.includes('/channels/stop'))).toBe(true);
    const after = await w.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(after?.channel).toBeUndefined();
    expect(after?.syncToken).toBe('ctok-1');
    expect(await w.calendarStateStore.getAppliedFeedState(TENANT, SUB)).toBe('off');
    // Cached events are untouched by the stop.
    expect(await w.tenantStore.listByAccount(TENANT, SUB, 'calendar')).toHaveLength(1);
  });

  it('off→hold: the renewal leg registers and keeps channels, and nothing syncs', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const hold = await w.buildEngine({ CM_CALENDAR_STATE: 'hold' });
    await hold.ensureCalendarChannels();
    expect(await w.calendarStateStore.getAppliedFeedState(TENANT, SUB)).toBe('hold');
    expect(w.calendarCalls.some((u) => u.includes('/events/watch'))).toBe(true);
    expect(w.calendarCalls.some((u) => u.includes('/calendars/cal-primary/events?'))).toBe(false);
    const state = await w.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(state?.channel).toBeDefined();
    // A sync attempt in hold stays a no-op.
    const result = await hold.syncCalendar();
    expect(result.upserted).toBe(0);
    expect(w.calendarCalls.some((u) => u.includes('/calendars/cal-primary/events?'))).toBe(false);
  });

  it('steady state: with the applied record already matching, the renewal leg runs no transition sync', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.calendarStateStore.putAppliedFeedState(TENANT, SUB, 'on');
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    await engine.ensureCalendarChannels();
    // The renewal leg did its steady-state work (calendar list
    // consulted, channel registered) — but no sync ran: the
    // transition's initial sync is not a steady-state behavior.
    expect(w.calendarCalls.some((u) => u.includes('/calendarList'))).toBe(true);
    expect(w.calendarCalls.some((u) => u.includes('/calendars/cal-primary/events?'))).toBe(false);
  });
});

describe('feed-state transitions — mail', () => {
  it('off→on with a stale cursor: the resumed pull rebases through the cursor-cap precondition, and the applied record updates', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.coordinator.setAppliedFeedState('mail', 'off');
    // A cursor at position 1000 whose stamp is two hours old:
    // the resumed pull must re-anchor under the one-hour cap,
    // never pull the whole gap.
    await w.storage.put('cursors', { historyId: '1000' });
    await w.storage.put('cursor-stamps', { historyIdAt: Date.now() - 2 * 60 * 60 * 1000 });
    const engine = await w.buildEngine({ CM_MAIL_STATE: 'on' });
    const result = await engine.syncMail();
    expect(result.rebaselined).toBe(true);
    expect(await w.coordinator.getAppliedFeedState('mail')).toBe('on');
    const ev = (await w.audit.list(TENANT)).find((e) => e.type === 'rebaseline');
    expect(ev?.detail).toMatchObject({
      feed: 'mail',
      reason: 'stale-cursor',
      oldHistoryId: '1000',
      newHistoryId: '99',
    });
    expect((await w.coordinator.getCursors()).historyId).toBe('99');
  });

  it('hold→on: pulls resume and the applied record updates', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.coordinator.setAppliedFeedState('mail', 'hold');
    const engine = await w.buildEngine({ CM_MAIL_STATE: 'on' });
    await engine.syncMail();
    expect(w.gmailCalls.some((u) => u.includes('/users/me/profile'))).toBe(true);
    expect(await w.coordinator.getAppliedFeedState('mail')).toBe('on');
  });

  it('on→off: pulls stop and the applied record updates; a second cycle is steady', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.coordinator.setAppliedFeedState('mail', 'on');
    const off = await w.buildEngine({ CM_MAIL_STATE: 'off' });
    const result = await off.syncMail();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(w.gmailCalls).toEqual([]);
    expect(await w.coordinator.getAppliedFeedState('mail')).toBe('off');
    const again = await off.syncMail();
    expect(again).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(w.gmailCalls).toEqual([]);
  });
});

describe('feed-state transitions — push deliveries in mail off', () => {
  class FakeDOStorage {
    private readonly map = new Map<string, unknown>();
    async get<T>(key: string): Promise<T | undefined> {
      return this.map.get(key) as T | undefined;
    }
    async put(key: string | Record<string, unknown>, value?: unknown): Promise<void> {
      // Both storage.put forms: a single key, or the atomic
      // multi-key record form the failure recording writes through.
      if (typeof key === 'object') {
        for (const [k, v] of Object.entries(key)) this.map.set(k, v);
        return;
      }
      this.map.set(key, value);
    }
    async delete(key: string): Promise<boolean> {
      return this.map.delete(key);
    }
    async setAlarm(): Promise<void> {}
    async list(options?: { prefix?: string }): Promise<Map<string, unknown>> {
      const out = new Map<string, unknown>();
      for (const [k, v] of this.map) {
        if (!options?.prefix || k.startsWith(options.prefix)) out.set(k, v);
      }
      return out;
    }
    async getAlarm(): Promise<number | null> {
      return null;
    }
  }

  async function notifyAndHealth(mailState: string): Promise<number | null> {
    const state = { id: { name: `${TENANT}:${SUB}` }, storage: new FakeDOStorage() } as never;
    const env = { CM_MAIL_STATE: mailState } as CoordinatorEnv;
    const obj = new AccountSyncDO(state, env);
    const notify = await obj.fetch(new Request('https://do/notify', { method: 'POST' }));
    expect(notify.status).toBe(200);
    const health = await obj.fetch(new Request('https://do/health'));
    const body = (await health.json()) as { collation: { pendingNotificationAt: number | null } };
    return body.collation.pendingNotificationAt;
  }

  it('mail off: a push delivery is acked but not collated; mail on and hold: it collates', async () => {
    expect(await notifyAndHealth('off')).toBeNull();
    expect(await notifyAndHealth('on')).not.toBeNull();
    expect(await notifyAndHealth('hold')).not.toBeNull();
  });
});
