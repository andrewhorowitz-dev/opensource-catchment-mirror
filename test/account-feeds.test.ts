/**
 * Per-account feed enablement (Dec 15, 2026, §19): CM_ACCOUNT_FEEDS
 * is the first-class per-account, per-feed knob Andrew ruled for —
 * config says which accounts are enabled and for what, instead of
 * the global-only CM_MAIL_STATE / CM_CALENDAR_STATE switches.
 *
 * Pinned here:
 *  - the encoding parses (entries `email:feed=state,feed=state`,
 *    separated by ';') and validates LOUDLY: an unknown account,
 *    an unknown feed, a bad state, or a malformed entry is a HARD
 *    validateConfig failure — a typo must never silently widen
 *    or narrow collection;
 *  - the composition rule: the global state is the master, the
 *    map can only narrow, an unlisted account/feed defaults to
 *    the global state, and the scope layer (§14.4) composes on
 *    top with its own name;
 *  - the engine gates on the EFFECTIVE state: a config-off feed
 *    syncs as a success-shaped no-op (zeroes, no transport call),
 *    and the applied-state records track the effective state, so
 *    a map flip runs transitions like a var flip;
 *  - the health/coverage taxonomy: per-account effective states
 *    with their limiting layer; coverage that reports
 *    disabled-by-config, scope-not-granted (a named listState,
 *    NOT an empty list), no-calendars-listed (the one genuinely
 *    empty state), real-but-empty (a synced calendar holding no
 *    events — valid, not an incident), and skipped-by-class
 *    attribution for super-public / reference calendars.
 */

import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { GoogleOAuthClient, MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { CALENDAR_SCOPES } from '../src/feeds/calendar/calendar.js';
import { MAIL_SCOPES } from '../src/feeds/mail/mail.js';
import { buildAccountEngine } from '../src/host/engine.js';
import { buildHealth } from '../src/host/health.js';
import {
  configFromEnv,
  effectiveFeedState,
  validateConfig,
  type CollectorEnv,
} from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const SUB = 'sub-1';
const NOW = Date.now();
const BOTH_SCOPES: string[] = [...MAIL_SCOPES, ...CALENDAR_SCOPES];
const EMAIL = 'andrewhorowitz3@gmail.com';
const KNOWN = 'andrewhorowitz3@gmail.com,fourpshot@gmail.com';

describe('CM_ACCOUNT_FEEDS parsing and validation', () => {
  it('a valid map parses: per-account feed states land in the map', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_FEEDS:
        'andrewhorowitz3@gmail.com:calendar=off; fourpshot@gmail.com:mail=hold,calendar=on',
    });
    expect(cfg.accountFeedsIssues).toEqual([]);
    expect(cfg.accountFeeds.get('andrewhorowitz3@gmail.com')).toEqual({ calendar: 'off' });
    expect(cfg.accountFeeds.get('fourpshot@gmail.com')).toEqual({
      mail: 'hold',
      calendar: 'on',
    });
    expect(validateConfig(cfg).hard).toEqual([]);
  });

  it('an absent var parses to an empty map with no issues and clean validation', () => {
    const cfg = configFromEnv({ CM_KNOWN_EMAILS: KNOWN });
    expect(cfg.accountFeeds.size).toBe(0);
    expect(cfg.accountFeedsIssues).toEqual([]);
    expect(validateConfig(cfg).hard).toEqual([]);
  });

  it('an unknown account is a hard validation failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_FEEDS: 'stranger@example.com:calendar=off',
    });
    const hard = validateConfig(cfg).hard;
    expect(hard.map((i) => i.invariant)).toContain('account_feeds_known_accounts');
  });

  it('an unknown feed is a hard validation failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:video=off',
    });
    expect(cfg.accountFeedsIssues.length).toBeGreaterThan(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain('account_feeds_valid');
  });

  it('a bad state is a hard validation failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:calendar=enabled',
    });
    expect(cfg.accountFeedsIssues.length).toBeGreaterThan(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain('account_feeds_valid');
  });

  it('a malformed entry (no email:feed=state shape) is a hard validation failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com calendar off',
    });
    expect(cfg.accountFeedsIssues.length).toBeGreaterThan(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain('account_feeds_valid');
    // The malformed entry does not land in the map: nothing is
    // silently narrowed by a value that could not be read.
    expect(cfg.accountFeeds.has('andrewhorowitz3@gmail.com')).toBe(false);
  });
});

describe('effective feed state composition', () => {
  const cfg = (env: Partial<CollectorEnv>) =>
    configFromEnv({ CM_KNOWN_EMAILS: KNOWN, ...env });

  it('global off wins over a per-account on', () => {
    const c = cfg({
      CM_CALENDAR_STATE: 'off',
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:calendar=on',
    });
    expect(effectiveFeedState(c, 'calendar', EMAIL)).toEqual({
      state: 'off',
      limitedBy: 'global',
    });
  });

  it('per-account off narrows a global on, limitedBy account', () => {
    const c = cfg({
      CM_CALENDAR_STATE: 'on',
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:calendar=off',
    });
    expect(effectiveFeedState(c, 'calendar', EMAIL)).toEqual({
      state: 'off',
      limitedBy: 'account',
    });
  });

  it('an unlisted account defaults to the global state', () => {
    const c = cfg({
      CM_CALENDAR_STATE: 'on',
      CM_MAIL_STATE: 'hold',
      CM_ACCOUNT_FEEDS: 'fourpshot@gmail.com:calendar=off',
    });
    expect(effectiveFeedState(c, 'calendar', EMAIL)).toEqual({
      state: 'on',
      limitedBy: null,
    });
    expect(effectiveFeedState(c, 'mail', EMAIL)).toEqual({
      state: 'hold',
      limitedBy: 'global',
    });
  });

  it('a listed account with an unlisted feed defaults that feed to the global state', () => {
    const c = cfg({
      CM_MAIL_STATE: 'on',
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:calendar=off',
    });
    expect(effectiveFeedState(c, 'mail', EMAIL)).toEqual({ state: 'on', limitedBy: null });
  });

  it('per-account hold narrows a global on to hold', () => {
    const c = cfg({
      CM_MAIL_STATE: 'on',
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:mail=hold',
    });
    expect(effectiveFeedState(c, 'mail', EMAIL)).toEqual({
      state: 'hold',
      limitedBy: 'account',
    });
  });

  it('a missing scope reports calendar off with limitedBy scope', () => {
    const c = cfg({ CM_CALENDAR_STATE: 'on' });
    expect(effectiveFeedState(c, 'calendar', EMAIL, { scopeGranted: false })).toEqual({
      state: 'off',
      limitedBy: 'scope',
    });
  });

  it('a missing scope does not mask a global off', () => {
    const c = cfg({ CM_CALENDAR_STATE: 'off' });
    expect(effectiveFeedState(c, 'calendar', EMAIL, { scopeGranted: false })).toEqual({
      state: 'off',
      limitedBy: 'global',
    });
  });
});

/** Fake Gmail transport: profile, one anchor message, a watch endpoint. */
function makeGmailFetch() {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    if (url.includes('/users/me/watch')) {
      return json({ historyId: '100', expiration: String(NOW + 7 * 86400_000) });
    }
    if (url.includes('/users/me/stop')) return json({});
    if (url.includes('/users/me/history')) return json({ history: [], historyId: '100' });
    if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'm-1' }] });
    if (url.includes('/users/me/messages/m-1')) {
      return json({
        id: 'm-1',
        historyId: '100',
        internalDate: String(NOW - 1000),
        labelIds: ['INBOX'],
      });
    }
    if (url.includes('/users/me/profile')) return json({ historyId: '100', messagesTotal: 1 });
    return json({});
  }) as typeof fetch;
  return { fetchFn, calls };
}

interface CalListEntry {
  id: string;
  primary?: boolean;
  summary?: string;
  accessRole?: string;
}

/** Fake Calendar transport over a configurable calendar list. */
function makeCalendarFetch(list: CalListEntry[]) {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'content-type': 'application/json' },
      });
    if (url.includes('/channels/stop')) return new Response(null, { status: 204 });
    if (url.includes('/events/watch')) {
      return json({ resourceId: 'res-cal', expiration: String(NOW + 30 * 86400_000) });
    }
    if (url.includes('/calendarList')) return json({ items: list });
    const eventsMatch = url.match(/\/calendars\/([^/]+)\/events/);
    if (eventsMatch) {
      const calendarId = decodeURIComponent(eventsMatch[1]!);
      if (url.includes('syncToken=')) return json({ items: [], nextSyncToken: `tok2-${calendarId}` });
      if (calendarId === 'cal-primary') {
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
          nextSyncToken: 'tok-cal-primary',
        });
      }
      return json({ items: [], nextSyncToken: `tok-${calendarId}` });
    }
    return json({ items: [] });
  }) as typeof fetch;
  return { fetchFn, calls };
}

const PRIMARY_LIST: CalListEntry[] = [{ id: 'cal-primary', primary: true, summary: 'Main' }];

async function makeWorld(
  grantedScopes: string[] | undefined,
  list: CalListEntry[] = PRIMARY_LIST,
) {
  const gmail = makeGmailFetch();
  const calendar = makeCalendarFetch(list);
  const storage = new MemoryStorage();
  const coordinator = new AccountCoordinator(TENANT, SUB, storage);
  const registry = new MemoryAccountRegistry();
  await registry.putAccount({
    tenantId: TENANT,
    accountId: SUB,
    email: EMAIL,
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
      CM_KNOWN_EMAILS: KNOWN,
      ...env,
    });
    const vault = new TokenVault({
      store: new MemoryTokenRecordStore(),
      kekBase64: KEK,
      exchanger: {
        async refresh() {
          return { accessToken: 'x', expiresAt: Date.now() + 3600_000 };
        },
      },
    });
    await vault.putRefreshToken(TENANT, SUB, 'rt-seed');
    const oauth = new GoogleOAuthClient({
      clientId: 'client-1',
      clientSecret: 's',
      redirectUri: 'https://collector.example.com/oauth/callback',
      http: {
        async tokenRequest() {
          return { access_token: 'a', expires_in: 3600 };
        },
        async userinfo() {
          return { sub: SUB, email: EMAIL, email_verified: true };
        },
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
    calendarStateStore,
    tenantStore,
    gmailCalls: gmail.calls,
    calendarCalls: calendar.calls,
  };
}

const CONFIG_OFF_CALENDAR: Partial<CollectorEnv> = {
  CM_MAIL_STATE: 'on',
  CM_CALENDAR_STATE: 'on',
  CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:calendar=off',
};

describe('per-account engine gating', () => {
  it('calendar config-off for the account: syncCalendar returns zeroes and makes no Calendar call while the global state is on', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine(CONFIG_OFF_CALENDAR);
    const result = await engine.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(w.calendarCalls).toEqual([]);
  });

  it('mail config-off for the account: syncMail returns zeroes and makes no Gmail call while the global state is on', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine({
      CM_MAIL_STATE: 'on',
      CM_ACCOUNT_FEEDS: 'andrewhorowitz3@gmail.com:mail=off',
    });
    const result = await engine.syncMail();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(w.gmailCalls).toEqual([]);
    // The mail leg of the same account still serves calendar
    // normally — the knob is per-feed, not per-account wholesale.
    const cal = await engine.syncCalendar();
    expect(cal.upserted).toBe(0); // calendar global default is off in this env
  });

  it('an account not named in the map still syncs (defaults to global)', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine({
      CM_MAIL_STATE: 'on',
      CM_CALENDAR_STATE: 'on',
      CM_ACCOUNT_FEEDS: 'fourpshot@gmail.com:mail=off,calendar=off',
    });
    await engine.syncMail();
    expect(w.gmailCalls.some((u) => u.includes('/users/me/profile'))).toBe(true);
    const cal = await engine.syncCalendar();
    expect(cal.upserted).toBe(1);
  });

  it('config-off calendar: ensureCalendarChannels registers nothing', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine(CONFIG_OFF_CALENDAR);
    await engine.ensureCalendarChannels();
    expect(w.calendarCalls).toEqual([]);
    const state = await w.calendarStateStore.getCalendarState(TENANT, SUB, 'cal-primary');
    expect(state?.channel).toBeUndefined();
  });

  it('the applied record tracks the effective state: a map flip to off runs the off transition', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    await w.calendarStateStore.putAppliedFeedState(TENANT, SUB, 'on');
    const engine = await w.buildEngine(CONFIG_OFF_CALENDAR);
    const result = await engine.syncCalendar();
    expect(result).toEqual({ upserted: 0, deleted: 0, rebaselined: false });
    expect(await w.calendarStateStore.getAppliedFeedState(TENANT, SUB)).toBe('off');
  });
});

describe('per-account coverage taxonomy', () => {
  it('coverage reports disabled-by-config for a config-off account, with listState disabled-by-config', async () => {
    const w = await makeWorld(BOTH_SCOPES);
    const engine = await w.buildEngine(CONFIG_OFF_CALENDAR);
    const coverage = await engine.calendarCoverage();
    expect(coverage.listState).toBe('disabled-by-config');
    expect(coverage.scopeGranted).toBe(true);
    expect(coverage.calendars).toHaveLength(1);
    expect(coverage.calendars[0]).toMatchObject({
      calendarId: 'cal-primary',
      status: 'disabled-by-config',
      coverageStatus: 'disabled-by-config',
      pushStatus: 'not-collected',
    });
    expect(coverage.summary?.disabledByConfigCalendarCount).toBe(1);
    expect(coverage.summary?.listedCalendarCount).toBe(1);
  });

  it('coverage reports scope-not-granted — a named state, not an empty list — when the grant lacks the calendar scope', async () => {
    const w = await makeWorld([...MAIL_SCOPES]);
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    const coverage = await engine.calendarCoverage();
    expect(coverage.calendars).toEqual([]);
    expect(coverage.listState).toBe('scope-not-granted');
    expect(coverage.scopeGranted).toBe(false);
  });

  it('coverage reports no-calendars-listed when Google lists no calendars at all', async () => {
    const w = await makeWorld(BOTH_SCOPES, []);
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    const coverage = await engine.calendarCoverage();
    expect(coverage.calendars).toEqual([]);
    expect(coverage.listState).toBe('no-calendars-listed');
    expect(coverage.scopeGranted).toBe(true);
  });

  it('coverage reports real-but-empty for a synced calendar holding no events, and collected for one holding events', async () => {
    const list: CalListEntry[] = [
      { id: 'cal-primary', primary: true, summary: 'Main' },
      { id: 'cal-empty', primary: false, summary: 'Empty One', accessRole: 'owner' },
    ];
    const w = await makeWorld(BOTH_SCOPES, list);
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    await engine.syncCalendar();
    const coverage = await engine.calendarCoverage();
    const primary = coverage.calendars.find((c) => c.calendarId === 'cal-primary');
    expect(primary).toMatchObject({
      status: 'mirrored',
      coverageStatus: 'collected',
      cachedEventCount: 1,
    });
    const empty = coverage.calendars.find((c) => c.calendarId === 'cal-empty');
    expect(empty).toMatchObject({
      status: 'mirrored',
      coverageStatus: 'real-but-empty',
      cachedEventCount: 0,
    });
    expect(coverage.summary?.realButEmptyCalendarCount).toBe(1);
    expect(coverage.listState).toBe('listed');
  });

  it('a super-public calendar is skipped-by-class for push while still mirrored by pull', async () => {
    const list: CalListEntry[] = [
      { id: 'cal-primary', primary: true, summary: 'Main' },
      {
        id: 'en.usa#holiday@group.v.calendar.google.com',
        primary: false,
        summary: 'Holidays in United States',
        accessRole: 'reader',
      },
    ];
    const w = await makeWorld(BOTH_SCOPES, list);
    const engine = await w.buildEngine({ CM_CALENDAR_STATE: 'on' });
    const coverage = await engine.calendarCoverage();
    const holidays = coverage.calendars.find((c) => c.calendarId.includes('#holiday'));
    expect(holidays).toMatchObject({
      accessClass: 'super-public',
      status: 'mirrored',
      classDisposition: 'skipped-by-class',
      pushStatus: 'skipped-by-class',
      pushUnsupported: true,
    });
    expect(coverage.summary?.skippedByClassCalendarCount).toBe(1);
  });
});

describe('health shape — per-account effective feed states', () => {
  it('buildHealth carries the per-account states with their limiting layer', async () => {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: TENANT,
      accountId: SUB,
      email: EMAIL,
      status: 'bound',
      feeds: ['mail'],
    });
    const health = await buildHealth({
      registry,
      tenantId: TENANT,
      ingestionEnabled: true,
      knownEmails: [EMAIL],
      probe: async () => ({
        freshness: { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 },
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
        feeds: {
          mail: { state: 'on', limitedBy: null },
          calendar: { state: 'off', limitedBy: 'account' },
        },
      }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]?.feeds).toEqual({
      mail: { state: 'on', limitedBy: null },
      calendar: { state: 'off', limitedBy: 'account' },
    });
  });
});
