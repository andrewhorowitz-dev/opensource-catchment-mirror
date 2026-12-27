import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { GoogleOAuthClient, MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { RetentionPolicyError } from '../src/core/retention.js';
import { buildAccountEngine } from '../src/host/engine.js';
import { configFromEnv } from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

function buildEngine(retentionPolicy: Parameters<typeof buildAccountEngine>[0]['retentionPolicy']) {
  const cfg = configFromEnv({
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_HOSTNAME: 'collector.example.com',
  });
  const vault = new TokenVault({
    store: new MemoryTokenRecordStore(),
    kekBase64: KEK,
    exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
  });
  const oauth = new GoogleOAuthClient({
    clientId: 'client-1',
    clientSecret: 's',
    redirectUri: 'https://collector.example.com/oauth/callback',
    http: {
      async tokenRequest() { return { access_token: 'a', expires_in: 3600 }; },
      async userinfo() { return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true }; },
    },
  });
  return buildAccountEngine({
    cfg,
    tenantId: 'andrew',
    accountId: 'sub-1',
    coordinator: new AccountCoordinator('andrew', 'sub-1', new MemoryStorage()),
    stores: {
      tenantStore: new InMemoryTenantStore(),
      audit: new MemoryAuditLog(),
      registry: new MemoryAccountRegistry(),
      calendarStateStore: new InMemoryCalendarStateStore(),
    },
    vault,
    oauth,
    retentionPolicy,
  });
}

describe('buildAccountEngine retention wiring (§13.1, Compliance C-F3)', () => {
  it('constructs on the default policy (collector declared policy = effective defaults)', () => {
    expect(buildEngine({}).accountId).toBe('sub-1');
  });

  it('an over-ceiling host policy fails at construction, not at trim time', () => {
    expect(() => buildEngine({ tasks: 400 * 24 * 60 * 60 * 1000 })).toThrow(RetentionPolicyError);
  });

  it('constructs with calendar retention at 30 days (Dec 12, 2026 ruling) — the removed 7-day ceiling no longer fails construction', () => {
    // Regression (Dec 12, 2026): construction validates the whole
    // policy, so the calendar ceiling entry failing here is what
    // poisoned every sync and read fill for the account once the
    // host configured the ruled 30-day calendar retention.
    expect(buildEngine({ calendar: 30 * 24 * 60 * 60 * 1000 }).accountId).toBe('sub-1');
  });
});

describe('one-hour pull cap — the skip is audit-recorded (§8.3)', () => {
  it('a stale-cursor sync appends a rebaseline audit event carrying the old cursor, the anchor, and the skipped window', async () => {
    const cfg = configFromEnv({
      CM_TENANT_ID: 'andrew',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_HOSTNAME: 'collector.example.com',
    });
    const vault = new TokenVault({
      store: new MemoryTokenRecordStore(),
      kekBase64: KEK,
      exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
    });
    await vault.putRefreshToken('andrew', 'sub-1', 'rt-seed');
    const oauth = new GoogleOAuthClient({
      clientId: 'client-1',
      clientSecret: 's',
      redirectUri: 'https://collector.example.com/oauth/callback',
      http: {
        async tokenRequest() { return { access_token: 'a', expires_in: 3600 }; },
        async userinfo() { return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true }; },
      },
    });
    // A cursor at position 1000 whose stamp is two hours old:
    // the next sync must re-anchor, not pull from it.
    const storage = new MemoryStorage();
    await storage.put('cursors', { historyId: '1000' });
    await storage.put('cursor-stamps', { historyIdAt: Date.now() - 2 * 60 * 60 * 1000 });
    const coordinator = new AccountCoordinator('andrew', 'sub-1', storage);
    const audit = new MemoryAuditLog();
    // Gmail transport stub: the window's one message sits at
    // history position 1004, so the anchor is 1003; the history
    // window from there is empty.
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
      if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'm-recent' }] });
      if (url.includes('/users/me/messages/')) {
        return json({
          id: 'm-recent',
          historyId: '1004',
          internalDate: String(Date.now() - 30 * 60 * 1000),
          labelIds: ['INBOX'],
        });
      }
      if (url.includes('/users/me/history?')) return json({ history: [] });
      if (url.includes('/users/me/profile')) return json({ historyId: '1005', messagesTotal: 1 });
      return new Response('{}', { status: 404 });
    }) as typeof fetch;
    const engine = buildAccountEngine({
      cfg,
      tenantId: 'andrew',
      accountId: 'sub-1',
      coordinator,
      stores: {
        tenantStore: new InMemoryTenantStore(),
        audit,
        registry: new MemoryAccountRegistry(),
        calendarStateStore: new InMemoryCalendarStateStore(),
      },
      vault,
      oauth,
      retentionPolicy: {},
      fetchFn,
    });
    const result = await engine.syncMail();
    expect(result.rebaselined).toBe(true);
    const events = await audit.list('andrew');
    const ev = events.find((e) => e.type === 'rebaseline');
    expect(ev).toBeDefined();
    expect(ev!.detail).toMatchObject({
      feed: 'mail',
      reason: 'stale-cursor',
      oldHistoryId: '1000',
      newHistoryId: '1003',
    });
    const start = ev!.detail!.skippedWindowStart as number;
    const end = ev!.detail!.skippedWindowEnd as number;
    expect(end - start).toBe(60 * 60 * 1000);
    expect((await coordinator.getCursors()).historyId).toBe('1003');
  });
});

describe('trimRetention streams the mirror enumeration (Dec 26, 2026)', () => {
  const DAY = 24 * 60 * 60 * 1000;

  function buildEngineWithParts() {
    const cfg = configFromEnv({
      CM_TENANT_ID: 'andrew',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_HOSTNAME: 'collector.example.com',
    });
    const vault = new TokenVault({
      store: new MemoryTokenRecordStore(),
      kekBase64: KEK,
      exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
    });
    const oauth = new GoogleOAuthClient({
      clientId: 'client-1',
      clientSecret: 's',
      redirectUri: 'https://collector.example.com/oauth/callback',
      http: {
        async tokenRequest() { return { access_token: 'x', expires_in: 3600 }; },
        async userinfo() { return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true }; },
      },
    });
    const coordinator = new AccountCoordinator('andrew', 'sub-1', new MemoryStorage());
    const tenantStore = new InMemoryTenantStore();
    const engine = buildAccountEngine({
      cfg,
      tenantId: 'andrew',
      accountId: 'sub-1',
      coordinator,
      stores: {
        tenantStore,
        audit: new MemoryAuditLog(),
        registry: new MemoryAccountRegistry(),
        calendarStateStore: new InMemoryCalendarStateStore(),
      },
      vault,
      oauth,
      retentionPolicy: {},
    });
    return { engine, coordinator, tenantStore };
  }

  function mailItem(id: string, createdAt: number) {
    return {
      id,
      tenantId: 'andrew' as const,
      accountId: 'sub-1',
      feed: 'mail' as const,
      ingestionClass: 'google' as const,
      sourceCreatedAt: createdAt,
      sourceUpdatedAt: createdAt,
      payload: { raw: 'x'.repeat(1024) },
    };
  }

  function calendarItem(id: string, endAt: number) {
    return {
      id,
      tenantId: 'andrew' as const,
      accountId: 'sub-1',
      feed: 'calendar' as const,
      ingestionClass: 'google' as const,
      sourceCreatedAt: endAt - DAY,
      sourceUpdatedAt: endAt,
      sourceEndAt: endAt,
      payload: { status: 'confirmed' },
    };
  }

  it('trims a large mirror correctly, in both stores, without a whole-feed list', async () => {
    const { engine, coordinator, tenantStore } = buildEngineWithParts();
    const now = Date.now();
    // 120 expired mail items — more than two BURST_THRESHOLD
    // slices — plus 3 fresh; 5 ended-long-ago calendar events
    // plus 2 current. Before the streaming fix this enumeration
    // materialized every payload at once (the isolate kill);
    // the trim must still land exactly the expired set.
    for (let i = 0; i < 120; i++) {
      const item = mailItem(`old-${i}`, now - 40 * DAY);
      await tenantStore.putItem('andrew', item);
      await coordinator.mirrorPut(item);
    }
    for (let i = 0; i < 3; i++) {
      const item = mailItem(`fresh-${i}`, now);
      await tenantStore.putItem('andrew', item);
      await coordinator.mirrorPut(item);
    }
    for (let i = 0; i < 5; i++) {
      const item = calendarItem(`cal-1:ended-${i}`, now - 40 * DAY);
      await tenantStore.putItem('andrew', item);
      await coordinator.mirrorPut(item);
    }
    for (let i = 0; i < 2; i++) {
      const item = calendarItem(`cal-1:current-${i}`, now + DAY);
      await tenantStore.putItem('andrew', item);
      await coordinator.mirrorPut(item);
    }

    const trimmed = await engine.trimRetention();
    expect(trimmed).toBe(125);

    expect((await coordinator.mirrorIds('mail')).sort()).toEqual(['fresh-0', 'fresh-1', 'fresh-2']);
    expect((await coordinator.mirrorIds('calendar')).sort()).toEqual([
      'cal-1:current-0',
      'cal-1:current-1',
    ]);
    const storedMail = await tenantStore.listByAccount('andrew', 'sub-1', 'mail');
    expect(storedMail.map((i) => i.id).sort()).toEqual(['fresh-0', 'fresh-1', 'fresh-2']);
    const storedCalendar = await tenantStore.listByAccount('andrew', 'sub-1', 'calendar');
    expect(storedCalendar.map((i) => i.id).sort()).toEqual(['cal-1:current-0', 'cal-1:current-1']);
  });
});
