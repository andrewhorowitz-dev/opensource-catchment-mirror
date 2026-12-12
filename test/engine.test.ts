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
