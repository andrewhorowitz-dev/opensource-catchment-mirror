import { describe, expect, it } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { TokenVault } from '../src/auth/token-vault.js';
import {
  applyNotification,
  collationGateDecision,
  probeAnchorAt,
  probeDue,
  probeDueAt,
  DEFAULT_COLLATION_POLICY,
  type CollationState,
} from '../src/core/collation.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { createMemoryStores } from '../src/store/memory.js';
import { NOW } from './helpers.js';

/**
 * The probe is cursor-anchored (Dec 14, 2026 ruling): staleness
 * is the sync cursor's age measured against now, capped at the
 * probe interval — "doesn't matter last notification." These
 * tests pin the three properties the ruling names: the probe
 * deadline derives from the last pull (the last advance of the
 * cursors) and not from notification arrivals; an arrival never
 * moves a set deadline; and a past-due deadline clamps to the
 * earliest alarm opportunity instead of being discarded. The
 * last test replays the Dec 14 fourpshot stall end to end at
 * the unit level.
 */

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const POLICY = DEFAULT_COLLATION_POLICY;

describe('probe cursor anchoring', () => {
  it('probe deadline derives from the last pull, not the last notification', () => {
    // A pull an hour and a half ago; a notification 10 minutes
    // ago. Under the pre-ruling anchor (the later of the two)
    // the probe would sit 50 minutes in the future; under the
    // ruling it is already due — the cursor is 90 minutes old.
    const state: CollationState = {
      ...initialState(),
      lastPullAt: NOW - 90 * MINUTE,
      lastNotificationAt: NOW - 10 * MINUTE,
      pendingNotificationAt: null,
    };

    expect(probeAnchorAt(state)).toBe(NOW - 90 * MINUTE);
    expect(probeDueAt(state, POLICY)).toBe(NOW - 30 * MINUTE);
    expect(probeDue(state, NOW, POLICY)).toBe(true);
  });

  it('a notification arrival does not move the probe deadline', () => {
    let state: CollationState = {
      ...initialState(),
      lastPullAt: NOW,
      lastNotificationAt: null,
      pendingNotificationAt: null,
    };
    const deadlineBefore = probeDueAt(state, POLICY);
    expect(deadlineBefore).toBe(NOW + HOUR);

    // Arrivals land — one just now, one 45 minutes later. The
    // pending marker and the most-recent stamp record them;
    // the probe deadline does not move a millisecond.
    state = applyNotification(state, NOW + 5 * MINUTE).state;
    state = applyNotification(state, NOW + 45 * MINUTE).state;

    expect(state.pendingNotificationAt).toBe(NOW + 5 * MINUTE);
    expect(state.lastNotificationAt).toBe(NOW + 45 * MINUTE);
    expect(probeDueAt(state, POLICY)).toBe(deadlineBefore);
    // And with the pending marker consumed, the gate still
    // denies just before the ORIGINAL deadline and admits at
    // it — arrivals bought the account no extra time.
    const consumed: CollationState = { ...state, pendingNotificationAt: null };
    expect(collationGateDecision(consumed, NOW + HOUR - SECOND, POLICY).decision).toEqual({
      allowed: false,
      reason: 'no-notification',
      retryAt: NOW + HOUR,
    });
    expect(collationGateDecision(consumed, NOW + HOUR, POLICY).decision).toEqual({
      allowed: true,
    });
  });

  it('a cursor older than the probe interval makes the probe due at once', () => {
    // Three hours since the last pull, no notification ever:
    // the probe is not "due in another hour" — it is due now.
    const state: CollationState = {
      ...initialState(),
      lastPullAt: NOW - 3 * HOUR,
      lastNotificationAt: null,
      pendingNotificationAt: null,
    };

    expect(probeDueAt(state, POLICY)).toBe(NOW - 2 * HOUR);
    expect(probeDue(state, NOW, POLICY)).toBe(true);
    expect(collationGateDecision(state, NOW, POLICY).decision).toEqual({ allowed: true });
  });

  it('coordinator: notifications recorded through noteNotification never extend the probe', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    // A pull lands at NOW (notification-driven, as usual).
    await coordinator.noteNotification();
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });

    // Notifications keep arriving for 50 minutes. None is
    // pending after each is consumed... (the marker collates;
    // consume it by pulling when the window allows) — here we
    // simply record arrivals without pulls and watch the
    // state's anchor: it stays the pull at NOW throughout.
    t = NOW + 20 * MINUTE;
    await coordinator.noteNotification();
    t = NOW + 50 * MINUTE;
    await coordinator.noteNotification();
    const mid = await coordinator.getCollationState();
    expect(mid.lastPullAt).toBe(NOW);
    expect(mid.lastNotificationAt).toBe(NOW + 50 * MINUTE);
    expect(probeDueAt(mid, POLICY)).toBe(NOW + HOUR);

    // At one hour from the PULL — not from the latest arrival —
    // the probe admits a pull even with nothing pending.
    const drained: CollationState = { ...mid, pendingNotificationAt: null };
    expect(probeDue(drained, NOW + HOUR, POLICY)).toBe(true);
  });
});

function initialState(): CollationState {
  return {
    windowMs: POLICY.floorMs,
    nextPullAt: 0,
    manualHold: false,
    lastReconcileAt: null,
    consecutiveErrors: 0,
    consecutiveSuccesses: 0,
    pendingNotificationAt: null,
    lastNotificationAt: null,
    lastPullAt: null,
  };
}

// --- Durable Object alarm arming under the ruling ---

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
  },
};

class AlarmStorage {
  private readonly map = new Map<string, unknown>();
  alarmAt: number | null = null;

  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string, value: unknown): Promise<void> {
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(at: number): Promise<void> {
    this.alarmAt = at;
  }
  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }
}

/** Fake Gmail transport for a healthy, empty mailbox, counting calls. */
function countingGmailFetch(counter: { total: number }) {
  return (async (input: unknown) => {
    counter.total++;
    const url = String(input);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url.endsWith('/users/me/watch'))
      return json({ historyId: '100', expiration: String(Date.now() + 7 * 86_400_000) });
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
    if (url.includes('/users/me/history')) return json({ history: [], historyId: '100' });
    if (url.includes('/users/me/messages')) return json({ messages: [], resultSizeEstimate: 0 });
    return json({});
  }) as typeof fetch;
}

async function makeDO(counter: { total: number }) {
  const stores = createMemoryStores();
  const vault = new TokenVault({
    store: stores.tokenStore,
    kekBase64: KEK,
    exchanger: {
      async refresh() {
        return { accessToken: 'x', expiresAt: Date.now() + 3600_000 };
      },
    },
  });
  await vault.putRefreshToken('tenant-1', 'sub-123', 'rt-seed');
  const storage = new AlarmStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'tenant-1',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'test-secret',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_INGESTION_ENABLED: 'true',
    __test: { stores, oauthHttp, gmailFetch: countingGmailFetch(counter) },
  };
  const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), storage };
}

async function doHealth(instance: AccountSyncDO) {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as {
    collation: { lastPullAt: number | null; pendingNotificationAt: number | null };
  };
}

describe('Durable Object probe arming (cursor-anchored)', () => {
  it('a past-due probe clamps the next fire to now, not one window out', async () => {
    const { instance, storage } = await makeDO({ total: 0 });
    const now = Date.now();
    // The fourpshot shape in miniature: window at the 2-hour
    // cap already elapsed, last pull 3 hours ago, a
    // notification pending since an hour ago, reconciliation
    // recently run. Every deadline that matters is past.
    await storage.put('collation', {
      windowMs: 2 * HOUR,
      nextPullAt: now - HOUR,
      manualHold: false,
      lastReconcileAt: now - 10 * MINUTE,
      pendingNotificationAt: now - HOUR,
      lastNotificationAt: now - HOUR,
      lastPullAt: now - 3 * HOUR,
    } satisfies CollationState);

    // Any fetch re-arms a missing alarm at the collation time.
    await instance.fetch(new Request('https://do/health'));

    expect(storage.alarmAt).not.toBeNull();
    // Clamped to now + at most one jitter span — NOT deferred
    // by the 2-hour window the old fallback would have added.
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(now);
    expect(storage.alarmAt!).toBeLessThan(now + MINUTE);
  });

  it('a future probe deadline beside a past-due window end still arms at the probe deadline', async () => {
    const { instance, storage } = await makeDO({ total: 0 });
    const now = Date.now();
    // Window elapsed half an hour ago, nothing pending, last
    // pull 30 minutes ago: the probe (due 30 minutes from now)
    // is the binding deadline — the fire waits for it rather
    // than clamping to now, and rather than sliding on the
    // notification that arrived 5 minutes ago.
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: now - 30 * MINUTE,
      manualHold: false,
      lastReconcileAt: now,
      pendingNotificationAt: null,
      lastNotificationAt: now - 5 * MINUTE,
      lastPullAt: now - 30 * MINUTE,
    } satisfies CollationState);

    await instance.fetch(new Request('https://do/health'));

    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThan(now + 29 * MINUTE);
    expect(storage.alarmAt!).toBeLessThan(now + 31 * MINUTE);
  });

  it('fourpshot replay: window elapsed, notifications arriving, the probe still fires a pull', async () => {
    const counter = { total: 0 };
    const { instance, storage } = await makeDO(counter);
    const now = Date.now();
    // Dec 14, 2026, ~16:47 EST in state form: the last pull was
    // at 12:19, the window (at its 2-hour cap) elapsed at
    // 14:18, failures since then were reconciliation legs (the
    // window never stepped, no pull was admitted), and Gmail
    // notifications kept arriving the whole time — the latest
    // 4 minutes ago, with the earliest unconsumed one pending
    // since 12:22. Under the old anchor the probe deadline was
    // 17:43 and sliding; under the ruling it passed at 13:19.
    await storage.put('collation', {
      windowMs: 2 * HOUR,
      nextPullAt: now - 150 * MINUTE,
      manualHold: false,
      lastReconcileAt: now - 30 * MINUTE,
      consecutiveErrors: 0,
      consecutiveSuccesses: 0,
      pendingNotificationAt: now - 265 * MINUTE,
      lastNotificationAt: now - 4 * MINUTE,
      lastPullAt: now - 268 * MINUTE,
    } satisfies CollationState);

    // A fresh notification lands even now — it changes nothing.
    const notify = await instance.fetch(
      new Request('https://do/notify', { method: 'POST' }),
    );
    expect(notify.status).toBe(200);

    // The timer fires: the probe (long due on the cursor's age)
    // admits the pull despite four hours of arrivals.
    await instance.alarm();

    expect(counter.total).toBeGreaterThanOrEqual(1);
    const health = await doHealth(instance);
    expect(health.collation.pendingNotificationAt).toBeNull();
    expect(health.collation.lastPullAt).toBeGreaterThan(now - MINUTE);
  });
});
