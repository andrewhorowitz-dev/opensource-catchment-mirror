import { describe, expect, it } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { TokenVault } from '../src/auth/token-vault.js';
import {
  applyPullFailure,
  applyPullSuccess,
  collationGateDecision,
  collationJitterMs,
  initialCollationState,
  nextCollationFireDelayMs,
  DEFAULT_COLLATION_POLICY,
  type CollationState,
} from '../src/core/collation.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { MailModule, anchorQueryFor } from '../src/feeds/mail/mail.js';
import type { GmailClient, GmailMessage, WatchState } from '../src/feeds/mail/gmail-client.js';
import { configFromEnv } from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { createMemoryStores } from '../src/store/memory.js';
import { NOW } from './helpers.js';

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;
const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };

describe('collation policy transitions', () => {
  it('window starts at the 10-second floor with a pull due', () => {
    const state = initialCollationState();

    expect(state).toEqual({
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      pausedUntil: null,
      manualHold: false,
      lastReconcileAt: null,
      consecutiveErrors: 0,
    });
    expect(collationGateDecision(state, NOW, DEFAULT_COLLATION_POLICY).decision).toEqual({
      allowed: true,
      resumed: false,
    });
  });

  it('floor collation: no pull is allowed before the window elapses', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);

    await coordinator.recordSyncSuccess();
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 10 * SECOND,
      nextPullAt: NOW + 10 * SECOND,
    });
    await expect(coordinator.collationGate()).resolves.toEqual({
      allowed: false,
      reason: 'collating',
      retryAt: NOW + 10 * SECOND,
    });

    t = NOW + 10 * SECOND;
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true, resumed: false });
  });

  it('each failed pull steps the window up by a doubling error step', () => {
    const first = applyPullFailure(initialCollationState(), NOW, DEFAULT_COLLATION_POLICY);
    expect(first.state.windowMs).toBe(40 * SECOND);
    expect(first.state.nextPullAt).toBe(NOW + 40 * SECOND);
    expect(first.state.consecutiveErrors).toBe(1);

    const second = applyPullFailure(first.state, NOW + 40 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(100 * SECOND);
    expect(second.state.nextPullAt).toBe(NOW + 140 * SECOND);
    expect(second.state.consecutiveErrors).toBe(2);

    const third = applyPullFailure(second.state, NOW + 140 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(third.state.windowMs).toBe(220 * SECOND);
    expect(third.state.consecutiveErrors).toBe(3);
  });

  it('a successful pull resets the consecutive-error count to the base step', () => {
    const first = applyPullFailure(initialCollationState(), NOW, DEFAULT_COLLATION_POLICY);
    const second = applyPullFailure(first.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(100 * SECOND);
    expect(second.state.consecutiveErrors).toBe(2);

    const recovered = applyPullSuccess(second.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(recovered.state.windowMs).toBe(90 * SECOND);
    expect(recovered.state.consecutiveErrors).toBe(0);

    const again = applyPullFailure(recovered.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(again.state.windowMs).toBe(120 * SECOND);
    expect(again.state.consecutiveErrors).toBe(1);
  });

  it('a non-default growth ratio scales each consecutive error step', () => {
    const policy = { ...DEFAULT_COLLATION_POLICY, errorGrowthRatio: 3 };

    const first = applyPullFailure(initialCollationState(policy), NOW, policy);
    expect(first.state.windowMs).toBe(40 * SECOND);

    const second = applyPullFailure(first.state, NOW, policy);
    expect(second.state.windowMs).toBe(130 * SECOND);

    const third = applyPullFailure(second.state, NOW, policy);
    expect(third.state.windowMs).toBe(400 * SECOND);
  });

  it('a growth ratio of 1 keeps the error step flat', () => {
    const policy = { ...DEFAULT_COLLATION_POLICY, errorGrowthRatio: 1 };

    const first = applyPullFailure(initialCollationState(policy), NOW, policy);
    expect(first.state.windowMs).toBe(40 * SECOND);

    const second = applyPullFailure(first.state, NOW, policy);
    expect(second.state.windowMs).toBe(70 * SECOND);
  });

  it('each successful pull steps the window down by 10 seconds, never below the floor', () => {
    const raised: CollationState = {
      ...initialCollationState(),
      windowMs: 35 * SECOND,
    };
    const first = applyPullSuccess(raised, NOW, DEFAULT_COLLATION_POLICY);
    expect(first.state.windowMs).toBe(25 * SECOND);

    const second = applyPullSuccess(first.state, NOW + 25 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(15 * SECOND);

    const third = applyPullSuccess(second.state, NOW + 40 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(third.state.windowMs).toBe(10 * SECOND);

    const atFloor = applyPullSuccess(third.state, NOW + 50 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(atFloor.state.windowMs).toBe(10 * SECOND);
    expect(atFloor.entries).toEqual([]);
  });

  it('every window change is appended to the collation log', async () => {
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);

    await coordinator.recordSyncFailure();
    await coordinator.recordSyncSuccess();

    expect(await coordinator.getCollationLog()).toEqual([
      { at: NOW, kind: 'window-up', fromMs: 10 * SECOND, toMs: 40 * SECOND },
      { at: NOW, kind: 'window-down', fromMs: 40 * SECOND, toMs: 30 * SECOND },
    ]);
  });

  it('jitter stays within bounds', () => {
    expect(collationJitterMs(DEFAULT_COLLATION_POLICY, () => 0)).toBe(0);
    expect(collationJitterMs(DEFAULT_COLLATION_POLICY, () => 0.999999)).toBe(4999);
    for (const sample of [0, 0.1, 0.25, 0.5, 0.9, 0.999]) {
      const jitter = collationJitterMs(DEFAULT_COLLATION_POLICY, () => sample);
      expect(jitter).toBeGreaterThanOrEqual(0);
      expect(jitter).toBeLessThan(5 * SECOND);
    }
    expect(nextCollationFireDelayMs(10 * SECOND, DEFAULT_COLLATION_POLICY, () => 0)).toBe(10 * SECOND);
    expect(nextCollationFireDelayMs(10 * SECOND, DEFAULT_COLLATION_POLICY, () => 0.5)).toBe(12_500);
  });
});

describe('collation auto-pause and manual hold', () => {
  it('auto-pauses when the default-policy window reaches 7200 seconds', async () => {
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);

    // The doubling steps (+30, +60, …, +1920) bring the window
    // to 3820 seconds after seven consecutive failures — still
    // short of the 7200-second pause threshold.
    for (let n = 0; n < 7; n++) await coordinator.recordSyncFailure();
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 3820 * SECOND,
      pausedUntil: null,
    });

    // The eighth failure adds +3840 seconds and crosses it.
    await coordinator.recordSyncFailure();
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 7660 * SECOND,
      pausedUntil: NOW + 3600 * SECOND,
    });
    expect((await coordinator.getCollationLog()).slice(-2)).toEqual([
      { at: NOW, kind: 'window-up', fromMs: 3820 * SECOND, toMs: 7660 * SECOND },
      { at: NOW, kind: 'pause-start', fromMs: 7660 * SECOND, toMs: 7660 * SECOND },
    ]);
    await expect(coordinator.collationGate()).resolves.toEqual({
      allowed: false,
      reason: 'auto-pause',
      retryAt: NOW + 3600 * SECOND,
    });
  });

  it('auto-resumes after 3600 seconds paused, returning the window to the floor', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    for (let n = 0; n < 8; n++) await coordinator.recordSyncFailure();

    t = NOW + 3600 * SECOND;
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true, resumed: true });
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      pausedUntil: null,
      manualHold: false,
      consecutiveErrors: 0,
    });
    expect((await coordinator.getCollationLog()).at(-1)).toEqual({
      at: t,
      kind: 'pause-resume',
      fromMs: 7660 * SECOND,
      toMs: 10 * SECOND,
    });
  });

  it('a manual hold blocks auto-resume until the operator releases it', async () => {
    let t = NOW;
    const storage = new MemoryStorage();
    await storage.put('collation', {
      windowMs: 7210 * SECOND,
      nextPullAt: NOW + 7210 * SECOND,
      pausedUntil: NOW + 10 * SECOND,
      manualHold: false,
      lastReconcileAt: NOW,
    } satisfies CollationState);
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => t);

    await coordinator.setManualHold(true);
    t = NOW + 3600 * SECOND;
    await expect(coordinator.collationGate()).resolves.toEqual({
      allowed: false,
      reason: 'manual-hold',
      retryAt: null,
    });
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 7210 * SECOND,
      pausedUntil: NOW + 10 * SECOND,
      manualHold: true,
    });

    await coordinator.setManualHold(false);
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true, resumed: true });
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 10 * SECOND,
      pausedUntil: null,
      manualHold: false,
    });
    expect((await coordinator.getCollationLog()).map((entry) => entry.kind)).toEqual([
      'hold-on',
      'hold-off',
      'pause-resume',
    ]);
  });

  it('collation state is independent per account', async () => {
    const first = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    const second = new AccountCoordinator('tenant-1', 'sub-456', new MemoryStorage(), () => NOW);

    await first.recordSyncFailure();
    await first.recordSyncFailure();

    expect((await first.getCollationState()).windowMs).toBe(100 * SECOND);
    expect((await second.getCollationState()).windowMs).toBe(10 * SECOND);
    await expect(second.collationGate()).resolves.toEqual({ allowed: true, resumed: false });
    expect(await second.getCollationLog()).toEqual([]);
  });
});

describe('collation configuration fallback', () => {
  it('absent variables use the designed defaults', () => {
    const cfg = configFromEnv({});

    expect(cfg.collation).toEqual(DEFAULT_COLLATION_POLICY);
    expect(cfg.cursorMaxAgeMs).toBe(HOUR);
    expect(cfg.pullBatchSize).toBe(50);
    expect(cfg.pullMaxRecords).toBe(150);
    expect(cfg.pullSubBatchPauseMs).toBe(1000);
  });

  it('present variables override the defaults', () => {
    const cfg = configFromEnv({
      CM_COLLATE_FLOOR_SECONDS: '25',
      CM_COLLATE_ERROR_STEP_SECONDS: '45',
      CM_COLLATE_ERROR_GROWTH_RATIO: '3',
      CM_COLLATE_RECOVERY_STEP_SECONDS: '5',
      CM_COLLATE_PAUSE_AT_SECONDS: '7201',
      CM_COLLATE_PAUSE_DURATION_SECONDS: '1800',
      CM_COLLATE_JITTER_MAX_SECONDS: '7',
      CM_CURSOR_MAX_AGE_SECONDS: '1800',
      CM_PULL_BATCH_SIZE: '25',
      CM_PULL_MAX_RECORDS: '75',
      CM_PULL_SUBBATCH_PAUSE_MS: '250',
    });

    expect(cfg.collation).toEqual({
      floorMs: 25 * SECOND,
      errorStepMs: 45 * SECOND,
      errorGrowthRatio: 3,
      recoveryStepMs: 5 * SECOND,
      pauseAtMs: 7201 * SECOND,
      pauseDurationMs: 1800 * SECOND,
      jitterMaxMs: 7 * SECOND,
    });
    expect(cfg.cursorMaxAgeMs).toBe(30 * MINUTE);
    expect(cfg.pullBatchSize).toBe(25);
    expect(cfg.pullMaxRecords).toBe(75);
    expect(cfg.pullSubBatchPauseMs).toBe(250);
  });

  it('invalid variables fall back to the defaults and never throw', () => {
    const cfg = configFromEnv({
      CM_COLLATE_FLOOR_SECONDS: 'abc',
      CM_COLLATE_ERROR_STEP_SECONDS: '-3',
      CM_COLLATE_ERROR_GROWTH_RATIO: '0',
      CM_COLLATE_RECOVERY_STEP_SECONDS: '1.5',
      CM_COLLATE_PAUSE_AT_SECONDS: '',
      CM_COLLATE_PAUSE_DURATION_SECONDS: 'soon',
      CM_COLLATE_JITTER_MAX_SECONDS: '-1',
      CM_CURSOR_MAX_AGE_SECONDS: '0',
      CM_PULL_BATCH_SIZE: '0',
      CM_PULL_MAX_RECORDS: 'many',
      CM_PULL_SUBBATCH_PAUSE_MS: '-5',
    });

    expect(cfg.collation).toEqual(DEFAULT_COLLATION_POLICY);
    expect(cfg.cursorMaxAgeMs).toBe(HOUR);
    expect(cfg.pullBatchSize).toBe(50);
    expect(cfg.pullMaxRecords).toBe(150);
    expect(cfg.pullSubBatchPauseMs).toBe(1000);
  });

  it('a fractional growth ratio is honored and a non-numeric one falls back', () => {
    expect(configFromEnv({ CM_COLLATE_ERROR_GROWTH_RATIO: '1.5' }).collation.errorGrowthRatio).toBe(1.5);
    expect(configFromEnv({ CM_COLLATE_ERROR_GROWTH_RATIO: 'double' }).collation.errorGrowthRatio).toBe(2);
  });
});

describe('mail retention configuration (CM_MAIL_RETENTION_DAYS)', () => {
  const DAY = 24 * HOUR;

  it('defaults to 30 days when the variable is absent', () => {
    expect(configFromEnv({}).mailRetentionMs).toBe(30 * DAY);
  });

  it('a present variable overrides the default, in days', () => {
    expect(configFromEnv({ CM_MAIL_RETENTION_DAYS: '7' }).mailRetentionMs).toBe(7 * DAY);
    expect(configFromEnv({ CM_MAIL_RETENTION_DAYS: '45' }).mailRetentionMs).toBe(45 * DAY);
  });

  it('an unparseable or zero variable falls back to 30 days and never throws', () => {
    expect(configFromEnv({ CM_MAIL_RETENTION_DAYS: 'abc' }).mailRetentionMs).toBe(30 * DAY);
    expect(configFromEnv({ CM_MAIL_RETENTION_DAYS: '0' }).mailRetentionMs).toBe(30 * DAY);
    expect(configFromEnv({ CM_MAIL_RETENTION_DAYS: '1.5' }).mailRetentionMs).toBe(30 * DAY);
  });
});

class FakeGmail implements GmailClient {
  listQueries: string[] = [];
  historyStarts: string[] = [];
  historyResult: { records: never[] | { messagesAdded: { id: string }[]; messagesDeleted: { id: string }[]; labelsChanged: { id: string }[] }[]; historyId: string } = {
    records: [],
    historyId: '1001',
  };
  listResult: { messages: { id: string }[]; historyId: string } = { messages: [], historyId: '2000' };
  messages = new Map<string, GmailMessage>();

  async watch(): Promise<WatchState> {
    return { historyId: '1000', expiration: NOW + 7 * 24 * HOUR };
  }
  async stopWatch(): Promise<void> {}
  async historyList(startHistoryId: string) {
    this.historyStarts.push(startHistoryId);
    return this.historyResult;
  }
  async messagesList(query: string) {
    this.listQueries.push(query);
    return this.listResult;
  }
  async profileHistoryId() {
    return '3000';
  }
  async getMessages(ids: string[]) {
    return {
      messages: ids.map((id) => this.messages.get(id)).filter((m): m is GmailMessage => m !== undefined),
      notFoundIds: ids.filter((id) => !this.messages.has(id)),
    };
  }
}

function message(id: string, historyId: string, internalDate: number): GmailMessage {
  return { id, historyId, internalDate, labelIds: ['INBOX'], payload: { id } };
}

describe('mail pulls under collation', () => {
  it('an empty successful pull steps the collation window down', async () => {
    const storage = new MemoryStorage();
    await storage.put('collation', {
      windowMs: 40 * SECOND,
      nextPullAt: 0,
      pausedUntil: null,
      manualHold: false,
      lastReconcileAt: NOW,
    } satisfies CollationState);
    const client = new FakeGmail();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const mail = new MailModule({
      client,
      store: new InMemoryTenantStore(),
      coordinator,
      topicName: 'projects/x/topics/mail',
      now: () => NOW,
    });

    const result = await mail.sync(CTX);

    expect(result).toMatchObject({ upserted: 0, deleted: 0, rebaselined: false });
    expect((await coordinator.getCollationState()).windowMs).toBe(30 * SECOND);
    expect((await coordinator.getCollationLog()).at(-1)).toEqual({
      at: NOW,
      kind: 'window-down',
      fromMs: 40 * SECOND,
      toMs: 30 * SECOND,
    });
  });

  it('a successful pull with changes steps the collation window down', async () => {
    const storage = new MemoryStorage();
    await storage.put('collation', {
      windowMs: 40 * SECOND,
      nextPullAt: 0,
      pausedUntil: null,
      manualHold: false,
      lastReconcileAt: NOW,
    } satisfies CollationState);
    const client = new FakeGmail();
    client.messages.set('new-1', message('new-1', '1001', NOW));
    client.historyResult = {
      records: [{ messagesAdded: [{ id: 'new-1' }], messagesDeleted: [], labelsChanged: [] }],
      historyId: '1001',
    };
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const mail = new MailModule({
      client,
      store: new InMemoryTenantStore(),
      coordinator,
      topicName: 'projects/x/topics/mail',
      now: () => NOW,
    });

    const result = await mail.sync(CTX);

    expect(result).toMatchObject({ upserted: 1, deleted: 0, rebaselined: false });
    expect((await coordinator.getCollationState()).windowMs).toBe(30 * SECOND);
  });

  it('the configured cursor cap is still enforced under collation', async () => {
    let t = NOW - 45 * MINUTE;
    const client = new FakeGmail();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const mail = new MailModule({
      client,
      store: new InMemoryTenantStore(),
      coordinator,
      topicName: 'projects/x/topics/mail',
      now: () => t,
      maxPullWindowMs: 30 * MINUTE,
    });
    t = NOW;
    client.messages.set('earliest', message('earliest', '1004', NOW - 15 * MINUTE));
    client.listResult = { messages: [{ id: 'earliest' }], historyId: '2000' };
    client.historyResult = {
      records: [{ messagesAdded: [{ id: 'earliest' }], messagesDeleted: [], labelsChanged: [] }],
      historyId: '1010',
    };

    const result = await mail.sync(CTX);

    expect(client.listQueries).toEqual([anchorQueryFor(NOW - 30 * MINUTE)]);
    expect(client.historyStarts).toEqual(['1003']);
    expect(result.rebaselined).toBe(true);
    expect(result.skip).toEqual({
      reason: 'stale-cursor',
      oldHistoryId: '1000',
      newHistoryId: '1003',
      windowStart: NOW - 30 * MINUTE,
      windowEnd: NOW,
    });
  });
});

// --- Durable Object enforcement ---

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
  },
};

class RecordingStorage {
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

function makeDO() {
  const stores = createMemoryStores();
  const storage = new RecordingStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'tenant-1',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    __test: {
      stores,
      oauthHttp,
      gmailFetch: (async () => {
        throw new Error('gmail transport unavailable');
      }) as typeof fetch,
    },
  };
  const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), storage };
}

/** Fake Gmail transport for a healthy, empty mailbox: every pull succeeds and finds nothing. */
const emptyGmailFetch = (async (input: unknown) => {
  const url = String(input);
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
  if (url.endsWith('/users/me/watch')) return json({ historyId: '100', expiration: String(Date.now() + 7 * 86400_000) });
  if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
  if (url.includes('/users/me/history')) return json({ history: [], historyId: '100' });
  if (url.includes('/users/me/messages')) return json({ messages: [], resultSizeEstimate: 0 });
  return json({});
}) as typeof fetch;

/** A DO whose account holds a seeded token and whose Gmail answers empty — pulls succeed. */
async function makeEmptyDO() {
  const stores = createMemoryStores();
  const vault = new TokenVault({
    store: stores.tokenStore,
    kekBase64: KEK,
    exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
  });
  await vault.putRefreshToken('tenant-1', 'sub-123', 'rt-seed');
  const storage = new RecordingStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'tenant-1',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'test-secret',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    __test: { stores, oauthHttp, gmailFetch: emptyGmailFetch },
  };
  const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), storage };
}

async function post(instance: AccountSyncDO, path: string, body?: unknown) {
  return instance.fetch(
    new Request(`https://do${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }),
  );
}

async function doHealth(instance: AccountSyncDO) {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as {
    collation: {
      windowMs: number;
      nextPullAt: number;
      pausedUntil: number | null;
      manualHold: boolean;
      log: { kind: string }[];
    };
  };
}

describe('Durable Object collation timer', () => {
  it('schedule-reconciliation arms the alarm at the floor window plus bounded jitter', async () => {
    const { instance, storage } = makeDO();
    const before = Date.now();

    const res = await post(instance, '/schedule-reconciliation');
    const after = Date.now();

    expect(res.status).toBe(200);
    const body = (await res.json()) as { nextReconciliationAt: number };
    expect(body.nextReconciliationAt).toBe(storage.alarmAt);
    expect(body.nextReconciliationAt).toBeGreaterThanOrEqual(before + 10 * SECOND);
    expect(body.nextReconciliationAt).toBeLessThan(after + 15 * SECOND);
  });

  it('a sync inside the collation window skips as collating', async () => {
    const { instance, storage } = makeDO();
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: Date.now() + MINUTE,
      pausedUntil: null,
      manualHold: false,
      lastReconcileAt: Date.now(),
    } satisfies CollationState);

    const res = await post(instance, '/sync', { kind: 'sync' });

    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({ ok: true, kind: 'sync', skipped: 'collating' });
  });

  it('the DO hold route blocks sync as manual-hold and health exposes the hold', async () => {
    const { instance } = makeDO();

    const hold = await post(instance, '/collation-hold');
    expect(hold.status).toBe(200);
    await expect(hold.json()).resolves.toMatchObject({
      kind: 'collation-hold',
      collation: { manualHold: true },
    });

    const skipped = await post(instance, '/sync', { kind: 'sync' });
    expect(skipped.status).toBe(200);
    await expect(skipped.json()).resolves.toMatchObject({ ok: true, kind: 'sync', skipped: 'manual-hold' });
    expect((await doHealth(instance)).collation.manualHold).toBe(true);
  });

  it('an alarm after an elapsed auto-pause resumes to the floor before its failed pull steps up once', async () => {
    const { instance, storage } = makeDO();
    await storage.put('collation', {
      windowMs: 7210 * SECOND,
      nextPullAt: Date.now() - SECOND,
      pausedUntil: Date.now() - 1,
      manualHold: false,
      lastReconcileAt: null,
    } satisfies CollationState);

    await instance.alarm();

    const health = await doHealth(instance);
    expect(health.collation.windowMs).toBe(40 * SECOND);
    expect(health.collation.pausedUntil).toBeNull();
    expect(health.collation.log.map((entry) => entry.kind)).toContain('pause-resume');
  });
});

describe('Durable Object collation timer arming', () => {
  it('an alarm tick re-arms after an empty pull', async () => {
    const { instance, storage } = await makeEmptyDO();
    const before = Date.now();

    await instance.alarm();
    const after = Date.now();

    // The pull succeeded and found nothing: the window stays at
    // the floor, the next pull is due one window out, and the
    // timer is armed for it (+ bounded jitter).
    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before + 10 * SECOND);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 15 * SECOND);
    const health = await doHealth(instance);
    expect(health.collation.windowMs).toBe(10 * SECOND);
    expect(health.collation.nextPullAt).toBeGreaterThan(0);
  });

  it('an alarm tick re-arms after a failed pull', async () => {
    const { instance, storage } = makeDO();
    const before = Date.now();

    await instance.alarm();
    const after = Date.now();

    // The failure stepped the window up once (10s -> 40s) and the
    // timer is re-armed at the new window's end, plus the
    // collation jitter — so somewhere in [40s, 45s] from the
    // failure. (Before the circuit breaker's removal the arm was
    // also clamped by the breaker's first-failure backoff, which
    // widened this bound to 65s.)
    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before + 40 * SECOND);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 45 * SECOND);
    expect((await doHealth(instance)).collation.windowMs).toBe(40 * SECOND);
  });

  it('an alarm tick re-arms after a skipped pull', async () => {
    const { instance, storage } = makeDO();
    const nextPullAt = Date.now() + MINUTE;
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt,
      pausedUntil: null,
      manualHold: false,
      lastReconcileAt: Date.now(),
    } satisfies CollationState);

    await instance.alarm();

    // The collation gate denied the pull (the window has not
    // elapsed), nothing was recorded — and the timer is still
    // armed for the window's end (+ bounded jitter).
    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(nextPullAt);
    expect(storage.alarmAt!).toBeLessThan(nextPullAt + 5 * SECOND);
    const health = await doHealth(instance);
    expect(health.collation.windowMs).toBe(10 * SECOND);
    expect(health.collation.log).toEqual([]);
  });

  it('a dormant account with no alarm set is armed by a fetch', async () => {
    const { instance, storage } = makeDO();
    expect(storage.alarmAt).toBeNull();
    const before = Date.now();

    const res = await instance.fetch(new Request('https://do/health'));
    const after = Date.now();

    expect(res.status).toBe(200);
    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before + 10 * SECOND);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 15 * SECOND);
  });

  it('a dormant account carrying only a legacy hourly alarm is pulled onto the collation cadence by a fetch', async () => {
    const { instance, storage } = makeDO();
    // The pre-scheduler arm: an hourly reconciliation wake-up,
    // far later than the collation schedule allows for an
    // account whose pull is already due.
    await storage.setAlarm(Date.now() + HOUR);
    const before = Date.now();

    const res = await instance.fetch(new Request('https://do/health'));
    const after = Date.now();

    expect(res.status).toBe(200);
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before + 10 * SECOND);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 15 * SECOND);
  });

  it('a fetch leaves a scheduler-set alarm in place', async () => {
    const { instance, storage } = makeDO();
    const armed = await post(instance, '/schedule-reconciliation');
    const { nextReconciliationAt } = (await armed.json()) as { nextReconciliationAt: number };
    expect(storage.alarmAt).toBe(nextReconciliationAt);

    const res = await instance.fetch(new Request('https://do/health'));

    expect(res.status).toBe(200);
    expect(storage.alarmAt).toBe(nextReconciliationAt);
  });
});
