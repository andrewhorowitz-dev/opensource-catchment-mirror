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
  unsettledPullDue,
  DEFAULT_COLLATION_POLICY,
  type CollationState,
} from '../src/core/collation.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { MailModule, anchorQueryFor } from '../src/feeds/mail/mail.js';
import type { GmailClient, GmailMessage, WatchState } from '../src/feeds/mail/gmail-client.js';
import { configFromEnv, type CollectorEnv } from '../src/host/config.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { createMemoryStores } from '../src/store/memory.js';
import { AlarmStorage, NOW } from './helpers.js';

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
      manualHold: false,
      lastReconcileAt: null,
      consecutiveErrors: 0,
      consecutiveSuccesses: 0,
      pendingNotificationAt: null,
      lastNotificationAt: null,
      lastPullAt: null,
      pullOutstandingAt: null,
    });
    // No activity has ever been recorded, so the probe is due:
    // a fresh account checks in rather than waiting for a first
    // notification that may never come.
    expect(collationGateDecision(state, NOW, DEFAULT_COLLATION_POLICY).decision).toEqual({
      allowed: true,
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
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });
  });

  it('each failed pull steps the window up by a doubling error step', () => {
    // A growth ratio of 2 (the pre-Dec-11 default, kept here to
    // pin the doubling arithmetic exactly): +30s, +60s, +120s.
    const policy = { ...DEFAULT_COLLATION_POLICY, errorGrowthRatio: 2 };
    const first = applyPullFailure(initialCollationState(policy), NOW, policy);
    expect(first.state.windowMs).toBe(40 * SECOND);
    expect(first.state.nextPullAt).toBe(NOW + 40 * SECOND);
    expect(first.state.consecutiveErrors).toBe(1);

    const second = applyPullFailure(first.state, NOW + 40 * SECOND, policy);
    expect(second.state.windowMs).toBe(100 * SECOND);
    expect(second.state.nextPullAt).toBe(NOW + 140 * SECOND);
    expect(second.state.consecutiveErrors).toBe(2);

    const third = applyPullFailure(second.state, NOW + 140 * SECOND, policy);
    expect(third.state.windowMs).toBe(220 * SECOND);
    expect(third.state.consecutiveErrors).toBe(3);
  });

  it('a successful pull resets the consecutive-error count to the base step', () => {
    // Default policy (growth ratio 1.5): +30s, then +45s.
    const first = applyPullFailure(initialCollationState(), NOW, DEFAULT_COLLATION_POLICY);
    const second = applyPullFailure(first.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(85 * SECOND);
    expect(second.state.consecutiveErrors).toBe(2);

    const recovered = applyPullSuccess(second.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(recovered.state.windowMs).toBe(70 * SECOND);
    expect(recovered.state.consecutiveErrors).toBe(0);

    const again = applyPullFailure(recovered.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(again.state.windowMs).toBe(100 * SECOND);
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

  it('each successful pull steps the window down by the growing recovery step, never below the floor', () => {
    // Default policy (recovery ratio 1.2, base step 15s): −15s, then −18s, then −22s (rounded).
    const raised: CollationState = {
      ...initialCollationState(),
      windowMs: 35 * SECOND,
    };
    const first = applyPullSuccess(raised, NOW, DEFAULT_COLLATION_POLICY);
    expect(first.state.windowMs).toBe(20 * SECOND);
    expect(first.state.consecutiveSuccesses).toBe(1);

    const second = applyPullSuccess(first.state, NOW + 25 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(10 * SECOND);
    expect(second.state.consecutiveSuccesses).toBe(2);

    const third = applyPullSuccess(second.state, NOW + 40 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(third.state.windowMs).toBe(10 * SECOND);

    const atFloor = applyPullSuccess(third.state, NOW + 50 * SECOND, DEFAULT_COLLATION_POLICY);
    expect(atFloor.state.windowMs).toBe(10 * SECOND);
    expect(atFloor.entries).toEqual([]);
  });

  it('a non-default recovery ratio scales each consecutive success step', () => {
    const policy = { ...DEFAULT_COLLATION_POLICY, recoveryGrowthRatio: 3 };
    const raised: CollationState = {
      ...initialCollationState(policy),
      windowMs: 400 * SECOND,
    };

    const first = applyPullSuccess(raised, NOW, policy);
    expect(first.state.windowMs).toBe(385 * SECOND);

    const second = applyPullSuccess(first.state, NOW, policy);
    expect(second.state.windowMs).toBe(340 * SECOND);

    const third = applyPullSuccess(second.state, NOW, policy);
    expect(third.state.windowMs).toBe(205 * SECOND);
  });

  it('a recovery ratio of 1 keeps the recovery step flat', () => {
    const policy = { ...DEFAULT_COLLATION_POLICY, recoveryGrowthRatio: 1 };
    const raised: CollationState = {
      ...initialCollationState(policy),
      windowMs: 35 * SECOND,
    };

    const first = applyPullSuccess(raised, NOW, policy);
    expect(first.state.windowMs).toBe(20 * SECOND);

    const second = applyPullSuccess(first.state, NOW, policy);
    expect(second.state.windowMs).toBe(10 * SECOND);
  });

  it('a failed pull resets the consecutive-success count to the base step', () => {
    // Default policy (recovery ratio 1.2, base step 15s): −15s, then −18s.
    const raised: CollationState = {
      ...initialCollationState(),
      windowMs: 100 * SECOND,
    };
    const first = applyPullSuccess(raised, NOW, DEFAULT_COLLATION_POLICY);
    const second = applyPullSuccess(first.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(second.state.windowMs).toBe(67 * SECOND);
    expect(second.state.consecutiveSuccesses).toBe(2);

    const failed = applyPullFailure(second.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(failed.state.consecutiveSuccesses).toBe(0);

    const recovered = applyPullSuccess(failed.state, NOW, DEFAULT_COLLATION_POLICY);
    expect(recovered.state.consecutiveSuccesses).toBe(1);
    // Back at the base recovery step (−15s), not the grown −18s.
    expect(recovered.state.windowMs).toBe(failed.state.windowMs - 15 * SECOND);
  });

  it('every window change is appended to the collation log', async () => {
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);

    await coordinator.recordSyncFailure();
    await coordinator.recordSyncSuccess();

    expect(await coordinator.getCollationLog()).toEqual([
      { at: NOW, kind: 'window-up', fromMs: 10 * SECOND, toMs: 40 * SECOND },
      { at: NOW, kind: 'window-down', fromMs: 40 * SECOND, toMs: 25 * SECOND },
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

describe('collation max window and manual hold', () => {
  it('the window caps at the max window and never exceeds it across many errors', async () => {
    // Pure transitions: the geometric steps (+30s, +45s, +67.5s,
    // … at the default 1.5 ratio) climb until the window reaches
    // the 7200-second max, and every further failure leaves it
    // exactly there — the penalty has no separate cap; the
    // window's cap is the only bound, and the capped window IS
    // the pause.
    let state = initialCollationState();
    const seen: number[] = [];
    for (let n = 0; n < 40; n++) {
      state = applyPullFailure(state, NOW, DEFAULT_COLLATION_POLICY).state;
      seen.push(state.windowMs);
    }
    expect(Math.max(...seen)).toBe(7200 * SECOND);
    expect(state.windowMs).toBe(7200 * SECOND);
    expect(state.nextPullAt).toBe(NOW + 7200 * SECOND);
    expect(state.consecutiveErrors).toBe(40);

    // The same through the coordinator's recording path.
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    for (let n = 0; n < 40; n++) await coordinator.recordSyncFailure();
    expect((await coordinator.getCollationState()).windowMs).toBe(7200 * SECOND);
  });

  it('collation state carries no auto-pause field', () => {
    // The pause is the capped window; there is no pause state,
    // no pause deadline, and no resume transition to carry.
    expect(initialCollationState()).not.toHaveProperty('pausedUntil');
    const failed = applyPullFailure(initialCollationState(), NOW, DEFAULT_COLLATION_POLICY);
    expect(failed.state).not.toHaveProperty('pausedUntil');
    expect(failed.entries.map((e) => e.kind)).toEqual(['window-up']);
  });

  it('a manual hold blocks pulls until the operator releases it', async () => {
    const storage = new MemoryStorage();
    await storage.put('collation', {
      windowMs: 100 * SECOND,
      nextPullAt: NOW - SECOND,
      manualHold: false,
      lastReconcileAt: NOW,
    } satisfies CollationState);
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);

    await coordinator.setManualHold(true);
    await expect(coordinator.collationGate()).resolves.toEqual({
      allowed: false,
      reason: 'manual-hold',
      retryAt: null,
    });
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 100 * SECOND,
      manualHold: true,
    });

    await coordinator.setManualHold(false);
    // The window has elapsed and no activity is on record, so
    // the probe admits the pull the moment the hold lifts.
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });
    expect((await coordinator.getCollationLog()).map((entry) => entry.kind)).toEqual([
      'hold-on',
      'hold-off',
    ]);
  });

  it('collation state is independent per account', async () => {
    const first = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    const second = new AccountCoordinator('tenant-1', 'sub-456', new MemoryStorage(), () => NOW);

    await first.recordSyncFailure();
    await first.recordSyncFailure();

    expect((await first.getCollationState()).windowMs).toBe(85 * SECOND);
    expect((await second.getCollationState()).windowMs).toBe(10 * SECOND);
    await expect(second.collationGate()).resolves.toEqual({ allowed: true });
    expect(await second.getCollationLog()).toEqual([]);
  });
});

describe('collation notification gate', () => {
  it('notifications collate down to the earliest pending arrival', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);

    await coordinator.noteNotification();
    t = NOW + 30 * SECOND;
    await coordinator.noteNotification();
    t = NOW + 90 * SECOND;
    await coordinator.noteNotification();

    // One marker: the earliest arrival stays pending; the
    // most-recent stamp tracks the latest.
    expect(await coordinator.getCollationState()).toMatchObject({
      pendingNotificationAt: NOW,
      lastNotificationAt: NOW + 90 * SECOND,
    });
  });

  it('with no notification and no probe due, the gate denies as no-notification', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    // A pull just ran (activity stamped, nothing pending) and
    // the window has elapsed: the only missing ingredient is a
    // reason to call out.
    await coordinator.noteNotification();
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });

    t = NOW + 30 * MINUTE;
    await expect(coordinator.collationGate()).resolves.toEqual({
      allowed: false,
      reason: 'no-notification',
      retryAt: NOW + HOUR,
    });
    // A denial records nothing: no window move, no failure, and
    // the pull stamp is still the admitted pull's.
    expect(await coordinator.getCollationState()).toMatchObject({
      windowMs: 10 * SECOND,
      lastPullAt: NOW,
      pendingNotificationAt: null,
    });
    expect(await coordinator.getCollationLog()).toEqual([]);
  });

  it('a pending notification admits a pull and is consumed by it', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.recordSyncSuccess();

    t = NOW + 10 * SECOND;
    await coordinator.noteNotification();
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });
    expect(await coordinator.getCollationState()).toMatchObject({
      pendingNotificationAt: null,
      lastNotificationAt: NOW + 10 * SECOND,
      lastPullAt: NOW + 10 * SECOND,
    });
  });

  it('the probe admits a pull at or over the probe interval of silence', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.noteNotification();
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });

    // Just under the interval: still denied.
    t = NOW + HOUR - SECOND;
    await expect(coordinator.collationGate()).resolves.toMatchObject({
      allowed: false,
      reason: 'no-notification',
    });
    // At the interval: the probe fires — check regardless.
    t = NOW + HOUR;
    await expect(coordinator.collationGate()).resolves.toEqual({ allowed: true });
    expect((await coordinator.getCollationState()).lastPullAt).toBe(NOW + HOUR);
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
      CM_COLLATE_RECOVERY_GROWTH_RATIO: '2',
      CM_COLLATE_MAX_WINDOW_HOURS: '3',
      CM_COLLATE_PROBE_AFTER_HOURS: '2',
      CM_COLLATE_JITTER_MAX_SECONDS: '7',
      CM_CURSOR_MAX_AGE_HOURS: '2',
      CM_PULL_BATCH_SIZE: '25',
      CM_PULL_MAX_RECORDS: '75',
      CM_PULL_SUBBATCH_PAUSE_SECONDS: '2',
    });

    expect(cfg.collation).toEqual({
      floorMs: 25 * SECOND,
      errorStepMs: 45 * SECOND,
      errorGrowthRatio: 3,
      recoveryStepMs: 5 * SECOND,
      recoveryGrowthRatio: 2,
      maxWindowMs: 3 * HOUR,
      probeAfterMs: 2 * HOUR,
      jitterMaxMs: 7 * SECOND,
    });
    expect(cfg.cursorMaxAgeMs).toBe(2 * HOUR);
    expect(cfg.pullBatchSize).toBe(25);
    expect(cfg.pullMaxRecords).toBe(75);
    expect(cfg.pullSubBatchPauseMs).toBe(2000);
  });

  it('invalid variables fall back to the defaults and never throw', () => {
    const cfg = configFromEnv({
      CM_COLLATE_FLOOR_SECONDS: 'abc',
      CM_COLLATE_ERROR_STEP_SECONDS: '-3',
      CM_COLLATE_ERROR_GROWTH_RATIO: '0',
      CM_COLLATE_RECOVERY_STEP_SECONDS: '1.5',
      CM_COLLATE_RECOVERY_GROWTH_RATIO: '0',
      CM_COLLATE_MAX_WINDOW_HOURS: '',
      CM_COLLATE_PROBE_AFTER_HOURS: 'soon',
      CM_COLLATE_JITTER_MAX_SECONDS: '-1',
      CM_CURSOR_MAX_AGE_HOURS: '0',
      CM_PULL_BATCH_SIZE: '0',
      CM_PULL_MAX_RECORDS: 'many',
      CM_PULL_SUBBATCH_PAUSE_SECONDS: '-5',
    });

    expect(cfg.collation).toEqual(DEFAULT_COLLATION_POLICY);
    expect(cfg.cursorMaxAgeMs).toBe(HOUR);
    expect(cfg.pullBatchSize).toBe(50);
    expect(cfg.pullMaxRecords).toBe(150);
    expect(cfg.pullSubBatchPauseMs).toBe(1000);
  });

  it('a fractional growth ratio is honored and a non-numeric one falls back', () => {
    expect(configFromEnv({ CM_COLLATE_ERROR_GROWTH_RATIO: '2.5' }).collation.errorGrowthRatio).toBe(2.5);
    expect(configFromEnv({ CM_COLLATE_ERROR_GROWTH_RATIO: 'double' }).collation.errorGrowthRatio).toBe(1.5);
    expect(configFromEnv({ CM_COLLATE_RECOVERY_GROWTH_RATIO: '1.1' }).collation.recoveryGrowthRatio).toBe(1.1);
    expect(configFromEnv({ CM_COLLATE_RECOVERY_GROWTH_RATIO: 'double' }).collation.recoveryGrowthRatio).toBe(1.2);
  });

  it('a fractional cursor max age of 0.5 hours is honored as 30 minutes', () => {
    expect(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '0.5' }).cursorMaxAgeMs).toBe(30 * MINUTE);
  });

  it('a non-round fractional cursor max age of 1.5 hours is honored as 90 minutes', () => {
    expect(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '1.5' }).cursorMaxAgeMs).toBe(90 * MINUTE);
  });

  it('an integer cursor max age is unchanged', () => {
    expect(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '1' }).cursorMaxAgeMs).toBe(HOUR);
    expect(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '3' }).cursorMaxAgeMs).toBe(3 * HOUR);
  });

  it('an invalid cursor max age falls back to the one-hour default and never throws', () => {
    for (const raw of ['abc', '0', '-1', '', 'NaN', 'Infinity']) {
      expect(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: raw }).cursorMaxAgeMs).toBe(HOUR);
    }
  });

  it('the collation hour knobs stay integer-only (only the cursor knob is decimal-aware)', () => {
    const cfg = configFromEnv({
      CM_COLLATE_MAX_WINDOW_HOURS: '1.5',
      CM_COLLATE_PROBE_AFTER_HOURS: '0.5',
    });
    expect(cfg.collation.maxWindowMs).toBe(DEFAULT_COLLATION_POLICY.maxWindowMs);
    expect(cfg.collation.probeAfterMs).toBe(DEFAULT_COLLATION_POLICY.probeAfterMs);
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
    expect((await coordinator.getCollationState()).windowMs).toBe(25 * SECOND);
    expect((await coordinator.getCollationLog()).at(-1)).toEqual({
      at: NOW,
      kind: 'window-down',
      fromMs: 40 * SECOND,
      toMs: 25 * SECOND,
    });
  });

  it('a successful pull with changes steps the collation window down', async () => {
    const storage = new MemoryStorage();
    await storage.put('collation', {
      windowMs: 40 * SECOND,
      nextPullAt: 0,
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
    expect((await coordinator.getCollationState()).windowMs).toBe(25 * SECOND);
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

function makeDO() {
  const stores = createMemoryStores();
  const storage = new AlarmStorage();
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
  const storage = new AlarmStorage();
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
      manualHold: boolean;
      pendingNotificationAt: number | null;
      lastNotificationAt: number | null;
      lastPullAt: number | null;
      log: { kind: string }[];
    };
  };
}

describe('Durable Object collation timer', () => {
  it('schedule-reconciliation arms a due account at the earliest opportunity plus bounded jitter', async () => {
    const { instance, storage } = makeDO();
    const before = Date.now();

    const res = await post(instance, '/schedule-reconciliation');
    const after = Date.now();

    expect(res.status).toBe(200);
    const body = (await res.json()) as { nextReconciliationAt: number };
    expect(body.nextReconciliationAt).toBe(storage.alarmAt);
    // A fresh account's pull is already due — no pull on record,
    // so the probe is due at once and the window has elapsed —
    // and a due pull arms at the earliest opportunity (Dec 14,
    // 2026 ruling): now, plus one bounded jitter sample. Before
    // the ruling the all-past fallback armed one floor window
    // out instead.
    expect(body.nextReconciliationAt).toBeGreaterThanOrEqual(before);
    expect(body.nextReconciliationAt).toBeLessThan(after + 5 * SECOND);
  });

  it('a sync inside the collation window skips as collating', async () => {
    const { instance, storage } = makeDO();
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: Date.now() + MINUTE,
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

  it('health exposes the gate markers and no auto-pause field', async () => {
    const { instance } = makeDO();
    const health = await doHealth(instance);
    expect(health.collation).not.toHaveProperty('pausedUntil');
    expect(health.collation.pendingNotificationAt).toBeNull();
    expect(health.collation.lastNotificationAt).toBeNull();
    expect(health.collation.lastPullAt).toBeNull();
  });
});

/** A Gmail fetch that counts calls by endpoint and answers empty. */
function countingGmailFetch(counter: { watch: number; history: number; total: number }) {
  return (async (input: unknown) => {
    const url = String(input);
    counter.total++;
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
    if (url.endsWith('/users/me/watch')) {
      counter.watch++;
      return json({ historyId: '100', expiration: String(Date.now() + 7 * 86_400_000) });
    }
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
    if (url.includes('/users/me/history')) {
      counter.history++;
      return json({ history: [], historyId: '100' });
    }
    if (url.includes('/users/me/messages')) return json({ messages: [], resultSizeEstimate: 0 });
    return json({});
  }) as typeof fetch;
}

async function makeCountedDO(counter: { watch: number; history: number; total: number }) {
  const stores = createMemoryStores();
  const vault = new TokenVault({
    store: stores.tokenStore,
    kekBase64: KEK,
    exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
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
  return { instance: new AccountSyncDO(state, env), storage, stores };
}

describe('Durable Object notification gate', () => {
  it('a timer fire with no notification and no probe due makes no Gmail call', async () => {
    const counter = { watch: 0, history: 0, total: 0 };
    const { instance, storage } = await makeCountedDO(counter);
    const recent = Date.now();
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      manualHold: false,
      lastReconcileAt: recent,
      pendingNotificationAt: null,
      lastNotificationAt: recent,
      lastPullAt: recent,
    } satisfies CollationState);

    await instance.alarm();

    expect(counter.total).toBe(0);
    const health = await doHealth(instance);
    expect(health.collation.windowMs).toBe(10 * SECOND);
    expect(health.collation.lastPullAt).toBe(recent);
  });

  it('a pending notification makes the timer pull', async () => {
    const counter = { watch: 0, history: 0, total: 0 };
    const { instance, storage } = await makeCountedDO(counter);
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      manualHold: false,
      lastReconcileAt: Date.now(),
      pendingNotificationAt: Date.now(),
      lastNotificationAt: Date.now(),
      lastPullAt: Date.now() - HOUR,
    } satisfies CollationState);

    await instance.alarm();

    expect(counter.total).toBeGreaterThanOrEqual(1);
    const health = await doHealth(instance);
    expect(health.collation.pendingNotificationAt).toBeNull();
    expect(health.collation.lastPullAt).toBeGreaterThan(Date.now() - MINUTE);
  });

  it('a due probe makes the timer pull without any notification', async () => {
    const counter = { watch: 0, history: 0, total: 0 };
    const { instance, storage } = await makeCountedDO(counter);
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      manualHold: false,
      lastReconcileAt: Date.now(),
      pendingNotificationAt: null,
      lastNotificationAt: null,
      lastPullAt: Date.now() - 2 * HOUR,
    } satisfies CollationState);

    await instance.alarm();

    expect(counter.total).toBeGreaterThanOrEqual(1);
    const health = await doHealth(instance);
    expect(health.collation.lastPullAt).toBeGreaterThan(Date.now() - MINUTE);
  });

  it('reconciliation renews the watch without a pull when nothing is pending', async () => {
    const counter = { watch: 0, history: 0, total: 0 };
    const { instance, storage } = await makeCountedDO(counter);
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      manualHold: false,
      lastReconcileAt: Date.now() - 2 * HOUR,
      pendingNotificationAt: null,
      lastNotificationAt: null,
      lastPullAt: Date.now(),
    } satisfies CollationState);

    await instance.alarm();

    // The hourly leg ran (watch renewed) but the sync leg obeyed
    // the gate: recent activity, nothing pending, probe not due.
    expect(counter.watch).toBe(1);
    expect(counter.total).toBe(1);
  });

  it('the /notify route records a pending notification', async () => {
    const { instance } = await makeCountedDO({ watch: 0, history: 0, total: 0 });
    const res = await post(instance, '/notify');
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({ kind: 'notification' });
    const health = await doHealth(instance);
    expect(health.collation.pendingNotificationAt).toBeGreaterThan(Date.now() - MINUTE);
    expect(health.collation.lastNotificationAt).toBeGreaterThan(Date.now() - MINUTE);
  });

  it('the /collation-reset route restores fresh state and keeps a manual hold', async () => {
    const { instance, storage } = await makeCountedDO({ watch: 0, history: 0, total: 0 });
    await storage.put('collation', {
      windowMs: 2050 * SECOND,
      nextPullAt: Date.now() + HOUR,
      manualHold: true,
      lastReconcileAt: Date.now(),
      consecutiveErrors: 11,
      pendingNotificationAt: 123,
      lastNotificationAt: 456,
      lastPullAt: 789,
    } satisfies CollationState);
    await storage.put('signals', {
      consecutiveFailures: 11,
      lastSuccessAt: null,
      lastFailureAt: NOW,
      lastSyncError: { class: 'Error' },
    });

    const res = await post(instance, '/collation-reset');
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toMatchObject({
      kind: 'collation-reset',
      collation: {
        windowMs: 10 * SECOND,
        consecutiveErrors: 0,
        manualHold: true,
        pendingNotificationAt: null,
        lastPullAt: null,
      },
    });
    const health = (await (await instance.fetch(new Request('https://do/health'))).json()) as {
      consecutiveFailures: number;
    };
    expect(health.consecutiveFailures).toBe(0);
  });
});

describe('Durable Object cursor cap under a failing reconciliation leg', () => {
  /** Gmail transport whose watch registration always throws a plain Error. */
  const watchFailingGmailFetch = (async (input: unknown) => {
    if (String(input).endsWith('/users/me/watch')) {
      throw new Error('watch registration failed');
    }
    return emptyGmailFetch(input as string);
  }) as typeof fetch;

  /**
   * A DO holding a stored cursor two hours old — beyond the
   * one-hour cap — with the reconciliation due and the probe
   * due, so one timer fire runs the reconciliation legs and
   * admits a pull.
   */
  async function makeStaleCursorDO(gmailFetch: typeof fetch, breakTrim = false) {
    const stores = createMemoryStores();
    if (breakTrim) {
      // §11.4: the retention trim enumerates the mirror and
      // deletes through the write-through pairing — the failure
      // is injected at the pairing's Firestore half, so the
      // trim leg fails with the item still mirrored.
      const tenantStore = stores.tenantStore as unknown as Record<string, unknown>;
      tenantStore['deleteItem'] = async () => {
        throw new Error('firestore runQuery failed: 503');
      };
    }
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
      __test: { stores, oauthHttp, gmailFetch },
    };
    const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
    const instance = new AccountSyncDO(state, env);
    const now = Date.now();
    await storage.put('cursors', { historyId: '50' });
    await storage.put('cursor-stamps', { historyIdAt: now - 2 * HOUR });
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: 0,
      manualHold: false,
      lastReconcileAt: now - 2 * HOUR,
      pendingNotificationAt: null,
      lastNotificationAt: null,
      lastPullAt: now - 2 * HOUR,
    } satisfies CollationState);
    if (breakTrim) {
      // A retention-doomed item in the mirror (mail trims at
      // 30 days), so the alarm's trim leg has work to fail on.
      await storage.put('mirror:mail:m-doomed', {
        id: 'm-doomed',
        tenantId: 'tenant-1',
        accountId: 'sub-123',
        feed: 'mail',
        subject: 'old',
        sourceCreatedAt: now - 31 * 24 * HOUR,
        sourceUpdatedAt: now - 31 * 24 * HOUR,
      });
    }
    return { instance, storage, stores };
  }

  async function expectCapRebaseline(
    instance: AccountSyncDO,
    storage: AlarmStorage,
    stores: ReturnType<typeof createMemoryStores>,
  ) {
    // The stale cursor was never pulled from: consuming it
    // re-anchored to the one-hour-back position (the fake
    // mailbox's last hour is empty, so the anchor is the current
    // profile historyId).
    await expect(storage.get('cursors')).resolves.toEqual({ historyId: '100' });
    // The skip is recorded in the §8.3 audit log.
    const audit = await stores.auditLog.list('tenant-1' as never);
    const rebaseline = audit.find((e) => e.type === 'rebaseline');
    expect(rebaseline?.detail).toMatchObject({
      reason: 'stale-cursor',
      oldHistoryId: '50',
      newHistoryId: '100',
    });
    // The pull ran and succeeded despite the failed leg, and the
    // leg failure is still on the health surface (the §10.6
    // record survives later successes).
    const res = await instance.fetch(new Request('https://do/health'));
    expect(res.status).toBe(200);
    const health = (await res.json()) as {
      lastSuccessfulSyncAt: number | null;
      lastSyncError?: { class: string };
    };
    expect(health.lastSuccessfulSyncAt).toBeGreaterThan(Date.now() - MINUTE);
    expect(health.lastSyncError?.class).toBe('Error');
  }

  it('a failing watch-renewal leg does not preempt the stale-cursor rebaseline', async () => {
    const { instance, storage, stores } = await makeStaleCursorDO(watchFailingGmailFetch);

    await instance.alarm();

    await expectCapRebaseline(instance, storage, stores);
  });

  it('a failing retention-trim leg does not preempt the stale-cursor rebaseline', async () => {
    const { instance, storage, stores } = await makeStaleCursorDO(emptyGmailFetch, true);

    await instance.alarm();

    await expectCapRebaseline(instance, storage, stores);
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
    // The account's pull is already due (fresh state: probe due
    // at once, window elapsed), so the heal arms at the
    // earliest opportunity — now plus bounded jitter (Dec 14,
    // 2026 ruling).
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 5 * SECOND);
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
    // Pulled from an hour out to the earliest opportunity: the
    // pull is due now (Dec 14, 2026 ruling).
    expect(storage.alarmAt!).toBeGreaterThanOrEqual(before);
    expect(storage.alarmAt!).toBeLessThanOrEqual(after + 5 * SECOND);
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

describe('worker /collation/reset route', () => {
  const OPERATOR_KEY = 'operator-secret';

  function makeWorkerEnv(operatorKey?: string) {
    const stores = createMemoryStores();
    const storages = new Map<string, AlarmStorage>();
    const namespace = {
      idFromName(name: string) {
        return { name };
      },
      get(id: { name: string }) {
        let storage = storages.get(id.name);
        if (!storage) {
          storage = new AlarmStorage();
          storages.set(id.name, storage);
        }
        const doEnv: CoordinatorEnv = {
          CM_TENANT_ID: 'andrew',
          CM_PROJECT_ID: 'catchment-mirror-test',
          CM_OAUTH_CLIENT_ID: 'client-1',
          CM_OAUTH_CLIENT_SECRET: 'secret-1',
          CM_TOKEN_KEK: KEK,
          CM_HOSTNAME: 'collector.example.com',
          CM_INGESTION_ENABLED: 'true',
          __test: { stores, oauthHttp, gmailFetch: emptyGmailFetch },
        };
        const instance = new AccountSyncDO({ id, storage } as never, doEnv);
        return {
          async fetch(input: string, init?: RequestInit): Promise<Response> {
            return instance.fetch(new Request(input, init));
          },
        };
      },
    };
    const env: CollectorEnv = {
      CM_TENANT_ID: 'andrew',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_TOKEN_KEK: KEK,
      CM_HOSTNAME: 'collector.example.com',
      CM_INGESTION_ENABLED: 'true',
      ...(operatorKey ? { CM_OPERATOR_KEY: operatorKey } : {}),
      ACCOUNT_SYNC: namespace as never,
    };
    const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
    return { stores, env, handlers, storages };
  }

  function resetRequest(key?: string, accountId?: string) {
    return new Request('https://collector.example.com/collation/reset', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(key ? { authorization: `Bearer ${key}` } : {}),
      },
      body: JSON.stringify(accountId ? { accountId } : {}),
    });
  }

  it('fails closed with 503 when the operator key is not deposited', async () => {
    const { env, handlers } = makeWorkerEnv(undefined);
    const res = await handlers.fetch(resetRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: 'OPERATOR_KEY_NOT_SET' });
  });

  it('rejects a missing or wrong operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    expect((await handlers.fetch(resetRequest(undefined, 'sub-1'), env)).status).toBe(401);
    expect((await handlers.fetch(resetRequest('not-the-key', 'sub-1'), env)).status).toBe(401);
  });

  it('returns 400 when accountId is missing', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(resetRequest(OPERATOR_KEY), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'BAD_REQUEST' });
  });

  it('resets the account collation to fresh state and audits it', async () => {
    const { stores, env, handlers, storages } = makeWorkerEnv(OPERATOR_KEY);
    const storage = new AlarmStorage();
    storages.set('andrew:sub-1', storage);
    await storage.put('collation', {
      windowMs: 2050 * SECOND,
      nextPullAt: Date.now() + HOUR,
      manualHold: false,
      lastReconcileAt: Date.now(),
      consecutiveErrors: 11,
      pendingNotificationAt: 123,
      lastNotificationAt: 456,
      lastPullAt: 789,
    } satisfies CollationState);

    const res = await handlers.fetch(resetRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({
      kind: 'collation-reset',
      accountId: 'sub-1',
      collation: { windowMs: 10 * SECOND, consecutiveErrors: 0, pendingNotificationAt: null },
    });
    const audit = await stores.auditLog.list('andrew' as never);
    expect(audit.some((e) => e.type === 'collation-reset' && e.accountId === 'sub-1')).toBe(true);
  });
});

describe('unsettled pulls: settle admissions on next contact (Dec 26, 2026)', () => {
  it('gate admission sets the outstanding marker; both recordings clear it', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.noteNotification();
    const gate = await coordinator.collationGate();
    expect(gate.allowed).toBe(true);
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBe(NOW);

    await coordinator.recordSyncSuccess();
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBeNull();

    // Admit again (the success set nextPullAt one window out;
    // step past it) and fail this time.
    t = NOW + HOUR;
    await coordinator.noteNotification();
    const gate2 = await coordinator.collationGate();
    expect(gate2.allowed).toBe(true);
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBe(t);
    await coordinator.recordSyncFailure({ error: new Error('boom') });
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBeNull();
  });

  it('an admission keeps the OLDEST standing marker, so the settle can age out under frequent admissions', () => {
    // The Dec 26, 2026 fourpshot wedge: admissions 45 minutes
    // apart against a one-hour probe bound. When admission
    // re-stamped the marker every time, it never aged past the
    // bound and settleUnsettledPull never fired.
    const first = collationGateDecision(
      { ...initialCollationState(), pendingNotificationAt: NOW },
      NOW,
      DEFAULT_COLLATION_POLICY,
    );
    expect(first.state.pullOutstandingAt).toBe(NOW);
    // A second admission 45 minutes later (window stepped past,
    // a fresh notification pending) must NOT move the marker.
    const second = collationGateDecision(
      { ...first.state, nextPullAt: NOW, pendingNotificationAt: NOW + 45 * MINUTE },
      NOW + 45 * MINUTE,
      DEFAULT_COLLATION_POLICY,
    );
    expect(second.decision.allowed).toBe(true);
    expect(second.state.pullOutstandingAt).toBe(NOW);
    // And the settle is therefore due one probe interval after
    // the FIRST unrecorded admission, despite the second.
    expect(unsettledPullDue(second.state, NOW + HOUR, DEFAULT_COLLATION_POLICY)).toBe(true);
  });

  it('the pure transitions clear the marker (success and failure)', () => {
    const admitted = collationGateDecision(
      { ...initialCollationState(), pendingNotificationAt: NOW },
      NOW,
      DEFAULT_COLLATION_POLICY,
    );
    expect(admitted.state.pullOutstandingAt).toBe(NOW);
    expect(
      applyPullSuccess(admitted.state, NOW, DEFAULT_COLLATION_POLICY).state.pullOutstandingAt,
    ).toBeNull();
    expect(
      applyPullFailure(admitted.state, NOW, DEFAULT_COLLATION_POLICY).state.pullOutstandingAt,
    ).toBeNull();
  });

  it('unsettledPullDue: absent and fresh markers are not due; a probe-interval-old marker is', () => {
    const base = initialCollationState();
    expect(unsettledPullDue(base, NOW, DEFAULT_COLLATION_POLICY)).toBe(false);
    const fresh = { ...base, pullOutstandingAt: NOW };
    expect(unsettledPullDue(fresh, NOW + HOUR - 1, DEFAULT_COLLATION_POLICY)).toBe(false);
    expect(unsettledPullDue(fresh, NOW + HOUR, DEFAULT_COLLATION_POLICY)).toBe(true);
  });

  it('a stale marker settles as an unsettled-pull failure: window steps, signals move, marker clears', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.noteNotification();
    await coordinator.collationGate();
    const before = await coordinator.getCollationState();
    expect(before.pullOutstandingAt).toBe(NOW);
    expect(before.windowMs).toBe(10 * SECOND);

    // The admitted pull's invocation dies without recording
    // (the timeout-abort shape). Time passes past the bound.
    t = NOW + HOUR;
    await expect(coordinator.settleUnsettledPull()).resolves.toBe(true);

    const signals = await coordinator.getSignals();
    expect(signals.consecutiveFailures).toBe(1);
    expect(signals.lastFailedSyncAt).toBe(t);
    const error = await coordinator.getLastSyncError();
    expect(error?.class).toBe('unsettled-pull');
    expect(error?.failureClass).toBe('transient');
    const after = await coordinator.getCollationState();
    expect(after.pullOutstandingAt).toBeNull();
    expect(after.windowMs).toBe(10 * SECOND + 30 * SECOND); // floor + first error step
    expect(after.nextPullAt).toBe(t + after.windowMs);
    const log = await coordinator.getCollationLog();
    expect(log.some((e) => e.kind === 'window-up' && e.toMs === after.windowMs)).toBe(true);

    // Nothing left outstanding: a second settle is a no-op and
    // records no second failure.
    await expect(coordinator.settleUnsettledPull()).resolves.toBe(false);
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(1);
  });

  it('a fresh marker does not settle and records nothing', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.noteNotification();
    await coordinator.collationGate();
    t = NOW + MINUTE; // a live pull can legitimately still be running
    await expect(coordinator.settleUnsettledPull()).resolves.toBe(false);
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(0);
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBe(NOW);
  });

  it('a non-pull failure recording (collationStep: false) does not clear the marker', async () => {
    let t = NOW;
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    await coordinator.noteNotification();
    await coordinator.collationGate();
    await coordinator.recordSyncFailure({ error: new Error('watch leg'), collationStep: false });
    expect((await coordinator.getCollationState()).pullOutstandingAt).toBe(NOW);
    // The outstanding pull is still owed its settle.
    t = NOW + HOUR;
    await expect(coordinator.settleUnsettledPull()).resolves.toBe(true);
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(2);
  });
});

describe('failure recording atomicity (Dec 26, 2026)', () => {
  /** A MemoryStorage that counts single-key vs multi-key writes. */
  class CountingStorage extends MemoryStorage {
    puts = 0;
    putManys = 0;
    override async put(key: string, value: unknown): Promise<void> {
      this.puts += 1;
      await super.put(key, value);
    }
    override async putMany(entries: Record<string, unknown>): Promise<void> {
      this.putManys += 1;
      await super.putMany(entries);
    }
  }

  it('recordSyncFailure persists as exactly one atomic multi-key write', async () => {
    const storage = new CountingStorage();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);
    storage.puts = 0;
    storage.putManys = 0;
    await coordinator.recordSyncFailure({ error: new Error('boom') });
    expect(storage.putManys).toBe(1);
    expect(storage.puts).toBe(0);
    // And the whole recording landed: signals, error record,
    // and the stepped collation window agree with each other.
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(1);
    expect((await coordinator.getLastSyncError())?.class).toBe('Error');
    expect((await coordinator.getCollationState()).windowMs).toBe(10 * SECOND + 30 * SECOND);
  });

  it('a failed atomic write leaves no partial recording behind', async () => {
    class FailingStorage extends MemoryStorage {
      override async putMany(): Promise<void> {
        throw new Error('storage died mid-recording');
      }
    }
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new FailingStorage(), () => NOW);
    await expect(coordinator.recordSyncFailure({ error: new Error('boom') })).rejects.toThrow(
      'storage died mid-recording',
    );
    // Nothing landed in halves: the signals/collation divergence
    // of Dec 19–26, 2026 cannot be produced by this write shape.
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(0);
    expect(await coordinator.getLastSyncError()).toBeNull();
    expect((await coordinator.getCollationState()).windowMs).toBe(10 * SECOND);
  });
});

describe('Durable Object unsettled-pull settle (Dec 26, 2026)', () => {
  it('a health fetch settles a stale outstanding marker left by a dead invocation', async () => {
    const { instance, storage } = makeDO();
    // The state a killed pull leaves behind: admitted two hours
    // ago (past the one-probe-interval staleness bound), outcome
    // never recorded, window still at the floor.
    await storage.put('collation', {
      ...initialCollationState(),
      lastPullAt: Date.now() - 2 * HOUR,
      pullOutstandingAt: Date.now() - 2 * HOUR,
    });
    const res = await instance.fetch(new Request('https://do/health'));
    expect(res.status).toBe(200);
    const collation = (await storage.get('collation')) as {
      pullOutstandingAt: number | null;
      windowMs: number;
    };
    expect(collation.pullOutstandingAt).toBeNull();
    expect(collation.windowMs).toBe(10 * SECOND + 30 * SECOND);
    const signals = (await storage.get('signals')) as { consecutiveFailures: number };
    expect(signals.consecutiveFailures).toBe(1);
    const error = (await storage.get('last-sync-error')) as { class: string; failureClass: string };
    expect(error.class).toBe('unsettled-pull');
    expect(error.failureClass).toBe('transient');
  });
});
