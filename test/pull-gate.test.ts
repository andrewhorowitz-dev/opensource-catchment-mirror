/**
 * The per-feed pull gate (Dec 15, 2026, Phase 1 of the strict
 * mirror ruling): pull failures are recorded in the account
 * Object's state, and without a push notification a feed is
 * probed at most once per probe interval — the gate holding on
 * the ATTEMPT stamp alone, whether or not any failure was ever
 * recorded. Andrew's acceptance case: while we keep probing, we
 * keep rate-limiting ourselves further; once the hourly gate
 * holds, the upstream rate limit eases on its own.
 */

import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  MemoryStorage,
} from '../src/core/coordinator.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import {
  applyPullAttempt,
  applyPullFailure,
  applyPullSuccess,
  pullGateDecision,
  EMPTY_FEED_PULL_STATE,
  type FeedPullState,
} from '../src/core/pull-gate.js';
import { GmailApiError } from '../src/google/gmail-rest.js';
import { buildHealth } from '../src/host/health.js';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';

const HOUR = 3_600_000;
const T0 = 1_700_000_000_000;

function coordinatorAt(now: { t: number }): AccountCoordinator {
  return new AccountCoordinator(
    'tenant-1',
    'sub-123',
    new MemoryStorage(),
    () => now.t,
    { ...DEFAULT_COLLATION_POLICY, probeAfterMs: HOUR },
  );
}

describe('pull gate decisions (pure)', () => {
  it('admits the first probe when no attempt is on record', () => {
    const d = pullGateDecision(EMPTY_FEED_PULL_STATE, T0, { notificationPending: false });
    expect(d).toEqual({ allowed: true, via: 'first' });
  });

  it('denies a probe inside the interval after an attempt — with NO failure recorded', () => {
    // Andrew's defect case: the attempt stamp alone must hold
    // the cadence. No failure, no success — just an attempt.
    const attempted = applyPullAttempt(EMPTY_FEED_PULL_STATE, T0, HOUR);
    expect(attempted.lastFailureAt).toBeNull();
    expect(attempted.consecutiveFailures).toBe(0);
    const d = pullGateDecision(attempted, T0 + HOUR - 1, { notificationPending: false });
    expect(d).toEqual({ allowed: false, reason: 'probe-cadence', retryAt: T0 + HOUR });
  });

  it('admits a probe once the retry time arrives', () => {
    const attempted = applyPullAttempt(EMPTY_FEED_PULL_STATE, T0, HOUR);
    const d = pullGateDecision(attempted, T0 + HOUR, { notificationPending: false });
    expect(d).toEqual({ allowed: true, via: 'probe' });
  });

  it('admits a notification-driven pull inside the interval', () => {
    const attempted = applyPullAttempt(EMPTY_FEED_PULL_STATE, T0, HOUR);
    const d = pullGateDecision(attempted, T0 + 60_000, { notificationPending: true });
    expect(d).toEqual({ allowed: true, via: 'notification' });
  });

  it('records a failure with its marker and the next retry one interval out', () => {
    const attempted = applyPullAttempt(EMPTY_FEED_PULL_STATE, T0, HOUR);
    const failed = applyPullFailure(attempted, T0 + 5_000, HOUR, {
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
      failureClass: 'transient',
    });
    expect(failed.lastFailureAt).toBe(T0 + 5_000);
    expect(failed.lastFailure).toEqual({
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
      failureClass: 'transient',
    });
    expect(failed.consecutiveFailures).toBe(1);
    expect(failed.nextRetryAt).toBe(T0 + 5_000 + HOUR);
    const d = pullGateDecision(failed, T0 + 5_000 + HOUR - 1, { notificationPending: false });
    expect(d.allowed).toBe(false);
  });

  it('clears the failure run on success and sets the next probe one interval out', () => {
    const failed = applyPullFailure(
      applyPullAttempt(EMPTY_FEED_PULL_STATE, T0, HOUR),
      T0,
      HOUR,
      { class: 'GmailApiError', code: 'rateLimitExceeded', failureClass: 'transient' },
    );
    const ok = applyPullSuccess(failed, T0 + HOUR, HOUR);
    expect(ok.consecutiveFailures).toBe(0);
    expect(ok.lastSuccessAt).toBe(T0 + HOUR);
    expect(ok.nextRetryAt).toBe(T0 + 2 * HOUR);
  });
});

describe('coordinator pull-gate state', () => {
  it('stamps the attempt on admission, so a second probe inside the hour is denied', async () => {
    const now = { t: T0 };
    const c = coordinatorAt(now);
    const first = await c.pullGate('mail');
    expect(first.allowed).toBe(true);
    const state = await c.getFeedPullState('mail');
    expect(state.lastAttemptAt).toBe(T0);
    expect(state.nextRetryAt).toBe(T0 + HOUR);
    now.t = T0 + 30 * 60_000;
    const second = await c.pullGate('mail');
    expect(second).toEqual({ allowed: false, reason: 'probe-cadence', retryAt: T0 + HOUR });
  });

  it('admits when a notification is pending even inside the interval', async () => {
    const now = { t: T0 };
    const c = coordinatorAt(now);
    await c.pullGate('mail');
    now.t = T0 + 60_000;
    const d = await c.pullGate('mail', { notificationPending: true });
    expect(d.allowed).toBe(true);
  });

  it('records a pull failure into DO state and onto the pull-gate view (observability)', async () => {
    const now = { t: T0 };
    const c = coordinatorAt(now);
    await c.pullGate('mail');
    await c.recordFeedPullFailure('mail', new GmailApiError('list', 429, 'rateLimitExceeded'));
    const view = await c.getPullGateView();
    expect(view.mail.lastFailureAt).toBe(T0);
    expect(view.mail.lastFailure).toEqual({
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
      failureClass: 'transient',
    });
    expect(view.mail.consecutiveFailures).toBe(1);
    expect(view.mail.nextRetryAt).toBe(T0 + HOUR);
    // The other feed's record is untouched: per-feed independence.
    expect(view.calendar).toEqual(EMPTY_FEED_PULL_STATE);
  });

  it('keeps per-feed cadences independent: a mail failure does not gate calendar', async () => {
    const now = { t: T0 };
    const c = coordinatorAt(now);
    await c.pullGate('mail');
    await c.recordFeedPullFailure('mail', new GmailApiError('list', 429, 'rateLimitExceeded'));
    now.t = T0 + 60_000;
    const cal = await c.pullGate('calendar');
    expect(cal.allowed).toBe(true);
    const mail = await c.pullGate('mail');
    expect(mail.allowed).toBe(false);
  });

  it('records a success that clears the failure count and re-anchors the next probe', async () => {
    const now = { t: T0 };
    const c = coordinatorAt(now);
    await c.pullGate('mail');
    await c.recordFeedPullFailure('mail', new GmailApiError('list', 429, 'rateLimitExceeded'));
    now.t = T0 + HOUR;
    const admitted = await c.pullGate('mail');
    expect(admitted.allowed).toBe(true);
    await c.recordFeedPullSuccess('mail');
    const state: FeedPullState = await c.getFeedPullState('mail');
    expect(state.consecutiveFailures).toBe(0);
    expect(state.lastSuccessAt).toBe(T0 + HOUR);
    expect(state.nextRetryAt).toBe(T0 + 2 * HOUR);
    // The failure record stays as history (last failure + marker),
    // exactly like the account-level lastSyncError record.
    expect(state.lastFailureAt).toBe(T0);
  });
});

describe('health observability — the failure record is visible', () => {
  it('buildHealth carries the per-feed pull state read from DO state', async () => {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      email: 'a@example.com',
      status: 'bound',
      feeds: ['mail'],
    });
    const pulls = {
      mail: {
        lastAttemptAt: T0,
        lastSuccessAt: null,
        lastFailureAt: T0,
        lastFailure: {
          class: 'GmailApiError',
          code: 'rateLimitExceeded',
          failureClass: 'transient' as const,
        },
        consecutiveFailures: 4,
        nextRetryAt: T0 + HOUR,
      },
      calendar: { ...EMPTY_FEED_PULL_STATE },
      tasks: { ...EMPTY_FEED_PULL_STATE },
      notes: { ...EMPTY_FEED_PULL_STATE },
    };
    const health = await buildHealth({
      registry,
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['a@example.com'],
      probe: async () => ({
        freshness: { state: 'stale', reasons: [], lastSuccessAgeMs: null },
        lastSuccessfulSyncAt: null,
        lastFailedSyncAt: T0,
        consecutiveFailures: 4,
        pulls,
      }),
    });
    expect(health.accounts[0]?.pulls).toEqual(pulls);
    expect(health.accounts[0]?.pulls?.mail.nextRetryAt).toBe(T0 + HOUR);
  });
});
