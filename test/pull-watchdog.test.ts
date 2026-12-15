/**
 * The whole-pull watchdog + the collation-alarm heal fix
 * (Dec 15, 2026, board item 850).
 *
 * The wedge these tests pin: a pull admitted 18:15:24Z that day
 * never completed and never failed — one never-settling step
 * parked the account's Durable Object for ~1 hour, no failure
 * recorded, and the fetch-side alarm heal never re-armed
 * because it only moved a stored alarm that was LATER than
 * desired. The fixes: every pull-shaped leg runs under
 * withPullDeadline (expiry = a recorded TimeoutError failure,
 * the cadence re-arms and backs off), and ensureCollationAlarm
 * treats a past-due stored alarm as missing.
 */
import { describe, expect, it } from 'vitest';
import type { CollationState } from '../src/core/collation.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { classifyFailureClass, classifySyncError } from '../src/core/sync-error.js';
import { PullDeadlineError, withPullDeadline } from '../src/core/watchdog.js';
import { configFromEnv, type CollectorEnv } from '../src/host/config.js';
import { createMemoryStores } from '../src/store/memory.js';
import { AlarmStorage, TEST_KEK, fakeOAuthHttp, seedTestToken } from './helpers.js';

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;

describe('whole-pull deadline config', () => {
  it('defaults to the designed 10 minutes', () => {
    expect(configFromEnv({} as CollectorEnv).pullDeadlineMs).toBe(600_000);
  });

  it('parses CM_PULL_DEADLINE_SECONDS in seconds', () => {
    expect(configFromEnv({ CM_PULL_DEADLINE_SECONDS: '60' } as CollectorEnv).pullDeadlineMs).toBe(
      60_000,
    );
    expect(configFromEnv({ CM_PULL_DEADLINE_SECONDS: '1' } as CollectorEnv).pullDeadlineMs).toBe(
      1_000,
    );
  });

  it('falls back to the default on absent, unparseable, or non-positive values', () => {
    expect(configFromEnv({ CM_PULL_DEADLINE_SECONDS: 'abc' } as CollectorEnv).pullDeadlineMs).toBe(
      600_000,
    );
    expect(configFromEnv({ CM_PULL_DEADLINE_SECONDS: '0' } as CollectorEnv).pullDeadlineMs).toBe(
      600_000,
    );
    expect(configFromEnv({ CM_PULL_DEADLINE_SECONDS: '-5' } as CollectorEnv).pullDeadlineMs).toBe(
      600_000,
    );
  });
});

describe('withPullDeadline', () => {
  it('passes through a leg that settles in time — value and rejection alike', async () => {
    await expect(withPullDeadline(Promise.resolve(42), 60_000)).resolves.toBe(42);
    const boom = new Error('leg failed on its own');
    await expect(
      withPullDeadline(Promise.reject(boom), 60_000),
    ).rejects.toBe(boom);
  });

  it('expires a never-settling leg as a TimeoutError at the deadline', async () => {
    const started = Date.now();
    const err = await withPullDeadline(new Promise<never>(() => {}), 50).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PullDeadlineError);
    expect((err as Error).name).toBe('TimeoutError');
    expect(Date.now() - started).toBeLessThan(10 * SECOND);
    // The recording classifies it exactly like a per-call
    // timeout: class TimeoutError, transient — the collation
    // discipline, never a hard pause.
    expect(classifySyncError(err)).toEqual({ class: 'TimeoutError' });
    expect(classifyFailureClass(classifySyncError(err))).toBe('transient');
  });

  it('swallows the abandoned leg’s late rejection', async () => {
    let rejectLeg: (err: Error) => void = () => {};
    const leg = new Promise<never>((_resolve, reject) => {
      rejectLeg = reject;
    });
    await expect(withPullDeadline(leg, 20)).rejects.toBeInstanceOf(PullDeadlineError);
    // The leg settles (badly) after losing the race. Vitest
    // fails the file on an unhandled rejection, so reaching
    // the next assertion is the proof it was swallowed.
    rejectLeg(new Error('late failure from the abandoned leg'));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(true).toBe(true);
  });
});

// --- Durable Object level (shared harness in ./helpers.js) ---

/**
 * A Gmail transport whose watch answers but whose pull surface
 * (history + message listing) never settles — the Dec 15 wedge
 * in miniature: every individual call is "in flight" forever,
 * so only a whole-pull bound can end the leg.
 */
const hangingGmailFetch = (async (input: unknown) => {
  const url = String(input);
  const json = (body: unknown) =>
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  if (url.endsWith('/users/me/watch'))
    return json({ historyId: '100', expiration: String(Date.now() + 7 * 86_400_000) });
  if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
  return new Promise<Response>(() => {});
}) as typeof fetch;

async function makeHangingDO() {
  const stores = createMemoryStores();
  await seedTestToken(stores);
  const storage = new AlarmStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'tenant-1',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'test-secret',
    CM_TOKEN_KEK: TEST_KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_INGESTION_ENABLED: 'true',
    // One second: the tests exercise the deadline, not the
    // designed 10 minutes.
    CM_PULL_DEADLINE_SECONDS: '1',
    __test: { stores, oauthHttp: fakeOAuthHttp, gmailFetch: hangingGmailFetch },
  };
  const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), storage };
}

async function doHealth(instance: AccountSyncDO) {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as {
    consecutiveFailures: number;
    lastSyncError?: { class: string; failureClass?: string };
  };
}

describe('Durable Object whole-pull watchdog', () => {
  it(
    'a hanging alarm pull expires as a recorded TimeoutError and the timer re-arms',
    async () => {
      const { instance, storage } = await makeHangingDO();
      const before = Date.now();

      // The fire itself must return — before the watchdog this
      // await never settled and the Object froze behind it.
      await instance.alarm();

      const health = await doHealth(instance);
      expect(health.consecutiveFailures).toBeGreaterThanOrEqual(1);
      expect(health.lastSyncError?.class).toBe('TimeoutError');
      expect(health.lastSyncError?.failureClass).toBe('transient');
      // The finally re-armed from the post-failure state: a
      // future fire exists, so the cadence survives the wedge.
      expect(storage.alarmAt).not.toBeNull();
      expect(storage.alarmAt!).toBeGreaterThan(before);
    },
    30 * SECOND,
  );

  it(
    'a hanging /sync pull expires as a recorded TimeoutError instead of holding the route open',
    async () => {
      const { instance } = await makeHangingDO();

      const res = await instance.fetch(
        new Request('https://do/sync', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'sync' }),
        }),
      );

      // The route's own discipline answers a recorded engine
      // failure with the minimal 500 — the point is that it
      // ANSWERS at the deadline instead of never answering.
      expect(res.status).toBe(500);
      const health = await doHealth(instance);
      expect(health.consecutiveFailures).toBeGreaterThanOrEqual(1);
      expect(health.lastSyncError?.class).toBe('TimeoutError');
    },
    30 * SECOND,
  );

  it(
    'a hanging stream fill expires as a recorded TimeoutError instead of hanging the stream (§11.4: the fill lives on the stream path)',
    async () => {
      const { instance } = await makeHangingDO();

      // Establish the (empty) mirror so the stream reaches its
      // fill discipline instead of answering mirror-incomplete.
      const rebuild = await instance.fetch(
        new Request('https://do/mirror-rebuild', { method: 'POST' }),
      );
      expect(rebuild.status).toBe(200);

      const res = await instance.fetch(
        new Request('https://do/read/stream', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ feed: 'mail', since: 0 }),
        }),
      );

      // The stream collapses a fill failure into its terminal
      // error event — again, the point is that it answers.
      expect(res.status).toBe(200);
      const text = await res.text();
      expect(text).toContain('error');
      const health = await doHealth(instance);
      expect(health.consecutiveFailures).toBeGreaterThanOrEqual(1);
      expect(health.lastSyncError?.class).toBe('TimeoutError');
    },
    30 * SECOND,
  );
});

describe('Durable Object collation-alarm heal', () => {
  it('a past-due stored alarm is treated as missing and re-armed at the desired time', async () => {
    const { instance, storage } = await makeHangingDO();
    const now = Date.now();
    // The desired fire is ~30 minutes out: the window end is
    // the earliest future candidate (probe an hour out,
    // reconciliation an hour out), and nothing is due now.
    await storage.put('collation', {
      windowMs: 10 * SECOND,
      nextPullAt: now + 30 * MINUTE,
      manualHold: false,
      lastReconcileAt: now,
      consecutiveErrors: 0,
      consecutiveSuccesses: 0,
      pendingNotificationAt: null,
      lastNotificationAt: null,
      lastPullAt: now,
    } satisfies CollationState);
    // The stored alarm names a fire an hour in the PAST — the
    // consumed-and-never-re-armed shape from Dec 15, 2026.
    // The pre-fix heal compared only "later than desired" and
    // left this untouched forever.
    storage.alarmAt = now - HOUR;

    await instance.fetch(new Request('https://do/health'));

    expect(storage.alarmAt).not.toBeNull();
    expect(storage.alarmAt!).toBeGreaterThan(now + 25 * MINUTE);
    expect(storage.alarmAt!).toBeLessThan(now + 35 * MINUTE);
  });
});
