import { describe, expect, it } from 'vitest';
import { TokenDeadError } from '../src/auth/token-vault.js';
import {
  AccountCoordinator,
  EMPTY_MIRROR_FEED_STATE,
  MemoryStorage,
  type SyncPauseState,
} from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { ReadContractError } from '../src/core/errors.js';
import {
  levelEnabled,
  moreVerboseFloor,
  parseLogLevel,
} from '../src/core/log-level.js';
import { ReadService } from '../src/core/read.js';
import { StreamReadService, type StreamSink } from '../src/core/stream-read.js';
import { streamReadResponse } from '../src/core/stream-response.js';
import {
  classifyFailureClass,
  classifySyncError,
  failureCode,
} from '../src/core/sync-error.js';
import type { CachedItem } from '../src/core/types.js';
import { GmailApiError } from '../src/google/gmail-rest.js';
import {
  configFingerprint,
  configFromEnv,
  validateConfig,
  type CollectorEnv,
} from '../src/host/config.js';
import { debugSyncErrorsEnabled, syncLogFloor } from '../src/host/debug-error.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { FirestoreApiError, FirestoreClient } from '../src/store/firestore-rest.js';
import { createMemoryStores } from '../src/store/memory.js';
import { makeItem, NOW } from './helpers.js';

/**
 * The alert + pause pass (§10.7, §10.8, Dec 14, 2026): error
 * codes on health, the hard-class pause with its manual-only
 * resume, reader degradation while paused, self-counted usage
 * with its headroom budget, debug capture on failure CLASS,
 * the minimum-log-level model, and the buffer hit/miss
 * counters. The properties pinned here are the ones Andrew
 * ruled: a hard failure pauses on its FIRST occurrence (quota
 * and dead credentials do not heal on retry timescales), pulls
 * stop entirely while paused, resume is an operator action and
 * nothing else, and reads degrade to labeled staleness instead
 * of repeated failures.
 */

/** A manual clock: each sleep advances time by the slept amount. */
function manualClock(start = NOW) {
  let t = start;
  return {
    now: () => t,
    sleep: async (ms: number) => {
      t += ms;
    },
    advance: (ms: number) => {
      t += ms;
    },
  };
}

function coordinator(now: () => number = () => NOW) {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), now);
}

const QUOTA_ERROR = () =>
  new FirestoreApiError('firestore runQuery failed: 429 quota', 429, 'RESOURCE_EXHAUSTED');

// --- Failure taxonomy --------------------------------------------------------

describe('failure taxonomy (§10.7)', () => {
  it('classifies a Firestore RESOURCE_EXHAUSTED failure as quota with its code', () => {
    const marker = classifySyncError(QUOTA_ERROR());
    expect(marker).toEqual({ class: 'FirestoreApiError', code: 'RESOURCE_EXHAUSTED' });
    expect(classifyFailureClass(marker)).toBe('quota');
    expect(failureCode(marker)).toBe('RESOURCE_EXHAUSTED');
  });

  it('classifies a dead refresh token as auth with code invalid_grant', () => {
    const marker = classifySyncError(new TokenDeadError());
    expect(classifyFailureClass(marker)).toBe('auth');
    expect(failureCode(marker)).toBe('invalid_grant');
  });

  it('classifies a 401 API failure as auth', () => {
    const marker = classifySyncError(new GmailApiError('list', 401));
    expect(classifyFailureClass(marker)).toBe('auth');
  });

  it('keeps per-minute rate throttles transient — they never pause', () => {
    for (const reason of ['rateLimitExceeded', 'userRateLimitExceeded']) {
      const marker = classifySyncError(new GmailApiError('list', 403, reason));
      expect(classifyFailureClass(marker)).toBe('transient');
    }
  });

  it('classifies a bare 429 without a quota reason as transient', () => {
    const marker = classifySyncError(new GmailApiError('list', 429));
    expect(marker.code).toBe('429');
    expect(classifyFailureClass(marker)).toBe('transient');
  });
});

// --- The hard-class pause ------------------------------------------------------

describe('hard-class pause (§10.7)', () => {
  it('error code captured and surfaced on the failure record', async () => {
    const c = coordinator();
    const record = await c.recordSyncFailure({ error: QUOTA_ERROR() });
    expect(record).toEqual({
      class: 'FirestoreApiError',
      code: 'RESOURCE_EXHAUSTED',
      failureClass: 'quota',
      at: NOW,
    });
    expect(await c.getLastSyncError()).toEqual(record);
  });

  it('a hard-class failure pauses on the FIRST occurrence', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    expect((await c.getSignals()).consecutiveFailures).toBe(1);
    expect(await c.getSyncPause()).toEqual({
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    } satisfies SyncPauseState);
  });

  it('an auth-class failure pauses with the auth class', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: new TokenDeadError() });
    expect(await c.getSyncPause()).toEqual({
      failureClass: 'auth',
      code: 'invalid_grant',
      since: NOW,
    });
  });

  it('transient failures never pause, however many accumulate', async () => {
    const c = coordinator();
    for (let i = 0; i < 6; i++) {
      await c.recordSyncFailure({ error: new GmailApiError('list', 403, 'rateLimitExceeded') });
    }
    expect((await c.getSignals()).consecutiveFailures).toBe(6);
    expect(await c.getSyncPause()).toBeNull();
  });

  it('collation behavior is unchanged for non-hard failures', async () => {
    const c = coordinator();
    const before = await c.getCollationState();
    await c.recordSyncFailure({ error: new Error('boom') });
    const after = await c.getCollationState();
    // The ordinary discipline still steps the window on a failed pull.
    expect(after.windowMs).toBeGreaterThan(before.windowMs);
    expect(await c.getSyncPause()).toBeNull();
  });

  it('a second hard failure keeps the original pause record (the incident start)', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    clock.advance(60_000);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    expect((await c.getSyncPause())?.since).toBe(NOW);
  });

  it('a success does not clear a standing pause', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    await c.recordSyncSuccess();
    expect(await c.getSyncPause()).not.toBeNull();
  });

  it('resume clears the pause and resets the failure count', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    await c.recordSyncFailure({ error: new Error('more') });
    const cleared = await c.resumeSyncPause();
    expect(cleared).toEqual({
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    expect(await c.getSyncPause()).toBeNull();
    expect((await c.getSignals()).consecutiveFailures).toBe(0);
    // A second resume has nothing to clear.
    expect(await c.resumeSyncPause()).toBeNull();
  });
});

// --- Auto-debug on failure class ----------------------------------------------

describe('auto-debug on failure class (§10.7)', () => {
  it('hard-class first failure enables debug capture immediately', async () => {
    const c = coordinator();
    expect(await c.debugAutoActive()).toBe(false);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    expect((await c.getSignals()).consecutiveFailures).toBe(1);
    expect(await c.getDebugAutoState()).not.toBeNull();
    expect(await c.debugAutoActive()).toBe(true);
  });

  it('non-hard failures below the threshold do not enable capture', async () => {
    const c = coordinator();
    for (let i = 0; i < 4; i++) await c.recordSyncFailure({ error: new Error('boom') });
    expect(await c.getDebugAutoState()).toBeNull();
    expect(await c.debugAutoActive()).toBe(false);
  });

  it('capture stays on while a pause stands, past the auto window', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    clock.advance(121 * 60_000);
    expect(await c.debugAutoActive(clock.now())).toBe(true);
  });

  it('capture clears after the window when failures stop and no pause stands', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    for (let i = 0; i < 5; i++) await c.recordSyncFailure({ error: new Error('boom') });
    expect(await c.debugAutoActive(clock.now())).toBe(true);
    await c.recordSyncSuccess();
    clock.advance(121 * 60_000);
    expect(await c.debugAutoActive(clock.now())).toBe(false);
    expect(await c.getDebugAutoState()).toBeNull();
  });
});

// --- Usage counters -------------------------------------------------------------

describe('usage counters (§10.7)', () => {
  it('usage counters increment and reset on UTC day rollover', async () => {
    const clock = manualClock(Date.UTC(2026, 11, 14, 23, 0, 0));
    const c = coordinator(clock.now);
    await c.recordUsage(10, 3, clock.now());
    await c.recordUsage(5, 1, clock.now());
    expect(await c.getUsage(clock.now())).toEqual({ day: '2026-12-14', reads: 15, writes: 4 });
    clock.advance(2 * 60 * 60_000);
    expect(await c.getUsage(clock.now())).toEqual({ day: '2026-12-15', reads: 0, writes: 0 });
    await c.recordUsage(7, 0, clock.now());
    expect(await c.getUsage(clock.now())).toEqual({ day: '2026-12-15', reads: 7, writes: 0 });
  });

  it('the 80% headroom flag flips at the budget threshold', async () => {
    const c = coordinator();
    const budget = { dailyReads: 100, dailyWrites: 50 };
    await c.recordUsage(79, 0);
    expect((await c.usageView(budget)).headroomWarning).toBe(false);
    await c.recordUsage(1, 0);
    const view = await c.usageView(budget);
    expect(view.reads).toBe(80);
    expect(view.headroomWarning).toBe(true);
    expect(view.readBudget).toBe(100);
  });
});

// --- Firestore client: typed errors + counting -----------------------------------

async function makeSaJson(): Promise<string> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
  let bin = '';
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin);
  const lines = b64.match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN PRIVATE KEY-----\n${lines.join('\n')}\n-----END PRIVATE KEY-----\n`; // gitleaks:allow — armor for a key generated at runtime by this test, not a credential
  return JSON.stringify({
    client_email: 'svc@test-project.iam.gserviceaccount.com',
    private_key: pem,
    project_id: 'test-project',
  });
}

describe('Firestore client (§10.7)', () => {
  it('a 429 runQuery throws a FirestoreApiError carrying RESOURCE_EXHAUSTED', async () => {
    const saKeyJson = await makeSaJson();
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600 }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ error: { code: 429, status: 'RESOURCE_EXHAUSTED', message: 'Quota exceeded.' } }),
        { status: 429 },
      );
    }) as typeof fetch;
    const client = new FirestoreClient({ projectId: 'test-project', saKeyJson, fetchFn });
    const err = await client.runQuery('tenants/t1', 'items', []).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FirestoreApiError);
    const apiErr = err as FirestoreApiError;
    expect(apiErr.status).toBe(429);
    expect(apiErr.reason).toBe('RESOURCE_EXHAUSTED');
    // …and the sync-error classifier turns it into the health record's code.
    expect(classifySyncError(apiErr)).toEqual({
      class: 'FirestoreApiError',
      code: 'RESOURCE_EXHAUSTED',
    });
  });

  it('the client counts reads and writes at the call layer', async () => {
    const saKeyJson = await makeSaJson();
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      const url = String(input);
      if (url === 'https://oauth2.googleapis.com/token') {
        return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600 }), { status: 200 });
      }
      if (url.endsWith(':runQuery')) {
        const docs = url.includes('two')
          ? [{ document: { name: 'a', fields: {} } }, { document: { name: 'b', fields: {} } }]
          : [];
        return new Response(JSON.stringify(docs), { status: 200 });
      }
      if ((init?.method ?? 'GET') === 'PATCH' || (init?.method ?? 'GET') === 'DELETE') {
        return new Response('{}', { status: 200 });
      }
      return new Response(JSON.stringify({ name: 'doc', fields: {} }), { status: 200 });
    }) as typeof fetch;
    const counts = { read: 0, write: 0 };
    const client = new FirestoreClient({
      projectId: 'test-project',
      saKeyJson,
      fetchFn,
      onUsage: (kind, n) => {
        counts[kind] += n;
      },
    });
    await client.getDoc('tenants/t1/accounts/a1'); // 1 read
    await client.patchDoc('tenants/t1/accounts/a1', { x: 'y' }); // 1 write
    await client.deleteDoc('tenants/t1/accounts/a1'); // 1 write
    // A query returning two documents bills two reads…
    const parent = 'tenants/t1/two';
    await client.runQuery(parent, 'items', []); // 2 reads
    // …and an empty query still bills the one-read minimum.
    await client.runQuery('tenants/t1', 'items', []); // 1 read
    expect(counts).toEqual({ read: 4, write: 2 });
  });
});

// --- Reads while paused -----------------------------------------------------------

function collectSink() {
  const items: CachedItem[] = [];
  const sink: StreamSink = {
    item: (i) => {
      items.push(i);
    },
    keepalive: () => {},
  };
  return { sink, items };
}

describe('reads while paused (§10.7)', () => {
  it('a read while paused serves the mirror and never triggers a fill', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
    await c.mirrorPut(makeItem('mail', { id: 'm1' }));
    await c.recordSyncSuccess();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    let fills = 0;
    const reader = new ReadService({
      coordinator: c,
      fill: async () => {
        fills++;
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const items = await reader.read('mail');
    expect(items.map((i) => i.id)).toEqual(['m1']);
    expect(fills).toBe(0);
  });

  it('a read while paused with an empty window throws SOMETHING_WORSE naming the pause', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    const reader = new ReadService({
      coordinator: c,
      fill: async () => {
        throw new Error('a paused read must never fill');
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    const contractErr = err as ReadContractError;
    expect(contractErr.code).toBe('SOMETHING_WORSE');
    expect(contractErr.message).toContain('paused');
    expect(contractErr.message).toContain('RESOURCE_EXHAUSTED');
  });

  it('a stream while paused serves the mirror and ends done/paused, no fill', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.mirrorPut(makeItem('mail', { id: 'm1' }));
    await c.recordSyncSuccess();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    let fills = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        fills++;
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const result = await reader.stream('mail', 0, sink);
    expect(items.map((i) => i.id)).toEqual(['m1']);
    expect(result.outcome).toBe('done');
    expect(result.reason).toBe('paused');
    expect(result.pause).toEqual({
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    expect(fills).toBe(0);
  });

  it('preflight does not refuse a paused account, even one that also reads as down', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    await c.recordSyncFailure();
    await c.recordSyncFailure();
    // Three consecutive failures: the freshness verdict is down…
    expect((await c.freshness()).state).toBe('down');
    // …but the pause outcome governs the stream surface.
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    await expect(reader.preflight('mail')).resolves.toBeUndefined();
  });

  it('the terminal done event for a paused stream carries the pause detail', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm1' }) });
    await c.recordSyncSuccess();
    await c.recordSyncFailure({ error: QUOTA_ERROR() });
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const res = streamReadResponse((sink) => reader.stream('mail', 0, sink));
    const text = await res.text();
    expect(text).toContain('"reason":"paused"');
    expect(text).toContain('"code":"RESOURCE_EXHAUSTED"');
    expect(text).toContain(`"since":${NOW}`);
  });
});

// --- Config -----------------------------------------------------------------------

describe('config (§10.7, §10.8)', () => {
  it('config defaults pass validateConfig clean and include the budgets', () => {
    const cfg = configFromEnv({});
    expect(cfg.usageBudget).toEqual({ dailyReads: 50_000, dailyWrites: 20_000 });
    expect(cfg.logLevel).toBe('info');
    const validation = validateConfig(cfg);
    expect(validation.hard).toEqual([]);
  });

  it('the budgets and the log level ride the config fingerprint', () => {
    const base = configFingerprint(configFromEnv({}));
    const withBudget = configFingerprint(configFromEnv({ CM_DAILY_READ_BUDGET: '40000' }));
    const withLevel = configFingerprint(configFromEnv({ CM_LOG_LEVEL: 'debug' }));
    expect(withBudget).not.toBe(base);
    expect(withLevel).not.toBe(base);
    expect(configFingerprint(configFromEnv({}))).toBe(base);
  });

  it('a non-positive budget in a hand-built config is a hard validateConfig failure', () => {
    const cfg = configFromEnv({});
    const broken = { ...cfg, usageBudget: { dailyReads: 0, dailyWrites: 20_000 } };
    const validation = validateConfig(broken);
    expect(validation.hard.map((i) => i.invariant)).toContain('usage_budget_positive');
  });

  it('an off-ladder log level in a hand-built config is a hard validateConfig failure', () => {
    const cfg = configFromEnv({});
    const broken = { ...cfg, logLevel: 'loud' as never };
    const validation = validateConfig(broken);
    expect(validation.hard.map((i) => i.invariant)).toContain('log_level_valid');
  });

  it('an unrecognized CM_LOG_LEVEL falls back to the default instead of throwing', () => {
    expect(configFromEnv({ CM_LOG_LEVEL: 'loud' }).logLevel).toBe('info');
    expect(parseLogLevel('WARN')).toBe('warn');
    expect(parseLogLevel(undefined)).toBe('info');
  });
});

// --- Log levels ---------------------------------------------------------------------

describe('log levels (§10.8)', () => {
  it('floor at warn suppresses debug and info calls and passes warn and error', () => {
    expect(levelEnabled('debug', 'warn')).toBe(false);
    expect(levelEnabled('info', 'warn')).toBe(false);
    expect(levelEnabled('warn', 'warn')).toBe(true);
    expect(levelEnabled('error', 'warn')).toBe(true);
    expect(levelEnabled('trace', 'warn')).toBe(false);
  });

  it('floor at debug passes debug and every level above it', () => {
    for (const level of ['debug', 'info', 'warn', 'error'] as const) {
      expect(levelEnabled(level, 'debug')).toBe(true);
    }
    // The ladder still holds: trace sits below debug.
    expect(levelEnabled('trace', 'debug')).toBe(false);
    expect(levelEnabled('trace', 'trace')).toBe(true);
  });

  it('an active auto-trigger window lowers the effective floor to debug when CM_LOG_LEVEL is warn', async () => {
    const env: CollectorEnv = { CM_LOG_LEVEL: 'warn' };
    const configured = syncLogFloor(env);
    expect(configured).toBe('warn');
    expect(levelEnabled('debug', configured)).toBe(false);
    // Five transient failures open the auto window (the count trigger)…
    const c = coordinator();
    for (let i = 0; i < 5; i++) await c.recordSyncFailure({ error: new Error('boom') });
    const autoActive = await c.debugAutoActive();
    expect(autoActive).toBe(true);
    // …and the DO's composition lowers the effective floor to debug.
    const effective = autoActive ? moreVerboseFloor(configured, 'debug') : configured;
    expect(effective).toBe('debug');
    expect(levelEnabled('debug', effective)).toBe(true);
  });

  it('the legacy CM_DEBUG_SYNC_ERRORS=1 maps to a debug floor for the sync surface', () => {
    // The live setting's meaning survives the model change…
    expect(syncLogFloor({ CM_LOG_LEVEL: 'warn', CM_DEBUG_SYNC_ERRORS: '1' })).toBe('debug');
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: '1' })).toBe(true);
    // …the new spelling works on its own…
    expect(debugSyncErrorsEnabled({ CM_LOG_LEVEL: 'debug' })).toBe(true);
    expect(debugSyncErrorsEnabled({ CM_LOG_LEVEL: 'trace' })).toBe(true);
    // …and neither spelling set means the surface stays off.
    expect(syncLogFloor({ CM_LOG_LEVEL: 'error' })).toBe('error');
    expect(debugSyncErrorsEnabled({ CM_LOG_LEVEL: 'error' })).toBe(false);
    expect(debugSyncErrorsEnabled({})).toBe(false);
  });
});

// --- The DO gate + health surface ---------------------------------------------------

class FakeStorage {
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

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OPERATOR_KEY = 'operator-secret';

function makeDO() {
  const stores = createMemoryStores();
  const storage = new FakeStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    __test: { stores },
  };
  const state = { id: { name: 'andrew:sub-1' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), stores, storage };
}

describe('DO gate + health (§10.7)', () => {
  it('gate skips pulls while paused: DO /sync answers skipped paused-hard-failure', async () => {
    const { instance, storage } = makeDO();
    await storage.put('sync-pause', {
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, kind: 'sync', skipped: 'paused-hard-failure' });
  });

  it('DO /health carries the pause, usage, and buffer stats sections', async () => {
    const { instance, storage } = makeDO();
    await storage.put('sync-pause', {
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    const res = await instance.fetch(new Request('https://do/health'));
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      pause?: SyncPauseState;
      usage?: { day: string; reads: number; readBudget: number; headroomWarning: boolean };
      bufferStats?: { day: string; feeds: Record<string, { served: number }> };
    };
    expect(body.pause).toEqual({
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    expect(body.usage).toBeDefined();
    expect(body.usage?.readBudget).toBe(50_000);
    expect(body.usage?.headroomWarning).toBe(false);
    expect(body.bufferStats).toBeDefined();
    expect(body.bufferStats?.feeds.mail?.served).toBe(0);
  });
});

// --- Worker /sync/resume route --------------------------------------------------------

describe('worker /sync/resume route (§10.7)', () => {
  function makeWorkerEnv(operatorKey?: string) {
    const stores = createMemoryStores();
    const storages = new Map<string, FakeStorage>();
    const namespace = {
      idFromName(name: string) {
        return { name };
      },
      get(id: { name: string }) {
        let storage = storages.get(id.name);
        if (!storage) {
          storage = new FakeStorage();
          storages.set(id.name, storage);
        }
        const doEnv: CoordinatorEnv = {
          CM_TENANT_ID: 'andrew',
          CM_PROJECT_ID: 'catchment-mirror-test',
          CM_OAUTH_CLIENT_ID: 'client-1',
          CM_OAUTH_CLIENT_SECRET: 'secret-1',
          CM_TOKEN_KEK: KEK,
          CM_HOSTNAME: 'collector.example.com',
          __test: { stores },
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
      ...(operatorKey ? { CM_OPERATOR_KEY: operatorKey } : {}),
      ACCOUNT_SYNC: namespace as never,
    };
    const handlers = createCollectorWorker({
      stores: { writer: stores, reader: stores },
      oauthHttp: {
        async tokenRequest() {
          return { access_token: 'tok' };
        },
        async userinfo() {
          return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
        },
      },
    });
    return { stores, env, handlers, storages };
  }

  function resumeRequest(key?: string, accountId?: string) {
    return new Request('https://collector.example.com/sync/resume', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(key ? { authorization: `Bearer ${key}` } : {}),
      },
      body: JSON.stringify(accountId ? { accountId } : {}),
    });
  }

  async function seedPause(storages: Map<string, FakeStorage>) {
    const storage = new FakeStorage();
    storages.set('andrew:sub-1', storage);
    await storage.put('sync-pause', {
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    await storage.put('signals', {
      lastSuccessfulSyncAt: NOW - 1000,
      lastFailedSyncAt: NOW,
      consecutiveFailures: 3,
      apiHealthy: false,
      connectionState: 'connected',
      expectedCadenceMs: 900_000,
    });
    return storage;
  }

  it('fails closed with 503 when the operator key is not deposited', async () => {
    const { env, handlers } = makeWorkerEnv(undefined);
    const res = await handlers.fetch(resumeRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: 'OPERATOR_KEY_NOT_SET' });
  });

  it('rejects a missing operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(resumeRequest(undefined, 'sub-1'), env);
    expect(res.status).toBe(401);
  });

  it('rejects a reader key with 401 — a read-only key never authorizes a resume', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const { key } = await issueReaderKey(stores.readerKeyStore, 'andrew', 'test-reader');
    const res = await handlers.fetch(resumeRequest(key, 'sub-1'), env);
    expect(res.status).toBe(401);
  });

  it('the operator key clears the pause and the audit records the resume', async () => {
    const { stores, env, handlers, storages } = makeWorkerEnv(OPERATOR_KEY);
    const storage = await seedPause(storages);
    const res = await handlers.fetch(resumeRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { kind: string; resumed: boolean; pause?: SyncPauseState };
    expect(body.kind).toBe('sync-resume');
    expect(body.resumed).toBe(true);
    expect(body.pause).toEqual({
      failureClass: 'quota',
      code: 'RESOURCE_EXHAUSTED',
      since: NOW,
    });
    expect(await storage.get('sync-pause')).toBeUndefined();
    const signals = (await storage.get('signals')) as { consecutiveFailures: number };
    expect(signals.consecutiveFailures).toBe(0);
    const audit = await stores.auditLog.list('andrew' as never);
    expect(audit).toContainEqual(
      expect.objectContaining({ type: 'sync-resume', accountId: 'sub-1' }),
    );
  });

  it('resume with no pause standing answers resumed:false', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(resumeRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ kind: 'sync-resume', resumed: false });
  });
});

// --- Buffer counters ---------------------------------------------------------------------

describe('buffer counters (§11.3, as amended by §11.4)', () => {
  async function establish(c: AccountCoordinator, coverageStart: number) {
    await c.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart });
  }

  it('a covered stream request increments mirror-served and not fall-through', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await establish(c, NOW);
    await c.mirrorPut(makeItem('mail', { id: 'm1' }));
    await c.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        throw new Error('a covered request must not fill');
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    // The mirror's coverage start is NOW: a request at the
    // coverage start is vouched for by the mirror alone.
    const result = await reader.stream('mail', NOW, sink);
    expect(result.reason).toBe('complete');
    const stats = await c.getBufferStats(clock.now());
    expect(stats.feeds.mail).toEqual({ served: 1, fallThrough: 0, fills: 0 });
  });

  it('a request the mirror cannot vouch for counts no fall-through and no fill — it records the backfill signal instead (§11.4)', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    let fills = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        fills++;
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    // Unestablished mirror: no watermark is vouched for. Under
    // §11.3 this request fell through to Firestore and counted
    // a fall-through; under §11.4 there is no fall-through to
    // count — the stream ends mirror-incomplete and the
    // backfill signal is the record.
    const result = await reader.stream('mail', 0, sink);
    expect(result.reason).toBe('mirror-incomplete');
    expect(fills).toBe(0);
    const stats = await c.getBufferStats(clock.now());
    expect(stats.feeds.mail).toEqual({ served: 0, fallThrough: 0, fills: 0 });
    expect((await c.getMirrorState('mail')).backfillSignals).toBe(1);
  });

  it('a stream that fills counts the fill', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await establish(c, 0);
    let fills = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        fills++;
        await c.mirrorPut(makeItem('mail', { id: 'filled' }));
        await c.recordSyncSuccess();
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const result = await reader.stream('mail', 0, sink);
    expect(result.reason).toBe('complete');
    expect(items.map((i) => i.id)).toEqual(['filled']);
    expect(fills).toBe(1);
    const stats = await c.getBufferStats(clock.now());
    expect(stats.feeds.mail).toEqual({ served: 0, fallThrough: 0, fills: 1 });
  });

  it('a read served from the mirror increments served; a read on an unestablished mirror refuses and counts nothing (§11.4: reads never fill)', async () => {
    const clock = manualClock();
    const warm = coordinator(clock.now);
    await warm.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
    await warm.mirrorPut(makeItem('mail', { id: 'm1' }));
    await warm.recordSyncSuccess();
    const warmReader = new ReadService({
      coordinator: warm,
      sleep: clock.sleep,
      now: clock.now,
    });
    const items = await warmReader.read('mail');
    expect(items.map((i) => i.id)).toEqual(['m1']);
    expect((await warm.getBufferStats(clock.now())).feeds.mail).toEqual({
      served: 1,
      fallThrough: 0,
      fills: 0,
    });

    const cold = coordinator(clock.now);
    const coldReader = new ReadService({
      coordinator: cold,
      sleep: clock.sleep,
      now: clock.now,
    });
    await expect(coldReader.read('mail')).rejects.toMatchObject({ code: 'SOMETHING_WORSE' });
    expect((await cold.getBufferStats(clock.now())).feeds.mail).toEqual({
      served: 0,
      fallThrough: 0,
      fills: 0,
    });
    expect((await cold.getMirrorState('mail')).backfillSignals).toBe(1);
  });

  it('buffer counters survive across requests within a day and reset on rollover', async () => {
    const clock = manualClock();
    const c = coordinator(clock.now);
    await establish(c, NOW);
    await c.mirrorPut(makeItem('mail', { id: 'm1' }));
    await c.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    await reader.stream('mail', NOW, sink);
    await reader.stream('mail', NOW, sink);
    expect((await c.getBufferStats(clock.now())).feeds.mail.served).toBe(2);
    clock.advance(24 * 60 * 60_000);
    const nextDay = await c.getBufferStats(clock.now());
    expect(nextDay.day).not.toBe('2023-11-14');
    expect(nextDay.feeds.mail).toEqual({ served: 0, fallThrough: 0, fills: 0 });
  });
});
