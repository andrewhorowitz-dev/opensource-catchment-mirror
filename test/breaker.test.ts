import { describe, expect, it } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import {
  AccountCoordinator,
  MemoryStorage,
} from '../src/core/coordinator.js';
import {
  applyFailure,
  applyProbeStart,
  applyReset,
  applySuccess,
  cooldownMs,
  gateDecision,
  initialBreakerState,
  jitteredBackoffMs,
  nominalBackoffMs,
  CIRCUIT_OPEN_CODE,
  DEFAULT_BREAKER_POLICY,
  TRIP_REASON_CONSECUTIVE_FAILURES,
  type BreakerState,
} from '../src/core/breaker.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import type { CollectorEnv } from '../src/host/config.js';
import { buildHealth, type AccountBreakerHealth } from '../src/host/health.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { createMemoryStores } from '../src/store/memory.js';
import { NOW } from './helpers.js';

/**
 * The circuit breaker (Dec 8, 2026): automatic sync work must never
 * retry unboundedly — it backs off, escalates, and self-pauses.
 * These tests pin the policy curve, the trip, the gating of every
 * trigger path (queue /sync, alarm, read fill), the health-surface
 * escalation marker, and both reset legs (cooldown probe success
 * and operator action).
 */

const POLICY = DEFAULT_BREAKER_POLICY;
const noJitter = () => 0;

function failed(state: BreakerState, count: number, at: number): BreakerState {
  return applyFailure(state, count, at, POLICY, noJitter);
}

function trippedState(at: number): BreakerState {
  let s = initialBreakerState();
  for (let n = 1; n <= POLICY.failureThreshold; n++) s = failed(s, n, at);
  return s;
}

describe('breaker policy — backoff curve', () => {
  it('backoff grows exponentially with consecutive failures', () => {
    expect(nominalBackoffMs(1, POLICY)).toBe(60_000);
    expect(nominalBackoffMs(2, POLICY)).toBe(120_000);
    expect(nominalBackoffMs(3, POLICY)).toBe(240_000);
    expect(nominalBackoffMs(4, POLICY)).toBe(480_000);
  });

  it('backoff is capped at the policy maximum', () => {
    expect(nominalBackoffMs(10, POLICY)).toBe(POLICY.backoffMaxMs);
    expect(nominalBackoffMs(100, POLICY)).toBe(POLICY.backoffMaxMs);
  });

  it('jittered backoff stays within [half, full) of the nominal delay', () => {
    expect(jitteredBackoffMs(3, POLICY, () => 0)).toBe(120_000);
    const near = jitteredBackoffMs(3, POLICY, () => 0.999999);
    expect(near).toBeGreaterThanOrEqual(120_000);
    expect(near).toBeLessThan(240_000);
  });

  it('cooldown grows per failed probe and caps at the policy maximum', () => {
    expect(cooldownMs(0, POLICY)).toBe(6 * 60 * 60_000);
    expect(cooldownMs(1, POLICY)).toBe(12 * 60 * 60_000);
    expect(cooldownMs(2, POLICY)).toBe(24 * 60 * 60_000);
    expect(cooldownMs(9, POLICY)).toBe(POLICY.cooldownMaxMs);
  });
});

describe('breaker policy — trip and gate', () => {
  it('stays closed below the threshold, deferring by the backoff', () => {
    const s = failed(initialBreakerState(), 1, NOW);
    expect(s.status).toBe('closed');
    expect(s.nextAttemptAt).toBe(NOW + 30_000); // jitter floor with rng = 0
    expect(gateDecision(s, NOW + 29_999)).toEqual({
      allowed: false,
      reason: 'backoff',
      retryAt: NOW + 30_000,
    });
    expect(gateDecision(s, NOW + 30_000)).toEqual({ allowed: true, probe: false });
  });

  it('trips open at the failure threshold with the reason code recorded', () => {
    const s = trippedState(NOW);
    expect(s.status).toBe('open');
    expect(s.trippedAt).toBe(NOW);
    expect(s.tripReason).toBe(TRIP_REASON_CONSECUTIVE_FAILURES);
    expect(s.tripCount).toBe(1);
    expect(s.nextAttemptAt).toBe(NOW + cooldownMs(0, POLICY));
  });

  it('an open breaker skips every attempt until the cooldown elapses', () => {
    const s = trippedState(NOW);
    expect(gateDecision(s, NOW + 1)).toEqual({
      allowed: false,
      reason: 'circuit-open',
      retryAt: NOW + cooldownMs(0, POLICY),
    });
    expect(gateDecision(s, NOW + cooldownMs(0, POLICY) - 1).allowed).toBe(false);
  });

  it('after the cooldown exactly one probe is allowed, and its lease blocks a second attempt', () => {
    const s = trippedState(NOW);
    const probeAt = NOW + cooldownMs(0, POLICY);
    expect(gateDecision(s, probeAt)).toEqual({ allowed: true, probe: true });
    const leased = applyProbeStart(s, probeAt, POLICY);
    expect(gateDecision(leased, probeAt + 1)).toEqual({
      allowed: false,
      reason: 'circuit-open',
      retryAt: probeAt + cooldownMs(0, POLICY),
    });
  });

  it('a failed probe re-opens the breaker with an escalated cooldown', () => {
    const s = trippedState(NOW);
    const probeAt = NOW + cooldownMs(0, POLICY);
    const after = applyFailure(s, POLICY.failureThreshold + 1, probeAt, POLICY, noJitter);
    expect(after.status).toBe('open');
    expect(after.failedProbes).toBe(1);
    expect(after.trippedAt).toBe(NOW); // the same open period — it never closed
    expect(after.nextAttemptAt).toBe(probeAt + cooldownMs(1, POLICY));
  });

  it('a success closes the breaker and clears the failure state, keeping the trip count', () => {
    const s = applySuccess(trippedState(NOW));
    expect(s.status).toBe('closed');
    expect(s.consecutiveFailures).toBe(0);
    expect(s.nextAttemptAt).toBe(0);
    expect(s.trippedAt).toBeNull();
    expect(s.tripReason).toBeNull();
    expect(s.tripCount).toBe(1);
    expect(gateDecision(s, NOW)).toEqual({ allowed: true, probe: false });
  });

  it('operator reset restores the initial state, keeping the lifetime trip count', () => {
    const s = applyReset(trippedState(NOW));
    expect(s).toEqual({ ...initialBreakerState(), tripCount: 1 });
  });
});

describe('coordinator breaker integration', () => {
  function makeCoordinator(now: () => number) {
    const storage = new MemoryStorage();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, now);
    return { storage, coordinator };
  }

  it('failure recording accumulates across backoff windows and trips at the threshold', async () => {
    let t = NOW;
    const { coordinator } = makeCoordinator(() => t);
    for (let n = 1; n <= POLICY.failureThreshold; n++) {
      // Each attempt happens after the previous backoff elapsed —
      // the gate allows it, it fails, the count grows.
      const gate = await coordinator.checkSyncGate();
      expect(gate.allowed).toBe(true);
      await coordinator.recordSyncFailure();
      const state = await coordinator.getBreakerState();
      expect(state.consecutiveFailures).toBe(n);
      t = state.nextAttemptAt; // wait out the deferral
    }
    const state = await coordinator.getBreakerState();
    expect(state.status).toBe('open');
    expect(state.tripReason).toBe(TRIP_REASON_CONSECUTIVE_FAILURES);
    // Inside the cooldown the gate skips; at its end a probe opens.
    t = state.trippedAt! + 1000;
    const gate = await coordinator.checkSyncGate();
    expect(gate).toEqual({ allowed: false, reason: 'circuit-open', retryAt: state.nextAttemptAt });
  });

  it('breaker state persists across coordinator instances over the same store (every path sees it)', async () => {
    let t = NOW;
    const { storage, coordinator } = makeCoordinator(() => t);
    for (let n = 1; n <= POLICY.failureThreshold; n++) {
      await coordinator.recordSyncFailure();
      t = (await coordinator.getBreakerState()).nextAttemptAt;
    }
    // A second coordinator over the same storage — what a different
    // trigger path inside the same Durable Object observes. (The
    // clock stands inside the cooldown: at its end a probe would
    // be allowed instead.)
    const trippedAt = (await coordinator.getBreakerState()).trippedAt!;
    const other = new AccountCoordinator('tenant-1', 'sub-123', storage, () => trippedAt + 1000);
    expect((await other.getBreakerState()).status).toBe('open');
    expect((await other.checkSyncGate()).allowed).toBe(false);
  });

  it('a gate skip records the skip for the health surface and is not a failure', async () => {
    const { coordinator } = makeCoordinator(() => NOW);
    await coordinator.recordSyncFailure();
    const gate = await coordinator.checkSyncGate();
    expect(gate).toMatchObject({ allowed: false, reason: 'backoff' });
    const state = await coordinator.getBreakerState();
    expect(state.lastSkippedAt).toBe(NOW);
    expect(state.lastSkipReason).toBe('backoff');
    const signals = await coordinator.getSignals();
    expect(signals.consecutiveFailures).toBe(1); // the skip added none
  });

  it('recordSyncSuccess closes a tripped breaker (the probe-success reset leg)', async () => {
    let t = NOW;
    const { coordinator } = makeCoordinator(() => t);
    for (let n = 1; n <= POLICY.failureThreshold; n++) {
      await coordinator.recordSyncFailure();
      t = (await coordinator.getBreakerState()).nextAttemptAt;
    }
    expect((await coordinator.getBreakerState()).status).toBe('open');
    await coordinator.recordSyncSuccess();
    const state = await coordinator.getBreakerState();
    expect(state.status).toBe('closed');
    expect(state.consecutiveFailures).toBe(0);
    expect((await coordinator.checkSyncGate()).allowed).toBe(true);
  });

  it('resetBreaker zeroes the failure count so the next failure does not instantly re-trip', async () => {
    let t = NOW;
    const { coordinator } = makeCoordinator(() => t);
    for (let n = 1; n <= POLICY.failureThreshold; n++) {
      await coordinator.recordSyncFailure();
      t = (await coordinator.getBreakerState()).nextAttemptAt;
    }
    await coordinator.resetBreaker();
    expect((await coordinator.getSignals()).consecutiveFailures).toBe(0);
    await coordinator.recordSyncFailure();
    const state = await coordinator.getBreakerState();
    expect(state.status).toBe('closed');
    expect(state.consecutiveFailures).toBe(1);
  });

  it('purgeLocal clears the breaker state with the rest of local state', async () => {
    const { coordinator } = makeCoordinator(() => NOW);
    await coordinator.recordSyncFailure();
    await coordinator.purgeLocal();
    expect(await coordinator.getBreakerState()).toEqual(initialBreakerState());
  });
});

// --- Durable Object enforcement (the choke point) ---

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true };
  },
};

class FakeStorage {
  private readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string, value: unknown): Promise<void> {
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(): Promise<void> {}
  async getAlarm(): Promise<number | null> {
    return null;
  }
}

/** A DO whose sync engine always fails (no token record exists). */
function makeFailingDO(envOverrides: Partial<CoordinatorEnv> = {}) {
  const stores = createMemoryStores();
  const storage = new FakeStorage();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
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
    ...envOverrides,
  };
  const state = { id: { name: 'andrew:sub-1' }, storage } as never;
  return { instance: new AccountSyncDO(state, env), storage };
}

async function postSync(instance: AccountSyncDO, kind = 'sync') {
  return instance.fetch(
    new Request('https://do/sync', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ kind }),
    }),
  );
}

async function doHealth(instance: AccountSyncDO) {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as {
    consecutiveFailures: number;
    breaker: AccountBreakerHealth;
  };
}

/** Seed the signals + breaker records as if `count` failures already happened over time. */
async function seedFailures(storage: FakeStorage, count: number) {
  const at = Date.now();
  await storage.put('signals', {
    lastSuccessfulSyncAt: null,
    lastFailedSyncAt: at,
    consecutiveFailures: count,
    apiHealthy: true,
    connectionState: 'unknown',
    expectedCadenceMs: 15 * 60 * 1000,
  });
  await storage.put('breaker', {
    ...initialBreakerState(),
    consecutiveFailures: count,
    nextAttemptAt: 0,
  });
}

async function seedTripped(storage: FakeStorage) {
  const at = Date.now();
  await seedFailures(storage, POLICY.failureThreshold);
  await storage.put('breaker', {
    ...initialBreakerState(),
    status: 'open',
    consecutiveFailures: POLICY.failureThreshold,
    trippedAt: at,
    tripReason: TRIP_REASON_CONSECUTIVE_FAILURES,
    tripCount: 1,
    nextAttemptAt: at + cooldownMs(0, POLICY),
  });
}

describe('DO sync gate — queue path (/sync)', () => {
  it('a first failure is a real attempt (500); the immediate retry is a backoff skip (200), not an attempt', async () => {
    const { instance } = makeFailingDO();
    const first = await postSync(instance);
    expect(first.status).toBe(500);
    const second = await postSync(instance);
    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ ok: true, kind: 'sync', skipped: 'backoff' });
    // The skip recorded no failure: the count is still 1.
    expect((await doHealth(instance)).consecutiveFailures).toBe(1);
  });

  it('the failure that reaches the threshold trips the breaker; later calls skip as circuit-open', async () => {
    const { instance, storage } = makeFailingDO();
    await seedFailures(storage, POLICY.failureThreshold - 1);
    const tripping = await postSync(instance);
    expect(tripping.status).toBe(500); // a real attempt that failed
    const health = await doHealth(instance);
    expect(health.breaker.status).toBe('open');
    expect(health.breaker.tripReason).toBe(TRIP_REASON_CONSECUTIVE_FAILURES);
    const skipped = await postSync(instance);
    expect(skipped.status).toBe(200);
    expect(await skipped.json()).toMatchObject({ ok: true, skipped: 'circuit-open' });
    expect((await doHealth(instance)).consecutiveFailures).toBe(POLICY.failureThreshold);
  });

  it('the ingestion switch now gates the queue path too', async () => {
    const { instance } = makeFailingDO({ CM_INGESTION_ENABLED: 'false' });
    const res = await postSync(instance);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true, skipped: 'ingestion-disabled' });
    expect((await doHealth(instance)).consecutiveFailures).toBe(0);
  });

  it('purge is never gated — revocation work continues on a tripped breaker', async () => {
    const { instance, storage } = makeFailingDO();
    await seedTripped(storage);
    const res = await postSync(instance, 'purge');
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true, kind: 'purge' });
  });

  it('/breaker-reset re-enables real attempts (the operator reset leg)', async () => {
    const { instance, storage } = makeFailingDO();
    await seedTripped(storage);
    const reset = await instance.fetch(new Request('https://do/breaker-reset', { method: 'POST' }));
    expect(reset.status).toBe(200);
    const health = await doHealth(instance);
    expect(health.breaker.status).toBe('closed');
    expect(health.consecutiveFailures).toBe(0);
    const attempt = await postSync(instance);
    expect(attempt.status).toBe(500); // a real attempt again — it fails on its own merits
    expect((await doHealth(instance)).consecutiveFailures).toBe(1);
  });
});

describe('DO sync gate — alarm path', () => {
  it('a tripped breaker makes the hourly alarm a no-op (no attempt, no new failure)', async () => {
    const { instance, storage } = makeFailingDO();
    await seedTripped(storage);
    await instance.alarm();
    const health = await doHealth(instance);
    expect(health.consecutiveFailures).toBe(POLICY.failureThreshold);
    expect(health.breaker.status).toBe('open');
  });
});

describe('DO sync gate — read-fill path', () => {
  it('a tripped breaker prevents the read fill from attempting a sync', async () => {
    const { instance, storage } = makeFailingDO();
    await seedTripped(storage);
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    // The read contract still answers with its own error shape
    // (the feed computes down from the failure count) — and, the
    // point of this test, no new failure was recorded by a fill.
    expect(await res.json()).toMatchObject({ kind: 'error', code: 'SOMETHING_WORSE' });
    expect((await doHealth(instance)).consecutiveFailures).toBe(POLICY.failureThreshold);
  });
});

// --- Health surface + watcher marker ---

const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

const OPEN_BREAKER: AccountBreakerHealth = {
  status: 'open',
  consecutiveFailures: 5,
  trippedAt: NOW,
  tripReason: TRIP_REASON_CONSECUTIVE_FAILURES,
  tripCount: 1,
  nextAttemptAt: NOW + cooldownMs(0, POLICY),
  lastSkippedAt: NOW,
  lastSkipReason: 'circuit-open',
};

async function registryWith(status: 'bound' | 'revoked') {
  const registry = new MemoryAccountRegistry();
  await registry.putAccount({
    tenantId: 'tenant-1',
    accountId: 'sub-123',
    email: 'andrew@example.com',
    status,
    feeds: ['mail'],
  });
  return registry;
}

describe('buildHealth breaker escalation', () => {
  it('surfaces the breaker on the account and emits the machine-readable escalation marker', async () => {
    const health = await buildHealth({
      registry: await registryWith('bound'),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: NOW,
        consecutiveFailures: 5,
        breaker: OPEN_BREAKER,
      }),
    });
    expect(health.accounts[0]!.breaker).toEqual(OPEN_BREAKER);
    expect(health.escalations).toEqual([
      {
        code: CIRCUIT_OPEN_CODE,
        accountId: 'sub-123',
        email: 'andrew@example.com',
        state: 'open',
        consecutiveFailures: 5,
        trippedAt: NOW,
        tripReason: TRIP_REASON_CONSECUTIVE_FAILURES,
        nextAttemptAt: NOW + cooldownMs(0, POLICY),
      },
    ]);
  });

  it('emits no escalation while the breaker is closed', async () => {
    const health = await buildHealth({
      registry: await registryWith('bound'),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
        breaker: { ...OPEN_BREAKER, status: 'closed', trippedAt: null, tripReason: null },
      }),
    });
    expect(health.escalations).toEqual([]);
  });

  it('a revoked account never escalates — its freeze is the revocation mechanism, not the breaker', async () => {
    const health = await buildHealth({
      registry: await registryWith('revoked'),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: NOW,
        consecutiveFailures: 5,
        breaker: OPEN_BREAKER,
      }),
    });
    expect(health.escalations).toEqual([]);
  });
});

// --- Worker surface: operator reset route + health end to end ---

describe('worker /breaker/reset route', () => {
  const OPERATOR_KEY = 'operator-secret';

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
          CM_TOKEN_KEK: KEK,
          CM_HOSTNAME: 'collector.example.com',
          __test: { stores, oauthHttp },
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
      CM_QUEUE: { async send() {} } as never,
    };
    const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
    return { stores, env, handlers, storages };
  }

  function resetRequest(key?: string) {
    return new Request('https://collector.example.com/breaker/reset', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(key ? { authorization: `Bearer ${key}` } : {}),
      },
      body: JSON.stringify({ accountId: 'sub-1' }),
    });
  }

  it('fails closed with 503 when the operator key is not deposited', async () => {
    const { env, handlers } = makeWorkerEnv(undefined);
    const res = await handlers.fetch(resetRequest(OPERATOR_KEY), env);
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: 'OPERATOR_KEY_NOT_SET' });
  });

  it('rejects a wrong operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(resetRequest('not-the-key'), env);
    expect(res.status).toBe(401);
  });

  it('resets the breaker with the operator key and writes the audit event', async () => {
    const { stores, env, handlers, storages } = makeWorkerEnv(OPERATOR_KEY);
    // Trip the account's breaker in its DO storage first.
    const storage = new FakeStorage();
    storages.set('andrew:sub-1', storage);
    await seedTripped(storage);
    const res = await handlers.fetch(resetRequest(OPERATOR_KEY), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { kind: string; breaker: AccountBreakerHealth };
    expect(body.kind).toBe('breaker-reset');
    expect(body.breaker.status).toBe('closed');
    const audit = await stores.auditLog.list('andrew' as never);
    expect(audit.some((e) => e.type === 'circuit-breaker-reset')).toBe(true);
  });

  it('the health endpoint carries the escalation marker end to end', async () => {
    const { stores, env, handlers, storages } = makeWorkerEnv(OPERATOR_KEY);
    await stores.registry.putAccount({
      tenantId: 'andrew',
      accountId: 'sub-1',
      email: 'fourpshot@gmail.com',
      status: 'bound',
      feeds: ['mail'],
    });
    const storage = new FakeStorage();
    storages.set('andrew:sub-1', storage);
    await seedTripped(storage);
    const { key } = await issueReaderKey(stores.readerKeyStore, 'andrew', 'test-reader');
    const res = await handlers.fetch(
      new Request('https://collector.example.com/health', {
        headers: { authorization: `Bearer ${key}` },
      }),
      env,
    );
    expect(res.status).toBe(200);
    const health = (await res.json()) as {
      accounts: { breaker?: AccountBreakerHealth }[];
      escalations: { code: string; accountId: string; tripReason: string }[];
    };
    expect(health.accounts[0]!.breaker?.status).toBe('open');
    expect(health.escalations).toHaveLength(1);
    expect(health.escalations[0]).toMatchObject({
      code: CIRCUIT_OPEN_CODE,
      accountId: 'sub-1',
      tripReason: TRIP_REASON_CONSECUTIVE_FAILURES,
    });
  });
});
