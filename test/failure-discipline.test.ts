import { describe, expect, it } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import type { CollationState } from '../src/core/coordinator.js';
import type { CollectorEnv } from '../src/host/config.js';
import { buildHealth } from '../src/host/health.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { createMemoryStores } from '../src/store/memory.js';

/**
 * Failure discipline after the circuit breaker's removal
 * (Dec 11, 2026, §10.4): the collation window is the ONLY
 * backoff mechanism. These tests pin what replaced the breaker
 * tests — the gate's composition (ingestion switch, then the
 * collation window), the never-gated revocation work, the read
 * contract's down-feed answer, and the health surface carrying
 * neither a breaker object nor an escalations list. The breaker
 * reset route is gone at both surfaces.
 */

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
  return (await res.json()) as Record<string, unknown> & {
    consecutiveFailures: number;
    collation: { windowMs: number };
  };
}

/** Seed the signals record as if `count` failures already happened. */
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
}

describe('DO sync gate — /sync route', () => {
  it('a first failure is a real attempt (500); the immediate retry is a collation skip (200), not an attempt', async () => {
    const { instance } = makeFailingDO();
    const first = await postSync(instance);
    expect(first.status).toBe(500);
    const second = await postSync(instance);
    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ ok: true, kind: 'sync', skipped: 'collating' });
    // The skip recorded no failure: the count is still 1, and the
    // one failure stepped the collation window up once (10s floor
    // + the 30s base error step).
    const health = await doHealth(instance);
    expect(health.consecutiveFailures).toBe(1);
    expect(health.collation.windowMs).toBe(40_000);
  });

  it('the ingestion switch gates the /sync route', async () => {
    const { instance } = makeFailingDO({ CM_INGESTION_ENABLED: 'false' });
    const res = await postSync(instance);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true, skipped: 'ingestion-disabled' });
    expect((await doHealth(instance)).consecutiveFailures).toBe(0);
  });

  it('purge is never gated — revocation work continues on a manually held account', async () => {
    const { instance, storage } = makeFailingDO();
    await storage.put('collation', {
      windowMs: 10_000,
      nextPullAt: Date.now() + 60_000,
      manualHold: true,
      lastReconcileAt: null,
    } satisfies CollationState);
    const res = await postSync(instance, 'purge');
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ ok: true, kind: 'purge' });
  });

  it('the DO breaker-reset route is gone (404)', async () => {
    const { instance } = makeFailingDO();
    const res = await instance.fetch(new Request('https://do/breaker-reset', { method: 'POST' }));
    expect(res.status).toBe(404);
  });
});

describe('DO read path — down feed', () => {
  it('a down feed answers SOMETHING_WORSE from the freshness verdict and records no new failure', async () => {
    const { instance, storage } = makeFailingDO();
    await seedFailures(storage, 5);
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    // The feed computes down from the failure count (§10.1), so
    // the read contract answers with its own error shape — and no
    // fill was attempted, so no new failure was recorded.
    expect(await res.json()).toMatchObject({ kind: 'error', code: 'SOMETHING_WORSE' });
    expect((await doHealth(instance)).consecutiveFailures).toBe(5);
  });
});

describe('health surface — no breaker, no escalations', () => {
  const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

  it('buildHealth carries neither a per-account breaker object nor a top-level escalations list', async () => {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      email: 'andrew@example.com',
      status: 'bound',
      feeds: ['mail'],
    });
    const health = await buildHealth({
      registry,
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: 1,
        lastFailedSyncAt: 1,
        consecutiveFailures: 5,
      }),
    });
    expect('breaker' in health.accounts[0]!).toBe(false);
    expect('escalations' in health).toBe(false);
    // The failure itself stays visible — as the count and the
    // freshness verdict, the surfaces §10.1/§10.6 keep.
    expect(health.accounts[0]!.consecutiveFailures).toBe(5);
  });
});

describe('worker surface — the reset route is gone', () => {
  const OPERATOR_KEY = 'operator-secret';

  function makeWorker() {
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
      CM_OPERATOR_KEY: OPERATOR_KEY,
      ACCOUNT_SYNC: namespace as never,
    };
    const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
    return { env, handlers };
  }

  it('POST /breaker/reset answers 404, even with the operator key', async () => {
    const { env, handlers } = makeWorker();
    const res = await handlers.fetch(
      new Request('https://collector.example.com/breaker/reset', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${OPERATOR_KEY}`,
        },
        body: JSON.stringify({ accountId: 'sub-1' }),
      }),
      env,
    );
    expect(res.status).toBe(404);
  });
});
