import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import {
  AccountCoordinator,
  MemoryStorage,
  type ConfigStateCache,
} from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { configFingerprint, configFromEnv } from '../src/host/config.js';
import { buildHealth } from '../src/host/health.js';
import { createMemoryStores } from '../src/store/memory.js';
import { NOW } from './helpers.js';

/**
 * The cached config verdict (§10.5, Dec 14, 2026): each account
 * Object caches validateConfig's verdict in its coordination
 * storage under the effective config's fingerprint, and the
 * sync gate + health surface read the cache. These tests pin
 * the ruled behavior: a cold cache computes and stores; a
 * matching fingerprint serves the stored verdict without
 * recomputing; a fingerprint change (a var change, a deploy)
 * invalidates, recomputes, and reports the change on health —
 * the signal the deploy verification checks key on; and the
 * gate acts on a cached hard failure exactly as on a fresh
 * one, picking up a fixed config on the next call after the
 * fingerprint moves.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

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

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'access-token-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true };
  },
};

/** A DO whose sync engine always fails at the transport, over caller-shared storage. */
function makeDO(envOverrides: Partial<CoordinatorEnv> = {}, storage = new FakeStorage()) {
  const stores = createMemoryStores();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'oauth-secret',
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
  return { instance: new AccountSyncDO(state, env), env, storage };
}

interface HealthConfig {
  cachedFingerprint: string | null;
  currentFingerprint: string;
  changed: boolean;
  hardFailures: { invariant: string; detail: string }[];
  warnings: { invariant: string; detail: string }[];
}

async function doHealth(instance: AccountSyncDO): Promise<{ config: HealthConfig }> {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as { config: HealthConfig };
}

async function postSync(instance: AccountSyncDO) {
  return instance.fetch(
    new Request('https://do/sync', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ kind: 'sync' }),
    }),
  );
}

// --- The coordinator record ----------------------------------------------------

describe('config-state cache — coordinator record', () => {
  it('a cold coordinator has no cached config state', async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    expect(await c.getConfigState()).toBeNull();
  });

  it('putConfigState round-trips the record verbatim', async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    const record: ConfigStateCache = {
      fingerprint: 'abcd1234',
      previousFingerprint: '0000ffff',
      hard: [{ invariant: 'window_ordered', detail: 'the collation floor exceeds the max window' }],
      soft: [],
      checkedAt: NOW,
    };
    await c.putConfigState(record);
    expect(await c.getConfigState()).toEqual(record);
  });

  it('purgeLocal clears the cached config state', async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    await c.putConfigState({
      fingerprint: 'abcd1234',
      previousFingerprint: null,
      hard: [],
      soft: [],
      checkedAt: NOW,
    });
    await c.purgeLocal();
    expect(await c.getConfigState()).toBeNull();
  });
});

// --- The DO resolution -----------------------------------------------------------

describe('config-state cache — DO resolution (§10.5)', () => {
  it('cold cache: the first health read computes, stores, and reports no change', async () => {
    const { instance, env, storage } = makeDO();
    const { config } = await doHealth(instance);
    const fingerprint = configFingerprint(configFromEnv(env));
    expect(config.currentFingerprint).toBe(fingerprint);
    expect(config.cachedFingerprint).toBeNull();
    expect(config.changed).toBe(false);
    expect(config.hardFailures).toEqual([]);
    expect(config.warnings).toEqual([]);
    const stored = await storage.get<ConfigStateCache>('config-state');
    expect(stored?.fingerprint).toBe(fingerprint);
    expect(stored?.previousFingerprint).toBeNull();
    expect(stored?.hard).toEqual([]);
    expect(stored?.soft).toEqual([]);
    expect(typeof stored?.checkedAt).toBe('number');
  });

  it('matching fingerprint: a later health read serves the cached verdict without recomputing', async () => {
    const { instance, env, storage } = makeDO();
    await doHealth(instance);
    const fingerprint = configFingerprint(configFromEnv(env));
    // Tamper with the stored verdict under the SAME fingerprint:
    // a recomputation would produce the clean verdict again, so
    // the sentinel surfacing proves the cache is what was read.
    const sentinel = { invariant: 'sentinel_invariant', detail: 'stored verdict, not recomputed' };
    await storage.put('config-state', {
      fingerprint,
      previousFingerprint: null,
      hard: [sentinel],
      soft: [],
      checkedAt: NOW,
    } satisfies ConfigStateCache);
    const { config } = await doHealth(instance);
    expect(config.changed).toBe(false);
    expect(config.cachedFingerprint).toBe(fingerprint);
    expect(config.currentFingerprint).toBe(fingerprint);
    expect(config.hardFailures).toEqual([sentinel]);
  });

  it('fingerprint change invalidates: a var change recomputes, reports the change, and re-stores', async () => {
    const storage = new FakeStorage();
    const before = makeDO({}, storage);
    const first = await doHealth(before.instance);
    const fpBefore = first.config.currentFingerprint;

    const after = makeDO({ CM_COLLATE_FLOOR_SECONDS: '90' }, storage);
    const second = await doHealth(after.instance);
    expect(second.config.currentFingerprint).not.toBe(fpBefore);
    expect(second.config.cachedFingerprint).toBe(fpBefore);
    expect(second.config.changed).toBe(true);
    const stored = await storage.get<ConfigStateCache>('config-state');
    expect(stored?.fingerprint).toBe(second.config.currentFingerprint);
    expect(stored?.previousFingerprint).toBe(fpBefore);

    // The refresh is one-shot: the next read is a clean cache hit.
    const third = await doHealth(after.instance);
    expect(third.config.changed).toBe(false);
    expect(third.config.cachedFingerprint).toBe(second.config.currentFingerprint);
  });
});

// --- The gate on the cached verdict ----------------------------------------------

describe('config-state cache — the sync gate', () => {
  it('gate behavior on a cached hard failure: /sync skips config-invalid from the stored verdict', async () => {
    const { instance, env, storage } = makeDO();
    const fingerprint = configFingerprint(configFromEnv(env));
    // Seed a hard verdict under the CURRENT fingerprint. The
    // effective config itself is clean, so only the cached
    // verdict can produce this skip — the gate reads the cache.
    await storage.put('config-state', {
      fingerprint,
      previousFingerprint: null,
      hard: [{ invariant: 'retention_covers_window', detail: 'seeded hard failure' }],
      soft: [],
      checkedAt: NOW,
    } satisfies ConfigStateCache);
    const res = await postSync(instance);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, kind: 'sync', skipped: 'config-invalid' });
  });

  it('a hard config populates the cache through the gate and keeps refusing', async () => {
    // A 31-day pull cap against the 30-day mail retention
    // default is the retention_covers_window hard failure.
    const { instance, storage } = makeDO({ CM_CURSOR_MAX_AGE_HOURS: '744' });
    const first = await postSync(instance);
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({ ok: true, kind: 'sync', skipped: 'config-invalid' });
    const stored = await storage.get<ConfigStateCache>('config-state');
    expect(stored?.hard.map((i) => i.invariant)).toContain('retention_covers_window');
    const second = await postSync(instance);
    expect(second.status).toBe(200);
    expect(await second.json()).toEqual({ ok: true, kind: 'sync', skipped: 'config-invalid' });
  });

  it('a fixed config is picked up on the next gate call after the fingerprint moves', async () => {
    const storage = new FakeStorage();
    const broken = makeDO({ CM_CURSOR_MAX_AGE_HOURS: '744' }, storage);
    const refused = await postSync(broken.instance);
    expect(refused.status).toBe(200);
    expect(await refused.json()).toEqual({ ok: true, kind: 'sync', skipped: 'config-invalid' });

    // Same storage, fixed env: the fingerprint differs, the gate
    // refreshes the verdict, and the sync is a real attempt
    // (which fails at the transport — a 500, not a gate skip).
    const fixed = makeDO({}, storage);
    const attempted = await postSync(fixed.instance);
    expect(attempted.status).toBe(500);
    const stored = await storage.get<ConfigStateCache>('config-state');
    expect(stored?.hard).toEqual([]);
    expect(stored?.previousFingerprint).not.toBeNull();
  });
});

// --- The health surface pass-through ----------------------------------------------

describe('config-state cache — health surface pass-through', () => {
  async function registryWithBoundAccount() {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      email: 'andrew@example.com',
      status: 'bound',
      feeds: ['mail'],
    });
    return registry;
  }

  it("surfaces the probe's config state on the account's health", async () => {
    const config = {
      cachedFingerprint: '0000ffff',
      currentFingerprint: 'abcd1234',
      changed: true,
      hardFailures: [],
      warnings: [{ invariant: 'window_ordered', detail: 'jitter wider than the floor' }],
    };
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
        config,
      }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]!.config).toEqual(config);
  });

  it('omits the account config section when the probe reports none', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
      }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]).not.toHaveProperty('config');
  });
});
