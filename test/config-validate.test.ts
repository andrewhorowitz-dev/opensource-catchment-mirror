/**
 * Config coherence — layer 2 (Dec 14, 2026): the config-matrix
 * fixtures for validateConfig. Each invariant gets a violating
 * case (expect its named hard failure or soft warning) and the
 * clean cases — the bare defaults and the live-config-shaped
 * env — must pass with no hard failures and no warnings.
 *
 * The live shape is the reference deployment's settings as of
 * Dec 14, 2026: calendar retention 30d with the calendar feed
 * on, collation floor 60s, recovery step 15s at ratio 1.2,
 * error ratio 1.5, max window 2h, pull cap 1h, manual debug on.
 */
import { describe, expect, it } from 'vitest';

import {
  configFingerprint,
  configFromEnv,
  validateConfig,
  type CollectorConfig,
} from '../src/host/config.js';
import { buildHealth } from '../src/host/health.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';

const DAY = 24 * 60 * 60 * 1000;
const HOUR = 60 * 60 * 1000;
const MINUTE = 60 * 1000;

const LIVE_ENV = {
  CM_CALENDAR_STATE: 'on',
  CM_CALENDAR_RETENTION_DAYS: '30',
  CM_COLLATE_FLOOR_SECONDS: '60',
  CM_COLLATE_RECOVERY_STEP_SECONDS: '15',
  CM_COLLATE_RECOVERY_GROWTH_RATIO: '1.2',
  CM_COLLATE_ERROR_GROWTH_RATIO: '1.5',
  CM_COLLATE_MAX_WINDOW_HOURS: '2',
  CM_CURSOR_MAX_AGE_HOURS: '1',
};

function names(issues: { invariant: string }[]): string[] {
  return issues.map((i) => i.invariant);
}

describe('validateConfig — clean configurations', () => {
  it('the live-config-shaped env passes clean', () => {
    const v = validateConfig(configFromEnv(LIVE_ENV), { debugSyncErrors: true });
    expect(v.hard).toEqual([]);
    expect(v.soft).toEqual([]);
  });

  it('the live shape also passes with the manual debug switch off', () => {
    // Auto min window (120m) equals the max collation window
    // (2h): the debug_manual_vs_auto check is a strict <, so
    // equality is coherent.
    const v = validateConfig(configFromEnv(LIVE_ENV), { debugSyncErrors: false });
    expect(v.hard).toEqual([]);
    expect(v.soft).toEqual([]);
  });

  it('the bare defaults pass clean', () => {
    const v = validateConfig(configFromEnv({}));
    expect(v.hard).toEqual([]);
    expect(v.soft).toEqual([]);
  });
});

describe('validateConfig — retention_within_ceiling', () => {
  it('a retention above the ceiling is a hard failure (per feed)', () => {
    // The real ceilings for mail/calendar are unbounded today,
    // so the fixture injects a finite table through the test
    // seam — the invariant's logic is what is under test.
    const cfg = configFromEnv(LIVE_ENV);
    const v = validateConfig(cfg, { ceilings: { mail: 7 * DAY, calendar: 7 * DAY } });
    expect(names(v.hard)).toEqual(['retention_within_ceiling', 'retention_within_ceiling']);
  });

  it('a retention exactly at the ceiling passes', () => {
    const cfg = configFromEnv(LIVE_ENV);
    const v = validateConfig(cfg, { ceilings: { mail: 30 * DAY, calendar: 30 * DAY } });
    expect(v.hard).toEqual([]);
  });
});

describe('validateConfig — retention_covers_window', () => {
  it('mail retention shorter than the pull cap is a hard failure', () => {
    // 31 days of pull cap against the 30-day mail retention.
    const v = validateConfig(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '744' }));
    expect(names(v.hard)).toEqual(['retention_covers_window']);
    expect(v.soft).toEqual([]);
  });

  it('calendar retention shorter than the window back edge is a soft warning', () => {
    const v = validateConfig(
      configFromEnv({ CM_CALENDAR_STATE: 'on', CM_CALENDAR_RETENTION_DAYS: '7' }),
    );
    expect(v.hard).toEqual([]);
    expect(names(v.soft)).toEqual(['retention_covers_window']);
  });

  it('the calendar leg is silent while the calendar feed is off', () => {
    const v = validateConfig(configFromEnv({ CM_CALENDAR_RETENTION_DAYS: '7' }));
    expect(v.hard).toEqual([]);
    expect(v.soft).toEqual([]);
  });
});

describe('validateConfig — window_ordered', () => {
  it('a collation floor above the max window is a hard failure', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = {
      ...base,
      collation: { ...base.collation, floorMs: 3 * HOUR, maxWindowMs: 2 * HOUR },
    };
    expect(names(validateConfig(cfg).hard)).toContain('window_ordered');
  });

  it('a pull record ceiling below one batch is a hard failure', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = { ...base, pullBatchSize: 50, pullMaxRecords: 10 };
    expect(names(validateConfig(cfg).hard)).toContain('window_ordered');
  });

  it('jitter wider than the floor is a soft warning', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = {
      ...base,
      collation: { ...base.collation, floorMs: 60 * 1000, jitterMaxMs: 120 * 1000 },
    };
    const v = validateConfig(cfg);
    expect(v.hard).toEqual([]);
    expect(names(v.soft)).toContain('window_ordered');
  });
});

describe('validateConfig — feature_has_prerequisites', () => {
  it('calendar on with a non-positive window edge is a hard failure', () => {
    const base = configFromEnv({ CM_CALENDAR_STATE: 'on', CM_CALENDAR_RETENTION_DAYS: '30' });
    const cfg: CollectorConfig = { ...base, calendarWindowBackMs: 0 };
    expect(names(validateConfig(cfg).hard)).toContain('feature_has_prerequisites');
  });

  it('an insane auto-debug policy is a hard failure', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = { ...base, debugAuto: { threshold: 0, minWindowMs: 120 * MINUTE } };
    expect(names(validateConfig(cfg).hard)).toContain('feature_has_prerequisites');
  });

  it('a non-positive client-token lifetime is a hard failure', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = { ...base, clientTokenTtlMs: 0 };
    expect(names(validateConfig(cfg).hard)).toContain('feature_has_prerequisites');
  });

  it('a non-positive HTTP timeout is a hard failure', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = { ...base, httpTimeoutMs: 0 };
    expect(names(validateConfig(cfg).hard)).toContain('feature_has_prerequisites');
  });
});

describe('validateConfig — debug_manual_vs_auto', () => {
  it('an auto-debug window shorter than the max collation window is a soft warning', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = {
      ...base,
      debugAuto: { threshold: 5, minWindowMs: 30 * MINUTE },
    };
    const v = validateConfig(cfg, { debugSyncErrors: false });
    expect(v.hard).toEqual([]);
    expect(names(v.soft)).toEqual(['debug_manual_vs_auto']);
  });

  it('the manual switch on raises no debug coherence issue', () => {
    const base = configFromEnv({});
    const cfg: CollectorConfig = {
      ...base,
      debugAuto: { threshold: 5, minWindowMs: 30 * MINUTE },
    };
    const v = validateConfig(cfg, { debugSyncErrors: true });
    expect(names(v.soft)).not.toContain('debug_manual_vs_auto');
  });
});

describe('configFingerprint', () => {
  it('is stable for the same effective config and changes with it', () => {
    const a = configFingerprint(configFromEnv(LIVE_ENV));
    const b = configFingerprint(configFromEnv(LIVE_ENV));
    const c = configFingerprint(configFromEnv({ ...LIVE_ENV, CM_COLLATE_FLOOR_SECONDS: '61' }));
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(a).toMatch(/^[0-9a-f]{8}$/);
  });

  it('validateConfig reports the same fingerprint as configFingerprint', () => {
    const cfg = configFromEnv(LIVE_ENV);
    expect(validateConfig(cfg).fingerprint).toBe(configFingerprint(cfg));
  });
});

describe('config coherence on /health', () => {
  const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

  it('buildHealth carries the fingerprint, hard failures, and warnings', async () => {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      email: 'andrew@example.com',
      status: 'bound',
      feeds: ['mail'],
    });
    const validation = validateConfig(configFromEnv({ CM_CURSOR_MAX_AGE_HOURS: '744' }));
    const health = await buildHealth({
      registry,
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      configValidation: validation,
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: 1,
        lastFailedSyncAt: 2,
        consecutiveFailures: 0,
      }),
    });
    expect(health.config?.fingerprint).toBe(validation.fingerprint);
    expect(names(health.config?.hardFailures ?? [])).toEqual(['retention_covers_window']);
    expect(health.config?.warnings).toEqual([]);
  });

  it('buildHealth omits the config section when no validation is wired', async () => {
    const registry = new MemoryAccountRegistry();
    const health = await buildHealth({
      registry,
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: [],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: 1,
        lastFailedSyncAt: 2,
        consecutiveFailures: 0,
      }),
    });
    expect(health.config).toBeUndefined();
  });
});

describe('config coherence at the sync gate', () => {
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

  async function syncSkipReason(env: CoordinatorEnv): Promise<string | undefined> {
    const state = {
      id: { name: 'tenant-1:sub-123' },
      storage: new FakeStorage(),
    } as never;
    const instance = new AccountSyncDO(state, env);
    const res = await instance.fetch(
      new Request('https://do/sync', { method: 'POST', body: JSON.stringify({}) }),
    );
    const body = (await res.json()) as { skipped?: string };
    return body.skipped;
  }

  it('a hard config failure skips the sync as config-invalid', async () => {
    const reason = await syncSkipReason({
      CM_TENANT_ID: 'tenant-1',
      CM_INGESTION_ENABLED: 'true',
      CM_CURSOR_MAX_AGE_HOURS: '744',
    } as CoordinatorEnv);
    expect(reason).toBe('config-invalid');
  });

  it('a valid config passes the config check (the ingestion switch answers next)', async () => {
    const reason = await syncSkipReason({
      CM_TENANT_ID: 'tenant-1',
      CM_INGESTION_ENABLED: 'false',
    } as CoordinatorEnv);
    expect(reason).toBe('ingestion-disabled');
  });

  it('the config check precedes the ingestion switch', async () => {
    const reason = await syncSkipReason({
      CM_TENANT_ID: 'tenant-1',
      CM_INGESTION_ENABLED: 'false',
      CM_CURSOR_MAX_AGE_HOURS: '744',
    } as CoordinatorEnv);
    expect(reason).toBe('config-invalid');
  });
});
