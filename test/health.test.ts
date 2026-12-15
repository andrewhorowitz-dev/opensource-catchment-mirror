import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { buildHealth } from '../src/host/health.js';
import { NOW } from './helpers.js';

const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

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

function probeWith(extra: {
  recentTombstones?: { id: string; at: number }[];
  lastSyncError?: { class: string; code?: string; at: number } | null;
  calendars?: {
    calendars: {
      calendarId: string;
      name: string | null;
      accessRole: string | null;
      primary: boolean;
      status: 'mirrored' | 'excluded';
      accessClass: 'writable' | 'shared-read' | 'reference' | 'super-public';
      pushUnsupported: boolean;
    }[];
    warnings: { kind: 'exclusion-unmatched'; name: string }[];
  };
}) {
  return async () => ({
    freshness: FRESH,
    lastSuccessfulSyncAt: NOW,
    lastFailedSyncAt: null,
    consecutiveFailures: 0,
    ...extra,
  });
}

describe('buildHealth tombstone pass-through', () => {
  it("surfaces the probe's recentTombstones on the account's health", async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({ recentTombstones: [{ id: 'poison', at: NOW }] }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]!.recentTombstones).toEqual([{ id: 'poison', at: NOW }]);
  });

  it('omits recentTombstones when the probe reports none', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({}),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]).not.toHaveProperty('recentTombstones');
  });

  it('omits recentTombstones when the probe reports an empty log', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({ recentTombstones: [] }),
    });
    expect(health.accounts[0]).not.toHaveProperty('recentTombstones');
  });
});

describe('buildHealth calendar coverage pass-through (Dec 15, 2026)', () => {
  const COVERAGE = {
    calendars: [
      { calendarId: 'cal-primary', name: 'Main', accessRole: 'owner', accessClass: 'writable' as const, primary: true, status: 'mirrored' as const, pushUnsupported: false },
      { calendarId: 'cal-family', name: 'Family', accessRole: 'owner', accessClass: 'writable' as const, primary: false, status: 'excluded' as const, pushUnsupported: false },
    ],
    warnings: [{ kind: 'exclusion-unmatched' as const, name: 'Nope' }],
  };

  it("surfaces the probe's calendar coverage on the account's health", async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({ calendars: COVERAGE }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]!.calendars).toEqual(COVERAGE);
  });

  it('omits calendars when the probe reports none', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({}),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]).not.toHaveProperty('calendars');
  });
});

describe('buildHealth lastSyncError pass-through (§10.6)', () => {
  it("surfaces the probe's lastSyncError on the account's health", async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({
        lastSyncError: { class: 'GmailApiError', code: 'rateLimitExceeded', at: NOW },
      }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]!.lastSyncError).toEqual({
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
      at: NOW,
    });
  });

  it('omits lastSyncError when the probe reports none', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({}),
    });
    expect(health.accounts[0]).not.toHaveProperty('lastSyncError');
  });

  it('omits lastSyncError when the probe reports null', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: probeWith({ lastSyncError: null }),
    });
    expect(health.accounts[0]).not.toHaveProperty('lastSyncError');
  });
});

describe('buildHealth feed-state surfacing', () => {
  it('surfaces the effective per-feed states on the config section', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      configValidation: { fingerprint: 'abcd1234', hard: [], soft: [] },
      feedStates: { mail: 'on', calendar: 'off' },
      probe: probeWith({}),
    });
    // A switched-off feed must be visible on the health
    // surface itself (Dec 15, 2026: an off calendar feed was
    // invisible here while coverage claimed every calendar
    // mirrored).
    expect(health.config).toEqual({
      fingerprint: 'abcd1234',
      hardFailures: [],
      warnings: [],
      feeds: { mail: 'on', calendar: 'off' },
    });
  });

  it('omits feeds from the config section when the host does not wire the states', async () => {
    const health = await buildHealth({
      registry: await registryWithBoundAccount(),
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      configValidation: { fingerprint: 'abcd1234', hard: [], soft: [] },
      probe: probeWith({}),
    });
    expect(health.config).toEqual({
      fingerprint: 'abcd1234',
      hardFailures: [],
      warnings: [],
    });
    expect(health.config).not.toHaveProperty('feeds');
  });
});
