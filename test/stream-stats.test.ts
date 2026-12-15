import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryStorage } from '../src/core/coordinator.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { somethingWorse } from '../src/core/errors.js';
import { streamReadResponse } from '../src/core/stream-response.js';
import {
  StreamStatsTracker,
  type AccountStreamStats,
  type StreamTerminalEvent,
} from '../src/core/stream-stats.js';
import { FEED_IDS } from '../src/core/types.js';
import { buildHealth } from '../src/host/health.js';
import { makeItem, NOW } from './helpers.js';

describe('stream stats tracker (§11.2 counters)', () => {
  it('zero-fills every feed before any stream has run', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    const snap = await tracker.snapshot();
    expect(Object.keys(snap).sort()).toEqual([...FEED_IDS].sort());
    for (const feed of FEED_IDS) {
      expect(snap[feed]).toEqual({
        activeFollowers: 0,
        served: 0,
        done: { complete: 0, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, error: 0, 'mirror-incomplete': 0 },
        reconnect: { bound: 0, 'token-expired': 0 },
      });
    }
  });

  it('counts a completed stream: served and done.complete increment', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    await tracker.open('mail', false);
    await tracker.terminal('mail', false, { outcome: 'done', reason: 'complete' });
    const snap = await tracker.snapshot();
    expect(snap.mail.served).toBe(1);
    expect(snap.mail.done.complete).toBe(1);
    expect(snap.mail.activeFollowers).toBe(0);
    expect(snap.calendar.served).toBe(0);
  });

  it('counts each service-side done reason in its own bucket', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    for (const reason of ['revoked', 'service-off', 'key-rotated'] as const) {
      await tracker.open('calendar', true);
      await tracker.terminal('calendar', true, { outcome: 'done', reason });
    }
    const snap = await tracker.snapshot();
    expect(snap.calendar.served).toBe(3);
    expect(snap.calendar.done.revoked).toBe(1);
    expect(snap.calendar.done['service-off']).toBe(1);
    expect(snap.calendar.done['key-rotated']).toBe(1);
    expect(snap.calendar.done.complete).toBe(0);
    expect(snap.calendar.done.error).toBe(0);
  });

  it('groups error/<code> terminal reasons into the single done.error bucket', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    for (const reason of ['error/work-in-progress', 'error/something-worse', 'error/slow-consumer']) {
      await tracker.open('mail', false);
      await tracker.terminal('mail', false, { outcome: 'done', reason });
    }
    const snap = await tracker.snapshot();
    expect(snap.mail.served).toBe(3);
    expect(snap.mail.done.error).toBe(3);
    expect(snap.mail.done.complete).toBe(0);
  });

  it('counts a slow-consumer drop as done.error, never as a completion', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    await tracker.open('mail', true);
    await tracker.terminal('mail', true, { outcome: 'dropped', reason: 'error/slow-consumer' });
    const snap = await tracker.snapshot();
    expect(snap.mail.done.error).toBe(1);
    expect(snap.mail.done.complete).toBe(0);
    expect(snap.mail.activeFollowers).toBe(0);
  });

  it('counts reconnect offers by reason: bound vs token-expired', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    await tracker.open('mail', true);
    await tracker.terminal('mail', true, { outcome: 'reconnect', reason: 'bound' });
    await tracker.open('mail', true);
    await tracker.terminal('mail', true, { outcome: 'reconnect', reason: 'token-expired' });
    const snap = await tracker.snapshot();
    expect(snap.mail.served).toBe(2);
    expect(snap.mail.reconnect.bound).toBe(1);
    expect(snap.mail.reconnect['token-expired']).toBe(1);
    expect(snap.mail.done.complete).toBe(0);
  });

  it('active followers reflect open and closed follows; catch-up streams never count', async () => {
    const tracker = new StreamStatsTracker(new MemoryStorage());
    await tracker.open('mail', false);
    await tracker.open('mail', true);
    await tracker.open('calendar', true);
    let snap = await tracker.snapshot();
    expect(snap.mail.activeFollowers).toBe(1);
    expect(snap.calendar.activeFollowers).toBe(1);
    await tracker.terminal('mail', true, { outcome: 'reconnect', reason: 'bound' });
    snap = await tracker.snapshot();
    expect(snap.mail.activeFollowers).toBe(0);
    expect(snap.calendar.activeFollowers).toBe(1);
    // The catch-up stream's terminal does not touch the follower count.
    await tracker.terminal('mail', false, { outcome: 'done', reason: 'complete' });
    snap = await tracker.snapshot();
    expect(snap.mail.activeFollowers).toBe(0);
    expect(snap.calendar.activeFollowers).toBe(1);
  });

  it('counters persist across tracker instances over the same storage (a restart keeps them)', async () => {
    const storage = new MemoryStorage();
    const first = new StreamStatsTracker(storage);
    await first.open('mail', false);
    await first.terminal('mail', false, { outcome: 'done', reason: 'complete' });
    await first.open('mail', true);
    await first.terminal('mail', true, { outcome: 'reconnect', reason: 'token-expired' });

    const second = new StreamStatsTracker(storage);
    const snap = await second.snapshot();
    expect(snap.mail.served).toBe(2);
    expect(snap.mail.done.complete).toBe(1);
    expect(snap.mail.reconnect['token-expired']).toBe(1);
    // The live registry does not persist: a restarted Object has
    // no followers until one opens against it.
    expect(snap.mail.activeFollowers).toBe(0);
  });
});

describe('stream transport terminal reports (§11.2 counters)', () => {
  it('onTerminal fires exactly once with done/complete when the producer completes', async () => {
    const events: StreamTerminalEvent[] = [];
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(makeItem('mail', { id: 'm1' }));
        return { watermark: 5, outcome: 'done' as const, reason: 'complete' as const };
      },
      { onTerminal: (e) => { events.push(e); } },
    );
    await res.text();
    expect(events).toEqual([{ outcome: 'done', reason: 'complete' }]);
  });

  it('onTerminal fires exactly once with done/error when the producer throws after opening', async () => {
    const events: StreamTerminalEvent[] = [];
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(makeItem('mail', { id: 'm1', sourceUpdatedAt: 777 }));
        throw somethingWorse('fill exploded');
      },
      { onTerminal: (e) => { events.push(e); } },
    );
    await res.text();
    expect(events).toEqual([{ outcome: 'done', reason: 'error/something-worse' }]);
  });

  it('onTerminal fires exactly once with the reconnect offer when a follow ends at its bound', async () => {
    const events: StreamTerminalEvent[] = [];
    const res = streamReadResponse(
      async (sink) => {
        await sink.caughtUp?.(10);
        await sink.reconnect?.(10, 'token-expired', 'client-1');
        return { watermark: 10, outcome: 'reconnect' as const, reason: 'token-expired' as const };
      },
      { onTerminal: (e) => { events.push(e); } },
    );
    await res.text();
    expect(events).toEqual([{ outcome: 'reconnect', reason: 'token-expired' }]);
  });

  it('onTerminal fires exactly once with the slow-consumer drop when a write stalls', async () => {
    const events: StreamTerminalEvent[] = [];
    const res = streamReadResponse(
      async (sink) => {
        for (let i = 0; i < 50; i++) {
          await sink.item(makeItem('mail', { id: `m${i}`, sourceUpdatedAt: 1000 + i }));
        }
        return { watermark: 1049, outcome: 'done' as const, reason: 'complete' as const };
      },
      { stallMs: 100, onTerminal: (e) => { events.push(e); } },
    );
    // Nobody reads for a beat: the producer must hit the stall deadline.
    await new Promise((r) => setTimeout(r, 400));
    await res.text();
    expect(events).toEqual([{ outcome: 'dropped', reason: 'error/slow-consumer' }]);
  });

  it('a failing onTerminal callback never breaks the stream it observes', async () => {
    const res = streamReadResponse(
      async () => ({ watermark: 1, outcome: 'done' as const, reason: 'complete' as const }),
      {
        onTerminal: () => {
          throw new Error('counter exploded');
        },
      },
    );
    const text = await res.text();
    expect(text).toContain('event: done');
    expect(text).toContain('"reason":"complete"');
  });
});

const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

const STREAMS: AccountStreamStats = {
  mail: {
    activeFollowers: 1,
    served: 4,
    done: { complete: 2, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, error: 1, 'mirror-incomplete': 0 },
    reconnect: { bound: 1, 'token-expired': 0 },
  },
  calendar: {
    activeFollowers: 0,
    served: 0,
    done: { complete: 0, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, error: 0, 'mirror-incomplete': 0 },
    reconnect: { bound: 0, 'token-expired': 0 },
  },
  tasks: {
    activeFollowers: 0,
    served: 0,
    done: { complete: 0, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, error: 0, 'mirror-incomplete': 0 },
    reconnect: { bound: 0, 'token-expired': 0 },
  },
  notes: {
    activeFollowers: 0,
    served: 0,
    done: { complete: 0, revoked: 0, 'service-off': 0, 'key-rotated': 0, paused: 0, error: 0, 'mirror-incomplete': 0 },
    reconnect: { bound: 0, 'token-expired': 0 },
  },
};

describe('buildHealth stream-counter pass-through', () => {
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

  it("surfaces the probe's stream counters on the account's health, counts only", async () => {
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
        streams: STREAMS,
      }),
    });
    expect(health.accounts).toHaveLength(1);
    expect(health.accounts[0]!.streams).toEqual(STREAMS);
    // Counts only: every leaf of the section is a number, and the
    // section carries no identifier-shaped key at all. (The
    // 'token-expired' bucket NAME is a reason label from §11.2's
    // vocabulary, not token material — the numeric-leaves check
    // below is what proves nothing but counts rides here.)
    const section = JSON.stringify(health.accounts[0]!.streams);
    expect(section).not.toMatch(/client|session|watermark|subject|body/i);
    const leaves: unknown[] = [];
    const walk = (v: unknown): void => {
      if (typeof v === 'object' && v !== null) Object.values(v).forEach(walk);
      else leaves.push(v);
    };
    walk(health.accounts[0]!.streams);
    expect(leaves.length).toBeGreaterThan(0);
    expect(leaves.every((l) => typeof l === 'number')).toBe(true);
  });

  it('omits the streams section when the probe reports none', async () => {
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
    expect(health.accounts[0]).not.toHaveProperty('streams');
  });
});
