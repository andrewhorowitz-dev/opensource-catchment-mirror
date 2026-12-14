/**
 * The recent-events buffer and the tiered stream read (§11.3,
 * Dec 14, 2026).
 *
 * The coordinator's retained window is a per-feed buffer with
 * bounds (time on the apply axis, per-feed count, byte ceiling)
 * and a coverage floor; the stream read serves a covered
 * watermark from the buffer alone (zero durable-store reads),
 * falls back to the durable store below the floor, and keeps
 * the freshness contract — one collapsed pull trigger, truthful
 * terminal labels, health signals untouched — across the tiers.
 */
import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  MemoryStorage,
  type RecentBufferPolicy,
} from '../src/core/coordinator.js';
import { StreamReadService, type StreamSink } from '../src/core/stream-read.js';
import type { CachedItem } from '../src/core/types.js';
import { DAY_MS } from '../src/core/retention.js';
import { configFromEnv, validateConfig, type CollectorEnv } from '../src/host/config.js';
import { makeItem, NOW } from './helpers.js';

/** A manual clock: each sleep advances time by the slept amount. */
function manualClock(start = NOW) {
  let t = start;
  return {
    now: () => t,
    advance: (ms: number) => {
      t += ms;
    },
    sleep: async (ms: number) => {
      t += ms;
    },
  };
}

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

const HUGE_WINDOW: RecentBufferPolicy = {
  windowMs: 365 * DAY_MS,
  perFeedLimit: 200,
  maxBytes: 1_000_000,
};

describe('recent-events buffer — coverage floor (§11.3)', () => {
  it('a cold buffer vouches for nothing: the floor is +Infinity until the first apply', async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    expect(await c.getBufferFloor('mail')).toBe(Number.POSITIVE_INFINITY);
    expect(await c.getBufferFloor('calendar')).toBe(Number.POSITIVE_INFINITY);
  });

  it("the first apply establishes the feed's epoch floor; other feeds stay cold", async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm-1' }) });
    expect(await c.getBufferFloor('mail')).toBe(NOW);
    expect(await c.getBufferFloor('calendar')).toBe(Number.POSITIVE_INFINITY);
  });

  it('retains applied items per feed, in the record shape the stream serves', async () => {
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm-1' }) });
    await c.applyChange({ kind: 'create', item: makeItem('calendar', { id: 'cal-1' }) });
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm-2' }) });
    expect((await c.getWindow()).map((i) => i.id)).toEqual(['m-1', 'cal-1', 'm-2']);
    expect((await c.getWindow('mail')).map((i) => i.id)).toEqual(['m-1', 'm-2']);
    expect((await c.getWindow('calendar')).map((i) => i.id)).toEqual(['cal-1']);
  });

  it('trims by the time bound on apply age, and the floor rises past the evicted item', async () => {
    const clock = manualClock();
    const policy: RecentBufferPolicy = { windowMs: 1000, perFeedLimit: 200, maxBytes: 1_000_000 };
    const c = new AccountCoordinator(
      'tenant-1',
      'sub-123',
      new MemoryStorage(),
      clock.now,
      undefined,
      undefined,
      policy,
    );
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'a', sourceUpdatedAt: NOW }) });
    clock.advance(1500);
    // B's apply runs the trim: A was last applied 1500ms ago,
    // past the 1000ms bound, so A falls out.
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'b', sourceUpdatedAt: NOW + 1400 }),
    });
    expect((await c.getWindow('mail')).map((i) => i.id)).toEqual(['b']);
    expect(await c.getBufferFloor('mail')).toBe(NOW);
    clock.advance(1500);
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'd', sourceUpdatedAt: NOW + 2900 }),
    });
    // B (applied at NOW+1500, sourceUpdatedAt NOW+1400) is past
    // the bound now; the floor rises past B's sourceUpdatedAt.
    expect((await c.getWindow('mail')).map((i) => i.id)).toEqual(['d']);
    expect(await c.getBufferFloor('mail')).toBe(NOW + 1400);
  });

  it('trims by the per-feed count bound without touching other feeds', async () => {
    const policy: RecentBufferPolicy = { ...HUGE_WINDOW, perFeedLimit: 2 };
    const c = new AccountCoordinator(
      'tenant-1',
      'sub-123',
      new MemoryStorage(),
      () => NOW,
      undefined,
      undefined,
      policy,
    );
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'm-1', sourceUpdatedAt: NOW + 10 }),
    });
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm-2' }) });
    await c.applyChange({ kind: 'create', item: makeItem('calendar', { id: 'c-1' }) });
    await c.applyChange({ kind: 'create', item: makeItem('calendar', { id: 'c-2' }) });
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm-3' }) });
    expect((await c.getWindow('mail')).map((i) => i.id)).toEqual(['m-2', 'm-3']);
    expect((await c.getWindow('calendar')).map((i) => i.id)).toEqual(['c-1', 'c-2']);
    // The evicted m-1 raises the mail floor past its
    // sourceUpdatedAt; the calendar floor is still its epoch.
    expect(await c.getBufferFloor('mail')).toBe(NOW + 10);
    expect(await c.getBufferFloor('calendar')).toBe(NOW);
  });

  it('an item too large for the byte ceiling is never held, and the floor rises past it', async () => {
    const policy: RecentBufferPolicy = { ...HUGE_WINDOW, maxBytes: 400 };
    const c = new AccountCoordinator(
      'tenant-1',
      'sub-123',
      new MemoryStorage(),
      () => NOW,
      undefined,
      undefined,
      policy,
    );
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', {
        id: 'huge',
        sourceUpdatedAt: NOW + 50,
        payload: { body: 'x'.repeat(1000) },
      }),
    });
    expect((await c.getWindow('mail')).map((i) => i.id)).toEqual([]);
    expect(await c.getBufferFloor('mail')).toBe(NOW + 50);
  });
});

describe('tiered stream read (§11.3)', () => {
  it('a covered request serves from the buffer with no durable read and no fill', async () => {
    const clock = manualClock();
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), clock.now);
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'old', sourceUpdatedAt: NOW }),
    });
    await c.recordSyncSuccess();
    clock.advance(500);
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'new', sourceUpdatedAt: NOW + 400 }),
    });
    // The floor is the first apply's epoch (NOW); since == the
    // floor is covered by definition.
    expect(await c.getBufferFloor('mail')).toBe(NOW);
    let durableReads = 0;
    let fills = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        fills++;
      },
      durableRead: async () => {
        durableReads++;
        return [];
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const { watermark, reason } = await reader.stream('mail', NOW, sink);
    expect(items.map((i) => i.id)).toEqual(['new']);
    expect(watermark).toBe(NOW + 400);
    expect(reason).toBe('complete');
    expect(durableReads).toBe(0);
    expect(fills).toBe(0);
  });

  it('an uncovered request falls back to the durable store, deduped against the buffer', async () => {
    const clock = manualClock();
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), clock.now);
    await c.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'buffered', sourceUpdatedAt: NOW - 100 }),
    });
    await c.recordSyncSuccess();
    let durableReads = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      durableRead: async () => {
        durableReads++;
        return [
          makeItem('mail', { id: 'durable-only', sourceUpdatedAt: NOW - 5000 }),
          // The same item the buffer holds, at the same version:
          // delivered once, from the buffer sweep.
          makeItem('mail', { id: 'buffered', sourceUpdatedAt: NOW - 100 }),
          // Below the caller's watermark: never delivered.
          makeItem('mail', { id: 'ancient', sourceUpdatedAt: NOW - 20000 }),
        ];
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    // since (NOW-10000) is below the floor (the epoch, NOW):
    // the buffer alone cannot vouch for this window.
    const { watermark } = await reader.stream('mail', NOW - 10000, sink);
    expect(items.map((i) => i.id)).toEqual(['buffered', 'durable-only']);
    expect(watermark).toBe(NOW - 100);
    expect(durableReads).toBe(1);
  });

  it('a cold buffer falls back to the durable store', async () => {
    const clock = manualClock();
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), clock.now);
    await c.recordSyncSuccess();
    let durableReads = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      durableRead: async () => {
        durableReads++;
        return [makeItem('mail', { id: 'durable-1', sourceUpdatedAt: NOW - 100 })];
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const { watermark, reason } = await reader.stream('mail', 0, sink);
    expect(items.map((i) => i.id)).toEqual(['durable-1']);
    expect(watermark).toBe(NOW - 100);
    expect(reason).toBe('complete');
    expect(durableReads).toBe(1);
  });

  it("a follow's catch-up takes the durable sweep once; its tail stays buffer-only", async () => {
    const clock = manualClock();
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), clock.now);
    await c.recordSyncSuccess();
    let durableReads = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {},
      durableRead: async () => {
        durableReads++;
        return [makeItem('mail', { id: 'durable-1', sourceUpdatedAt: NOW - 100 })];
      },
      sleep: clock.sleep,
      now: clock.now,
      followPollMs: 100,
      followMaxMs: 350,
      followHeartbeatMs: 60_000,
    });
    const { sink, items } = collectSink();
    const { outcome, reason } = await reader.stream('mail', 0, sink, { follow: true });
    expect(items.map((i) => i.id)).toEqual(['durable-1']);
    expect(outcome).toBe('reconnect');
    expect(reason).toBe('bound');
    // Many follow sweeps ran; the durable store was read once,
    // at catch-up.
    expect(durableReads).toBe(1);
  });

  it('a stale account triggers exactly one pull; its failure ends labeled, and the health signals stand', async () => {
    const clock = manualClock();
    const c = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), clock.now);
    // Never synced: the verdict is stale (unknown, not down).
    expect((await c.freshness()).state).toBe('stale');
    let fills = 0;
    const reader = new StreamReadService({
      coordinator: c,
      fill: async () => {
        fills++;
        throw new Error('upstream is unreachable');
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    // The failed pull degrades the read to the contract's
    // labeled error — never a fake completion, never a retry
    // loop (the production fill passes the sync gate, so the
    // collation window paces the one trigger).
    await expect(reader.stream('mail', 0, sink)).rejects.toMatchObject({
      code: 'SOMETHING_WORSE',
    });
    expect(fills).toBe(1);
    // The staleness signals the health surface and the reader
    // manifests carry are exactly where they were: no success
    // was recorded, and the verdict still reads stale.
    const signals = await c.getSignals();
    expect(signals.lastSuccessfulSyncAt).toBeNull();
    expect((await c.freshness()).state).toBe('stale');
  });
});

describe('recent-events buffer — config (§11.3)', () => {
  it('the bounds parse from env with the designed defaults', () => {
    const cfg = configFromEnv({} as CollectorEnv);
    expect(cfg.recentBuffer.windowMs).toBe(4 * DAY_MS);
    expect(cfg.recentBuffer.perFeedLimit).toBe(200);
    expect(cfg.recentBuffer.maxBytes).toBe(1_000_000);
    expect(configFromEnv({ CM_BUFFER_WINDOW_DAYS: '2' } as CollectorEnv).recentBuffer.windowMs).toBe(
      2 * DAY_MS,
    );
    expect(
      configFromEnv({ CM_BUFFER_PER_FEED_LIMIT: '7' } as CollectorEnv).recentBuffer.perFeedLimit,
    ).toBe(7);
    // Unparseable values fall back to the defaults; parsing
    // never throws.
    const garbage = configFromEnv({
      CM_BUFFER_WINDOW_DAYS: 'soon',
      CM_BUFFER_PER_FEED_LIMIT: '-3',
    } as CollectorEnv);
    expect(garbage.recentBuffer.windowMs).toBe(4 * DAY_MS);
    expect(garbage.recentBuffer.perFeedLimit).toBe(200);
  });

  it('the defaults pass validateConfig, and the bounds ride the config fingerprint', () => {
    const base = configFromEnv({} as CollectorEnv);
    const validation = validateConfig(base);
    expect(validation.hard).toEqual([]);
    expect(validation.soft).toEqual([]);
    const resized = configFromEnv({ CM_BUFFER_WINDOW_DAYS: '2' } as CollectorEnv);
    expect(validateConfig(resized).hard).toEqual([]);
    expect(validateConfig(resized).fingerprint).not.toBe(validation.fingerprint);
  });
});
