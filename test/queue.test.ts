import { describe, expect, it } from 'vitest';
import { BURST_THRESHOLD, isBurst, scheduleWork, type WorkItem } from '../src/core/queue.js';

function item(partial: Partial<WorkItem> & { id: string }): WorkItem {
  return { tier: 1, kind: 'sync', updateCount: 1, ...partial };
}

describe('queue tiers', () => {
  it('orders active users first, then backfill, then revocation purge', () => {
    const units = scheduleWork([
      item({ id: 'purge', tier: 3, kind: 'purge' }),
      item({ id: 'backfill', tier: 2, kind: 'backfill' }),
      item({ id: 'active', tier: 1, kind: 'sync' }),
    ]);
    expect(units.map((u) => u.itemId)).toEqual(['active', 'backfill', 'purge']);
  });

  it('preserves submission order within a tier', () => {
    const units = scheduleWork([
      item({ id: 'first', tier: 1 }),
      item({ id: 'second', tier: 1 }),
      item({ id: 'third', tier: 1 }),
    ]);
    expect(units.map((u) => u.itemId)).toEqual(['first', 'second', 'third']);
  });
});

describe('burst chunking and anti-starvation', () => {
  it('an item exactly at BURST_THRESHOLD is not a burst and is not chunked', () => {
    const atThreshold = item({ id: 'edge', updateCount: BURST_THRESHOLD });
    expect(isBurst(atThreshold)).toBe(false);
    const units = scheduleWork([atThreshold]);
    expect(units).toHaveLength(1);
    expect(units[0]?.updateCount).toBe(BURST_THRESHOLD);
  });

  it('an item one above BURST_THRESHOLD is a burst, chunked into two slices', () => {
    const over = item({ id: 'over', updateCount: BURST_THRESHOLD + 1 });
    expect(isBurst(over)).toBe(true);
    const units = scheduleWork([over]);
    expect(units.map((u) => u.updateCount)).toEqual([BURST_THRESHOLD, 1]);
    expect(units.map((u) => u.sliceIndex)).toEqual([0, 1]);
  });

  it('burst slices sum to the original update count', () => {
    const units = scheduleWork([item({ id: 'big', updateCount: 237 })]);
    expect(units.reduce((sum, u) => sum + u.updateCount, 0)).toBe(237);
    expect(units.every((u) => u.updateCount <= BURST_THRESHOLD)).toBe(true);
  });

  it('ordinary work flows between burst slices: no ordinary item waits behind a second slice', () => {
    const units = scheduleWork([
      item({ id: 'burst', tier: 3, kind: 'delete', updateCount: BURST_THRESHOLD * 4 }),
      item({ id: 'ordinary-1', tier: 1 }),
      item({ id: 'ordinary-2', tier: 2 }),
      item({ id: 'ordinary-3', tier: 1 }),
    ]);
    const ids = units.map((u) => u.itemId);
    const secondSliceAt = ids.indexOf('burst', ids.indexOf('burst') + 1);
    expect(secondSliceAt).toBeGreaterThan(-1);
    for (const ordinaryId of ['ordinary-1', 'ordinary-2', 'ordinary-3']) {
      expect(ids.indexOf(ordinaryId)).toBeLessThan(secondSliceAt);
    }
  });

  it('a purge burst drains slice by slice behind active work', () => {
    const units = scheduleWork([
      item({ id: 'purge-burst', tier: 3, kind: 'purge', updateCount: BURST_THRESHOLD * 3 }),
      item({ id: 'active', tier: 1 }),
    ]);
    const ids = units.map((u) => u.itemId);
    expect(ids[0]).toBe('active');
    expect(ids.filter((id) => id === 'purge-burst')).toHaveLength(3);
    expect(ids.indexOf('active')).toBeLessThan(ids.lastIndexOf('purge-burst'));
  });
});
