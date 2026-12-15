import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  EMPTY_MIRROR_FEED_STATE,
  MemoryStorage,
} from '../src/core/coordinator.js';
import { ReadContractError } from '../src/core/errors.js';
import { ReadService } from '../src/core/read.js';
import { makeItem, NOW } from './helpers.js';

function setup(now: () => number) {
  const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), now);
  return coordinator;
}

/** A manual clock: each sleep advances time by the slept amount. */
function manualClock(start = NOW) {
  let t = start;
  return {
    now: () => t,
    sleep: async (ms: number) => {
      t += ms;
    },
  };
}

describe('read contract', () => {
  it('a read answers from the mirror immediately; reads never fill (§11.4)', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    await coordinator.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
    await coordinator.mirrorPut(makeItem('mail', { id: 'm1' }));
    await coordinator.recordSyncSuccess();
    let fills = 0;
    const reader = new ReadService({
      coordinator,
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

  it('a read on an unestablished mirror refuses SOMETHING_WORSE, records the backfill signal, and never fills', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    let fills = 0;
    const reader = new ReadService({
      coordinator,
      fill: async () => {
        fills++;
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
    expect((err as Error).message).toContain('not established');
    expect(fills).toBe(0);
    const state = await coordinator.getMirrorState('mail');
    expect(state.backfillSignals).toBe(1);
    expect(state.lastBackfillSignal?.reason).toBe('mirror-unestablished');
  });

  it('concurrent reads all answer from the mirror', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    await coordinator.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
    await coordinator.mirrorPut(makeItem('mail', { id: 'x' }));
    await coordinator.recordSyncSuccess();
    const reader = new ReadService({
      coordinator,
      sleep: clock.sleep,
      now: clock.now,
    });
    const [a, b] = await Promise.all([reader.read('mail'), reader.read('mail')]);
    expect(a.map((i) => i.id)).toEqual(['x']);
    expect(b.map((i) => i.id)).toEqual(['x']);
  });

  it('a down feed throws SOMETHING_WORSE, distinguishable from WORK_IN_PROGRESS', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    await coordinator.revoke('token-death');
    const reader = new ReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
    expect((err as ReadContractError).code).not.toBe('WORK_IN_PROGRESS');
  });

  it('a read while a rebuild is in flight refuses SOMETHING_WORSE naming the rebuild — never a half-copied mirror dressed as an answer', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    await coordinator.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
    await coordinator.mirrorPut(makeItem('mail', { id: 'm1' }));
    await coordinator.recordSyncSuccess();
    await coordinator.putRebuildState({
      phase: 'copying',
      startedAt: NOW,
      updatedAt: NOW,
      pendingFeeds: ['mail'],
      frontierId: null,
      copiedItems: 0,
      verification: null,
      failure: null,
    });
    const reader = new ReadService({
      coordinator,
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
    expect((err as Error).message).toContain('rebuild is in progress');
  });
});
