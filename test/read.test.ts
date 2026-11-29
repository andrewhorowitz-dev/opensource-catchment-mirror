import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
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
  it('a fresh cache hit answers immediately without a fill', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    await coordinator.applyChange({ kind: 'create', item: makeItem('mail', { id: 'm1' }) });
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

  it('a miss triggers one fill and then answers from the cache', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    let fills = 0;
    const reader = new ReadService({
      coordinator,
      fill: async () => {
        fills++;
        await coordinator.applyChange({ kind: 'create', item: makeItem('mail', { id: 'filled' }) });
        await coordinator.recordSyncSuccess();
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const items = await reader.read('mail');
    expect(items.map((i) => i.id)).toEqual(['filled']);
    expect(fills).toBe(1);
  });

  it('concurrent misses collapse into a single fill', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    let fills = 0;
    const reader = new ReadService({
      coordinator,
      fill: async () => {
        fills++;
        await coordinator.applyChange({ kind: 'create', item: makeItem('mail', { id: 'x' }) });
        await coordinator.recordSyncSuccess();
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const [a, b] = await Promise.all([reader.read('mail'), reader.read('mail')]);
    expect(a.map((i) => i.id)).toEqual(['x']);
    expect(b.map((i) => i.id)).toEqual(['x']);
    expect(fills).toBe(1);
  });

  it('a fill that never lands times out as WORK_IN_PROGRESS', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    const reader = new ReadService({
      coordinator,
      fill: () => new Promise<void>(() => {}), // never resolves
      timeoutMs: 200,
      pollMs: 50,
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('WORK_IN_PROGRESS');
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

  it('a failing fill surfaces as SOMETHING_WORSE, never as an empty answer', async () => {
    const clock = manualClock();
    const coordinator = setup(clock.now);
    const reader = new ReadService({
      coordinator,
      fill: async () => {
        throw new Error('google unreachable');
      },
      timeoutMs: 500,
      pollMs: 50,
      sleep: clock.sleep,
      now: clock.now,
    });
    const err = await reader.read('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
  });
});
