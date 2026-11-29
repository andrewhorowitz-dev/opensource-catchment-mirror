import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  FrozenAccountError,
  MemoryStorage,
} from '../src/core/coordinator.js';
import { makeItem, NOW } from './helpers.js';

function coordinator(now: () => number = () => NOW) {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), now);
}

describe('coordinator serialization', () => {
  it('serializes concurrent syncs: operations never interleave', async () => {
    const c = coordinator();
    const order: string[] = [];
    const deferred = () => {
      let resolve!: () => void;
      const promise = new Promise<void>((r) => (resolve = r));
      return { promise, resolve };
    };
    const gate = deferred();
    const first = c.serialize(async () => {
      order.push('first:start');
      await gate.promise;
      order.push('first:end');
    });
    const second = c.serialize(async () => {
      order.push('second:start');
      order.push('second:end');
    });
    // Let the first operation begin, then release it.
    await Promise.resolve();
    gate.resolve();
    await Promise.all([first, second]);
    expect(order).toEqual(['first:start', 'first:end', 'second:start', 'second:end']);
  });

  it('a failing operation does not break the chain for later callers', async () => {
    const c = coordinator();
    await expect(
      c.serialize(async () => {
        throw new Error('boom');
      }),
    ).rejects.toThrow('boom');
    await expect(c.serialize(async () => 'ok')).resolves.toBe('ok');
  });
});

describe('cursor integrity', () => {
  it('advances cursors and reads them back', async () => {
    const c = coordinator();
    await c.advanceCursors('mail', { historyId: '100' });
    expect((await c.getCursors()).historyId).toBe('100');
  });

  it('rejects backward historyId movement outside the re-baseline path', async () => {
    const c = coordinator();
    await c.advanceCursors('mail', { historyId: '200' });
    await expect(c.advanceCursors('mail', { historyId: '150' })).rejects.toThrow(/backward/);
    await expect(
      c.advanceCursors('mail', { historyId: '150' }, { rebaseline: true }),
    ).resolves.toBeUndefined();
    expect((await c.getCursors()).historyId).toBe('150');
  });
});

describe('revocation semantics', () => {
  it('revoke issues a notice naming the tenant, account, and time', async () => {
    const c = coordinator();
    const notice = await c.revoke('user');
    expect(notice).toEqual({
      type: 'revocation_notice',
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      at: NOW,
      reason: 'user',
    });
    expect(await c.isRevoked()).toBe(true);
  });

  it('while revoked, creates and updates are refused', async () => {
    const c = coordinator();
    await c.revoke('token-death');
    await expect(
      c.applyChange({ kind: 'create', item: makeItem('mail') }),
    ).rejects.toBeInstanceOf(FrozenAccountError);
    await expect(
      c.applyChange({ kind: 'update', item: makeItem('mail') }),
    ).rejects.toBeInstanceOf(FrozenAccountError);
  });

  it('while revoked, deletions always continue', async () => {
    const c = coordinator();
    const item = makeItem('mail', { id: 'doomed' });
    await c.applyChange({ kind: 'create', item });
    await c.revoke('user');
    const window = await c.applyChange({ kind: 'delete', item });
    expect(window.find((i) => i.id === 'doomed')).toBeUndefined();
  });

  it('after revocation the freshness verdict is down (connection revoked)', async () => {
    const c = coordinator();
    await c.recordSyncSuccess();
    expect((await c.freshness()).state).toBe('fresh');
    await c.revoke('user');
    expect((await c.freshness()).state).toBe('down');
  });
});
