import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  FrozenAccountError,
  MemoryStorage,
  TOMBSTONE_LOG_LIMIT,
} from '../src/core/coordinator.js';
import { GmailApiError } from '../src/google/gmail-rest.js';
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

  it('stamps the mail cursor write time on every historyId advance', async () => {
    let t = NOW;
    const c = coordinator(() => t);
    expect(await c.getHistoryIdAt()).toBeUndefined();
    await c.advanceCursors('mail', { historyId: '100' });
    expect(await c.getHistoryIdAt()).toBe(NOW);
    t = NOW + 5000;
    await c.advanceCursors('mail', { historyId: '150' });
    expect(await c.getHistoryIdAt()).toBe(NOW + 5000);
    // A non-mail cursor write does not touch the mail stamp, and
    // the stamp lives outside the cursors record (its shape is
    // unchanged).
    await c.advanceCursors('calendar', { syncToken: 'tok' });
    expect(await c.getHistoryIdAt()).toBe(NOW + 5000);
    expect(await c.getCursors()).toEqual({ historyId: '150', syncToken: 'tok' });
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

describe('tombstone log', () => {
  it('records tombstoned IDs with their time, oldest first', async () => {
    const c = coordinator();
    await c.serialize(async () => {
      await c.recordTombstonesLocked(['gone-1']);
      await c.recordTombstonesLocked(['gone-2', 'gone-3']);
    });
    expect(await c.getTombstones()).toEqual([
      { id: 'gone-1', at: NOW },
      { id: 'gone-2', at: NOW },
      { id: 'gone-3', at: NOW },
    ]);
  });

  it('an empty record is a no-op', async () => {
    const c = coordinator();
    await c.serialize(() => c.recordTombstonesLocked([]));
    expect(await c.getTombstones()).toEqual([]);
  });

  it('keeps only the most recent TOMBSTONE_LOG_LIMIT records', async () => {
    const c = coordinator();
    const ids = Array.from({ length: TOMBSTONE_LOG_LIMIT + 5 }, (_, i) => `m${i}`);
    await c.serialize(() => c.recordTombstonesLocked(ids));
    const log = await c.getTombstones();
    expect(log).toHaveLength(TOMBSTONE_LOG_LIMIT);
    expect(log[0]!.id).toBe('m5');
    expect(log[log.length - 1]!.id).toBe(`m${TOMBSTONE_LOG_LIMIT + 4}`);
  });

  it('purgeLocal clears the tombstone log with the rest of local state', async () => {
    const c = coordinator();
    await c.serialize(() => c.recordTombstonesLocked(['gone']));
    await c.purgeLocal();
    expect(await c.getTombstones()).toEqual([]);
  });
});

describe('last sync error record (§10.6)', () => {
  it('is null before any failure records one', async () => {
    const c = coordinator();
    expect(await c.getLastSyncError()).toBeNull();
  });

  it('a failure recorded with its error persists the class marker', async () => {
    const c = coordinator();
    const record = await c.recordSyncFailure({
      error: new GmailApiError('list', 403, 'rateLimitExceeded'),
    });
    expect(record).toEqual({ class: 'GmailApiError', code: 'rateLimitExceeded', at: NOW });
    expect(await c.getLastSyncError()).toEqual(record);
  });

  it('a failure recorded without the error leaves the record untouched', async () => {
    const c = coordinator();
    await c.recordSyncFailure();
    expect(await c.getLastSyncError()).toBeNull();
    await c.recordSyncFailure({ error: new Error('first') });
    const before = await c.getLastSyncError();
    const returned = await c.recordSyncFailure();
    expect(await c.getLastSyncError()).toEqual(before);
    expect(returned).toEqual(before);
  });

  it('a later failure overwrites the record with the newer class', async () => {
    let t = NOW;
    const c = coordinator(() => t);
    await c.recordSyncFailure({ error: new GmailApiError('list', 403, 'rateLimitExceeded') });
    t = NOW + 60_000;
    await c.recordSyncFailure({ error: new GmailApiError('get', 404) });
    expect(await c.getLastSyncError()).toEqual({ class: 'GmailApiError', code: '404', at: NOW + 60_000 });
  });

  it('survives a later success — the record is the most recent failure, not the current state', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: new Error('boom') });
    await c.recordSyncSuccess();
    expect((await c.getSignals()).consecutiveFailures).toBe(0);
    expect(await c.getLastSyncError()).toEqual({ class: 'Error', at: NOW });
  });

  it('purgeLocal clears the record with the rest of local state', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: new Error('boom') });
    await c.purgeLocal();
    expect(await c.getLastSyncError()).toBeNull();
  });
});
