import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  FrozenAccountError,
  MemoryStorage,
  RECENT_WINDOW_LIMIT,
  RECENT_WINDOW_MAX_BYTES,
  TOMBSTONE_LOG_LIMIT,
} from '../src/core/coordinator.js';
import { GmailApiError } from '../src/google/gmail-rest.js';
import type { CachedItem } from '../src/core/types.js';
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
    expect(record).toEqual({
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
      failureClass: 'transient',
      at: NOW,
    });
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
    expect(await c.getLastSyncError()).toEqual({
      class: 'GmailApiError',
      code: '404',
      failureClass: 'transient',
      at: NOW + 60_000,
    });
  });

  it('survives a later success — the record is the most recent failure, not the current state', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: new Error('boom') });
    await c.recordSyncSuccess();
    expect((await c.getSignals()).consecutiveFailures).toBe(0);
    expect(await c.getLastSyncError()).toEqual({ class: 'Error', failureClass: 'transient', at: NOW });
  });

  it('purgeLocal clears the record with the rest of local state', async () => {
    const c = coordinator();
    await c.recordSyncFailure({ error: new Error('boom') });
    await c.purgeLocal();
    expect(await c.getLastSyncError()).toBeNull();
  });
});

describe('recent window byte cap', () => {
  const bigItem = (id: string, bodyChars: number) =>
    makeItem('mail', { id, payload: { body: 'x'.repeat(bodyChars) } });
  const serializedWindowBytes = (items: CachedItem[]) =>
    new TextEncoder().encode(JSON.stringify(items)).length;

  it('evicts oldest-first until the serialized window fits the byte ceiling', async () => {
    const c = coordinator();
    // Each item is roughly a quarter of the ceiling, so five of
    // them cannot all fit: the oldest must fall out, and the
    // retained set stays a contiguous newest suffix.
    const ids: string[] = [];
    for (let n = 1; n <= 5; n++) {
      const id = `big-${n}`;
      ids.push(id);
      await c.applyChange({
        kind: 'create',
        item: bigItem(id, Math.floor(RECENT_WINDOW_MAX_BYTES / 4)),
      });
    }
    const window = await c.getWindow();
    expect(window.length).toBeLessThan(5);
    expect(window.length).toBeGreaterThanOrEqual(2);
    expect(window.length).toBeLessThanOrEqual(RECENT_WINDOW_LIMIT);
    expect(window.map((i) => i.id)).toEqual(ids.slice(ids.length - window.length));
    expect(serializedWindowBytes(window)).toBeLessThanOrEqual(RECENT_WINDOW_MAX_BYTES);
  });

  it('still enforces the count cap when every item is small', async () => {
    const c = coordinator();
    for (let n = 1; n <= RECENT_WINDOW_LIMIT + 5; n++) {
      await c.applyChange({ kind: 'create', item: makeItem('mail', { id: `small-${n}` }) });
    }
    const window = await c.getWindow();
    expect(window).toHaveLength(RECENT_WINDOW_LIMIT);
    expect(window[0]?.id).toBe('small-6');
    expect(window[window.length - 1]?.id).toBe(`small-${RECENT_WINDOW_LIMIT + 5}`);
  });

  it('a single item larger than the byte ceiling is excluded from the window and never throws', async () => {
    const c = coordinator();
    await expect(
      c.applyChange({ kind: 'create', item: bigItem('huge-1', RECENT_WINDOW_MAX_BYTES * 2) }),
    ).resolves.toEqual([]);
    expect((await c.getWindow()).find((i) => i.id === 'huge-1')).toBeUndefined();
    // The hot cache keeps working for ordinary items afterwards.
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'after-huge' }) });
    expect((await c.getWindow()).map((i) => i.id)).toEqual(['after-huge']);
  });

  it('an update that grows an item past the byte ceiling drops it from the window without throwing', async () => {
    const c = coordinator();
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'grow-1' }) });
    expect((await c.getWindow()).map((i) => i.id)).toEqual(['grow-1']);
    await expect(
      c.applyChange({ kind: 'update', item: bigItem('grow-1', RECENT_WINDOW_MAX_BYTES * 2) }),
    ).resolves.toEqual([]);
    expect(await c.getWindow()).toEqual([]);
  });

  it('a stored window already over the ceiling is trimmed on the next applied change', async () => {
    const storage = new MemoryStorage();
    const c = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);
    // A window the pre-fix code could have stored: under the
    // platform's 2 MB value cap but over the new ceiling.
    const legacy = [1, 2, 3, 4, 5, 6].map((n) =>
      bigItem(`legacy-${n}`, Math.floor(RECENT_WINDOW_MAX_BYTES / 4)),
    );
    await storage.put('window', legacy);
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'fresh-1' }) });
    const window = await c.getWindow();
    expect(serializedWindowBytes(window)).toBeLessThanOrEqual(RECENT_WINDOW_MAX_BYTES);
    expect(window[window.length - 1]?.id).toBe('fresh-1');
    expect(window.find((i) => i.id === 'legacy-1')).toBeUndefined();
  });

  it('ordinary windows behave as before: creates append, updates replace in place, deletes remove', async () => {
    const c = coordinator();
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'a' }) });
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'b' }) });
    await c.applyChange({ kind: 'create', item: makeItem('mail', { id: 'c' }) });
    const updated = await c.applyChange({
      kind: 'update',
      item: makeItem('mail', { id: 'b', payload: { stub: false, v: 2 } }),
    });
    expect(updated.map((i) => i.id)).toEqual(['a', 'b', 'c']);
    expect(updated[1]?.payload).toEqual({ stub: false, v: 2 });
    const afterDelete = await c.applyChange({
      kind: 'delete',
      item: makeItem('mail', { id: 'a' }),
    });
    expect(afterDelete.map((i) => i.id)).toEqual(['b', 'c']);
    expect((await c.getWindow()).map((i) => i.id)).toEqual(['b', 'c']);
  });
});
