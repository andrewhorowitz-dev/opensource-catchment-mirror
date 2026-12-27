import { describe, expect, it } from 'vitest';
import { AccountCoordinator } from '../src/core/coordinator.js';
import { DOStorageAdapter } from '../src/core/durable-object.js';
import { DEFAULT_PULL_BATCH_SIZE } from '../src/google/gmail-rest.js';
import { makeItem, NOW } from './helpers.js';

/**
 * Regression (Dec 27, 2026): the DO adapter's key enumeration ran
 * one unbounded storage.list({prefix}). storage.list returns
 * key→value pairs, so enumerating a mirror feed materialized the
 * feed's entire payload inside the isolate before the caller
 * could discard the values — #116's mirrorIds only changed what
 * the coordinator retained, not what the platform loaded. In the
 * alarm, the retention trim enumerated both feeds this way ahead
 * of the sync legs; when a leg failed, the failure recording's
 * small storage read (getSignals) was the allocation that tripped
 * the 128 MB isolate limit, the isolate reset mid-recording, and
 * the pull died unsettled — the large accounts froze (fourpshot
 * mail lastSuccess Dec 19) while the 91-item account never came
 * near the ceiling.
 *
 * The fake below models the hazard directly: a list call without
 * a page limit throws, the way the unbounded call behaves at
 * scale in production. The adapter must page.
 */

interface ListCall {
  prefix?: string;
  startAfter?: string;
  limit?: number;
}

class PagedFakeStorage {
  private readonly map = new Map<string, unknown>();
  readonly listCalls: ListCall[] = [];
  maxPageReturned = 0;

  seed(key: string, value: unknown): void {
    this.map.set(key, value);
  }

  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }

  async put(key: string | Record<string, unknown>, value?: unknown): Promise<void> {
    if (typeof key === 'object') {
      for (const [k, v] of Object.entries(key)) this.map.set(k, v);
      return;
    }
    this.map.set(key, value);
  }

  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }

  async list(options?: ListCall): Promise<Map<string, unknown>> {
    if (options?.limit === undefined) {
      throw new Error(
        'unbounded storage.list: every value under the prefix materializes at once',
      );
    }
    this.listCalls.push({ ...options });
    const keys = [...this.map.keys()]
      .filter((k) => !options.prefix || k.startsWith(options.prefix))
      .filter((k) => options.startAfter === undefined || k > options.startAfter)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pageKeys = keys.slice(0, options.limit);
    this.maxPageReturned = Math.max(this.maxPageReturned, pageKeys.length);
    const out = new Map<string, unknown>();
    for (const k of pageKeys) out.set(k, this.map.get(k));
    return out;
  }
}

function adapterOver(storage: PagedFakeStorage): DOStorageAdapter {
  return new DOStorageAdapter(storage as never);
}

/**
 * storage.list calls for `count` keys at the shared page size
 * (the adapter's default is DEFAULT_PULL_BATCH_SIZE — the one
 * CM_PULL_BATCH_SIZE knob): the full pages, plus the one empty
 * page that ends the walk when the count is an exact multiple.
 */
function expectedListCalls(count: number): number {
  return (
    Math.ceil(count / DEFAULT_PULL_BATCH_SIZE) +
    (count % DEFAULT_PULL_BATCH_SIZE === 0 ? 1 : 0)
  );
}

/** A bulky stand-in payload: the enumeration must never hold many of these at once. */
const BULK = 'x'.repeat(4096);

function seedMirror(storage: PagedFakeStorage, feed: string, count: number): string[] {
  const keys: string[] = [];
  // Seed in reverse order: enumeration order comes from the
  // store, never from insertion order.
  for (let i = count - 1; i >= 0; i--) {
    const key = `mirror:${feed}:item-${String(i).padStart(5, '0')}`;
    storage.seed(key, { payload: BULK });
    keys.unshift(key);
  }
  return keys;
}

describe('DOStorageAdapter.listKeys — paged mirror enumeration', () => {
  it('enumerates a fourpshot-scale mail mirror (1,700 items) in bounded pages', async () => {
    const storage = new PagedFakeStorage();
    const mailKeys = seedMirror(storage, 'mail', 1700);
    seedMirror(storage, 'calendar', 1050);
    storage.seed('signals', { any: true });

    const adapter = adapterOver(storage);
    const keys = await adapter.listKeys('mirror:mail:');

    expect(keys).toEqual(mailKeys);
    // 1,700 keys at the shared page size: the full pages plus
    // the empty page that proves the enumeration is exhausted.
    expect(storage.listCalls.length).toBe(expectedListCalls(1700));
    expect(storage.listCalls.every((c) => c.limit === DEFAULT_PULL_BATCH_SIZE)).toBe(true);
    expect(storage.maxPageReturned).toBeLessThanOrEqual(DEFAULT_PULL_BATCH_SIZE);
  });

  it('scopes the enumeration to the prefix', async () => {
    const storage = new PagedFakeStorage();
    seedMirror(storage, 'mail', 120);
    const calendarKeys = seedMirror(storage, 'calendar', 75);

    const adapter = adapterOver(storage);
    expect(await adapter.listKeys('mirror:calendar:')).toEqual(calendarKeys);
  });

  it('returns an empty array for an empty prefix, in one page', async () => {
    const storage = new PagedFakeStorage();
    seedMirror(storage, 'mail', 10);

    const adapter = adapterOver(storage);
    expect(await adapter.listKeys('mirror:calendar:')).toEqual([]);
    expect(storage.listCalls.length).toBe(1);
  });

  it('stops cleanly when the count is an exact page multiple', async () => {
    const storage = new PagedFakeStorage();
    const mailKeys = seedMirror(storage, 'mail', 100);

    const adapter = adapterOver(storage);
    expect(await adapter.listKeys('mirror:mail:')).toEqual(mailKeys);
    // Full pages plus the empty page that ends the walk.
    expect(storage.listCalls.length).toBe(expectedListCalls(100));
  });
});

describe('the pull path over the paged adapter — a large mirror stays enumerable', () => {
  it('mirrorIds and the mirror view serve a 1,700-item mirror without an unbounded list', async () => {
    const storage = new PagedFakeStorage();
    const coordinator = new AccountCoordinator(
      'tenant-1',
      'sub-123',
      adapterOver(storage),
      () => NOW,
    );
    for (let i = 0; i < 1700; i++) {
      await coordinator.mirrorPut(
        makeItem('mail', { id: `item-${String(i).padStart(5, '0')}` }),
      );
    }

    // The retention trim's enumeration (engine trimRetention) and
    // the health surface's counts — the two listKeys consumers on
    // the alarm/health path — both ride the paged enumeration.
    const ids = await coordinator.mirrorIds('mail');
    expect(ids).toHaveLength(1700);
    expect(ids[0]).toBe('item-00000');
    expect(ids[1699]).toBe('item-01699');

    const view = await coordinator.getMirrorView();
    expect(view.feeds.mail.itemCount).toBe(1700);
    expect(view.totalItems).toBe(1700);
    expect(storage.maxPageReturned).toBeLessThanOrEqual(DEFAULT_PULL_BATCH_SIZE);
  });
});
