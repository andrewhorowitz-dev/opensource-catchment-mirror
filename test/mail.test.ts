import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { MailModule, MAX_PULL_WINDOW_MS, anchorQueryFor } from '../src/feeds/mail/mail.js';
import {
  HistoryNotFoundError,
  type GetMessagesResult,
  type GmailClient,
  type GmailMessage,
  type HistoryRecord,
  type WatchState,
} from '../src/feeds/mail/gmail-client.js';
import { MAX_FETCH_CONCURRENCY, mapWithConcurrency } from '../src/feeds/mail/throttle.js';
import { makeItem, NOW } from './helpers.js';

const DAY = 24 * 60 * 60 * 1000;
const HOUR = 60 * 60 * 1000;
const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };

class FakeGmail implements GmailClient {
  watchCalls: string[] = [];
  listQueries: string[] = [];
  historyStarts: string[] = [];
  watchResult: WatchState = { historyId: '1000', expiration: NOW + 7 * DAY };
  historyResult: { records: HistoryRecord[]; historyId: string } = { records: [], historyId: '1001' };
  listResult: { messages: { id: string }[]; historyId: string } = { messages: [], historyId: '2000' };
  throw404 = false;
  /** When set, historyList throws 404 only for this start historyId. */
  throw404OnlyFor: string | null = null;
  /** IDs the fake source reports as permanently gone (404) at fetch time. */
  notFoundIds = new Set<string>();
  /** When set, getMessages throws it — the non-404 failure model. */
  fetchError: Error | null = null;
  messages = new Map<string, GmailMessage>();

  async watch(topicName: string): Promise<WatchState> {
    this.watchCalls.push(topicName);
    return this.watchResult;
  }
  async stopWatch(): Promise<void> {}
  async historyList(startHistoryId: string) {
    this.historyStarts.push(startHistoryId);
    if (this.throw404 || this.throw404OnlyFor === startHistoryId) {
      throw new HistoryNotFoundError(startHistoryId);
    }
    return this.historyResult;
  }
  async messagesList(query: string) {
    this.listQueries.push(query);
    return this.listResult;
  }
  profileHistoryIdResult = '3000';
  profileHistoryIdCalls = 0;
  async profileHistoryId() {
    this.profileHistoryIdCalls++;
    return this.profileHistoryIdResult;
  }
  async getMessages(ids: string[]): Promise<GetMessagesResult> {
    if (this.fetchError) throw this.fetchError;
    return {
      messages: ids
        .map((id) => this.messages.get(id))
        .filter((m): m is GmailMessage => m !== undefined),
      notFoundIds: ids.filter((id) => this.notFoundIds.has(id)),
    };
  }
}

function msg(id: string, internalDate = NOW): GmailMessage {
  return { id, historyId: '1001', internalDate, labelIds: ['INBOX'], payload: { id } };
}

function setup() {
  const client = new FakeGmail();
  const store = new InMemoryTenantStore();
  const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
  const mail = new MailModule({ client, store, coordinator, topicName: 'projects/x/topics/mail', now: () => NOW });
  return { client, store, coordinator, mail };
}

describe('mail watch', () => {
  it('registers the watch once and reuses it while it is comfortably live', async () => {
    const { client, mail } = setup();
    await mail.ensureWatch();
    await mail.ensureWatch();
    expect(client.watchCalls).toEqual(['projects/x/topics/mail']);
  });

  it('renews the watch when it is within a day of its 7-day expiry', async () => {
    const { client, mail } = setup();
    client.watchResult = { historyId: '1000', expiration: NOW + 12 * 60 * 60 * 1000 };
    await mail.ensureWatch();
    await mail.ensureWatch();
    expect(client.watchCalls).toHaveLength(2);
  });

  it('does NOT adopt the watch historyId as the sync cursor (regression: fresh binds must still re-baseline)', async () => {
    const { coordinator, mail } = setup();
    await mail.ensureWatch();
    expect((await coordinator.getCursors()).historyId).toBeUndefined();
  });
});

describe('mail incremental sync', () => {
  it('applies added and label-changed messages as upserts and deletions as deletes', async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    await store.putItem('tenant-1', makeItem('mail', { id: 'gone' }));
    client.messages.set('new-1', msg('new-1'));
    client.messages.set('relabeled', msg('relabeled'));
    client.historyResult = {
      historyId: '1005',
      records: [
        {
          messagesAdded: [{ id: 'new-1' }],
          messagesDeleted: [{ id: 'gone' }],
          labelsChanged: [{ id: 'relabeled' }],
        },
      ],
    };
    const result = await mail.sync(CTX);
    expect(result).toEqual({ feed: 'mail', upserted: 2, deleted: 1, rebaselined: false });
    expect(await store.getItem('tenant-1', 'mail', 'new-1')).toBeDefined();
    expect(await store.getItem('tenant-1', 'mail', 'relabeled')).toBeDefined();
    expect(await store.getItem('tenant-1', 'mail', 'gone')).toBeUndefined();
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });

  it('the fetch wave is sub-batched: a sub-batch is written through before the next is fetched', async () => {
    // Dec 26, 2026 (FETCH_WRITE_SUB_BATCH): retained full
    // payloads are bounded by the sub-batch, not the window.
    // Observable shape: when the first fetch of sub-batch 2
    // starts, sub-batch 1's 25 messages are already in the
    // store; likewise sub-batch 3 sees 50.
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const ids = Array.from({ length: 60 }, (_, i) => `m-${i}`);
    for (const id of ids) client.messages.set(id, msg(id));
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: ids.map((id) => ({ id })), messagesDeleted: [], labelsChanged: [] }],
    };
    let fetchCount = 0;
    let storedWhenSubBatch2Started = -1;
    let storedWhenSubBatch3Started = -1;
    const baseGet = client.getMessages.bind(client);
    client.getMessages = async (requested: string[]) => {
      fetchCount++;
      if (fetchCount === 26) {
        storedWhenSubBatch2Started = (await store.listByAccount('tenant-1', 'sub-123', 'mail')).length;
      }
      if (fetchCount === 51) {
        storedWhenSubBatch3Started = (await store.listByAccount('tenant-1', 'sub-123', 'mail')).length;
      }
      return baseGet(requested);
    };
    const result = await mail.sync(CTX);
    expect(result.upserted).toBe(60);
    expect(storedWhenSubBatch2Started).toBe(25);
    expect(storedWhenSubBatch3Started).toBe(50);
    expect((await store.listByAccount('tenant-1', 'sub-123', 'mail')).length).toBe(60);
  });

  it('a stale historyId (404) resets through the one-hour anchor, not a 30-day listing', async () => {
    const { client, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    client.throw404OnlyFor = '1000';
    // The window's only message: received 30 minutes ago, at
    // history position 1004 — so the anchor is 1003.
    const recent: GmailMessage = { id: 'live', historyId: '1004', internalDate: NOW - 30 * 60 * 1000, labelIds: ['INBOX'], payload: { id: 'live' } };
    client.messages.set('live', recent);
    client.listResult = { messages: [{ id: 'live' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: [{ id: 'live' }], messagesDeleted: [], labelsChanged: [] }],
    };
    const result = await mail.sync(CTX);
    expect(client.listQueries).toEqual([anchorQueryFor(NOW - MAX_PULL_WINDOW_MS)]);
    expect(client.historyStarts).toEqual(['1000', '1003']);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(1);
    expect(result.skip).toEqual({
      reason: 'reset',
      oldHistoryId: '1000',
      newHistoryId: '1003',
      windowStart: NOW - HOUR,
      windowEnd: NOW,
    });
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });

  it("a reset pull applies the window's deletions from the history feed; older cache items are retention's job", async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    await store.putItem('tenant-1', makeItem('mail', { id: 'ghost', sourceCreatedAt: NOW - DAY }));
    await store.putItem('tenant-1', makeItem('mail', { id: 'old', sourceCreatedAt: NOW - 40 * DAY }));
    client.throw404OnlyFor = '1000';
    const recent: GmailMessage = { id: 'live', historyId: '1004', internalDate: NOW - 30 * 60 * 1000, labelIds: ['INBOX'], payload: { id: 'live' } };
    client.messages.set('live', recent);
    client.listResult = { messages: [{ id: 'live' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1005',
      records: [
        {
          messagesAdded: [{ id: 'live' }],
          messagesDeleted: [{ id: 'ghost' }],
          labelsChanged: [],
        },
      ],
    };
    const result = await mail.sync(CTX);
    expect(result.deleted).toBe(1);
    expect(await store.getItem('tenant-1', 'mail', 'ghost')).toBeUndefined();
    // No history record names 'old', and the pull never reaches
    // back to its era — it stays for the retention ceilings.
    expect(await store.getItem('tenant-1', 'mail', 'old')).toBeDefined();
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeDefined();
  });

  it('with no stored historyId, the first sync is a re-baseline through the one-hour anchor', async () => {
    const { client, coordinator, mail } = setup();
    const first: GmailMessage = { id: 'first', historyId: '1001', internalDate: NOW, labelIds: ['INBOX'], payload: { id: 'first' } };
    client.messages.set('first', first);
    client.listResult = { messages: [{ id: 'first' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1001',
      records: [{ messagesAdded: [{ id: 'first' }], messagesDeleted: [], labelsChanged: [] }],
    };
    const result = await mail.sync(CTX);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(1);
    expect(result.skip?.reason).toBe('reset');
    expect(result.skip?.oldHistoryId).toBeUndefined();
    expect(client.historyStarts).toEqual(['1000']);
    expect((await coordinator.getCursors()).historyId).toBe('1001');
  });
});

describe('mail tombstoning (per-message 404 at fetch)', () => {
  it('a 404 mid-window does not block the sync: the cursor advances and the rest of the window applies', async () => {
    // The Dec 3, 2026 poison-message block, as a regression test:
    // one ID in the history window was expunged before the fetch,
    // its 404 aborted every sync before the cursor could advance,
    // and the account replayed the same window 3,095 times.
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    client.messages.set('live', msg('live'));
    client.notFoundIds.add('poison');
    client.historyResult = {
      historyId: '1005',
      records: [
        {
          messagesAdded: [{ id: 'live' }, { id: 'poison' }],
          messagesDeleted: [],
          labelsChanged: [],
        },
      ],
    };
    const result = await mail.sync(CTX);
    expect(result.upserted).toBe(1);
    expect(result.tombstonedIds).toEqual(['poison']);
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeDefined();
    expect((await coordinator.getCursors()).historyId).toBe('1005');
    const signals = await coordinator.getSignals();
    expect(signals.lastSuccessfulSyncAt).toBe(NOW);
    expect(signals.consecutiveFailures).toBe(0);
  });

  it('the tombstoned ID is treated as deleted: a cached copy leaves the store and the window, and the tombstone is recorded', async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const cached = makeItem('mail', { id: 'poison' });
    await store.putItem('tenant-1', cached);
    await coordinator.applyChange({ kind: 'update', item: cached });
    // A label change names the cached message; by fetch time it has
    // been expunged, so the source 404s it.
    client.notFoundIds.add('poison');
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: [], messagesDeleted: [], labelsChanged: [{ id: 'poison' }] }],
    };
    const result = await mail.sync(CTX);
    expect(result.upserted).toBe(0);
    expect(result.deleted).toBe(1);
    expect(result.tombstonedIds).toEqual(['poison']);
    expect(await store.getItem('tenant-1', 'mail', 'poison')).toBeUndefined();
    expect((await coordinator.getWindow('mail')).find((i) => i.id === 'poison')).toBeUndefined();
    // The ID is on the record — identifiable after the fact.
    expect(await coordinator.getTombstones()).toEqual([{ id: 'poison', at: NOW }]);
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });

  it('a reset pull tombstones a message that 404s at fetch: its cached copy is deleted', async () => {
    const { client, store, coordinator, mail } = setup();
    await store.putItem('tenant-1', makeItem('mail', { id: 'poison', sourceCreatedAt: NOW - DAY }));
    const live: GmailMessage = { id: 'live', historyId: '1004', internalDate: NOW - 30 * 60 * 1000, labelIds: ['INBOX'], payload: { id: 'live' } };
    client.messages.set('live', live);
    client.notFoundIds.add('poison');
    client.listResult = { messages: [{ id: 'live' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1005',
      records: [
        {
          messagesAdded: [{ id: 'live' }, { id: 'poison' }],
          messagesDeleted: [],
          labelsChanged: [],
        },
      ],
    };
    const result = await mail.sync(CTX);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(1);
    expect(result.deleted).toBe(1);
    expect(result.tombstonedIds).toEqual(['poison']);
    expect(await store.getItem('tenant-1', 'mail', 'poison')).toBeUndefined();
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeDefined();
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });

  it('a non-404 fetch failure still aborts the sync: nothing applies and the cursor does not advance', async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    client.messages.set('live', msg('live'));
    client.fetchError = new Error('Gmail API getMessage failed with status 500');
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: [{ id: 'live' }], messagesDeleted: [], labelsChanged: [] }],
    };
    await expect(mail.sync(CTX)).rejects.toThrow('500');
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeUndefined();
    expect((await coordinator.getCursors()).historyId).toBe('1000');
    expect(await coordinator.getTombstones()).toEqual([]);
  });
});

describe('one-hour pull cap', () => {
  /** A setup whose clock moves: coordinator and module share it. */
  function clockSetup(startAt: number) {
    let t = startAt;
    const client = new FakeGmail();
    const store = new InMemoryTenantStore();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => t);
    const mail = new MailModule({ client, store, coordinator, topicName: 'projects/x/topics/mail', now: () => t });
    return {
      client,
      store,
      coordinator,
      mail,
      setNow: (v: number) => {
        t = v;
      },
    };
  }

  function windowMsg(id: string, historyId: string, internalDate: number): GmailMessage {
    return { id, historyId, internalDate, labelIds: ['INBOX'], payload: { id } };
  }

  it('a stale cursor (position older than one hour) re-anchors and pulls only the last hour', async () => {
    const { client, coordinator, mail, setNow } = clockSetup(NOW - 2 * HOUR);
    // The cursor was written two hours ago, at position 1000.
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    setNow(NOW);
    // The last hour's mail, newest first: the earliest arrived 30
    // minutes ago at history position 1004 → anchor 1003.
    client.messages.set('earliest', windowMsg('earliest', '1004', NOW - 30 * 60 * 1000));
    client.messages.set('newer', windowMsg('newer', '1007', NOW - 10 * 60 * 1000));
    client.listResult = { messages: [{ id: 'newer' }, { id: 'earliest' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1010',
      records: [
        {
          messagesAdded: [{ id: 'earliest' }, { id: 'newer' }],
          messagesDeleted: [],
          labelsChanged: [],
        },
      ],
    };
    const result = await mail.sync(CTX);
    // No pull from the stale cursor: the only history call starts
    // at the anchor.
    expect(client.historyStarts).toEqual(['1003']);
    expect(client.listQueries).toEqual([anchorQueryFor(NOW - HOUR)]);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(2);
    expect(result.skip).toEqual({
      reason: 'stale-cursor',
      oldHistoryId: '1000',
      newHistoryId: '1003',
      windowStart: NOW - HOUR,
      windowEnd: NOW,
    });
    expect((await coordinator.getCursors()).historyId).toBe('1010');
  });

  it('a sub-hour cursor pulls normally with no re-anchor', async () => {
    const { client, coordinator, mail, setNow } = clockSetup(NOW - 30 * 60 * 1000);
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    setNow(NOW);
    client.messages.set('x', msg('x'));
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: [{ id: 'x' }], messagesDeleted: [], labelsChanged: [] }],
    };
    const result = await mail.sync(CTX);
    expect(client.historyStarts).toEqual(['1000']);
    expect(client.listQueries).toEqual([]);
    expect(result.rebaselined).toBe(false);
    expect(result.skip).toBeUndefined();
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });

  it('a pre-stamp cursor is adopted as current on first sync — stamped, pulled normally, never re-anchored', async () => {
    // A cursor stored before cursor stamps shipped (e.g. set by
    // the operator re-baseline just before this code deployed)
    // has no stamp. The first sync adopts it as current and
    // stamps it; it does NOT treat it as stale.
    const storage = new MemoryStorage();
    await storage.put('cursors', { historyId: '1000' });
    const client = new FakeGmail();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', storage, () => NOW);
    const mail = new MailModule({
      client,
      store: new InMemoryTenantStore(),
      coordinator,
      topicName: 'projects/x/topics/mail',
      now: () => NOW,
    });
    client.historyResult = { records: [], historyId: '1001' };
    const result = await mail.sync(CTX);
    expect(client.historyStarts).toEqual(['1000']);
    expect(client.listQueries).toEqual([]);
    expect(result.rebaselined).toBe(false);
    expect(await coordinator.getHistoryIdAt()).toBe(NOW);
  });

  it('an empty last hour anchors the reset to the current profile historyId', async () => {
    const { client, coordinator, mail } = setup();
    client.listResult = { messages: [], historyId: '2000' };
    client.profileHistoryIdResult = '3000';
    client.historyResult = { records: [], historyId: '3000' };
    const result = await mail.sync(CTX);
    expect(client.profileHistoryIdCalls).toBe(1);
    expect(client.historyStarts).toEqual(['3000']);
    expect(result.rebaselined).toBe(true);
    expect(result.skip?.newHistoryId).toBe('3000');
    expect((await coordinator.getCursors()).historyId).toBe('3000');
  });

  it('a reset never lands the cursor older than one hour', async () => {
    const { client, store, coordinator, mail } = setup();
    // The mailbox holds a message from two hours ago (position
    // 900) and one from 30 minutes ago (position 1004). The
    // window listing — bounded by the after: query — returns
    // only the in-window message, so the anchor derives from it:
    // 1003, inside the hour. The pull must begin there, never at
    // or below the two-hour-old position.
    client.messages.set('recent', windowMsg('recent', '1004', NOW - 30 * 60 * 1000));
    client.messages.set('old', windowMsg('old', '900', NOW - 2 * HOUR));
    client.listResult = { messages: [{ id: 'recent' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: [{ id: 'recent' }], messagesDeleted: [], labelsChanged: [] }],
    };
    const result = await mail.sync(CTX);
    expect(client.listQueries).toEqual([anchorQueryFor(NOW - HOUR)]);
    expect(client.historyStarts).toEqual(['1003']);
    expect(result.skip?.windowStart).toBe(NOW - HOUR);
    expect(result.skip?.windowEnd).toBe(NOW);
    expect(result.skip!.windowEnd - result.skip!.windowStart).toBe(HOUR);
    expect(await store.getItem('tenant-1', 'mail', 'recent')).toBeDefined();
    expect(await store.getItem('tenant-1', 'mail', 'old')).toBeUndefined();
    expect((await coordinator.getCursors()).historyId).toBe('1005');
  });
});

describe('fetch throttling', () => {
  it('mapWithConcurrency never runs more than the cap in flight', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    const items = Array.from({ length: 50 }, (_, i) => i);
    const results = await mapWithConcurrency(items, MAX_FETCH_CONCURRENCY, async (n) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 1));
      inFlight--;
      return n * 2;
    });
    expect(maxInFlight).toBeLessThanOrEqual(MAX_FETCH_CONCURRENCY);
    expect(results).toEqual(items.map((n) => n * 2));
  });
});

describe('mail fetch concurrency (§3.1 cap counts HTTP requests)', () => {
  it('a re-anchored (reset) pull never has more than MAX_FETCH_CONCURRENCY fetches in flight', async () => {
    // Regression (Nov 30, 2026): fetches were chunked into batches
    // of the cap and the batches run concurrently under the same
    // cap — cap² (100) requests in flight, tripping Gmail's
    // per-user burst quota (403 on the first fetch wave). The
    // re-anchored pull fetches through the same apply path as an
    // incremental sync, so the cap must hold there too.
    const { client, mail } = setup();
    const ids = Array.from({ length: 40 }, (_, i) => `m${i}`);
    const anchorMsg: GmailMessage = { id: 'anchor', historyId: '1004', internalDate: NOW - 30 * 60 * 1000, labelIds: ['INBOX'], payload: { id: 'anchor' } };
    client.messages.set('anchor', anchorMsg);
    client.listResult = { messages: [{ id: 'anchor' }], historyId: '2000' };
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: ids.map((id) => ({ id })), messagesDeleted: [], labelsChanged: [] }],
    };
    // Model the real client: one HTTP request per id, all ids in a
    // single getMessages call in flight at once (Promise.all).
    let httpInFlight = 0;
    let maxHttpInFlight = 0;
    const baseGet = client.getMessages.bind(client);
    client.getMessages = async (requested: string[]) => {
      httpInFlight += requested.length;
      maxHttpInFlight = Math.max(maxHttpInFlight, httpInFlight);
      await new Promise((r) => setTimeout(r, 5));
      httpInFlight -= requested.length;
      return baseGet(requested);
    };
    for (const id of ids) client.messages.set(id, msg(id));
    const result = await mail.sync(CTX);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(40);
    expect(maxHttpInFlight).toBeLessThanOrEqual(MAX_FETCH_CONCURRENCY);
  });

  it('an incremental sync never has more than MAX_FETCH_CONCURRENCY fetches in flight', async () => {
    const { client, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '1000' });
    const ids = Array.from({ length: 40 }, (_, i) => `n${i}`);
    client.historyResult = {
      historyId: '1005',
      records: [{ messagesAdded: ids.map((id) => ({ id })), messagesDeleted: [], labelsChanged: [] }],
    };
    let httpInFlight = 0;
    let maxHttpInFlight = 0;
    const baseGet = client.getMessages.bind(client);
    client.getMessages = async (requested: string[]) => {
      httpInFlight += requested.length;
      maxHttpInFlight = Math.max(maxHttpInFlight, httpInFlight);
      await new Promise((r) => setTimeout(r, 5));
      httpInFlight -= requested.length;
      return baseGet(requested);
    };
    for (const id of ids) client.messages.set(id, msg(id));
    const result = await mail.sync(CTX);
    expect(result.upserted).toBe(40);
    expect(maxHttpInFlight).toBeLessThanOrEqual(MAX_FETCH_CONCURRENCY);
  });
});
