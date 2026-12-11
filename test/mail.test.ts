import { describe, expect, it } from 'vitest';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { MailModule, REBASELINE_QUERY } from '../src/feeds/mail/mail.js';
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
const CTX = { tenantId: 'tenant-1', accountId: 'sub-123' };

class FakeGmail implements GmailClient {
  watchCalls: string[] = [];
  listQueries: string[] = [];
  watchResult: WatchState = { historyId: '1000', expiration: NOW + 7 * DAY };
  historyResult: { records: HistoryRecord[]; historyId: string } = { records: [], historyId: '1001' };
  listResult: { messages: { id: string }[]; historyId: string } = { messages: [], historyId: '2000' };
  throw404 = false;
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
    if (this.throw404) throw new HistoryNotFoundError(startHistoryId);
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

  it('a stale historyId (404) triggers a bounded re-baseline over newer_than:30d', async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: 'stale' });
    client.throw404 = true;
    client.messages.set('live', msg('live'));
    client.listResult = { messages: [{ id: 'live' }], historyId: '2000' };
    const result = await mail.sync(CTX);
    expect(client.listQueries).toEqual([REBASELINE_QUERY]);
    expect(REBASELINE_QUERY).toBe('newer_than:30d');
    expect(result.rebaselined).toBe(true);
    expect((await coordinator.getCursors()).historyId).toBe('2000');
  });

  it('re-baseline deletes in-window ghosts but keeps out-of-window items', async () => {
    const { client, store, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: 'stale' });
    await store.putItem('tenant-1', makeItem('mail', { id: 'ghost', sourceCreatedAt: NOW - DAY }));
    await store.putItem('tenant-1', makeItem('mail', { id: 'old', sourceCreatedAt: NOW - 40 * DAY }));
    client.throw404 = true;
    client.messages.set('live', msg('live'));
    client.listResult = { messages: [{ id: 'live' }], historyId: '2000' };
    const result = await mail.sync(CTX);
    expect(result.deleted).toBe(1);
    expect(await store.getItem('tenant-1', 'mail', 'ghost')).toBeUndefined();
    expect(await store.getItem('tenant-1', 'mail', 'old')).toBeDefined();
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeDefined();
  });

  it('with no stored historyId, the first sync is a re-baseline', async () => {
    const { client, mail } = setup();
    client.messages.set('first', msg('first'));
    client.listResult = { messages: [{ id: 'first' }], historyId: '2000' };
    const result = await mail.sync(CTX);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(1);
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

  it('a re-baseline tombstones a listed message that 404s at fetch: its cached in-window copy is deleted', async () => {
    const { client, store, coordinator, mail } = setup();
    await store.putItem('tenant-1', makeItem('mail', { id: 'poison', sourceCreatedAt: NOW - DAY }));
    client.messages.set('live', msg('live'));
    client.notFoundIds.add('poison');
    client.listResult = { messages: [{ id: 'live' }, { id: 'poison' }], historyId: '2000' };
    const result = await mail.sync(CTX);
    expect(result.rebaselined).toBe(true);
    expect(result.upserted).toBe(1);
    expect(result.deleted).toBe(1);
    expect(result.tombstonedIds).toEqual(['poison']);
    expect(await store.getItem('tenant-1', 'mail', 'poison')).toBeUndefined();
    expect(await store.getItem('tenant-1', 'mail', 'live')).toBeDefined();
    expect((await coordinator.getCursors()).historyId).toBe('2000');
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
  it('a re-baseline never has more than MAX_FETCH_CONCURRENCY fetches in flight', async () => {
    // Regression (Nov 30, 2026): fetches were chunked into batches
    // of the cap and the batches run concurrently under the same
    // cap — cap² (100) requests in flight, tripping Gmail's
    // per-user burst quota (403 on the first fetch wave).
    const { client, mail } = setup();
    const ids = Array.from({ length: 40 }, (_, i) => `m${i}`);
    client.listResult = { messages: ids.map((id) => ({ id })), historyId: '2000' };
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
