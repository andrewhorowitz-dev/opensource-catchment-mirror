import { describe, expect, it } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { ReadContractError, somethingWorse, workInProgress } from '../src/core/errors.js';
import { StreamReadService, type StreamSink } from '../src/core/stream-read.js';
import { streamReadResponse } from '../src/core/stream-response.js';
import type { CachedItem } from '../src/core/types.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import type { CollectorConfig, CollectorEnv } from '../src/host/config.js';
import { handleRead, handleReadStream } from '../src/host/reader.js';
import { issueReaderKey, MemoryReaderKeyStore } from '../src/host/reader-keys.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import { makeItem, NOW } from './helpers.js';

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

function collectSink() {
  const items: CachedItem[] = [];
  let keepalives = 0;
  const sink: StreamSink = {
    item: (i) => {
      items.push(i);
    },
    keepalive: () => {
      keepalives++;
    },
  };
  return { sink, items, keepaliveCount: () => keepalives };
}

function setupCoordinator(now: () => number) {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), now);
}

describe('streaming read — watermark delivery (§11.1)', () => {
  it('delivers items created or updated after the watermark; older items stay out', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'old', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW - 2000 }),
    });
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'created-after', sourceCreatedAt: NOW - 500, sourceUpdatedAt: NOW - 500 }),
    });
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'updated-after', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW - 100 }),
    });
    await coordinator.recordSyncSuccess();
    let fills = 0;
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {
        fills++;
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const { watermark } = await reader.stream('mail', NOW - 1000, sink);
    expect(items.map((i) => i.id)).toEqual(['created-after', 'updated-after']);
    expect(watermark).toBe(NOW - 100);
    expect(fills).toBe(0);
  });

  it('delivers a calendar tombstone after the watermark, payload content-free', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('calendar', {
        id: 'cal-primary:ev-1',
        sourceCreatedAt: NOW - 9000,
        sourceUpdatedAt: NOW - 5000,
        payload: { id: 'ev-1', calendarId: 'cal-primary', summary: 'Long gone', status: 'confirmed' },
      }),
    });
    // The tombstone shape src/feeds/calendar builds (tombstonePayload):
    // id, calendarId, status, updated — no summary, no times, no content.
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('calendar', {
        id: 'cal-primary:ev-9',
        sourceCreatedAt: NOW - 8000,
        sourceUpdatedAt: NOW - 100,
        payload: { id: 'ev-9', calendarId: 'cal-primary', status: 'cancelled', updated: NOW - 100 },
      }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    await reader.stream('calendar', NOW - 1000, sink);
    expect(items.map((i) => i.id)).toEqual(['cal-primary:ev-9']);
    const payload = items[0]!.payload as Record<string, unknown>;
    expect(payload.status).toBe('cancelled');
    expect(payload).not.toHaveProperty('summary');
    expect(payload).not.toHaveProperty('start');
    expect(payload).not.toHaveProperty('end');
  });

  it('streams what the cache holds first, then the fill’s items as they land', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'cached-1', sourceUpdatedAt: NOW - 100 }),
    });
    let fills = 0;
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {
        fills++;
        await coordinator.applyChange({
          kind: 'create',
          item: makeItem('mail', { id: 'filled-1', sourceUpdatedAt: NOW - 50 }),
        });
        await coordinator.recordSyncSuccess();
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink, items } = collectSink();
    const { watermark } = await reader.stream('mail', 0, sink);
    expect(items.map((i) => i.id)).toEqual(['cached-1', 'filled-1']);
    expect(watermark).toBe(NOW - 50);
    expect(fills).toBe(1);
  });

  it('the done watermark makes the next stream return only newer items', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'a', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW - 300 }),
    });
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'b', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW - 100 }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const first = collectSink();
    const { watermark } = await reader.stream('mail', 0, first.sink);
    expect(first.items.map((i) => i.id)).toEqual(['a', 'b']);
    expect(watermark).toBe(NOW - 100);

    // After the first stream: 'a' is updated (newer than the
    // watermark); 'd' lands in the cache but was updated BEFORE the
    // watermark — the watermark discipline leaves it out.
    await coordinator.applyChange({
      kind: 'update',
      item: makeItem('mail', { id: 'a', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW + 5000 }),
    });
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'd', sourceCreatedAt: NOW - 9000, sourceUpdatedAt: NOW - 200 }),
    });
    const second = collectSink();
    const again = await reader.stream('mail', watermark, second.sink);
    expect(second.items.map((i) => i.id)).toEqual(['a']);
    expect(again.watermark).toBe(NOW + 5000);
  });

  it('serves mail and calendar feeds, each only its own items', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'm1', sourceUpdatedAt: NOW - 100 }),
    });
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('calendar', { id: 'cal-primary:ev-1', sourceUpdatedAt: NOW - 200 }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    const mail = collectSink();
    await reader.stream('mail', 0, mail.sink);
    expect(mail.items.map((i) => i.id)).toEqual(['m1']);
    const calendar = collectSink();
    await reader.stream('calendar', 0, calendar.sink);
    expect(calendar.items.map((i) => i.id)).toEqual(['cal-primary:ev-1']);
  });

  it('keepalives beat while a fill is in flight and nothing has landed', async () => {
    let t = NOW;
    const coordinator = setupCoordinator(() => t);
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {
        await new Promise((r) => setTimeout(r, 30));
        await coordinator.applyChange({
          kind: 'create',
          item: makeItem('mail', { id: 'slow', sourceUpdatedAt: NOW - 10 }),
        });
        await coordinator.recordSyncSuccess();
      },
      timeoutMs: 5000,
      pollMs: 50,
      now: () => t,
      sleep: async (ms: number) => {
        t += ms;
        await new Promise((r) => setTimeout(r, 0));
      },
    });
    const { sink, items, keepaliveCount } = collectSink();
    await reader.stream('mail', 0, sink);
    expect(items.map((i) => i.id)).toEqual(['slow']);
    expect(keepaliveCount()).toBeGreaterThan(0);
  });

  it('a failed fill ends the stream in SOMETHING_WORSE, never a done', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {
        throw new Error('upstream exploded');
      },
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    await expect(reader.stream('mail', 0, sink)).rejects.toMatchObject({
      name: 'ReadContractError',
      code: 'SOMETHING_WORSE',
    });
  });

  it('a fill that never lands times out as WORK_IN_PROGRESS', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    const reader = new StreamReadService({
      coordinator,
      fill: () => new Promise<void>(() => {}), // never resolves
      timeoutMs: 200,
      pollMs: 50,
      sleep: clock.sleep,
      now: clock.now,
    });
    const { sink } = collectSink();
    await expect(reader.stream('mail', 0, sink)).rejects.toMatchObject({
      name: 'ReadContractError',
      code: 'WORK_IN_PROGRESS',
    });
  });

  it('a down feed refuses before streaming: preflight and stream both throw SOMETHING_WORSE', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.recordSyncFailure({ error: new Error('x') });
    await coordinator.recordSyncFailure({ error: new Error('x') });
    await coordinator.recordSyncFailure({ error: new Error('x') });
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
    });
    await expect(reader.preflight('mail')).rejects.toBeInstanceOf(ReadContractError);
    await expect(reader.preflight('mail')).rejects.toMatchObject({ code: 'SOMETHING_WORSE' });
    const { sink, items } = collectSink();
    await expect(reader.stream('mail', 0, sink)).rejects.toMatchObject({ code: 'SOMETHING_WORSE' });
    expect(items).toEqual([]);
  });
});

describe('streaming read — SSE framing (§11.1)', () => {
  it('items stream as item events, then a terminal done carries the watermark', async () => {
    const res = streamReadResponse(async (sink) => {
      await sink.item(makeItem('mail', { id: 'm1' }));
      await sink.keepalive();
      await sink.item(makeItem('mail', { id: 'm2' }));
      return { watermark: 4242 };
    });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    const text = await res.text();
    const itemAt = text.indexOf('event: item');
    const doneAt = text.indexOf('event: done');
    expect(itemAt).toBeGreaterThanOrEqual(0);
    expect(text).toContain('"id":"m1"');
    expect(text).toContain('"id":"m2"');
    expect(text).toContain(': keepalive');
    expect(doneAt).toBeGreaterThan(itemAt);
    expect(text).toContain('"kind":"done"');
    expect(text).toContain('"watermark":4242');
  });

  it('an error after the stream opens is an error event — never a silent close, never a done', async () => {
    const res = streamReadResponse(async (sink) => {
      await sink.item(makeItem('mail', { id: 'm1' }));
      throw somethingWorse('fill exploded');
    });
    const text = await res.text();
    expect(text).toContain('event: item');
    expect(text).toContain('"id":"m1"');
    const errorAt = text.indexOf('event: error');
    expect(errorAt).toBeGreaterThan(text.indexOf('event: item'));
    expect(text).toContain('"code":"SOMETHING_WORSE"');
    expect(text).not.toContain('event: done');
  });

  it('a WORK_IN_PROGRESS throw surfaces as the terminal error event with its code preserved', async () => {
    const res = streamReadResponse(async () => {
      throw workInProgress('fill still in flight');
    });
    const text = await res.text();
    expect(text).toContain('event: error');
    expect(text).toContain('"code":"WORK_IN_PROGRESS"');
    expect(text).not.toContain('event: done');
    expect(text).not.toContain('event: item');
  });
});

const TENANT = 'andrew';

function cfg(ingestionEnabled = true): CollectorConfig {
  return {
    tenantId: TENANT,
    projectNumber: '433340300416',
    projectId: 'catchment-mirror-test',
    oauthClientId: 'client',
    topicId: 'cm-gmail-events',
    firestoreLocation: 'nam5',
    hostname: 'collector.invalid',
    serviceAccounts: {
      ingestWriter: 'cm-ingest-writer@x.iam.gserviceaccount.com',
      reader: 'cm-reader@x.iam.gserviceaccount.com',
      pubsubPush: 'cm-pubsub-push@x.iam.gserviceaccount.com',
    },
    ingestionEnabled,
    mailState: 'on',
    calendarState: 'off',
    collation: DEFAULT_COLLATION_POLICY,
    cursorMaxAgeMs: 60 * 60 * 1000,
    pullBatchSize: 50,
    pullMaxRecords: 150,
    pullSubBatchPauseMs: 1000,
    httpTimeoutMs: 10_000,
    mailRetentionMs: 30 * 24 * 60 * 60 * 1000,
    calendarRetentionMs: 7 * 24 * 60 * 60 * 1000,
    calendarWindowBackMs: 30 * 24 * 60 * 60 * 1000,
    calendarWindowForwardMs: 30 * 24 * 60 * 60 * 1000,
    calendarIds: [],
  };
}

function streamRequest(key: string | undefined, body: unknown): Request {
  return new Request('https://collector.invalid/read/stream', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(key ? { authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify(body),
  });
}

const SSE_BODY =
  'event: item\ndata: {"id":"m1"}\n\nevent: done\ndata: {"kind":"done","watermark":5}\n\n';

function streamStub() {
  return () => ({
    async fetch() {
      return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
    },
  });
}

describe('handleReadStream (§11.1 mapping)', () => {
  async function setup(accountStub: unknown, ingestionEnabled = true) {
    const store = new MemoryReaderKeyStore();
    const { key } = await issueReaderKey(store, TENANT, 'digest');
    return {
      key,
      deps: {
        cfg: cfg(ingestionEnabled),
        readerKeyStore: store,
        tenantIds: [TENANT],
        accountStub,
      },
    };
  }

  it('no key and wrong key fail identically to /read: one 401, no oracle', async () => {
    const { deps } = await setup(streamStub());
    const noKey = await handleReadStream(
      streamRequest(undefined, { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(noKey.status).toBe(401);
    await expect(noKey.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    const wrongKey = await handleReadStream(
      streamRequest('not-the-key', { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(wrongKey.status).toBe(401);
    await expect(wrongKey.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('closed cache (ingestion off) refuses as SOMETHING_WORSE before any stream opens', async () => {
    const { key, deps } = await setup(streamStub(), false);
    const res = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(res.status).toBe(503);
    expect(res.headers.get('content-type')).not.toContain('text/event-stream');
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });

  it('a stream answer passes through untouched: status, content type, events', async () => {
    const { key, deps } = await setup(streamStub());
    const res = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    await expect(res.text()).resolves.toBe(SSE_BODY);
  });

  it('forwards feed and watermark to the account Object; calendar is served the same way', async () => {
    const seen: { input: string; body: unknown }[] = [];
    const capturing = () => ({
      async fetch(input: string, init?: RequestInit) {
        seen.push({ input, body: JSON.parse(String(init?.body ?? '{}')) });
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { key, deps } = await setup(capturing);
    const res = await handleReadStream(
      streamRequest(key, { feed: 'calendar', accountId: 'sub-1', since: 4242 }),
      deps as never,
    );
    expect(res.status).toBe(200);
    expect(seen).toEqual([{ input: 'https://do/read/stream', body: { feed: 'calendar', since: 4242 } }]);
  });

  it('forwards follow to the account Object only when the caller asked for it', async () => {
    const seen: { body: unknown }[] = [];
    const capturing = () => ({
      async fetch(_input: string, init?: RequestInit) {
        seen.push({ body: JSON.parse(String(init?.body ?? '{}')) });
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { key, deps } = await setup(capturing);
    const res = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 5, follow: true }),
      deps as never,
    );
    expect(res.status).toBe(200);
    await res.text();
    expect(seen).toEqual([{ body: { feed: 'mail', since: 5, follow: true } }]);
  });

  it('forwards thin to the account Object only when the caller asked for it', async () => {
    const seen: { body: unknown }[] = [];
    const capturing = () => ({
      async fetch(_input: string, init?: RequestInit) {
        seen.push({ body: JSON.parse(String(init?.body ?? '{}')) });
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { key, deps } = await setup(capturing);
    const res = await handleReadStream(
      streamRequest(key, { feed: 'calendar', accountId: 'sub-1', since: 5, thin: true }),
      deps as never,
    );
    expect(res.status).toBe(200);
    await res.text();
    expect(seen).toEqual([{ body: { feed: 'calendar', since: 5, thin: true } }]);
  });

  it('a pre-stream Object refusal maps to the plain 503 contract, never a stream', async () => {
    const refusing = () => ({
      async fetch() {
        return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
      },
    });
    const { key, deps } = await setup(refusing);
    const res = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(res.status).toBe(503);
    expect(res.headers.get('content-type')).not.toContain('text/event-stream');
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });

  it('missing feed or accountId is a 400, like /read', async () => {
    const { key, deps } = await setup(streamStub());
    const res = await handleReadStream(streamRequest(key, { feed: 'mail' }), deps as never);
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'BAD_REQUEST' });
  });
});

describe('the /read contract is unchanged beside the stream (§11)', () => {
  it('handleRead still answers the full window — no watermark, no filtering', async () => {
    const store = new MemoryReaderKeyStore();
    const { key } = await issueReaderKey(store, TENANT, 'digest');
    const items = [
      { id: 'ancient', sourceUpdatedAt: 1 },
      { id: 'recent', sourceUpdatedAt: NOW },
    ];
    const deps = {
      cfg: cfg(),
      readerKeyStore: store,
      tenantIds: [TENANT],
      accountStub: () => ({
        async fetch() {
          return Response.json({ kind: 'answer', items });
        },
      }),
    };
    const res = await handleRead(
      new Request('https://collector.invalid/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
        body: JSON.stringify({ feed: 'mail', accountId: 'sub-1' }),
      }),
      deps as never,
    );
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ kind: 'answer', items });
  });
});

// ---------------------------------------------------------------------------
// End to end: the real Worker + the real account Object, fakes only at
// the Google boundary (the test/worker.test.ts harness shape).
// ---------------------------------------------------------------------------

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const EMAIL = 'fourpshot@gmail.com';
const SUB = 'sub-1';
const E2E_NOW = Date.now();

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest(params) {
    if (params.grant_type === 'refresh_token') return { access_token: 'at-1', expires_in: 3600 };
    return {
      access_token: 'at-1',
      refresh_token: 'rt-1',
      expires_in: 3600,
      scope:
        'openid email https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly',
    };
  },
  async userinfo() {
    return { sub: SUB, email: EMAIL, email_verified: true };
  },
};

function gmailMessage(id: string, subject: string, at: number, historyId: string) {
  return {
    id,
    historyId,
    internalDate: String(at),
    labelIds: ['INBOX', 'UNREAD'],
    payload: {
      headers: [
        { name: 'Subject', value: subject },
        { name: 'From', value: 'Sender <s@example.com>' },
      ],
    },
  };
}

function makeGmailFetch() {
  let historyServed = false;
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (url.endsWith('/users/me/watch')) return json({ historyId: '100', expiration: String(E2E_NOW + 7 * 86400_000) });
    if (url.endsWith('/users/me/stop')) return json({});
    if (url.includes('/users/me/history')) {
      const start = new URL(url).searchParams.get('startHistoryId');
      if (start === '99') {
        return json({ history: [{ id: '100', messagesAdded: [{ message: { id: 'msg-1' } }] }], historyId: '100' });
      }
      if (!historyServed) {
        historyServed = true;
        return json({ history: [{ id: '101', messagesAdded: [{ message: { id: 'msg-2' } }] }], historyId: '101' });
      }
      return json({ history: [], historyId: '101' });
    }
    if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'msg-1' }] });
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 1 });
    if (url.includes('/users/me/messages/msg-1')) return json(gmailMessage('msg-1', 'Baseline', E2E_NOW - 1000, '100'));
    if (url.includes('/users/me/messages/msg-2')) return json(gmailMessage('msg-2', 'Pushed', E2E_NOW, '101'));
    return json({ error: 'not found' }, 404);
  }) as typeof fetch;
  return fetchFn;
}

function makeCalendarFetch() {
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    if (url.includes('/channels/stop')) return new Response(null, { status: 204 });
    if (url.includes('/events/watch')) {
      return json({ resourceId: 'res-cal', expiration: String(E2E_NOW + 30 * 86400_000) });
    }
    if (url.includes('/calendarList')) {
      return json({ items: [{ id: 'cal-primary', primary: true, summary: 'Main' }] });
    }
    if (url.includes('/calendars/cal-primary/events')) {
      if (url.includes('syncToken=')) return json({ items: [], nextSyncToken: 'ctok-2' });
      return json({
        items: [
          {
            id: 'ev-1',
            status: 'confirmed',
            summary: 'Team standup',
            created: new Date(E2E_NOW - 1000).toISOString(),
            updated: new Date(E2E_NOW - 1000).toISOString(),
            start: { dateTime: new Date(E2E_NOW + 3600_000).toISOString() },
            end: { dateTime: new Date(E2E_NOW + 2 * 3600_000).toISOString() },
          },
        ],
        nextSyncToken: 'ctok-1',
      });
    }
    return json({ items: [] });
  }) as typeof fetch;
  return fetchFn;
}

class FakeStorage {
  private readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string, value: unknown): Promise<void> {
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(): Promise<void> {}
  async getAlarm(): Promise<number | null> {
    return null;
  }
}

function makeNamespace(env: CoordinatorEnv) {
  const instances = new Map<string, AccountSyncDO>();
  const namespace = {
    idFromName(name: string) {
      return { name };
    },
    get(id: { name: string }) {
      let instance = instances.get(id.name);
      if (!instance) {
        const state = { id, storage: new FakeStorage() } as never;
        instance = new AccountSyncDO(state, env);
        instances.set(id.name, instance);
      }
      const bound = instance;
      return {
        async fetch(input: string, init?: RequestInit): Promise<Response> {
          return bound.fetch(new Request(input, init));
        },
      };
    },
  };
  const fireAlarm = async (name: string) => {
    const instance = instances.get(name);
    if (!instance) throw new Error(`no DO instance for ${name}`);
    await instance.alarm();
  };
  return { namespace, fireAlarm };
}

async function e2eSetup(extraEnv: Partial<CoordinatorEnv> = {}) {
  const stores: MemoryStores = createMemoryStores();
  const doEnv: CoordinatorEnv = {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_OPERATOR_KEY: 'operator-secret',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    CM_COLLATE_FLOOR_SECONDS: '0',
    ...extraEnv,
    __test: { stores, oauthHttp, gmailFetch: makeGmailFetch(), calendarFetch: makeCalendarFetch() },
  };
  const { namespace, fireAlarm } = makeNamespace(doEnv);
  const env: CollectorEnv = { ...doEnv, ACCOUNT_SYNC: namespace as never };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    oauthHttp,
    knownEmails: [EMAIL],
    verifier: {
      async verify(authorization) {
        if (!authorization) throw new Error('missing');
        return { email: 'cm-pubsub-push@catchment-mirror-test.iam.gserviceaccount.com' };
      },
    },
  });
  const runAlarm = () => fireAlarm(`${TENANT}:${SUB}`);
  const { key: readerKey } = await issueReaderKey(stores.readerKeyStore, TENANT, 'test-reader');
  return { stores, env, handlers, runAlarm, readerKey };
}

async function e2eBind(ctx: Awaited<ReturnType<typeof e2eSetup>>) {
  const invite = await new InviteCodec(KEK).issue(EMAIL, TENANT);
  const start = await ctx.handlers.fetch(
    new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
    ctx.env,
  );
  expect(start.status).toBe(302);
  const authorizeUrl = start.headers.get('location') as string;
  const state = new URL(authorizeUrl).searchParams.get('state') as string;
  const callback = await ctx.handlers.fetch(
    new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
    ctx.env,
  );
  expect(callback.status).toBe(200);
  const page = await callback.text();
  const confirmToken = /name="confirmToken" value="([^"]+)"/.exec(page)?.[1] as string;
  const form = new FormData();
  form.set('accountId', SUB);
  form.set('confirmToken', confirmToken);
  form.set('sharedAccount', 'no');
  const confirm = await ctx.handlers.fetch(
    new Request('https://collector.example.com/connect/confirm', { method: 'POST', body: form }),
    ctx.env,
  );
  expect(confirm.status).toBe(200);
  expect((await ctx.stores.registry.getAccount(TENANT, SUB))?.status).toBe('bound');
}

function e2eStream(
  ctx: Awaited<ReturnType<typeof e2eSetup>>,
  feed: string,
  since: number,
): Promise<Response> {
  return ctx.handlers.fetch(
    new Request('https://collector.example.com/read/stream', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${ctx.readerKey}` },
      body: JSON.stringify({ feed, accountId: SUB, since }),
    }),
    ctx.env,
  );
}

describe('streaming read — end to end (Worker + account Object)', () => {
  it('mail: a bound account streams its cached mail, and the returned watermark resumes with nothing older', async () => {
    const ctx = await e2eSetup();
    await e2eBind(ctx);
    await ctx.runAlarm();

    const first = await e2eStream(ctx, 'mail', 0);
    expect(first.status).toBe(200);
    expect(first.headers.get('content-type')).toContain('text/event-stream');
    const text1 = await first.text();
    expect(text1).toContain('event: item');
    expect(text1).toContain('"id":"msg-1"');
    expect(text1).toContain('event: done');
    expect(text1).not.toContain('event: error');
    const doneMatch = /event: done\ndata: (\{[^\n]*\})/.exec(text1);
    expect(doneMatch).not.toBeNull();
    const watermark = (JSON.parse(doneMatch![1] as string) as { watermark: number }).watermark;
    expect(watermark).toBeGreaterThan(0);

    const second = await e2eStream(ctx, 'mail', watermark);
    expect(second.status).toBe(200);
    const text2 = await second.text();
    expect(text2).toContain('event: done');
    expect(text2).not.toContain('event: item');
  });

  it('calendar: with the feed state on, a channel-driven pull lands in the cache and streams', async () => {
    const ctx = await e2eSetup({ CM_CALENDAR_STATE: 'on' });
    await e2eBind(ctx);
    await ctx.stores.calendarStateStore.putCalendarState({
      tenantId: TENANT,
      accountId: SUB,
      calendarId: 'cal-primary',
      channel: {
        channelId: 'chan-e2e',
        resourceId: 'res-cal',
        calendarId: 'cal-primary',
        expiration: E2E_NOW + 30 * 86400_000,
      },
    });
    const notify = await ctx.handlers.fetch(
      new Request('https://collector.example.com/calendar/notify', {
        method: 'POST',
        headers: {
          'x-goog-channel-id': 'chan-e2e',
          'x-goog-resource-id': 'res-cal',
          'x-goog-resource-state': 'exists',
        },
      }),
      ctx.env,
    );
    expect(notify.status).toBe(200);
    await ctx.runAlarm();

    const res = await e2eStream(ctx, 'calendar', 0);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/event-stream');
    const text = await res.text();
    expect(text).toContain('event: item');
    expect(text).toContain('"id":"cal-primary:ev-1"');
    expect(text).toContain('event: done');
    expect(text).not.toContain('event: error');
  });
});

describe('streaming read — follow mode (§11.1)', () => {
  /** A clock whose sleep also yields to the macrotask queue, so a test can land changes while a follow is open. */
  function followClock(start = NOW) {
    let t = start;
    return {
      now: () => t,
      sleep: async (ms: number) => {
        t += ms;
        await new Promise((r) => setTimeout(r, 0));
      },
    };
  }

  function followSink() {
    const items: CachedItem[] = [];
    const beats: string[] = [];
    const sink: StreamSink = {
      item: (i) => {
        items.push(i);
      },
      keepalive: () => {
        beats.push('keepalive');
      },
      caughtUp: (w) => {
        beats.push(`caught-up:${w}`);
      },
      reconnect: (w) => {
        beats.push(`reconnect:${w}`);
      },
    };
    return { sink, items, beats };
  }

  it('follow: stays open after caught-up, pushes an item that lands later, closes at the bound with reconnect', async () => {
    const clock = followClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'a', sourceCreatedAt: NOW - 100, sourceUpdatedAt: NOW - 100 }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
      followPollMs: 50,
      followHeartbeatMs: 10_000,
      followMaxMs: 2000,
    });
    const { sink, items, beats } = followSink();
    let settled = false;
    const pending = reader.stream('mail', 0, sink, { follow: true }).then((r) => {
      settled = true;
      return r;
    });
    // Catch-up completes and reports caught-up; the stream stays open.
    await new Promise((r) => setTimeout(r, 15));
    expect(beats).toEqual([`caught-up:${NOW - 100}`]);
    expect(settled).toBe(false);
    // An item landing via a later sync is pushed while following.
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'b', sourceCreatedAt: NOW + 5000, sourceUpdatedAt: NOW + 5000 }),
    });
    const result = await pending;
    expect(items.map((i) => i.id)).toEqual(['a', 'b']);
    expect(beats[beats.length - 1]).toBe(`reconnect:${NOW + 5000}`);
    expect(result).toEqual({ watermark: NOW + 5000, outcome: 'reconnect' });
  });

  it('follow: heartbeat beats while the follow sits idle', async () => {
    const clock = followClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('mail', { id: 'a', sourceCreatedAt: NOW - 100, sourceUpdatedAt: NOW - 100 }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
      followPollMs: 50,
      followHeartbeatMs: 300,
      followMaxMs: 1000,
    });
    const { sink, beats } = followSink();
    const result = await reader.stream('mail', 0, sink, { follow: true });
    expect(result.outcome).toBe('reconnect');
    expect(beats[0]).toBe(`caught-up:${NOW - 100}`);
    expect(beats.filter((b) => b === 'keepalive')).toHaveLength(3);
    expect(beats[beats.length - 1]).toBe(`reconnect:${NOW - 100}`);
  });

  it('follow: a tombstone landing after caught-up is pushed, payload content-free', async () => {
    const clock = followClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('calendar', {
        id: 'cal-primary:ev-1',
        sourceCreatedAt: NOW - 9000,
        sourceUpdatedAt: NOW - 100,
        payload: { id: 'ev-1', calendarId: 'cal-primary', summary: 'Dentist', status: 'confirmed' },
      }),
    });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: clock.sleep,
      now: clock.now,
      followPollMs: 50,
      followHeartbeatMs: 10_000,
      followMaxMs: 2000,
    });
    const { sink, items, beats } = followSink();
    const pending = reader.stream('calendar', 0, sink, { follow: true });
    await new Promise((r) => setTimeout(r, 15));
    expect(beats).toEqual([`caught-up:${NOW - 100}`]);
    await coordinator.applyChange({
      kind: 'create',
      item: makeItem('calendar', {
        id: 'cal-primary:ev-1',
        sourceCreatedAt: NOW - 9000,
        sourceUpdatedAt: NOW + 4000,
        payload: { id: 'ev-1', calendarId: 'cal-primary', status: 'cancelled', updated: NOW + 4000 },
      }),
    });
    const result = await pending;
    expect(result).toEqual({ watermark: NOW + 4000, outcome: 'reconnect' });
    expect(items.map((i) => i.id)).toEqual(['cal-primary:ev-1', 'cal-primary:ev-1']);
    const tombstone = items[1]!.payload as Record<string, unknown>;
    expect(tombstone.status).toBe('cancelled');
    expect(tombstone).not.toHaveProperty('summary');
  });

  it('follow framing: caught-up, then reconnect as the terminal event at the bound — no done', async () => {
    const res = streamReadResponse(async (sink) => {
      await sink.item(makeItem('mail', { id: 'm1', sourceUpdatedAt: 111 }));
      await sink.caughtUp?.(111);
      await sink.reconnect?.(111);
      return { watermark: 111, outcome: 'reconnect' as const };
    });
    const text = await res.text();
    // The item carries its watermark position as the SSE id.
    expect(text).toContain('id: 111');
    const caughtUpAt = text.indexOf('event: caught-up');
    const reconnectAt = text.indexOf('event: reconnect');
    expect(caughtUpAt).toBeGreaterThan(text.indexOf('event: item'));
    expect(reconnectAt).toBeGreaterThan(caughtUpAt);
    expect(text).toContain('"kind":"reconnect"');
    expect(text).not.toContain('event: done');
    expect(text).not.toContain('event: error');
  });

  it('a stalled follower is dropped with a closing event — not buffered without bound, never a done', async () => {
    const res = streamReadResponse(
      async (sink) => {
        for (let i = 0; i < 50; i++) {
          await sink.item(makeItem('mail', { id: `m${i}`, sourceUpdatedAt: 1000 + i }));
        }
        return { watermark: 1049 };
      },
      { stallMs: 100 },
    );
    // Nobody reads for a beat: the producer must hit the stall deadline.
    await new Promise((r) => setTimeout(r, 400));
    const text = await res.text();
    expect(text).toContain('event: closing');
    expect(text).toContain('"reason":"slow-consumer"');
    expect(text).not.toContain('event: done');
    const delivered = text.split('event: item').length - 1;
    expect(delivered).toBeGreaterThan(0);
    expect(delivered).toBeLessThan(50);
  });
});

describe('streaming read — thin projection (§11.1)', () => {
  /** A mail item in the shape the cache really holds: the full Gmail message resource (gmail-rest stores it whole). */
  function gmailMailItem(id: string, updatedAt: number): CachedItem {
    return makeItem('mail', {
      id,
      sourceCreatedAt: updatedAt,
      sourceUpdatedAt: updatedAt,
      payload: {
        id,
        threadId: 'thread-1',
        labelIds: ['INBOX'],
        snippet: 'Rehearsal moved to 3pm…',
        historyId: '98765',
        internalDate: String(updatedAt),
        sizeEstimate: 4321,
        payload: {
          partId: '',
          mimeType: 'multipart/mixed',
          filename: '',
          headers: [
            { name: 'From', value: 'Dana <dana@example.com>' },
            { name: 'Subject', value: 'Rehearsal moved' },
            { name: 'Date', value: 'Fri, 12 Dec 2026 08:00:00 -0500' },
          ],
          body: { size: 0 },
          parts: [
            { partId: '0', mimeType: 'text/plain', body: { size: 55, data: 'U2VjcmV0IGJvZHkgdGV4dA==' } },
          ],
        },
      },
    });
  }

  function fullCalendarItem(id: string, updatedAt: number): CachedItem {
    return makeItem('calendar', {
      id,
      sourceCreatedAt: updatedAt - 1000,
      sourceUpdatedAt: updatedAt,
      sourceEndAt: updatedAt + 3_600_000,
      payload: {
        id: 'ev-1',
        calendarId: 'cal-primary',
        summary: 'Dentist',
        status: 'confirmed',
        location: '12 Main St',
        start: { dateTime: '2026-12-15T14:00:00-05:00' },
        end: { dateTime: '2026-12-15T15:00:00-05:00' },
        description: 'Bring the insurance card and the x-rays',
        attendees: [{ email: 'someone@example.com', displayName: 'Someone' }],
        htmlLink: 'https://www.google.com/calendar/event?eid=abc',
        iCalUID: 'abc@google.com',
      },
    });
  }

  it('thin: a mail item is projected to sender, subject, snippet — no MIME parts, no body crosses', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({ kind: 'create', item: gmailMailItem('m1', NOW - 100) });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({ coordinator, fill: async () => {}, sleep: clock.sleep, now: clock.now });
    const { sink, items } = collectSink();
    const { watermark } = await reader.stream('mail', 0, sink, { thin: true });
    expect(watermark).toBe(NOW - 100);
    expect(items).toHaveLength(1);
    expect(items[0]!.id).toBe('m1');
    expect(items[0]!.sourceUpdatedAt).toBe(NOW - 100);
    expect(items[0]!.payload).toEqual({
      from: 'Dana <dana@example.com>',
      subject: 'Rehearsal moved',
      snippet: 'Rehearsal moved to 3pm…',
    });
    const wire = JSON.stringify(items[0]);
    expect(wire).not.toContain('parts');
    expect(wire).not.toContain('U2VjcmV0');
    expect(wire).not.toContain('threadId');
  });

  it('thin: a calendar item keeps only summary, start, end, location, status — no description, no attendees', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({ kind: 'create', item: fullCalendarItem('cal-primary:ev-1', NOW - 100) });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({ coordinator, fill: async () => {}, sleep: clock.sleep, now: clock.now });
    const { sink, items } = collectSink();
    await reader.stream('calendar', 0, sink, { thin: true });
    expect(items).toHaveLength(1);
    expect(items[0]!.payload).toEqual({
      summary: 'Dentist',
      start: { dateTime: '2026-12-15T14:00:00-05:00' },
      end: { dateTime: '2026-12-15T15:00:00-05:00' },
      location: '12 Main St',
      status: 'confirmed',
    });
    const wire = JSON.stringify(items[0]);
    expect(wire).not.toContain('description');
    expect(wire).not.toContain('attendees');
    expect(wire).not.toContain('insurance card');
  });

  it('thin: a calendar tombstone passes through unchanged', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    const tombstone = makeItem('calendar', {
      id: 'cal-primary:ev-9',
      sourceCreatedAt: NOW - 8000,
      sourceUpdatedAt: NOW - 100,
      payload: { id: 'ev-9', calendarId: 'cal-primary', status: 'cancelled', updated: NOW - 100 },
    });
    await coordinator.applyChange({ kind: 'create', item: tombstone });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({ coordinator, fill: async () => {}, sleep: clock.sleep, now: clock.now });
    const { sink, items } = collectSink();
    await reader.stream('calendar', 0, sink, { thin: true });
    expect(items).toHaveLength(1);
    expect(items[0]!.payload).toEqual({ id: 'ev-9', calendarId: 'cal-primary', status: 'cancelled', updated: NOW - 100 });
  });

  it('thin + watermark: older items stay out and the watermark advances over the thin items delivered', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    await coordinator.applyChange({ kind: 'create', item: gmailMailItem('old', NOW - 5000) });
    await coordinator.applyChange({ kind: 'create', item: gmailMailItem('new', NOW - 100) });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({ coordinator, fill: async () => {}, sleep: clock.sleep, now: clock.now });
    const { sink, items } = collectSink();
    const { watermark } = await reader.stream('mail', NOW - 1000, sink, { thin: true });
    expect(items.map((i) => i.id)).toEqual(['new']);
    expect((items[0]!.payload as Record<string, unknown>).subject).toBe('Rehearsal moved');
    expect(watermark).toBe(NOW - 100);
  });

  it('thin: works in follow mode — an item pushed after caught-up is projected too', async () => {
    let t = NOW;
    const coordinator = setupCoordinator(() => t);
    await coordinator.applyChange({ kind: 'create', item: gmailMailItem('a', NOW - 100) });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({
      coordinator,
      fill: async () => {},
      sleep: async (ms: number) => {
        t += ms;
        await new Promise((r) => setTimeout(r, 0));
      },
      now: () => t,
      followPollMs: 50,
      followHeartbeatMs: 10_000,
      followMaxMs: 2000,
    });
    const items: CachedItem[] = [];
    const beats: string[] = [];
    const sink: StreamSink = {
      item: (i) => {
        items.push(i);
      },
      keepalive: () => {},
      caughtUp: (w) => {
        beats.push(`caught-up:${w}`);
      },
      reconnect: (w) => {
        beats.push(`reconnect:${w}`);
      },
    };
    const pending = reader.stream('mail', 0, sink, { follow: true, thin: true });
    await new Promise((r) => setTimeout(r, 15));
    expect(beats).toEqual([`caught-up:${NOW - 100}`]);
    await coordinator.applyChange({ kind: 'create', item: gmailMailItem('b', NOW + 5000) });
    const result = await pending;
    expect(result).toEqual({ watermark: NOW + 5000, outcome: 'reconnect' });
    expect(items.map((i) => i.id)).toEqual(['a', 'b']);
    for (const item of items) {
      expect(Object.keys(item.payload as Record<string, unknown>).sort()).toEqual(['from', 'snippet', 'subject']);
      expect(JSON.stringify(item)).not.toContain('U2VjcmV0');
    }
  });

  it('full mode is byte-identical: without thin, the delivered item equals the cached item exactly', async () => {
    const clock = manualClock();
    const coordinator = setupCoordinator(clock.now);
    const original = gmailMailItem('m1', NOW - 100);
    await coordinator.applyChange({ kind: 'create', item: original });
    await coordinator.recordSyncSuccess();
    const reader = new StreamReadService({ coordinator, fill: async () => {}, sleep: clock.sleep, now: clock.now });
    const { sink, items } = collectSink();
    await reader.stream('mail', 0, sink);
    expect(items).toHaveLength(1);
    expect(JSON.stringify(items[0])).toBe(JSON.stringify(original));
  });
});
