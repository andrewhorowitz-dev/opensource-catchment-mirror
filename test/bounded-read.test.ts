import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  EMPTY_MIRROR_FEED_STATE,
  MemoryStorage,
} from '../src/core/coordinator.js';
import {
  createBoundedAnswer,
  decodeReadCursor,
  encodeReadCursor,
} from '../src/core/bounded-read.js';
import { ReadContractError } from '../src/core/errors.js';
import { ReadService } from '../src/core/read.js';
import type { CachedItem } from '../src/core/types.js';
import { handleRead } from '../src/host/reader.js';
import {
  issueClientToken,
  MemoryClientTokenStore,
  startClientSession,
} from '../src/host/client-tokens.js';
import { issueReaderKey, MemoryReaderKeyStore } from '../src/host/reader-keys.js';
import { makeItem, makeTestConfig, NOW } from './helpers.js';

/** A Gmail-shaped mail item: headers in the payload's MIME part, body data sized on request. */
function mailItem(
  id: string,
  opts: { from?: string; subject?: string; createdAt?: number; bodySize?: number } = {},
): CachedItem {
  return makeItem('mail', {
    id,
    sourceCreatedAt: opts.createdAt ?? NOW,
    payload: {
      id,
      threadId: `t-${id}`,
      snippet: 'snippet',
      payload: {
        headers: [
          ...(opts.from !== undefined ? [{ name: 'From', value: opts.from }] : []),
          ...(opts.subject !== undefined ? [{ name: 'Subject', value: opts.subject }] : []),
        ],
        body: { data: 'x'.repeat(opts.bodySize ?? 0) },
      },
    },
  });
}

/** An established, fresh mirror holding the given mail items. */
async function mirrorWith(items: CachedItem[]) {
  const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
  await coordinator.putMirrorState('mail', { ...EMPTY_MIRROR_FEED_STATE, coverageStart: NOW });
  for (const item of items) await coordinator.mirrorPut(item);
  await coordinator.recordSyncSuccess();
  return coordinator;
}

async function streamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let out = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    out += decoder.decode(value, { stream: true });
  }
  return out + decoder.decode();
}

interface AnswerPage {
  kind: string;
  items: CachedItem[];
  truncated?: boolean;
  nextCursor?: string;
}

/** Read every page of a bounded read to exhaustion; returns the pages and all delivered ids. */
async function pageAll(
  reader: ReadService,
  opts: { maxItems?: number; maxBytes?: number; filters?: never } = {},
): Promise<{ pages: AnswerPage[]; ids: string[] }> {
  const pages: AnswerPage[] = [];
  const ids: string[] = [];
  let cursor: string | undefined;
  for (let guard = 0; guard < 10_000; guard++) {
    const source = await reader.openRead('mail', { cursor });
    const { stream } = await createBoundedAnswer(source, opts);
    const page = JSON.parse(await streamText(stream)) as AnswerPage;
    pages.push(page);
    ids.push(...page.items.map((i) => i.id));
    if (page.truncated !== true) return { pages, ids };
    expect(page.nextCursor).toBeTypeOf('string');
    cursor = page.nextCursor;
  }
  throw new Error('paging did not terminate');
}

describe('mirrorIterate (board 999)', () => {
  it('yields every mirrored item in key order', async () => {
    const coordinator = await mirrorWith([
      mailItem('m03'),
      mailItem('m01'),
      mailItem('m02'),
    ]);
    const ids: string[] = [];
    for await (const item of coordinator.mirrorIterate('mail')) ids.push(item.id);
    expect(ids).toEqual(['m01', 'm02', 'm03']);
  });

  it('afterId resumes strictly after the named item', async () => {
    const coordinator = await mirrorWith([mailItem('m01'), mailItem('m02'), mailItem('m03')]);
    const ids: string[] = [];
    for await (const item of coordinator.mirrorIterate('mail', { afterId: 'm01' })) ids.push(item.id);
    expect(ids).toEqual(['m02', 'm03']);
  });

  it('a cursor naming a since-deleted item still resumes at the next key', async () => {
    const coordinator = await mirrorWith([mailItem('m01'), mailItem('m02'), mailItem('m03')]);
    await coordinator.mirrorDelete('mail', 'm02');
    const ids: string[] = [];
    for await (const item of coordinator.mirrorIterate('mail', { afterId: 'm02' })) ids.push(item.id);
    expect(ids).toEqual(['m03']);
  });
});

describe('bounded writer (board 999)', () => {
  it('a small answer is one page in the existing envelope shape, with no truncation fields', async () => {
    const coordinator = await mirrorWith([mailItem('m01'), mailItem('m02')]);
    const { stream } = await createBoundedAnswer(coordinator.mirrorIterate('mail'));
    const page = JSON.parse(await streamText(stream)) as AnswerPage;
    expect(page.kind).toBe('answer');
    expect(page.items.map((i) => i.id)).toEqual(['m01', 'm02']);
    expect('truncated' in page).toBe(false);
    expect('nextCursor' in page).toBe(false);
  });

  it('an empty mirror answers an empty page, not an error', async () => {
    const coordinator = await mirrorWith([]);
    const { stream } = await createBoundedAnswer(coordinator.mirrorIterate('mail'));
    const page = JSON.parse(await streamText(stream)) as AnswerPage;
    expect(page).toEqual({ kind: 'answer', items: [] });
  });

  it('the item budget cuts pages that resume by cursor and deliver every item exactly once', async () => {
    const items = Array.from({ length: 10 }, (_, i) =>
      mailItem(`m${String(i + 1).padStart(2, '0')}`),
    );
    const reader = new ReadService({ coordinator: await mirrorWith(items) });
    const { pages, ids } = await pageAll(reader, { maxItems: 3 });
    expect(pages.map((p) => p.items.length)).toEqual([3, 3, 3, 1]);
    expect(pages.slice(0, 3).every((p) => p.truncated === true)).toBe(true);
    expect(pages[3]?.truncated).toBeUndefined();
    expect(ids).toEqual(items.map((i) => i.id));
    expect(new Set(ids).size).toBe(10);
  });

  it('the byte budget cuts pages under the cap, and paging still delivers everything', async () => {
    const items = Array.from({ length: 12 }, (_, i) =>
      mailItem(`m${String(i + 1).padStart(2, '0')}`, { bodySize: 2000 }),
    );
    const coordinator = await mirrorWith(items);
    const reader = new ReadService({ coordinator });
    let cursor: string | undefined;
    const ids: string[] = [];
    for (let guard = 0; guard < 100; guard++) {
      const source = await reader.openRead('mail', { cursor });
      const { stream } = await createBoundedAnswer(source, { maxBytes: 10_000 });
      const text = await streamText(stream);
      expect(new TextEncoder().encode(text).length).toBeLessThanOrEqual(10_000);
      const page = JSON.parse(text) as AnswerPage;
      expect(page.items.length).toBeGreaterThan(0);
      ids.push(...page.items.map((i) => i.id));
      if (page.truncated !== true) break;
      cursor = page.nextCursor;
    }
    expect(ids).toEqual(items.map((i) => i.id));
  });

  it('a single item over the byte budget fails closed with a named SOMETHING_WORSE, before any page opens', async () => {
    const coordinator = await mirrorWith([mailItem('big', { bodySize: 5000 })]);
    const err = await createBoundedAnswer(coordinator.mirrorIterate('mail'), {
      maxBytes: 2000,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
    expect((err as Error).message).toContain('per-response budget');
    expect((err as Error).message).toContain('big');
  });

  it('byte accounting runs on the mapped (sealed) wire form, not the raw item', async () => {
    const items = Array.from({ length: 6 }, (_, i) =>
      mailItem(`m${String(i + 1).padStart(2, '0')}`),
    );
    const coordinator = await mirrorWith(items);
    const { stream } = await createBoundedAnswer(coordinator.mirrorIterate('mail'), {
      maxBytes: 8000,
      mapItem: (item) => ({ ...item, sealed: 'y'.repeat(5000) }),
    });
    const text = await streamText(stream);
    expect(new TextEncoder().encode(text).length).toBeLessThanOrEqual(8000);
    const page = JSON.parse(text) as AnswerPage & { items: { sealed: string }[] };
    expect(page.items.length).toBe(1);
    expect(page.items[0]?.sealed).toHaveLength(5000);
    expect(page.truncated).toBe(true);
  });

  it('cursor codec round-trips ids, including non-ASCII, and rejects foreign cursors', () => {
    expect(decodeReadCursor(encodeReadCursor('m123'))).toBe('m123');
    expect(decodeReadCursor(encodeReadCursor('id-üñï'))).toBe('id-üñï');
    expect(decodeReadCursor('m123')).toBeUndefined();
    expect(decodeReadCursor('cmr1.!!!')).toBeUndefined();
    expect(decodeReadCursor('')).toBeUndefined();
  });
});

describe('contract filters (board 999)', () => {
  const items = [
    mailItem('m01', { from: 'Alice <alice@example.com>', subject: 'Lunch plans', createdAt: NOW - 3000 }),
    mailItem('m02', { from: 'bob@example.com', subject: 'Invoice 42', createdAt: NOW - 2000 }),
    mailItem('m03', { from: 'ALICE@EXAMPLE.COM', subject: 'Re: Lunch plans', createdAt: NOW - 1000 }),
    mailItem('m04', { subject: 'No sender header', createdAt: NOW }),
    mailItem('m05', { from: 'carol@example.com', subject: 'Lunch tomorrow', createdAt: NOW + 1000 }),
  ];

  async function filteredIds(filters: { from?: string; subject?: string; since?: number }) {
    const reader = new ReadService({ coordinator: await mirrorWith(items) });
    const out: string[] = [];
    for await (const item of await reader.openRead('mail', { filters })) out.push(item.id);
    return out;
  }

  it('from is a case-insensitive substring of the From header; a missing header never matches', async () => {
    expect(await filteredIds({ from: 'alice' })).toEqual(['m01', 'm03']);
    expect(await filteredIds({ from: 'BOB@' })).toEqual(['m02']);
  });

  it('subject is a case-insensitive substring of the Subject header', async () => {
    expect(await filteredIds({ subject: 'lunch' })).toEqual(['m01', 'm03', 'm05']);
    expect(await filteredIds({ subject: 'INVOICE' })).toEqual(['m02']);
  });

  it('since keeps items at or after it (sourceCreatedAt)', async () => {
    expect(await filteredIds({ since: NOW - 1000 })).toEqual(['m03', 'm04', 'm05']);
    expect(await filteredIds({ since: NOW + 1000 })).toEqual(['m05']);
  });

  it('filters compose, and the page cut counts post-filter matches only', async () => {
    const reader = new ReadService({ coordinator: await mirrorWith(items) });
    const source = await reader.openRead('mail', { filters: { subject: 'lunch' } });
    const { stream } = await createBoundedAnswer(source, { maxItems: 2 });
    const page = JSON.parse(await streamText(stream)) as AnswerPage;
    expect(page.items.map((i) => i.id)).toEqual(['m01', 'm03']);
    expect(page.truncated).toBe(true);
    const rest = await reader.openRead('mail', {
      filters: { subject: 'lunch' },
      cursor: page.nextCursor,
    });
    const out: string[] = [];
    for await (const item of rest) out.push(item.id);
    expect(out).toEqual(['m05']);
  });
});

describe('ReadService bounded reads (board 999)', () => {
  it('a cursor this contract did not issue is refused SOMETHING_WORSE', async () => {
    const reader = new ReadService({ coordinator: await mirrorWith([mailItem('m01')]) });
    const err = await reader.openRead('mail', { cursor: 'not-a-cursor' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
  });

  it('the gates still hold on the bounded path: an unestablished mirror refuses and records the signal', async () => {
    const coordinator = new AccountCoordinator(
      'tenant-1',
      'sub-123',
      new MemoryStorage(),
      () => NOW,
    );
    const reader = new ReadService({ coordinator });
    const err = await reader.openRead('mail').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ReadContractError);
    expect((err as ReadContractError).code).toBe('SOMETHING_WORSE');
    const state = await coordinator.getMirrorState('mail');
    expect(state.lastBackfillSignal?.reason).toBe('mirror-unestablished');
  });

  it('a production-scale mirror (3,000 full items) pages to completion under a byte budget', async () => {
    // The fourpshot shape that killed the old path: ~2,900 full
    // mail payloads, one array + one stringify. Here the same
    // volume is served as bounded pages; every page parses,
    // every page is under the cap, and the union is the feed.
    const items = Array.from({ length: 3000 }, (_, i) =>
      mailItem(`m${String(i).padStart(4, '0')}`, { bodySize: 2000 }),
    );
    const reader = new ReadService({ coordinator: await mirrorWith(items) });
    let cursor: string | undefined;
    const seen = new Set<string>();
    let pageCount = 0;
    for (let guard = 0; guard < 1000; guard++) {
      const source = await reader.openRead('mail', { cursor });
      const { stream } = await createBoundedAnswer(source, { maxBytes: 64 * 1024 });
      const text = await streamText(stream);
      expect(new TextEncoder().encode(text).length).toBeLessThanOrEqual(64 * 1024);
      const page = JSON.parse(text) as AnswerPage;
      pageCount++;
      for (const item of page.items) seen.add(item.id);
      if (page.truncated !== true) break;
      cursor = page.nextCursor;
    }
    expect(pageCount).toBeGreaterThan(50);
    expect(seen.size).toBe(3000);
  });
});

describe('reader layer forwarding (board 999)', () => {
  async function setup(canned: unknown) {
    const readerKeyStore = new MemoryReaderKeyStore();
    const clientTokenStore = new MemoryClientTokenStore();
    const { record } = await issueReaderKey(readerKeyStore, 'andrew', 'test');
    const sessionId = await startClientSession(clientTokenStore, 'andrew', record);
    const { clientToken, record: tokenRecord } = await issueClientToken(
      clientTokenStore,
      'andrew',
      record,
      60 * 60 * 1000,
      sessionId,
    );
    const seen: { body?: Record<string, unknown> } = {};
    const deps = {
      cfg: makeTestConfig(),
      readerKeyStore,
      clientTokenStore,
      tenantIds: ['andrew'],
      accountStub: () => ({
        async fetch(_url: string, init: { body: string }) {
          seen.body = JSON.parse(init.body) as Record<string, unknown>;
          return Response.json(canned);
        },
      }),
      readKeyPair: async () => undefined,
    };
    return { cred: { token: clientToken, clientId: tokenRecord.clientId }, deps, seen };
  }

  function readReq(cred: { token: string; clientId: string }, extra: Record<string, unknown>) {
    return new Request('https://collector.invalid/read', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: ['Bearer', cred.token].join(' ') },
      body: JSON.stringify({ feed: 'mail', accountId: 'sub-1', clientId: cred.clientId, ...extra }),
    });
  }

  it('forwards limit, cursor, and filters to the Object, and passes truncation fields back verbatim', async () => {
    const { cred, deps, seen } = await setup({
      kind: 'answer',
      items: [{ id: '1' }],
      truncated: true,
      nextCursor: 'cmr1.bTE',
    });
    const res = await handleRead(
      readReq(cred, { limit: 25, cursor: 'cmr1.bTA', from: 'alice', subject: 'lunch', since: 123 }),
      deps as never,
    );
    expect(res.status).toBe(200);
    expect(seen.body).toMatchObject({
      feed: 'mail',
      limit: 25,
      cursor: 'cmr1.bTA',
      from: 'alice',
      subject: 'lunch',
      since: 123,
    });
    await expect(res.json()).resolves.toEqual({
      kind: 'answer',
      items: [{ id: '1' }],
      truncated: true,
      nextCursor: 'cmr1.bTE',
    });
  });

  it('a wrong-shaped knob is a plain 400 and the Object is never called', async () => {
    const { cred, deps, seen } = await setup({ kind: 'answer', items: [] });
    const res = await handleRead(readReq(cred, { limit: 'fifty' }), deps as never);
    expect(res.status).toBe(400);
    expect(seen.body).toBeUndefined();
  });
});
