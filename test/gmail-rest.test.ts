import { describe, expect, it } from 'vitest';
import { GmailApiError, RestGmailClient } from '../src/google/gmail-rest.js';
import { HistoryNotFoundError } from '../src/feeds/mail/gmail-client.js';

interface RecordedCall {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

/** Header lookup that ignores key casing: Headers normalization
 * (through the ky Request) lowercases header names, while the
 * transports set them capitalized — the wire value is what matters. */
function headerValue(headers: Record<string, string>, name: string): string | undefined {
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? headers[key] : undefined;
}

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeClient(handler: (url: URL) => Response | Promise<Response>) {
  const calls: RecordedCall[] = [];
  const fetchFn = (async (input: unknown, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers = (init?.headers ?? {}) as Record<string, string>;
    calls.push({
      url,
      method: init?.method ?? 'GET',
      headers,
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
    });
    return handler(url);
  }) as unknown as typeof fetch;
  const client = new RestGmailClient({
    accessToken: async () => 'test-token',
    fetchFn,
  });
  return { client, calls };
}

describe('RestGmailClient.watch', () => {
  it('posts topicName and INBOX labelIds with the bearer token and maps the state', async () => {
    const { client, calls } = makeClient(() =>
      jsonResponse(200, { historyId: '12345', expiration: '1700600000000' }),
    );
    const state = await client.watch('projects/p/topics/gmail-events');
    expect(state).toEqual({ historyId: '12345', expiration: 1700600000000 });
    expect(calls).toHaveLength(1);
    const call = calls[0]!;
    expect(call.url.pathname).toBe('/gmail/v1/users/me/watch');
    expect(call.method).toBe('POST');
    expect(call.body).toEqual({ topicName: 'projects/p/topics/gmail-events', labelIds: ['INBOX'] });
    expect(headerValue(call.headers, 'Authorization')).toBe('Bearer test-token');
  });

  it('stopWatch posts to the stop endpoint', async () => {
    const { client, calls } = makeClient(() => jsonResponse(200, {}));
    await client.stopWatch();
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url.pathname).toBe('/gmail/v1/users/me/stop');
    expect(calls[0]!.method).toBe('POST');
  });
});

describe('RestGmailClient.historyList', () => {
  it('normalizes records across two pages, merges label events, and takes the max historyId', async () => {
    const { client, calls } = makeClient((url) => {
      if (url.searchParams.get('pageToken') === 'tok2') {
        return jsonResponse(200, {
          history: [
            {
              id: '105',
              messagesDeleted: [{ message: { id: 'c', threadId: 't3' } }],
              labelsRemoved: [{ message: { id: 'd', threadId: 't4' } }],
            },
            { id: '103', messagesAdded: [{ message: { id: 'e', threadId: 't5' } }] },
          ],
        });
      }
      return jsonResponse(200, {
        history: [
          {
            id: '100',
            messagesAdded: [{ message: { id: 'a', threadId: 't1' } }],
            labelsAdded: [{ message: { id: 'b', threadId: 't2' } }],
          },
        ],
        nextPageToken: 'tok2',
      });
    });

    const { records, historyId } = await client.historyList('99');
    expect(historyId).toBe('105');
    expect(records).toEqual([
      { messagesAdded: [{ id: 'a' }], messagesDeleted: [], labelsChanged: [{ id: 'b' }] },
      { messagesAdded: [], messagesDeleted: [{ id: 'c' }], labelsChanged: [{ id: 'd' }] },
      { messagesAdded: [{ id: 'e' }], messagesDeleted: [], labelsChanged: [] },
    ]);
    expect(calls).toHaveLength(2);
    const first = calls[0]!;
    expect(first.url.searchParams.get('startHistoryId')).toBe('99');
    expect(first.url.searchParams.getAll('historyTypes')).toEqual([
      'messageAdded',
      'messageDeleted',
      'labelAdded',
      'labelRemoved',
    ]);
    expect(calls[1]!.url.searchParams.get('pageToken')).toBe('tok2');
  });

  it('returns the startHistoryId when there are no records', async () => {
    const { client } = makeClient(() => jsonResponse(200, {}));
    const result = await client.historyList('4242');
    expect(result).toEqual({ records: [], historyId: '4242' });
  });

  it('throws HistoryNotFoundError on 404', async () => {
    const { client } = makeClient(() => jsonResponse(404, { error: { message: 'not found' } }));
    await expect(client.historyList('77')).rejects.toBeInstanceOf(HistoryNotFoundError);
  });

  it('throws GmailApiError with the status (and no body) on 500', async () => {
    const { client } = makeClient(() => jsonResponse(500, { error: { message: 'secret body text' } }));
    const error = await client.historyList('77').catch((e: unknown) => e);
    expect(error).toBeInstanceOf(GmailApiError);
    expect((error as GmailApiError).status).toBe(500);
    expect((error as Error).message).toContain('500');
    expect((error as Error).message).not.toContain('secret body text');
  });
});

describe('RestGmailClient.messagesList', () => {
  it('paginates message ids and takes historyId from the profile', async () => {
    const { client, calls } = makeClient((url) => {
      if (url.pathname === '/gmail/v1/users/me/profile') {
        return jsonResponse(200, { emailAddress: 'me@example.com', messagesTotal: 3, historyId: '777' });
      }
      if (url.searchParams.get('pageToken') === 'p2') {
        return jsonResponse(200, { messages: [{ id: 'm3' }] });
      }
      return jsonResponse(200, { messages: [{ id: 'm1' }, { id: 'm2' }], nextPageToken: 'p2' });
    });

    const result = await client.messagesList('newer_than:30d');
    expect(result.messages).toEqual([{ id: 'm1' }, { id: 'm2' }, { id: 'm3' }]);
    expect(result.historyId).toBe('777');
    expect(calls[0]!.url.searchParams.get('q')).toBe('newer_than:30d');
    expect(calls.some((c) => c.url.pathname === '/gmail/v1/users/me/profile')).toBe(true);
  });
});

describe('RestGmailClient pull shape (sub-batches, Dec 11, 2026)', () => {
  function historyPage(startId: number, count: number, nextPageToken?: string): Response {
    return jsonResponse(200, {
      history: Array.from({ length: count }, (_, i) => ({
        id: String(startId + i),
        messagesAdded: [{ message: { id: `m${startId + i}` } }],
      })),
      ...(nextPageToken !== undefined ? { nextPageToken } : {}),
    });
  }

  function makePullClient(
    handler: (url: URL) => Response | Promise<Response>,
    deps: { pullBatchSize?: number; pullMaxRecords?: number; subBatchPauseMs?: number } = {},
  ) {
    const calls: RecordedCall[] = [];
    const sleeps: number[] = [];
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      const url = new URL(String(input));
      calls.push({
        url,
        method: init?.method ?? 'GET',
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: typeof init?.body === 'string' ? JSON.parse(init.body) : undefined,
      });
      return handler(url);
    }) as unknown as typeof fetch;
    const client = new RestGmailClient({
      accessToken: async () => 'test-token',
      fetchFn,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      ...deps,
    });
    return { client, calls, sleeps };
  }

  it('historyList pages at 50 records per request (maxResults=50 on every call)', async () => {
    const { client, calls } = makePullClient((url) => {
      const token = url.searchParams.get('pageToken');
      if (token === 't2') return historyPage(150, 50, 't3');
      if (token === 't3') return historyPage(200, 50);
      return historyPage(100, 50, 't2');
    });

    const { records, historyId } = await client.historyList('99');

    expect(calls).toHaveLength(3);
    expect(calls.map((c) => c.url.searchParams.get('maxResults'))).toEqual(['50', '50', '50']);
    expect(records).toHaveLength(150);
    expect(historyId).toBe('249');
  });

  it('historyList stops at 150 total records even when more pages exist', async () => {
    let page = 0;
    const { client, calls } = makePullClient(() => historyPage(100 + page++ * 50, 50, 'more'));

    const { records, historyId } = await client.historyList('99');

    expect(calls).toHaveLength(3);
    expect(records).toHaveLength(150);
    expect(historyId).toBe('249');
  });

  it('historyList ends cleanly on a partial final sub-batch (149 records)', async () => {
    const { client, calls } = makePullClient((url) => {
      const token = url.searchParams.get('pageToken');
      if (token === 't2') return historyPage(150, 50, 't3');
      if (token === 't3') return historyPage(200, 49);
      return historyPage(100, 50, 't2');
    });

    const { records, historyId } = await client.historyList('99');

    expect(calls).toHaveLength(3);
    expect(records).toHaveLength(149);
    expect(historyId).toBe('248');
  });

  it('the pause is applied between sub-batches only — never before the first or after the last', async () => {
    const twoPages = makePullClient(
      (url) => {
        if (url.searchParams.get('pageToken') === 't2') return historyPage(150, 10);
        return historyPage(100, 50, 't2');
      },
      { subBatchPauseMs: 250 },
    );
    await twoPages.client.historyList('99');
    expect(twoPages.sleeps).toEqual([250]);

    const onePage = makePullClient(() => historyPage(100, 5), { subBatchPauseMs: 250 });
    await onePage.client.historyList('99');
    expect(onePage.sleeps).toEqual([]);
  });

  it('the default pause between sub-batches is 1000 ms', async () => {
    const { client, sleeps } = makePullClient((url) => {
      const token = url.searchParams.get('pageToken');
      if (token === 't2') return historyPage(150, 50, 't3');
      if (token === 't3') return historyPage(200, 50);
      return historyPage(100, 50, 't2');
    });

    await client.historyList('99');

    expect(sleeps).toEqual([1000, 1000]);
  });

  it('messagesList has the same pull shape: maxResults=50 per request, 150 total ceiling', async () => {
    const { client, calls, sleeps } = makePullClient((url) => {
      if (url.pathname === '/gmail/v1/users/me/profile') {
        return jsonResponse(200, { emailAddress: 'me@example.com', messagesTotal: 500, historyId: '777' });
      }
      const token = url.searchParams.get('pageToken');
      const start = token === 'p2' ? 50 : token === 'p3' ? 100 : 0;
      const next = token === 'p2' ? 'p3' : 'p2';
      return jsonResponse(200, {
        messages: Array.from({ length: 50 }, (_, i) => ({ id: `m${start + i}` })),
        nextPageToken: next,
      });
    });

    const result = await client.messagesList('after:123');

    const listCalls = calls.filter((c) => c.url.pathname === '/gmail/v1/users/me/messages');
    expect(listCalls).toHaveLength(3);
    expect(listCalls.map((c) => c.url.searchParams.get('maxResults'))).toEqual(['50', '50', '50']);
    expect(result.messages).toHaveLength(150);
    expect(result.historyId).toBe('777');
    expect(sleeps).toEqual([1000, 1000]);
  });

  it('messagesList ends cleanly on a partial final sub-batch', async () => {
    const { client, calls } = makePullClient((url) => {
      if (url.pathname === '/gmail/v1/users/me/profile') {
        return jsonResponse(200, { emailAddress: 'me@example.com', messagesTotal: 80, historyId: '777' });
      }
      if (url.searchParams.get('pageToken') === 'p2') {
        return jsonResponse(200, {
          messages: Array.from({ length: 30 }, (_, i) => ({ id: `m${50 + i}` })),
        });
      }
      return jsonResponse(200, {
        messages: Array.from({ length: 50 }, (_, i) => ({ id: `m${i}` })),
        nextPageToken: 'p2',
      });
    });

    const result = await client.messagesList('after:123');

    expect(calls.filter((c) => c.url.pathname === '/gmail/v1/users/me/messages')).toHaveLength(2);
    expect(result.messages).toHaveLength(80);
  });

  it('configured batch size and record ceiling reshape the loop', async () => {
    let page = 0;
    const { client, calls } = makePullClient(() => historyPage(100 + page++ * 10, 10, 'more'), {
      pullBatchSize: 10,
      pullMaxRecords: 25,
      subBatchPauseMs: 0,
    });

    const { records } = await client.historyList('99');

    // Two full sub-batches of 10, then a final request for the
    // remaining 5 — the ceiling is never exceeded.
    expect(calls.map((c) => c.url.searchParams.get('maxResults'))).toEqual(['10', '10', '5']);
    expect(records).toHaveLength(25);
  });
});

describe('RestGmailClient.getMessages', () => {
  it('maps internalDate to a number and defaults labelIds to []', async () => {
    const full1 = {
      id: 'm1',
      threadId: 't1',
      historyId: '500',
      internalDate: '1700000000123',
      labelIds: ['INBOX', 'UNREAD'],
      payload: { mimeType: 'text/plain' },
    };
    const full2 = { id: 'm2', threadId: 't2', historyId: '501', internalDate: '1700000000456' };
    const { client, calls } = makeClient((url) => {
      if (url.pathname.endsWith('/messages/m1')) return jsonResponse(200, full1);
      if (url.pathname.endsWith('/messages/m2')) return jsonResponse(200, full2);
      return jsonResponse(404, {});
    });

    const { messages, notFoundIds } = await client.getMessages(['m1', 'm2']);
    expect(notFoundIds).toEqual([]);
    expect(messages).toHaveLength(2);
    expect(messages[0]).toEqual({
      id: 'm1',
      historyId: '500',
      internalDate: 1700000000123,
      labelIds: ['INBOX', 'UNREAD'],
      payload: full1,
    });
    expect(messages[1]!.internalDate).toBe(1700000000456);
    expect(messages[1]!.labelIds).toEqual([]);
    expect(messages[1]!.payload).toEqual(full2);
    expect(calls.every((c) => c.url.searchParams.get('format') === 'full')).toBe(true);
    expect(calls.every((c) => headerValue(c.headers, 'Authorization') === 'Bearer test-token')).toBe(true);
  });

  it('reports a per-message 404 in notFoundIds and still returns the fetched messages', async () => {
    // Regression (Dec 3, 2026 poison-message block): one message in
    // the window was permanently deleted before the fetch; its 404
    // rejected the whole Promise.all, the sync aborted before its
    // cursor advanced, and every later sync died on the same ID.
    const full = { id: 'm1', threadId: 't1', historyId: '500', internalDate: '1700000000123' };
    const { client } = makeClient((url) => {
      if (url.pathname.endsWith('/messages/m1')) return jsonResponse(200, full);
      if (url.pathname.endsWith('/messages/gone')) {
        return jsonResponse(404, { error: { message: 'Requested entity was not found' } });
      }
      return jsonResponse(404, {});
    });
    const { messages, notFoundIds } = await client.getMessages(['gone', 'm1']);
    expect(notFoundIds).toEqual(['gone']);
    expect(messages).toHaveLength(1);
    expect(messages[0]!.id).toBe('m1');
  });

  it('still throws for the whole fetch when a message fails with a non-404 status', async () => {
    const { client } = makeClient((url) => {
      if (url.pathname.endsWith('/messages/m1')) {
        return jsonResponse(200, { id: 'm1', historyId: '500', internalDate: '1700000000123' });
      }
      return jsonResponse(500, { error: { message: 'secret body text' } });
    });
    const error = await client.getMessages(['m1', 'm2']).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(GmailApiError);
    expect((error as GmailApiError).status).toBe(500);
  });

  it('still throws on a 403 mid-batch (rate limit is not a tombstone)', async () => {
    const { client } = makeClient((url) => {
      if (url.pathname.endsWith('/messages/m1')) {
        return jsonResponse(200, { id: 'm1', historyId: '500', internalDate: '1700000000123' });
      }
      return jsonResponse(403, {
        error: { errors: [{ reason: 'rateLimitExceeded' }], status: 'RESOURCE_EXHAUSTED' },
      });
    });
    const error = await client.getMessages(['m1', 'm2']).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(GmailApiError);
    expect((error as GmailApiError).status).toBe(403);
    expect((error as GmailApiError).reason).toBe('rateLimitExceeded');
  });
});

/**
 * workerd receiver rule (regression test for the Nov 30, 2026 sync
 * fault): the real fetch throws "Illegal invocation: function
 * called with incorrect `this` reference" when invoked with a
 * receiver that is neither undefined nor the global object — e.g.
 * as a method of a client instance. Node's fetch ignores the
 * receiver, so the fault shipped through a green suite. This fake
 * enforces the rule; the client must call fetch bare.
 */
function strictReceiverFetch(handler: (url: URL) => Response | Promise<Response>) {
  return function (this: unknown, input: unknown, _init?: RequestInit) {
    if (this !== undefined && this !== globalThis) {
      throw new TypeError("Illegal invocation: function called with incorrect `this` reference.");
    }
    return handler(new URL(String(input)));
  } as unknown as typeof fetch;
}

describe('RestGmailClient fetch invocation (workerd receiver rule)', () => {
  it('invokes fetch with a bare receiver, never as a client method', async () => {
    const fetchFn = strictReceiverFetch((url) => {
      if (url.pathname.endsWith('/watch')) {
        return jsonResponse(200, { historyId: '12345', expiration: '1700600000000' });
      }
      if (url.pathname.endsWith('/profile')) return jsonResponse(200, { historyId: '999' });
      if (url.pathname.endsWith('/messages')) return jsonResponse(200, { messages: [{ id: 'm1' }] });
      return jsonResponse(404, {});
    });
    const client = new RestGmailClient({ accessToken: async () => 'test-token', fetchFn });
    const state = await client.watch('projects/p/topics/gmail-events');
    expect(state.historyId).toBe('12345');
    const listed = await client.messagesList('newer_than:30d');
    expect(listed).toEqual({ messages: [{ id: 'm1' }], historyId: '999' });
  });
});

describe('RestGmailClient quota pacing', () => {
  it('paces calls through the token bucket: a second 5-unit call waits for refill', async () => {
    // Regression (Nov 30, 2026): unpaced calls sustained more than
    // Gmail's ~250 units/s per-user budget and were refused (403)
    // mid-sync. With a 5-unit bucket refilling at 50 units/s, the
    // second message fetch cannot fire until ~100 ms of refill.
    const { TokenBucket } = await import('../src/feeds/mail/throttle.js');
    let now = 0;
    const pacer = new TokenBucket({
      capacity: 5,
      refillPerSecond: 50,
      now: () => now,
      sleep: async (ms) => {
        now += ms;
      },
    });
    const fetchTimes: number[] = [];
    const fetchFn = (async (input: unknown) => {
      fetchTimes.push(now);
      const url = new URL(String(input));
      const id = url.pathname.split('/').pop();
      return jsonResponse(200, { id, historyId: '9', internalDate: '1000', labelIds: [] });
    }) as unknown as typeof fetch;
    const client = new RestGmailClient({ accessToken: async () => 'test-token', fetchFn, pacer });
    const { messages } = await client.getMessages(['a', 'b']);
    expect(messages).toHaveLength(2);
    expect(fetchTimes).toHaveLength(2);
    expect(Math.max(...fetchTimes)).toBeGreaterThanOrEqual(100);
  });
});

describe('RestGmailClient error reason slugs', () => {
  it('surfaces the machine-readable reason from a 403 body — and nothing else from the body', async () => {
    const { client } = makeClient(() =>
      jsonResponse(403, {
        error: {
          code: 403,
          message: 'User rate limit exceeded for mailbox containing secret subject text',
          errors: [{ domain: 'usageLimits', reason: 'userRateLimitExceeded', message: 'User rate limit exceeded' }],
          status: 'PERMISSION_DENIED',
        },
      }),
    );
    const err = await client.watch('projects/x/topics/t').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GmailApiError);
    const apiErr = err as GmailApiError;
    expect(apiErr.status).toBe(403);
    expect(apiErr.reason).toBe('userRateLimitExceeded');
    expect(apiErr.message).toContain('userRateLimitExceeded');
    expect(apiErr.message).not.toContain('secret subject text');
  });

  it('omits the reason when the body carries no slug-shaped token', async () => {
    const { client } = makeClient(() => jsonResponse(500, { error: { message: 'secret body text' } }));
    const err = await client.watch('projects/x/topics/t').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GmailApiError);
    const apiErr = err as GmailApiError;
    expect(apiErr.reason).toBeUndefined();
    expect(apiErr.message).toBe('Gmail API watch failed with status 500');
    expect(apiErr.message).not.toContain('secret body text');
  });
});

describe('gmailErrorReason — adversarial bodies', () => {
  it('rejects reason values that are not single slug-shaped tokens', async () => {
    const { gmailErrorReason } = await import('../src/google/gmail-rest.js');
    const body = (reason: unknown) => JSON.stringify({ error: { errors: [{ reason }] } });
    expect(gmailErrorReason(body('rate limit exceeded'))).toBeUndefined(); // spaces
    expect(gmailErrorReason(body('user@example.com'))).toBeUndefined(); // punctuation + @
    expect(gmailErrorReason(body('a'.repeat(65)))).toBeUndefined(); // over the 64-char cap
    expect(gmailErrorReason(body(403))).toBeUndefined(); // not a string
    expect(gmailErrorReason(body(''))).toBeUndefined(); // empty
    expect(gmailErrorReason(body('rateLimitExceeded'))).toBe('rateLimitExceeded');
    expect(gmailErrorReason(body('insufficientPermissions'))).toBe('insufficientPermissions');
  });

  it('falls back to the status enum, and survives malformed bodies', async () => {
    const { gmailErrorReason } = await import('../src/google/gmail-rest.js');
    expect(
      gmailErrorReason(JSON.stringify({ error: { errors: [{ reason: 'has spaces' }], status: 'RESOURCE_EXHAUSTED' } })),
    ).toBe('RESOURCE_EXHAUSTED');
    expect(gmailErrorReason('not json at all')).toBeUndefined();
    expect(gmailErrorReason('')).toBeUndefined();
    expect(gmailErrorReason(JSON.stringify({}))).toBeUndefined();
    expect(gmailErrorReason(JSON.stringify({ error: { errors: 'nope' } }))).toBeUndefined();
  });
});
