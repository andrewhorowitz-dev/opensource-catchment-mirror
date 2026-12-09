import { describe, expect, it } from 'vitest';
import { GmailApiError, RestGmailClient } from '../src/google/gmail-rest.js';
import { HistoryNotFoundError } from '../src/feeds/mail/gmail-client.js';

interface RecordedCall {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body: unknown;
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
    expect(call.headers['Authorization']).toBe('Bearer test-token');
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
    expect(calls.every((c) => c.headers['Authorization'] === 'Bearer test-token')).toBe(true);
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
