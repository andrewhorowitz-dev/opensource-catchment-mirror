import { describe, expect, it } from 'vitest';
import type { CachedItem } from '../src/core/types.js';
import { DailyDigestReader, HttpReaderApi, type ReaderApi, type ReaderReadResult } from '../src/readers/daily-digest.js';

const NOW = 1_800_000_000_000;

function item(id: string, at: number, subject: string, labels: string[] = ['INBOX']): CachedItem {
  return {
    id,
    tenantId: 'andrew',
    accountId: 'sub-1',
    feed: 'mail',
    ingestionClass: 'google',
    sourceCreatedAt: at,
    sourceUpdatedAt: at,
    payload: {
      labelIds: labels,
      payload: {
        headers: [
          { name: 'Subject', value: subject },
          { name: 'From', value: 'Sender <s@example.com>' },
        ],
      },
    },
  };
}

function api(result: ReaderReadResult): ReaderApi {
  return { async readMail() { return result; } };
}

describe('DailyDigestReader (first reader; built, not cut over)', () => {
  it('ready: window-filtered, newest first, unread mapped from labels', async () => {
    const reader = new DailyDigestReader(
      api({
        kind: 'answer',
        items: [
          item('old', NOW - 48 * 3600_000, 'Too old'),
          item('a', NOW - 3600_000, 'Newer', ['INBOX', 'UNREAD']),
          item('b', NOW - 2 * 3600_000, 'Older'),
        ],
      }),
      { now: () => NOW },
    );
    const outcome = await reader.digest('sub-1');
    expect(outcome.status).toBe('ready');
    if (outcome.status === 'ready') {
      expect(outcome.entries.map((e) => e.id)).toEqual(['a', 'b']);
      expect(outcome.entries[0]).toMatchObject({ subject: 'Newer', unread: true, from: 'Sender <s@example.com>' });
      expect(outcome.entries[1]?.unread).toBe(false);
    }
  });

  it('WORK_IN_PROGRESS maps to warming — never to an empty digest', async () => {
    const reader = new DailyDigestReader(api({ kind: 'error', code: 'WORK_IN_PROGRESS' }), { now: () => NOW });
    const outcome = await reader.digest('sub-1');
    expect(outcome).toEqual({ status: 'warming', accountId: 'sub-1', retryAfterMs: 5000 });
  });

  it('SOMETHING_WORSE maps to unavailable — stale never reads as all-quiet', async () => {
    const reader = new DailyDigestReader(api({ kind: 'error', code: 'SOMETHING_WORSE' }), { now: () => NOW });
    const outcome = await reader.digest('sub-1');
    expect(outcome).toEqual({ status: 'unavailable', accountId: 'sub-1', reason: 'SOMETHING_WORSE' });
  });

  it('an empty cache inside the window is a ready digest with zero entries (a real answer)', async () => {
    const reader = new DailyDigestReader(api({ kind: 'answer', items: [] }), { now: () => NOW });
    const outcome = await reader.digest('sub-1');
    expect(outcome).toEqual({ status: 'ready', accountId: 'sub-1', generatedAt: NOW, entries: [] });
  });
});

describe('HttpReaderApi fetch invocation (workerd receiver rule)', () => {
  it('invokes fetch with a bare receiver, never as a client method', async () => {
    // workerd's fetch throws "Illegal invocation" when its receiver
    // is a random object; Node's ignores it (Nov 30, 2026 fault).
    // The stub serves the token-first flow (§11.2): /authenticate
    // mints the client token, /read answers under it.
    const fetchFn = function (this: unknown, url?: unknown) {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError("Illegal invocation: function called with incorrect `this` reference.");
      }
      const payload = String(url).includes('/authenticate')
        ? {
            kind: 'authenticated',
            clientId: 'client-1',
            clientToken: 'cmc_test-token',
            expiresAt: Date.now() + 60 * 60 * 1000,
            sessionId: 'cms_test-session',
            serverPublicKey: null,
          }
        : { kind: 'answer', items: [] };
      return Promise.resolve(
        new Response(JSON.stringify(payload), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    } as unknown as typeof fetch;
    const api = new HttpReaderApi('https://collector.example.com', 'reader-key', fetchFn);
    await expect(api.readMail('sub-1' as never, 10)).resolves.toEqual({ kind: 'answer', items: [] });
  });
});
