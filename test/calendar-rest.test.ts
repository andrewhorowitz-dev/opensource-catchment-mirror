/**
 * The Calendar REST client (spec §3.2): URL shapes, pagination,
 * syncToken adoption, the 410 → SyncTokenGoneError mapping, watch
 * registration, channel stop, and the §7 transport discipline
 * (bare fetch, per-call timeout signal, slug-only errors).
 */

import { describe, expect, it } from 'vitest';
import { RestCalendarClient, CalendarApiError } from '../src/google/calendar-rest.js';
import { PushNotSupportedError, SyncTokenGoneError } from '../src/feeds/calendar/calendar.js';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeClient(fetchFn: typeof fetch) {
  return new RestCalendarClient({ accessToken: async () => 'tok', fetchFn });
}

describe('RestCalendarClient', () => {
  it('calendarList maps entries and follows pagination', async () => {
    const urls: string[] = [];
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      urls.push(url);
      if (url.includes('pageToken=next-1')) {
        return jsonResponse({ items: [{ id: 'cal-b' }] });
      }
      return jsonResponse({
        items: [{ id: 'cal-a', primary: true, summary: 'Main', accessRole: 'owner' }],
        nextPageToken: 'next-1',
      });
    }) as typeof fetch;
    const entries = await makeClient(fetchFn).calendarList();
    expect(entries).toEqual([
      { id: 'cal-a', primary: true, summary: 'Main', accessRole: 'owner' },
      { id: 'cal-b', primary: false },
    ]);
    expect(urls).toHaveLength(2);
    expect(urls[0]).toContain('/calendar/v3/users/me/calendarList');
    expect(urls[0]).toContain('minAccessRole=reader');
  });

  it('eventsList follows pages and returns the final nextSyncToken', async () => {
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      if (url.includes('pageToken=p2')) {
        return jsonResponse({
          items: [{ id: 'e2', status: 'confirmed', updated: '2026-12-01T00:00:00Z' }],
          nextSyncToken: 'tok-final',
        });
      }
      return jsonResponse({
        items: [{ id: 'e1', status: 'confirmed', updated: '2026-12-01T00:00:00Z' }],
        nextPageToken: 'p2',
      });
    }) as typeof fetch;
    const result = await makeClient(fetchFn).eventsList('cal-1', 'tok-start');
    expect(result.events.map((e) => e.id)).toEqual(['e1', 'e2']);
    expect(result.nextSyncToken).toBe('tok-final');
  });

  it('eventsList maps a 410 to SyncTokenGoneError', async () => {
    const fetchFn = (async () =>
      jsonResponse({ error: { errors: [{ reason: 'gone' }] } }, 410)) as typeof fetch;
    await expect(makeClient(fetchFn).eventsList('cal-1', 'stale')).rejects.toBeInstanceOf(
      SyncTokenGoneError,
    );
  });

  it('eventsListWindow sends time bounds and showDeleted, and adopts the final token', async () => {
    let seenUrl = '';
    const fetchFn = (async (input: unknown) => {
      seenUrl = String(input);
      return jsonResponse({
        items: [
          {
            id: 'e1',
            status: 'cancelled',
            updated: '2026-12-05T10:00:00Z',
            // Cancelled delta entries may carry no start/end.
          },
        ],
        nextSyncToken: 'tok-window',
      });
    }) as typeof fetch;
    const result = await makeClient(fetchFn).eventsListWindow('cal-1', 1000, 2000);
    const url = new URL(seenUrl);
    expect(url.searchParams.get('timeMin')).toBe(new Date(1000).toISOString());
    expect(url.searchParams.get('timeMax')).toBe(new Date(2000).toISOString());
    expect(url.searchParams.get('showDeleted')).toBe('true');
    // Google rejects orderBy=startTime with singleEvents=false;
    // the window request must not carry an ordering.
    expect(url.searchParams.get('orderBy')).toBeNull();
    expect(url.searchParams.get('singleEvents')).toBe('false');
    expect(result.nextSyncToken).toBe('tok-window');
    // A cancelled event without start/end falls back to its
    // cancellation time for both bounds (tombstone retention clock).
    expect(result.events[0]?.status).toBe('cancelled');
    expect(result.events[0]?.start).toBe(Date.parse('2026-12-05T10:00:00Z'));
    expect(result.events[0]?.end).toBe(Date.parse('2026-12-05T10:00:00Z'));
  });

  it('eventsListWindowPage returns one page with its continuation token, then the final page with the sync token', async () => {
    const urls: string[] = [];
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      urls.push(url);
      if (url.includes('pageToken=p2')) {
        return jsonResponse({
          items: [{ id: 'e2', status: 'confirmed', updated: '2026-12-01T00:00:00Z' }],
          nextSyncToken: 'tok-final',
        });
      }
      return jsonResponse({
        items: [{ id: 'e1', status: 'confirmed', updated: '2026-12-01T00:00:00Z' }],
        nextPageToken: 'p2',
      });
    }) as typeof fetch;
    const client = makeClient(fetchFn);
    const first = await client.eventsListWindowPage('cal-1', 1000, 2000);
    expect(first.events.map((e) => e.id)).toEqual(['e1']);
    expect(first.nextPageToken).toBe('p2');
    expect(first.nextSyncToken).toBeUndefined();
    // The window call shape is the full listing's: time bounds
    // and showDeleted ride every page.
    const firstUrl = new URL(urls[0]!);
    expect(firstUrl.searchParams.get('timeMin')).toBe(new Date(1000).toISOString());
    expect(firstUrl.searchParams.get('showDeleted')).toBe('true');
    const second = await client.eventsListWindowPage('cal-1', 1000, 2000, first.nextPageToken);
    expect(second.events.map((e) => e.id)).toEqual(['e2']);
    expect(second.nextPageToken).toBeUndefined();
    expect(second.nextSyncToken).toBe('tok-final');
    expect(new URL(urls[1]!).searchParams.get('pageToken')).toBe('p2');
  });

  it('eventsListWindowPage maps a 410 to SyncTokenGoneError', async () => {
    const fetchFn = (async () =>
      jsonResponse({ error: { errors: [{ reason: 'gone' }] } }, 410)) as typeof fetch;
    await expect(
      makeClient(fetchFn).eventsListWindowPage('cal-1', 1000, 2000, 'stale-page'),
    ).rejects.toBeInstanceOf(SyncTokenGoneError);
  });

  it('watch posts the registration and returns resourceId and expiration', async () => {
    let seenBody: unknown;
    const fetchFn = (async (_input: unknown, init?: RequestInit) => {
      seenBody = JSON.parse(String(init?.body));
      return jsonResponse({ resourceId: 'res-1', expiration: '1798000000000' });
    }) as typeof fetch;
    const reg = await makeClient(fetchFn).watch('cal-1', 'chan-1', 'https://collector.invalid/calendar/notify');
    expect(reg).toEqual({ resourceId: 'res-1', expiration: 1798000000000 });
    expect(seenBody).toEqual({
      id: 'chan-1',
      type: 'web_hook',
      address: 'https://collector.invalid/calendar/notify',
      params: { ttl: String(30 * 24 * 60 * 60) },
    });
  });

  it('stopChannel posts to /channels/stop', async () => {
    let seenUrl = '';
    let seenBody: unknown;
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      seenUrl = String(input);
      seenBody = JSON.parse(String(init?.body));
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    await makeClient(fetchFn).stopChannel('chan-1', 'res-1');
    expect(seenUrl).toContain('/calendar/v3/channels/stop');
    expect(seenBody).toEqual({ id: 'chan-1', resourceId: 'res-1' });
  });

  it('watch maps a pushNotSupportedForRequestedResource refusal to PushNotSupportedError', async () => {
    const fetchFn = (async () =>
      jsonResponse(
        { error: { errors: [{ reason: 'pushNotSupportedForRequestedResource' }] } },
        400,
      )) as typeof fetch;
    const err = await makeClient(fetchFn)
      .watch('cal-import', 'chan-1', 'https://collector.invalid/calendar/notify')
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PushNotSupportedError);
  });

  it('an error response surfaces status and reason slug only', async () => {
    const fetchFn = (async () =>
      jsonResponse(
        { error: { errors: [{ reason: 'rateLimitExceeded', message: 'slow down, user@example.com' }] } },
        403,
      )) as typeof fetch;
    const err = await makeClient(fetchFn)
      .calendarList()
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CalendarApiError);
    const apiErr = err as CalendarApiError;
    expect(apiErr.status).toBe(403);
    expect(apiErr.reason).toBe('rateLimitExceeded');
    expect(apiErr.message).not.toContain('user@example.com');
  });

  it('invokes fetch bare with a per-call timeout signal', async () => {
    // workerd's fetch throws "Illegal invocation" when called
    // with a non-global receiver (§7): the fake asserts the same
    // discipline the Gmail client is held to.
    let seenSignal: AbortSignal | null | undefined;
    const fetchFn = function (this: unknown, _input: unknown, init?: RequestInit) {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError('Illegal invocation');
      }
      seenSignal = init?.signal;
      return Promise.resolve(jsonResponse({ items: [] }));
    } as unknown as typeof fetch;
    await makeClient(fetchFn).calendarList();
    expect(seenSignal).toBeInstanceOf(AbortSignal);
  });
});
