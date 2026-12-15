/**
 * REST implementation of the CalendarClient interface (spec §3.2).
 *
 * Talks to the Google Calendar API v3 REST endpoints with a bearer
 * token supplied by the caller (the token vault hands out access
 * tokens; this client never sees refresh tokens or credentials).
 * Same transport discipline as the Gmail client: fetch is invoked
 * as a bare call (§7), every call carries a per-call timeout
 * signal, and error messages name only the operation, the HTTP
 * status, and Google's machine-readable reason slug — response
 * bodies are never surfaced whole, because Calendar error bodies
 * can quote event data.
 *
 * Events are cached as served: no recurrence expansion
 * (singleEvents stays off), so a recurring event is cached as its
 * master resource, exactly as Google returns it.
 */

import {
  PushNotSupportedError,
  SyncTokenGoneError,
  type CalendarClient,
  type CalendarEvent,
  type CalendarListEntry,
} from '../feeds/calendar/calendar.js';
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';

export class CalendarApiError extends Error {
  readonly status: number;
  /** Google's machine-readable reason slug (e.g. rateLimitExceeded), when present. */
  readonly reason?: string;

  constructor(operation: string, status: number, reason?: string) {
    super(`Calendar API ${operation} failed with status ${status}${reason ? ` (${reason})` : ''}`);
    this.name = 'CalendarApiError';
    this.status = status;
    this.reason = reason;
  }
}

/**
 * Extract ONLY the machine-readable reason slug from a Calendar
 * error body — the same treatment as gmail-rest's extractor (the
 * Google error envelope is one shape across APIs): bodies are
 * never surfaced whole, and anything that is not a single
 * slug-shaped token is discarded.
 */
export function calendarErrorReason(bodyText: string): string | undefined {
  try {
    const body = JSON.parse(bodyText) as {
      error?: { errors?: { reason?: unknown }[]; status?: unknown };
    };
    const reason = body.error?.errors?.[0]?.reason;
    if (typeof reason === 'string' && /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(reason)) return reason;
    const status = body.error?.status;
    if (typeof status === 'string' && /^[A-Z][A-Z0-9_]{0,63}$/.test(status)) return status;
    return undefined;
  } catch {
    return undefined;
  }
}

export interface RestCalendarClientDeps {
  /** Returns a currently-valid OAuth access token for the account. */
  accessToken: () => Promise<string>;
  fetchFn?: typeof fetch;
  /** API origin; defaults to 'https://www.googleapis.com'. */
  baseUrl?: string;
  /**
   * Per-call fetch timeout in ms (spec §7); defaults to
   * DEFAULT_HTTP_TIMEOUT_MS. The signal is created per call and
   * covers the fetch only.
   */
  timeoutMs?: number;
  /** Channel TTL requested at watch registration, seconds (Google caps channels at ~30 days). */
  channelTtlSeconds?: number;
}

/** The channel TTL requested at registration: 30 days, the Calendar API's maximum. */
export const DEFAULT_CHANNEL_TTL_SECONDS = 30 * 24 * 60 * 60;

const PAGE_SIZE = 250;

interface EventTimeJson {
  dateTime?: string;
  date?: string;
}

interface EventJson {
  id?: string;
  status?: string;
  created?: string;
  updated?: string;
  start?: EventTimeJson;
  end?: EventTimeJson;
}

function parseEventTime(t: EventTimeJson | undefined): number | undefined {
  const raw = t?.dateTime ?? t?.date;
  if (raw === undefined) return undefined;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : undefined;
}

function toCalendarEvent(calendarId: string, item: EventJson): CalendarEvent | undefined {
  if (typeof item.id !== 'string') return undefined;
  const updated = item.updated !== undefined ? Date.parse(item.updated) : NaN;
  const updatedMs = Number.isFinite(updated) ? updated : 0;
  // Cancelled events in an incremental delta often carry no
  // start/end at all. The tombstone's retention clock then runs
  // from the cancellation time — the only honest timestamp left.
  const start = parseEventTime(item.start) ?? updatedMs;
  const end = parseEventTime(item.end) ?? start;
  const created = item.created !== undefined ? Date.parse(item.created) : NaN;
  return {
    id: item.id,
    calendarId,
    status: item.status === 'cancelled' ? 'cancelled' : 'confirmed',
    ...(Number.isFinite(created) ? { created } : {}),
    updated: updatedMs,
    start,
    end,
    payload: item,
  };
}

export class RestCalendarClient implements CalendarClient {
  private readonly accessToken: () => Promise<string>;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly channelTtlSeconds: number;

  constructor(deps: RestCalendarClientDeps) {
    this.accessToken = deps.accessToken;
    this.fetchImpl = deps.fetchFn;
    this.baseUrl = (deps.baseUrl ?? 'https://www.googleapis.com').replace(/\/$/, '');
    this.timeoutMs = deps.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
    this.channelTtlSeconds = deps.channelTtlSeconds ?? DEFAULT_CHANNEL_TTL_SECONDS;
  }

  /**
   * The fetch implementation, retrieved per call and then invoked
   * as a BARE call — never as a method of this client (workerd's
   * fetch throws "Illegal invocation" for a non-global receiver;
   * see gmail-rest.ts and spec §7).
   */
  private fetchFn(): typeof fetch {
    return this.fetchImpl ?? fetch;
  }

  private async request(
    operation: string,
    path: string,
    init?: { method?: string; body?: unknown },
  ): Promise<unknown> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${await this.accessToken()}`,
    };
    const requestInit: RequestInit = {
      method: init?.method ?? 'GET',
      headers,
      // Per-call timeout (spec §7), created at the fetch so the
      // budget measures upstream latency only. An abort rejects
      // with a TimeoutError, propagated raw — never wrapped as a
      // CalendarApiError, so it cannot be misread as a provider
      // refusal or a dead cursor.
      signal: AbortSignal.timeout(this.timeoutMs),
    };
    if (init?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      requestInit.body = JSON.stringify(init.body);
    }
    const response = await this.fetchFn()(`${this.baseUrl}${path}`, requestInit);
    if (!response.ok) {
      const bodyText = await response.text().catch(() => '');
      throw new CalendarApiError(operation, response.status, calendarErrorReason(bodyText));
    }
    if (response.status === 204) return undefined;
    return (await response.json().catch(() => undefined)) as unknown;
  }

  async calendarList(): Promise<CalendarListEntry[]> {
    const entries: CalendarListEntry[] = [];
    let pageToken: string | undefined;
    for (;;) {
      const params = new URLSearchParams();
      params.set('minAccessRole', 'reader');
      params.set('maxResults', String(PAGE_SIZE));
      if (pageToken !== undefined) params.set('pageToken', pageToken);
      const data = (await this.request(
        'calendarList',
        `/calendar/v3/users/me/calendarList?${params.toString()}`,
      )) as {
        items?: { id?: string; primary?: boolean; summary?: string; accessRole?: string }[];
        nextPageToken?: string;
      };
      for (const item of data.items ?? []) {
        if (typeof item.id !== 'string') continue;
        entries.push({
          id: item.id,
          primary: item.primary === true,
          ...(typeof item.summary === 'string' ? { summary: item.summary } : {}),
          ...(typeof item.accessRole === 'string' ? { accessRole: item.accessRole } : {}),
        });
      }
      pageToken = data.nextPageToken;
      if (pageToken === undefined) break;
    }
    return entries;
  }

  /**
   * Fetch ONE page of an events.list call shape. A page carries
   * a nextPageToken (more pages follow), a nextSyncToken (the
   * final page), or — from a well-formed Google response —
   * never neither: a page with no continuation of either kind
   * means the listing cannot be resumed or adopted, which is
   * an error in the same class as a missing final token.
   */
  private async listEventsPage(
    operation: string,
    calendarId: string,
    baseParams: URLSearchParams,
    pageToken: string | undefined,
  ): Promise<{ events: CalendarEvent[]; nextPageToken?: string; nextSyncToken?: string }> {
    const params = new URLSearchParams(baseParams);
    params.set('maxResults', String(PAGE_SIZE));
    if (pageToken !== undefined) params.set('pageToken', pageToken);
    let data: { items?: EventJson[]; nextPageToken?: string; nextSyncToken?: string };
    try {
      data = (await this.request(
        operation,
        `/calendar/v3/calendars/${encodeURIComponent(calendarId)}/events?${params.toString()}`,
      )) as typeof data;
    } catch (err) {
      if (err instanceof CalendarApiError && err.status === 410) {
        throw new SyncTokenGoneError();
      }
      throw err;
    }
    const events: CalendarEvent[] = [];
    for (const item of data.items ?? []) {
      const ev = toCalendarEvent(calendarId, item);
      if (ev) events.push(ev);
    }
    const nextPageToken = typeof data.nextPageToken === 'string' ? data.nextPageToken : undefined;
    const nextSyncToken = typeof data.nextSyncToken === 'string' ? data.nextSyncToken : undefined;
    if (nextPageToken === undefined && nextSyncToken === undefined) {
      throw new CalendarApiError(operation, 0, 'missingSyncToken');
    }
    return {
      events,
      ...(nextPageToken !== undefined ? { nextPageToken } : {}),
      ...(nextSyncToken !== undefined ? { nextSyncToken } : {}),
    };
  }

  /**
   * Page through one events.list call shape to its end. With a
   * syncToken, Google returns cancelled events in the delta and
   * puts nextSyncToken only on the final page; the loop follows
   * nextPageToken until the final page's token arrives.
   */
  private async listAllEvents(
    operation: string,
    calendarId: string,
    baseParams: URLSearchParams,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }> {
    const events: CalendarEvent[] = [];
    let pageToken: string | undefined;
    let nextSyncToken: string | undefined;
    for (;;) {
      const page = await this.listEventsPage(operation, calendarId, baseParams, pageToken);
      events.push(...page.events);
      if (page.nextSyncToken !== undefined) nextSyncToken = page.nextSyncToken;
      pageToken = page.nextPageToken;
      if (pageToken === undefined) break;
    }
    if (nextSyncToken === undefined) {
      // Google always issues a nextSyncToken on the final page of
      // a syncToken or window listing. Its absence means the pass
      // did not complete — failing loudly beats adopting a cursor
      // that would silently re-pull (or skip) the same span.
      throw new CalendarApiError(operation, 0, 'missingSyncToken');
    }
    return { events, nextSyncToken };
  }

  async eventsList(
    calendarId: string,
    syncToken: string,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }> {
    const params = new URLSearchParams();
    params.set('syncToken', syncToken);
    return this.listAllEvents('eventsList', calendarId, params);
  }

  /** The window listing's call shape (see eventsListWindow). */
  private windowParams(timeMin: number, timeMax: number): URLSearchParams {
    const params = new URLSearchParams();
    params.set('timeMin', new Date(timeMin).toISOString());
    params.set('timeMax', new Date(timeMax).toISOString());
    // No orderBy: Google rejects orderBy=startTime together with
    // singleEvents=false (400 "The requested ordering is not
    // available for the particular query"), and nothing downstream
    // depends on the window arriving sorted.
    params.set('singleEvents', 'false');
    // Cancelled events inside the window must arrive too, so a
    // re-sync reconciles deletions instead of leaving ghosts.
    params.set('showDeleted', 'true');
    return params;
  }

  async eventsListWindow(
    calendarId: string,
    timeMin: number,
    timeMax: number,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }> {
    return this.listAllEvents('eventsListWindow', calendarId, this.windowParams(timeMin, timeMax));
  }

  /**
   * One page of the window listing, for the module's bounded
   * fill (§3.2): the caller applies each page as it lands and
   * persists the continuation, so a baseline too large for one
   * pass resumes instead of restarting. A 410 — Google has
   * invalidated the stored page token — maps to
   * SyncTokenGoneError, exactly as on the full listing: the
   * caller restarts that calendar's window listing.
   */
  async eventsListWindowPage(
    calendarId: string,
    timeMin: number,
    timeMax: number,
    pageToken?: string,
  ): Promise<{ events: CalendarEvent[]; nextPageToken?: string; nextSyncToken?: string }> {
    return this.listEventsPage(
      'eventsListWindow',
      calendarId,
      this.windowParams(timeMin, timeMax),
      pageToken,
    );
  }

  async watch(
    calendarId: string,
    channelId: string,
    address: string,
  ): Promise<{ resourceId: string; expiration: number }> {
    let data: { resourceId?: string; expiration?: string };
    try {
      data = (await this.request(
        'watch',
        `/calendar/v3/calendars/${encodeURIComponent(calendarId)}/events/watch`,
        {
          method: 'POST',
          body: {
            id: channelId,
            type: 'web_hook',
            address,
            params: { ttl: String(this.channelTtlSeconds) },
          },
        },
      )) as { resourceId?: string; expiration?: string };
    } catch (err) {
      // A permanent property of the resource, not an API
      // failure: translate it so the module can record the
      // calendar pull-only instead of failing the pass.
      if (err instanceof CalendarApiError && err.reason === 'pushNotSupportedForRequestedResource') {
        throw new PushNotSupportedError();
      }
      throw err;
    }
    if (typeof data.resourceId !== 'string' || typeof data.expiration !== 'string') {
      throw new CalendarApiError('watch', 0, 'malformedWatchResponse');
    }
    return { resourceId: data.resourceId, expiration: Number(data.expiration) };
  }

  async stopChannel(channelId: string, resourceId: string): Promise<void> {
    await this.request('stopChannel', '/calendar/v3/channels/stop', {
      method: 'POST',
      body: { id: channelId, resourceId },
    });
  }
}
