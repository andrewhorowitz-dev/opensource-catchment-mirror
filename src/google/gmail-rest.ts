/**
 * REST implementation of the GmailClient interface (spec §3.1).
 *
 * Talks to the Gmail API v1 REST endpoints with a bearer token supplied
 * by the caller (the token vault hands out access tokens; this client
 * never sees refresh tokens or credentials). Error messages name only
 * the operation, the HTTP status, and Google's machine-readable
 * reason slug — response bodies are never surfaced whole, because
 * Gmail error bodies can quote message data (see gmailErrorReason).
 */

import {
  HistoryNotFoundError,
  type GetMessagesResult,
  type GmailClient,
  type GmailMessage,
  type HistoryRecord,
  type WatchState,
} from '../feeds/mail/gmail-client.js';
import { TokenBucket } from '../feeds/mail/throttle.js';

/**
 * Gmail's published per-call quota costs (units). Every call is
 * paced through a token bucket before it is issued (see
 * throttle.ts): the per-user budget is ~250 units/s, and an
 * unpaced sync — even concurrency-capped — sustains more than
 * that and is refused mid-run (403; Nov 30, 2026 sync fault).
 */
const OP_UNITS: Record<string, number> = {
  getProfile: 1,
  messagesList: 5,
  getMessage: 5,
  historyList: 5,
  watch: 5,
  stopWatch: 5,
};

export class GmailApiError extends Error {
  readonly status: number;
  /** Google's machine-readable reason slug (e.g. rateLimitExceeded), when present. */
  readonly reason?: string;

  constructor(operation: string, status: number, reason?: string) {
    super(`Gmail API ${operation} failed with status ${status}${reason ? ` (${reason})` : ''}`);
    this.name = 'GmailApiError';
    this.status = status;
    this.reason = reason;
  }
}

/**
 * Extract ONLY the machine-readable reason slug from a Gmail error
 * body. Error bodies are never surfaced whole (they can quote
 * message data); the slug is an enum-like token from a fixed
 * vocabulary (rateLimitExceeded, userRateLimitExceeded,
 * insufficientPermissions, forbidden, …) that names the failure
 * class and carries no user data — the same treatment the spec
 * already gives Firestore error codes. Anything that is not a
 * single slug-shaped token is discarded.
 */
export function gmailErrorReason(bodyText: string): string | undefined {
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

export interface RestGmailClientDeps {
  /** Returns a currently-valid OAuth access token for the mailbox. */
  accessToken: () => Promise<string>;
  fetchFn?: typeof fetch;
  /** API origin; defaults to 'https://gmail.googleapis.com'. */
  baseUrl?: string;
  /** Quota pacer; a default bucket (250 burst / 100 per s) is used when omitted. */
  pacer?: TokenBucket;
  /** history.list page cap per pull; defaults to DEFAULT_MAX_HISTORY_PAGES. */
  maxHistoryPages?: number;
  /** messages.list result cap; defaults to DEFAULT_MAX_LISTED_MESSAGES. */
  maxListedMessages?: number;
}

const HISTORY_TYPES = ['messageAdded', 'messageDeleted', 'labelAdded', 'labelRemoved'] as const;
/** Default history.list page cap per pull (CM_MAX_HISTORY_PAGES overrides it). */
export const DEFAULT_MAX_HISTORY_PAGES = 50;
/** Default messages.list result cap — the hard brake on any listing (CM_MAX_LISTED_MESSAGES overrides it). */
export const DEFAULT_MAX_LISTED_MESSAGES = 2000;

interface HistoryEntryJson {
  id?: string;
  messagesAdded?: { message?: { id?: string } }[];
  messagesDeleted?: { message?: { id?: string } }[];
  labelsAdded?: { message?: { id?: string } }[];
  labelsRemoved?: { message?: { id?: string } }[];
}

export class RestGmailClient implements GmailClient {
  private readonly accessToken: () => Promise<string>;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly baseUrl: string;
  private readonly pacer: TokenBucket;
  private readonly maxHistoryPages: number;
  private readonly maxListedMessages: number;

  constructor(deps: RestGmailClientDeps) {
    this.accessToken = deps.accessToken;
    this.fetchImpl = deps.fetchFn;
    this.baseUrl = (deps.baseUrl ?? 'https://gmail.googleapis.com').replace(/\/$/, '');
    this.pacer = deps.pacer ?? new TokenBucket();
    this.maxHistoryPages = deps.maxHistoryPages ?? DEFAULT_MAX_HISTORY_PAGES;
    this.maxListedMessages = deps.maxListedMessages ?? DEFAULT_MAX_LISTED_MESSAGES;
  }

  /**
   * The fetch implementation, retrieved per call and then invoked
   * as a BARE call — never as a method of this client. workerd's
   * fetch throws "Illegal invocation: function called with
   * incorrect `this` reference" when its receiver is not the global
   * object; storing fetch on the instance and calling
   * this.fetchFn(...) was the Nov 30, 2026 sync fault — every sync
   * threw on its first Gmail call, deterministically, while Node's
   * receiver-insensitive fetch let the whole test suite pass. Same
   * idiom as the Firestore client, which was live-proven the same
   * day (the connect flow ran on it).
   */
  private fetchFn(): typeof fetch {
    return this.fetchImpl ?? fetch;
  }

  private async request(operation: string, path: string, init?: { method?: string; body?: unknown }): Promise<unknown> {
    await this.pacer.acquire(OP_UNITS[operation] ?? 5);
    const headers: Record<string, string> = {
      Authorization: `Bearer ${await this.accessToken()}`,
    };
    const requestInit: RequestInit = { method: init?.method ?? 'GET', headers };
    if (init?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      requestInit.body = JSON.stringify(init.body);
    }
    const response = await this.fetchFn()(`${this.baseUrl}${path}`, requestInit);
    if (!response.ok) {
      const bodyText = await response.text().catch(() => '');
      throw new GmailApiError(operation, response.status, gmailErrorReason(bodyText));
    }
    if (response.status === 204) return undefined;
    return (await response.json().catch(() => undefined)) as unknown;
  }

  async watch(topicName: string): Promise<WatchState> {
    const data = (await this.request('watch', '/gmail/v1/users/me/watch', {
      method: 'POST',
      body: { topicName, labelIds: ['INBOX'] },
    })) as { historyId: string; expiration: string };
    return { historyId: data.historyId, expiration: Number(data.expiration) };
  }

  async stopWatch(): Promise<void> {
    await this.request('stopWatch', '/gmail/v1/users/me/stop', { method: 'POST' });
  }

  async historyList(startHistoryId: string): Promise<{ records: HistoryRecord[]; historyId: string }> {
    const records: HistoryRecord[] = [];
    let maxHistoryId = startHistoryId;
    let pageToken: string | undefined;

    for (let page = 0; page < this.maxHistoryPages; page++) {
      const params = new URLSearchParams();
      params.set('startHistoryId', startHistoryId);
      for (const type of HISTORY_TYPES) params.append('historyTypes', type);
      if (pageToken !== undefined) params.set('pageToken', pageToken);

      let data: { history?: HistoryEntryJson[]; nextPageToken?: string };
      try {
        data = (await this.request('historyList', `/gmail/v1/users/me/history?${params.toString()}`)) as typeof data;
      } catch (error) {
        if (error instanceof GmailApiError && error.status === 404) {
          throw new HistoryNotFoundError(startHistoryId);
        }
        throw error;
      }

      for (const entry of data.history ?? []) {
        const ids = (list: { message?: { id?: string } }[] | undefined): { id: string }[] =>
          (list ?? []).flatMap((item) => (item.message?.id !== undefined ? [{ id: item.message.id }] : []));
        records.push({
          messagesAdded: ids(entry.messagesAdded),
          messagesDeleted: ids(entry.messagesDeleted),
          labelsChanged: [...ids(entry.labelsAdded), ...ids(entry.labelsRemoved)],
        });
        if (entry.id !== undefined && BigInt(entry.id) > BigInt(maxHistoryId)) {
          maxHistoryId = entry.id;
        }
      }

      pageToken = data.nextPageToken;
      if (pageToken === undefined) break;
    }

    return { records, historyId: maxHistoryId };
  }

  async messagesList(query: string): Promise<{ messages: { id: string }[]; historyId: string }> {
    const messages: { id: string }[] = [];
    let pageToken: string | undefined;

    while (messages.length < this.maxListedMessages) {
      const params = new URLSearchParams();
      params.set('q', query);
      if (pageToken !== undefined) params.set('pageToken', pageToken);
      const data = (await this.request('messagesList', `/gmail/v1/users/me/messages?${params.toString()}`)) as {
        messages?: { id: string }[];
        nextPageToken?: string;
      };
      for (const message of data.messages ?? []) {
        if (messages.length >= this.maxListedMessages) break;
        messages.push({ id: message.id });
      }
      pageToken = data.nextPageToken;
      if (pageToken === undefined) break;
    }

    const profile = (await this.request('getProfile', '/gmail/v1/users/me/profile')) as { historyId: string };
    return { messages, historyId: profile.historyId };
  }

  async profileHistoryId(): Promise<string> {
    const profile = (await this.request('getProfile', '/gmail/v1/users/me/profile')) as { historyId: string };
    return profile.historyId;
  }

  async getMessages(ids: string[]): Promise<GetMessagesResult> {
    // A 404 for an individual message means it was deleted or
    // expunged between the listing/history event and this fetch:
    // report it in notFoundIds (the caller tombstones it) instead
    // of failing the whole batch. Before this, one poisoned ID
    // rejected the Promise.all and aborted every sync whose window
    // contained it — deterministically, forever (the Dec 3, 2026
    // andrew@ block: 3,095 consecutive failures on one dead ID).
    // Every other status keeps the old behavior: throw.
    const results = await Promise.all(
      ids.map(async (id): Promise<GmailMessage | null> => {
        try {
          const msg = (await this.request(
            'getMessage',
            `/gmail/v1/users/me/messages/${encodeURIComponent(id)}?format=full`,
          )) as {
            id: string;
            historyId: string;
            internalDate: string;
            labelIds?: string[];
          };
          return {
            id: msg.id,
            historyId: msg.historyId,
            internalDate: Number(msg.internalDate),
            labelIds: msg.labelIds ?? [],
            payload: msg,
          } satisfies GmailMessage;
        } catch (error) {
          if (error instanceof GmailApiError && error.status === 404) return null;
          throw error;
        }
      }),
    );
    const messages: GmailMessage[] = [];
    const notFoundIds: string[] = [];
    ids.forEach((id, i) => {
      const msg = results[i];
      if (msg) messages.push(msg);
      else notFoundIds.push(id);
    });
    return { messages, notFoundIds };
  }
}
