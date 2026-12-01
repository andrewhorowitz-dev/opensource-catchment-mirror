/**
 * REST implementation of the GmailClient interface (spec §3.1).
 *
 * Talks to the Gmail API v1 REST endpoints with a bearer token supplied
 * by the caller (the token vault hands out access tokens; this client
 * never sees refresh tokens or credentials). Error messages name only
 * the operation and HTTP status — response bodies are never surfaced,
 * because Gmail error bodies can quote message data.
 */

import {
  HistoryNotFoundError,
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

  constructor(operation: string, status: number) {
    super(`Gmail API ${operation} failed with status ${status}`);
    this.name = 'GmailApiError';
    this.status = status;
  }
}

export interface RestGmailClientDeps {
  /** Returns a currently-valid OAuth access token for the mailbox. */
  accessToken: () => Promise<string>;
  fetchFn?: typeof fetch;
  /** API origin; defaults to 'https://gmail.googleapis.com'. */
  baseUrl?: string;
  /** Quota pacer; a default bucket (250 burst / 200 per s) is used when omitted. */
  pacer?: TokenBucket;
}

const HISTORY_TYPES = ['messageAdded', 'messageDeleted', 'labelAdded', 'labelRemoved'] as const;
const MAX_HISTORY_PAGES = 50;
const MAX_LISTED_MESSAGES = 2000;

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

  constructor(deps: RestGmailClientDeps) {
    this.accessToken = deps.accessToken;
    this.fetchImpl = deps.fetchFn;
    this.baseUrl = (deps.baseUrl ?? 'https://gmail.googleapis.com').replace(/\/$/, '');
    this.pacer = deps.pacer ?? new TokenBucket();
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
      throw new GmailApiError(operation, response.status);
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

    for (let page = 0; page < MAX_HISTORY_PAGES; page++) {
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

    while (messages.length < MAX_LISTED_MESSAGES) {
      const params = new URLSearchParams();
      params.set('q', query);
      if (pageToken !== undefined) params.set('pageToken', pageToken);
      const data = (await this.request('messagesList', `/gmail/v1/users/me/messages?${params.toString()}`)) as {
        messages?: { id: string }[];
        nextPageToken?: string;
      };
      for (const message of data.messages ?? []) {
        if (messages.length >= MAX_LISTED_MESSAGES) break;
        messages.push({ id: message.id });
      }
      pageToken = data.nextPageToken;
      if (pageToken === undefined) break;
    }

    const profile = (await this.request('getProfile', '/gmail/v1/users/me/profile')) as { historyId: string };
    return { messages, historyId: profile.historyId };
  }

  async getMessages(ids: string[]): Promise<GmailMessage[]> {
    return Promise.all(
      ids.map(async (id) => {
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
      }),
    );
  }
}
