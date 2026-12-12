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
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';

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
  /** Records requested per sub-batch (one Gmail request); defaults to DEFAULT_PULL_BATCH_SIZE. */
  pullBatchSize?: number;
  /** Total records any one pull may return; defaults to DEFAULT_PULL_MAX_RECORDS. */
  pullMaxRecords?: number;
  /** Pause between sub-batches of one pull, in ms; defaults to DEFAULT_PULL_SUBBATCH_PAUSE_MS. */
  subBatchPauseMs?: number;
  /**
   * Per-call fetch timeout in ms (spec §7); defaults to
   * DEFAULT_HTTP_TIMEOUT_MS. The signal is created per call and
   * covers the fetch only — never the pacer wait before it.
   */
  timeoutMs?: number;
  /** Sleep implementation for the sub-batch pause; injectable for tests. */
  sleep?: (ms: number) => Promise<void>;
}

const HISTORY_TYPES = ['messageAdded', 'messageDeleted', 'labelAdded', 'labelRemoved'] as const;
/** Default records per sub-batch — one Gmail request (CM_PULL_BATCH_SIZE overrides it). */
export const DEFAULT_PULL_BATCH_SIZE = 50;
/** Default total records per pull — the ceiling, never a target (CM_PULL_MAX_RECORDS overrides it). */
export const DEFAULT_PULL_MAX_RECORDS = 150;
/** Default pause between sub-batches of one pull, in ms (CM_PULL_SUBBATCH_PAUSE_SECONDS overrides it, in seconds). */
export const DEFAULT_PULL_SUBBATCH_PAUSE_MS = 1000;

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
  private readonly pullBatchSize: number;
  private readonly pullMaxRecords: number;
  private readonly subBatchPauseMs: number;
  private readonly timeoutMs: number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(deps: RestGmailClientDeps) {
    this.accessToken = deps.accessToken;
    this.fetchImpl = deps.fetchFn;
    this.baseUrl = (deps.baseUrl ?? 'https://gmail.googleapis.com').replace(/\/$/, '');
    this.pacer = deps.pacer ?? new TokenBucket();
    this.pullBatchSize = deps.pullBatchSize ?? DEFAULT_PULL_BATCH_SIZE;
    this.pullMaxRecords = deps.pullMaxRecords ?? DEFAULT_PULL_MAX_RECORDS;
    this.subBatchPauseMs = deps.subBatchPauseMs ?? DEFAULT_PULL_SUBBATCH_PAUSE_MS;
    this.timeoutMs = deps.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
    this.sleep = deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  /** The pause between sub-batches of one pull (never before the first, never after the last). */
  private async pauseBetweenSubBatches(subBatchIndex: number): Promise<void> {
    if (subBatchIndex > 0 && this.subBatchPauseMs > 0) {
      await this.sleep(this.subBatchPauseMs);
    }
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
    const requestInit: RequestInit = {
      method: init?.method ?? 'GET',
      headers,
      // Per-call timeout (spec §7): created here, at the fetch,
      // so the budget measures upstream latency only — the pacer
      // acquire and the token fetch above are not charged to it.
      // An abort rejects with a TimeoutError, which propagates
      // raw (never wrapped as GmailApiError, so it cannot be
      // misread as a provider refusal or a dead cursor).
      signal: AbortSignal.timeout(this.timeoutMs),
    };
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
    // Every pull has the same shape (Dec 11, 2026): sub-batches of
    // pullBatchSize records per request (maxResults on every call),
    // a pause between sub-batches, and a per-pull total ceiling of
    // pullMaxRecords. The ceiling is not a target — the pull ends
    // when the data runs out (the final sub-batch is partial and
    // no next page follows it).
    // The returned historyId advances only over records actually
    // read, so hitting the ceiling skips nothing: the next pull
    // resumes from the last record this one returned.
    const records: HistoryRecord[] = [];
    let maxHistoryId = startHistoryId;
    let pageToken: string | undefined;

    for (let subBatch = 0; records.length < this.pullMaxRecords; subBatch++) {
      await this.pauseBetweenSubBatches(subBatch);
      const requestSize = Math.min(this.pullBatchSize, this.pullMaxRecords - records.length);
      const params = new URLSearchParams();
      params.set('startHistoryId', startHistoryId);
      params.set('maxResults', String(requestSize));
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

      const entries = (data.history ?? []).slice(0, requestSize);
      for (const entry of entries) {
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

      // The pull ends when the data runs out: a partial final
      // sub-batch (149 records = 50 + 50 + 49) comes with no next
      // page and simply ends the loop — the ceiling is never
      // chased. A page token, when present, is followed.
      pageToken = data.nextPageToken;
      if (pageToken === undefined) break;
    }

    return { records, historyId: maxHistoryId };
  }

  async messagesList(query: string): Promise<{ messages: { id: string }[]; historyId: string }> {
    // The same pull shape as historyList (Dec 11, 2026): sub-batches
    // of pullBatchSize with maxResults set on every request, a pause
    // between sub-batches, and the pullMaxRecords ceiling — a partial
    // sub-batch ends the listing cleanly. This is the listing the
    // re-anchor (§3.1) derives its anchor from, so its brake is the
    // per-pull ceiling, exactly like a normal pull.
    const messages: { id: string }[] = [];
    let pageToken: string | undefined;

    for (let subBatch = 0; messages.length < this.pullMaxRecords; subBatch++) {
      await this.pauseBetweenSubBatches(subBatch);
      const requestSize = Math.min(this.pullBatchSize, this.pullMaxRecords - messages.length);
      const params = new URLSearchParams();
      params.set('q', query);
      params.set('maxResults', String(requestSize));
      if (pageToken !== undefined) params.set('pageToken', pageToken);
      const data = (await this.request('messagesList', `/gmail/v1/users/me/messages?${params.toString()}`)) as {
        messages?: { id: string }[];
        nextPageToken?: string;
      };
      const batch = (data.messages ?? []).slice(0, requestSize);
      for (const message of batch) {
        messages.push({ id: message.id });
      }
      // A partial final sub-batch comes with no next page and
      // ends the listing cleanly; a page token is followed.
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
