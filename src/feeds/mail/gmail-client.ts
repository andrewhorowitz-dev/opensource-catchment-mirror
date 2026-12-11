/**
 * The Gmail client interface (spec §3.1).
 *
 * The mail module talks to Gmail only through this interface.
 * Production wiring supplies an implementation backed by the operator's
 * OAuth tokens (held behind the token-vault interface, §14.3); tests
 * supply fakes. No implementation with live credentials ships here.
 */

export interface GmailMessage {
  id: string;
  historyId: string;
  /** Epoch ms the message was received. */
  internalDate: number;
  labelIds: string[];
  payload: unknown;
}

export interface HistoryRecord {
  /** Messages added in this history window. */
  messagesAdded: { id: string }[];
  /** Messages deleted — deletion events propagate (§9.2). */
  messagesDeleted: { id: string }[];
  /** Messages whose labels changed; treated as updates. */
  labelsChanged: { id: string }[];
}

export interface WatchState {
  historyId: string;
  /** Epoch ms when the watch registration expires (7 days from registration). */
  expiration: number;
}

export class HistoryNotFoundError extends Error {
  constructor(historyId: string) {
    super(`historyId ${historyId} is no longer available (404): a bounded re-baseline is required`);
    this.name = 'HistoryNotFoundError';
  }
}

export interface GetMessagesResult {
  /** The messages that could be fetched, in request order. */
  messages: GmailMessage[];
  /**
   * IDs the source reported as permanently gone (404) during this
   * fetch, in request order. A per-message 404 is NOT an error for
   * the batch: the message was deleted or expunged between the
   * listing/history event and the fetch, so there is nothing to
   * fetch — the caller applies deletion semantics (tombstoning)
   * for these IDs instead of aborting the sync. Any other failure
   * still throws for the whole call.
   */
  notFoundIds: string[];
}

export interface GmailClient {
  /** Register (or replace) the INBOX watch for this mailbox. */
  watch(topicName: string): Promise<WatchState>;
  stopWatch(): Promise<void>;
  /** Incremental history since `startHistoryId`. Throws HistoryNotFoundError on 404. */
  historyList(startHistoryId: string): Promise<{ records: HistoryRecord[]; historyId: string }>;
  /** Bounded window listing used to derive the one-hour re-anchor, e.g. query "after:<unix seconds>". */
  messagesList(query: string): Promise<{ messages: { id: string }[]; historyId: string }>;
  /**
   * The mailbox's CURRENT profile historyId — metadata only. Reads
   * no message, lists nothing: the operator cursor re-baseline
   * adopts this value so the next sync starts from now.
   */
  profileHistoryId(): Promise<string>;
  /**
   * Fetch full messages. Implementations batch or cap concurrency
   * (§3.1). Per-message 404s are reported in the result's
   * notFoundIds, never thrown; any other failure throws.
   */
  getMessages(ids: string[]): Promise<GetMessagesResult>;
}
