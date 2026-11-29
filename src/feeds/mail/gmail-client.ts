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

export interface GmailClient {
  /** Register (or replace) the INBOX watch for this mailbox. */
  watch(topicName: string): Promise<WatchState>;
  stopWatch(): Promise<void>;
  /** Incremental history since `startHistoryId`. Throws HistoryNotFoundError on 404. */
  historyList(startHistoryId: string): Promise<{ records: HistoryRecord[]; historyId: string }>;
  /** Bounded window listing used by re-baseline, e.g. query "newer_than:30d". */
  messagesList(query: string): Promise<{ messages: { id: string }[]; historyId: string }>;
  /** Fetch full messages. Implementations batch or cap concurrency (§3.1). */
  getMessages(ids: string[]): Promise<GmailMessage[]>;
}
