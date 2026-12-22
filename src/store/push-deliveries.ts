/**
 * Seen-delivery records for the Gmail Pub/Sub push receiver
 * (request-ID audit item 5, Dec 21, 2026).
 *
 * Every Pub/Sub push envelope carries a messageId the platform
 * assigns to that delivery; a redelivery of the same notification
 * carries the SAME messageId. The push handler (§3.1) records each
 * successfully processed delivery's messageId here, per account,
 * and a delivery whose messageId is already recorded is
 * acknowledged without re-stamping the account — the stamp is a
 * hint, but a duplicate hint buys a duplicate pull cycle.
 *
 * The record is deliberately small and bounded: at most
 * MAX_SEEN_PUSH_MESSAGE_IDS identifiers per account, oldest
 * evicted first (FIFO). Message IDs are platform delivery
 * identifiers — no message content, no tokens — and the list is
 * operational state, in the same custody class as the sync cursors
 * (§16 statement updated in this pass).
 *
 * Record-on-success is the caller's discipline, not the store's:
 * the handler writes an ID only after the delivery's processing
 * reached its acked outcome, because a failed processing is
 * redelivered by Pub/Sub under the same messageId and that
 * redelivery must still do the work.
 *
 * Tenant isolation is mechanical, as in every other store
 * (§14.2): every method takes a tenantId and addresses only that
 * tenant's records, and the Firestore implementation additionally
 * verifies each record's tenant/account fields before trusting it.
 */

import type { AccountId, TenantId } from '../core/types.js';

/** The most delivery IDs retained per account; the oldest are evicted first. */
export const MAX_SEEN_PUSH_MESSAGE_IDS = 500;

export interface PushDeliveryStore {
  /** The delivery IDs recorded for one account, oldest first. Absent record → empty list. */
  getSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<string[]>;
  /** Replace one account's recorded delivery IDs (already FIFO-trimmed by the caller). */
  putSeenMessageIds(tenantId: TenantId, accountId: AccountId, messageIds: string[]): Promise<void>;
  /** Delete one account's record (revocation purge, §9.4). Returns whether a record existed. */
  deleteSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<boolean>;
}

/**
 * The Firestore document path of one account's seen-delivery
 * record. A sibling collection, not a field on another store's
 * document: the record is written on the push path alone, and no
 * other store's update mask should have to know about it. The
 * accountId (a Google `sub`) is the document ID, as in the sibling
 * stores' account-keyed records.
 */
export function pushDeliveriesPath(tenantId: TenantId, accountId: AccountId): string {
  return `tenants/${tenantId}/pushDeliveries/${accountId}`;
}

/**
 * Append one delivery ID to a seen list, evicting the oldest
 * entries so the result never exceeds the bound. An ID already in
 * the list is not duplicated — the list is unchanged apart from
 * the trim.
 */
export function appendSeenMessageId(
  messageIds: readonly string[],
  messageId: string,
  max: number = MAX_SEEN_PUSH_MESSAGE_IDS,
): string[] {
  const next = messageIds.includes(messageId) ? [...messageIds] : [...messageIds, messageId];
  return next.length > max ? next.slice(next.length - max) : next;
}

/** In-memory PushDeliveryStore, for tests and local development. */
export class InMemoryPushDeliveryStore implements PushDeliveryStore {
  private readonly data = new Map<string, string[]>();

  private key(tenantId: TenantId, accountId: AccountId): string {
    return pushDeliveriesPath(tenantId, accountId);
  }

  async getSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<string[]> {
    return [...(this.data.get(this.key(tenantId, accountId)) ?? [])];
  }

  async putSeenMessageIds(tenantId: TenantId, accountId: AccountId, messageIds: string[]): Promise<void> {
    this.data.set(this.key(tenantId, accountId), [...messageIds]);
  }

  async deleteSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<boolean> {
    return this.data.delete(this.key(tenantId, accountId));
  }
}
