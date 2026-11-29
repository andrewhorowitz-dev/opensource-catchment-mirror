/**
 * The durable store (spec §7, §14.2).
 *
 * Firestore is the durable, queryable system of record, behind this
 * interface. Tenant isolation is mechanical: every operation goes
 * through the tenant-scoped data layer, and the interface makes an
 * unscoped query impossible to express — every method takes a tenantId
 * and addresses only that tenant's subcollection. No other code path
 * touches the store directly.
 *
 * This file ships the interface and an in-memory implementation used
 * by tests and local development. The Firestore REST implementation is
 * deployment wiring (it needs the operator's project and service
 * account) and lands with Phase 1.
 */

import type { AccountId, CachedItem, FeedId, TenantId } from '../core/types.js';

export interface TenantStore {
  putItem(tenantId: TenantId, item: CachedItem): Promise<void>;
  getItem(tenantId: TenantId, feed: FeedId, id: string): Promise<CachedItem | undefined>;
  deleteItem(tenantId: TenantId, feed: FeedId, id: string): Promise<boolean>;
  /** All items for one account within the tenant. Never crosses tenants. */
  listByAccount(tenantId: TenantId, accountId: AccountId, feed?: FeedId): Promise<CachedItem[]>;
  /** Delete everything held for one account (revocation purge, §9.4). */
  purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number>;
}

/** The Firestore document path an item would occupy. Exported so the
 *  scoping rule is itself testable. */
export function itemPath(tenantId: TenantId, feed: FeedId, id: string): string {
  return `tenants/${tenantId}/feeds/${feed}/items/${id}`;
}

export class InMemoryTenantStore implements TenantStore {
  private readonly data = new Map<string, CachedItem>();

  async putItem(tenantId: TenantId, item: CachedItem): Promise<void> {
    this.data.set(itemPath(tenantId, item.feed, item.id), { ...item, tenantId });
  }

  async getItem(tenantId: TenantId, feed: FeedId, id: string): Promise<CachedItem | undefined> {
    return this.data.get(itemPath(tenantId, feed, id));
  }

  async deleteItem(tenantId: TenantId, feed: FeedId, id: string): Promise<boolean> {
    return this.data.delete(itemPath(tenantId, feed, id));
  }

  async listByAccount(tenantId: TenantId, accountId: AccountId, feed?: FeedId): Promise<CachedItem[]> {
    const prefix = `tenants/${tenantId}/`;
    const out: CachedItem[] = [];
    for (const [path, item] of this.data) {
      if (!path.startsWith(prefix)) continue;
      if (item.accountId !== accountId) continue;
      if (feed !== undefined && item.feed !== feed) continue;
      out.push(item);
    }
    return out;
  }

  async purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number> {
    const items = await this.listByAccount(tenantId, accountId);
    for (const item of items) {
      await this.deleteItem(tenantId, item.feed, item.id);
    }
    return items.length;
  }
}
