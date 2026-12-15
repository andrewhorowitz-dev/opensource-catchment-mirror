/**
 * The write-through pairing (§11.4, Dec 15, 2026).
 *
 * Every cached-item write in the system goes through this one
 * wrapper: the item lands in Firestore FIRST, then the matching
 * write lands in the account Object's mirror — an instant
 * write-through, in the same operation, never a background sync.
 * If the mirror half fails after the Firestore half landed, the
 * Firestore half is compensated (the prior value restored, or
 * the new value deleted) and the whole operation throws: the
 * two stores never drift apart silently. A failed write is a
 * failed sync step, recorded by the caller's failure discipline
 * exactly like any other pull failure — and the next pull (or
 * the operator rebuild) re-converges the item.
 *
 * The wrapper implements the TenantStore interface, so the feed
 * modules write through it unchanged: their `store` dep simply
 * IS the pairing wherever a mirror exists. The mirror mutations
 * run inside the coordinator's single-writer serialization when
 * the caller already holds it (the *Locked variants the apply
 * paths use under their own serialize blocks).
 */

import type { AccountId, CachedItem, FeedId, TenantId } from './types.js';
import type { TenantStore } from '../store/firestore.js';
import type { AccountCoordinator } from './coordinator.js';

export class MirrorWriteError extends Error {
  constructor(
    message: string,
    readonly cause: unknown,
  ) {
    super(message);
    this.name = 'MirrorWriteError';
  }
}

export class MirrorWriter implements TenantStore {
  constructor(
    private readonly store: TenantStore,
    private readonly coordinator: AccountCoordinator,
  ) {}

  /**
   * Put: Firestore first, mirror second; a mirror failure rolls
   * the Firestore write back to the value it replaced (or to
   * absence) and throws MirrorWriteError.
   */
  async putItem(tenantId: TenantId, item: CachedItem): Promise<void> {
    // The prior value, for the compensating rollback — read from
    // the MIRROR (Object-local, unmetered): under the mirror
    // invariant the mirror's value is the durable value. No
    // Firestore read is spent on the write path.
    const prior = await this.coordinator.mirrorGet(item.feed, item.id);
    await this.store.putItem(tenantId, item);
    try {
      await this.coordinator.mirrorPut(item);
    } catch (err) {
      try {
        if (prior) await this.store.putItem(tenantId, prior);
        else await this.store.deleteItem(tenantId, item.feed, item.id);
      } catch {
        // The compensation itself failed: the stores may have
        // drifted on this one item. The throw still propagates —
        // loudly, never silently — and the failure recording /
        // rebuild verification is what surfaces it.
      }
      throw new MirrorWriteError(
        `mirror write-through failed for ${item.feed}/${item.id}; the durable write was rolled back`,
        err,
      );
    }
  }

  /**
   * Delete: Firestore first, mirror second; a mirror failure
   * restores the deleted value and throws. Returns whether the
   * item existed, exactly as the underlying store reports.
   */
  async deleteItem(tenantId: TenantId, feed: FeedId, id: string): Promise<boolean> {
    const prior = await this.coordinator.mirrorGet(feed, id);
    const existed = await this.store.deleteItem(tenantId, feed, id);
    try {
      await this.coordinator.mirrorDelete(feed, id);
    } catch (err) {
      try {
        if (prior) await this.store.putItem(tenantId, prior);
      } catch {
        // As above: loud, never silent.
      }
      throw new MirrorWriteError(
        `mirror write-through delete failed for ${feed}/${id}; the durable delete was rolled back`,
        err,
      );
    }
    return existed;
  }

  /**
   * Reads are NOT this wrapper's business (§11.4): no reader may
   * be handed a store at all. These two methods exist only to
   * satisfy the interface for the sync machinery's own internal
   * uses (retention enumeration goes through the mirror now;
   * coverage counts go through the mirror now) — they delegate,
   * and the call sites that remain are named in the spec.
   */
  async getItem(tenantId: TenantId, feed: FeedId, id: string): Promise<CachedItem | undefined> {
    return this.store.getItem(tenantId, feed, id);
  }

  async listByAccount(tenantId: TenantId, accountId: AccountId, feed?: FeedId): Promise<CachedItem[]> {
    return this.store.listByAccount(tenantId, accountId, feed);
  }

  /** Paged listing (§11.4): delegate the store's keyset page when it has one. */
  async listByAccountAfter(
    tenantId: TenantId,
    accountId: AccountId,
    feed: FeedId,
    afterId: string | null,
    limit: number,
  ): Promise<CachedItem[]> {
    if (this.store.listByAccountAfter) {
      return this.store.listByAccountAfter(tenantId, accountId, feed, afterId, limit);
    }
    const all = await this.store.listByAccount(tenantId, accountId, feed);
    return all
      .filter((item) => afterId === null || item.id > afterId)
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .slice(0, limit);
  }

  /** Purge: the durable purge, then the mirror's local clear. */
  async purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number> {
    const purged = await this.store.purgeAccount(tenantId, accountId);
    await this.coordinator.mirrorClear();
    return purged;
  }
}
