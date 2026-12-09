/**
 * The feed-module contract (spec §3, §6.2).
 *
 * Each host imports only the feed modules it uses and carries only
 * those feeds' scopes. A module syncs ONE account per call: sync state
 * is per account and never shared between accounts or hosts (§9.1).
 * Google access goes through injected client interfaces — modules
 * never construct their own clients, and tests inject fakes.
 */

import type { AccountId, FeedId, TenantId } from '../core/types.js';

export interface FeedContext {
  tenantId: TenantId;
  accountId: AccountId;
}

export interface SyncResult {
  feed: FeedId;
  /** Items created or updated by this sync. */
  upserted: number;
  /** Items deleted by this sync (deletion propagation, §9.2). */
  deleted: number;
  /** True when the sync went through the bounded re-baseline path. */
  rebaselined: boolean;
  /**
   * Source IDs this sync found permanently gone at fetch time
   * (per-message 404) and tombstoned — treated as deletions.
   * Present only when at least one tombstone occurred. Recorded
   * so a poisoned ID is identifiable after the fact (before this
   * field existed, the failing ID was visible on no surface).
   */
  tombstonedIds?: string[];
}

export interface FeedModule {
  readonly id: FeedId;
  /** OAuth scopes this module requires — read-only, narrowest workable (§14.4). */
  readonly scopes: readonly string[];
}
