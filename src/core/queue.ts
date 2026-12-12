/**
 * Bulk-work chunking (spec §12).
 *
 * History: this module once held the priority-tier scheduler for
 * the cm-work queue (active users' work, then backfill, then bulk
 * revocation purge, with burst interleaving). The queue was
 * removed on Dec 11, 2026 — handlers now reach the per-account
 * Durable Objects directly, and the collation alarm inside each
 * Object owns scheduling, backoff, and retries (§10.5). What
 * survives is the burst threshold itself: the engine's retention
 * trim still chunks a large deletion set into slices of at most
 * BURST_THRESHOLD so a mass expiry never lands as one unbounded
 * store operation.
 */

/**
 * BURST_THRESHOLD — the update count above which a bulk operation
 * is chunked into slices of at most this size (spec §12).
 *
 * Settled value: 50 (Andrew's ruling, Nov 29, 2026; spec §20.6
 * closed at Phase 1 build time).
 */
export const BURST_THRESHOLD = 50;
