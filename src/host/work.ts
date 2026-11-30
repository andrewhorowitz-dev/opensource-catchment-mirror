/**
 * Queue work: transport only (spec §7, §8.1, §12).
 *
 * Cloudflare Queues carry change notifications from handlers to the
 * per-account Durable Objects. A queue message carries ONLY an opaque
 * reference — the account's `sub` ID and the feed — never tokens,
 * never message content, never anything copied out of a push body
 * beyond the account resolution (§8.2: the drain re-resolves context
 * from stored registrations, never from message fields beyond the
 * reference itself).
 *
 * Priority tiers (§12): sync work for active users is tier 1,
 * backfill (re-baselines, reconciliation fills) tier 2, revocation
 * purge tier 3. Batches are ordered with the core scheduler, so a
 * burst is chunked and interleaved behind ordinary work.
 */

import { scheduleWork, type WorkItem } from '../core/queue.js';
import type { AccountId, FeedId, TenantId } from '../core/types.js';

export type WorkMessageKind = 'sync' | 'reconcile' | 'renew-watch' | 'purge';

export interface WorkMessage {
  v: 1;
  kind: WorkMessageKind;
  tenantId: TenantId;
  /** The account's `sub` ID — an opaque reference, resolved at drain. */
  accountId: AccountId;
  feed: FeedId;
  /** Idempotency key: duplicates from at-least-once delivery collapse. */
  idempotencyKey: string;
}

export function tierFor(kind: WorkMessageKind): 1 | 2 | 3 {
  switch (kind) {
    case 'sync':
      return 1;
    case 'reconcile':
    case 'renew-watch':
      return 2;
    case 'purge':
      return 3;
  }
}

export function makeWorkMessage(
  kind: WorkMessageKind,
  tenantId: TenantId,
  accountId: AccountId,
  feed: FeedId,
  idempotencyKey: string,
): WorkMessage {
  return { v: 1, kind, tenantId, accountId, feed, idempotencyKey };
}

/** The minimal queue surface the handlers need (satisfied by a CF Queue). */
export interface WorkQueue {
  send(message: WorkMessage): Promise<void>;
}

/** Executes one drained work message against the account's Object. */
export interface WorkExecutor {
  execute(message: WorkMessage): Promise<void>;
}

/**
 * Drain one queue batch: order the messages with the §12 scheduler
 * (tiers + burst interleaving), execute in order, and ack/retry per
 * message outcome. A message whose execution throws is retried by the
 * queue; the rest of the batch still drains.
 */
export async function drainBatch(
  messages: readonly { body: WorkMessage; ack(): void; retry(): void }[],
  executor: WorkExecutor,
): Promise<void> {
  const items: WorkItem[] = messages.map((m, i) => ({
    id: String(i),
    tier: tierFor(m.body.kind),
    kind: m.body.kind === 'purge' ? 'purge' : m.body.kind === 'sync' ? 'sync' : 'backfill',
    updateCount: 1,
    ref: m.body.idempotencyKey,
  }));
  const units = scheduleWork(items);
  const seen = new Set<string>();
  for (const unit of units) {
    const msg = messages[Number(unit.itemId)];
    if (!msg) continue;
    // Idempotency: the same key twice in one batch executes once.
    if (seen.has(msg.body.idempotencyKey)) {
      msg.ack();
      continue;
    }
    seen.add(msg.body.idempotencyKey);
    try {
      await executor.execute(msg.body);
      msg.ack();
    } catch {
      msg.retry();
    }
  }
}
