/**
 * Retention ceilings (spec §13.2).
 *
 * The common code enforces system-max ceilings. A host declares its own
 * retention as module configuration and may configure LOWER limits,
 * never higher. A host with no declared policy does not run the module
 * (§13.1) — validateHostPolicy enforces both rules mechanically.
 *
 * Settled ceilings:
 *  - mail:              trimmed once 3 days old
 *  - completed tasks:   trimmed once 3 days old
 *  - calendar events:   trimmed once more than a week past their end
 *  - notes:             trimmed after 30 days unmodified
 */

import type { CachedItem, FeedId } from './types.js';

export const DAY_MS = 24 * 60 * 60 * 1000;

/** System-max retention per feed, in milliseconds. */
export const RETENTION_CEILINGS_MS: Readonly<Record<FeedId, number>> = {
  mail: 3 * DAY_MS,
  tasks: 3 * DAY_MS,
  calendar: 7 * DAY_MS,
  notes: 30 * DAY_MS,
};

/** A host's declared retention policy: per-feed limits in milliseconds. */
export type RetentionPolicy = Partial<Record<FeedId, number>>;

export class RetentionPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RetentionPolicyError';
  }
}

/**
 * Validate a host's declared policy against the system-max ceilings.
 * Throws RetentionPolicyError if the policy is empty (a host with no
 * declared policy does not run the module) or if any feed's limit
 * exceeds its ceiling.
 */
export function validateHostPolicy(policy: RetentionPolicy): void {
  const feeds = Object.keys(policy) as FeedId[];
  if (feeds.length === 0) {
    throw new RetentionPolicyError(
      'no retention policy declared: a host with no declared policy does not run the module',
    );
  }
  for (const feed of feeds) {
    const limit = policy[feed];
    if (limit === undefined) continue;
    if (!(limit > 0)) {
      throw new RetentionPolicyError(`retention limit for ${feed} must be positive`);
    }
    const ceiling = RETENTION_CEILINGS_MS[feed];
    if (limit > ceiling) {
      throw new RetentionPolicyError(
        `retention limit for ${feed} (${limit}ms) exceeds the system-max ceiling (${ceiling}ms); hosts may configure lower, never higher`,
      );
    }
  }
}

/** The effective limit for a feed under a host policy: the host's limit,
 *  or the system-max ceiling where the host declared none. */
export function effectiveLimitMs(policy: RetentionPolicy, feed: FeedId): number {
  return policy[feed] ?? RETENTION_CEILINGS_MS[feed];
}

/**
 * Should this item be trimmed under the given policy at time `now`?
 *
 * The measured age depends on the feed:
 *  - mail:      age of the message (source creation time)
 *  - tasks:     only completed tasks trim, by completion age;
 *               incomplete tasks are never trimmed by this rule
 *  - calendar:  time since the event ended (falling back to its start)
 *  - notes:     time since last modification
 */
export function shouldTrim(item: CachedItem, policy: RetentionPolicy, now: number): boolean {
  const limit = effectiveLimitMs(policy, item.feed);
  switch (item.feed) {
    case 'mail':
      return now - item.sourceCreatedAt > limit;
    case 'tasks':
      if (item.completedAt === undefined) return false;
      return now - item.completedAt > limit;
    case 'calendar': {
      const end = item.sourceEndAt ?? item.sourceCreatedAt;
      return now - end > limit;
    }
    case 'notes':
      return now - item.sourceUpdatedAt > limit;
  }
}

/** Filter a set of items down to those retained under the policy. */
export function retainedItems(
  items: readonly CachedItem[],
  policy: RetentionPolicy,
  now: number,
): CachedItem[] {
  return items.filter((item) => !shouldTrim(item, policy, now));
}
