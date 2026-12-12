/**
 * Retention ceilings and defaults (spec §13.2).
 *
 * The common code enforces system-max ceilings. A host declares its own
 * retention as module configuration and may configure LOWER limits,
 * never higher. A host with no declared policy does not run the module
 * (§13.1) — validateHostPolicy enforces both rules mechanically.
 *
 * Settled ceilings:
 *  - mail:              trimmed once 30 days old (ruled Dec 11, 2026)
 *  - completed tasks:   trimmed once 3 days old
 *  - calendar events:   no system-max ceiling — host configuration;
 *                       Andrew's instance keeps events 30 days past
 *                       their end (ruled Dec 12, 2026); the module
 *                       default remains one week past the end
 *  - notes:             trimmed after 30 days unmodified
 *
 * MAIL — RULED by Andrew, Dec 11, 2026 (superseding his Nov 30, 2026
 * 3-day ruling): cached mail is kept up to 30 days old. The value is
 * configuration, not a constant: the host sets it with the
 * CM_MAIL_RETENTION_DAYS Worker variable and the module default below
 * (RETENTION_DEFAULTS_MS) carries the ruled 30 days when no variable
 * is set. History: §13.2 originally left the mail ceiling open ("No
 * ceiling set; see §20. Do not invent one") while the Phase 0 skeleton
 * had hard-coded 3 days as a system-max ceiling, which the spec did
 * not authorize; Phase 1 therefore shipped mail with NO system-max
 * entry (Infinity below) and the 3-day value as the module-config
 * default, which Andrew's Nov 30, 2026 ruling adopted as the ceiling
 * before the Dec 11, 2026 ruling replaced it with 30 days.
 *
 * CALENDAR — RULED by Andrew, Dec 12, 2026: cached calendar events
 * are kept 30 days past their end, matching mail's 30 days. The
 * value is configuration, not a constant: the host sets it with the
 * CM_CALENDAR_RETENTION_DAYS Worker variable; the module default
 * below (RETENTION_DEFAULTS_MS) remains one week for a host that
 * declares nothing. History: the calendar entry in the system-max
 * table was 7 days — the module's own default, never a ruled
 * ceiling — the same unauthorized pattern as mail's 3-day entry
 * above. It shipped anyway, and the morning Andrew configured the
 * ruled 30 days (Dec 12, 2026) validateHostPolicy threw at engine
 * construction, which failed every sync and every read fill for
 * the account (the live incident that surfaced it). Calendar
 * therefore ships with NO system-max entry (Infinity below),
 * exactly as mail does.
 */

import type { CachedItem, FeedId } from './types.js';

export const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * System-max retention per feed, in milliseconds. Mail and calendar
 * are Infinity: no system-max entry — mail's ruled 30-day retention
 * (Andrew, Dec 11, 2026) is carried by the module default below, and
 * calendar's ruled 30 days (Andrew, Dec 12, 2026) is host
 * configuration via CM_CALENDAR_RETENTION_DAYS (see header).
 */
export const RETENTION_CEILINGS_MS: Readonly<Record<FeedId, number>> = {
  mail: Number.POSITIVE_INFINITY,
  tasks: 3 * DAY_MS,
  calendar: Number.POSITIVE_INFINITY,
  notes: 30 * DAY_MS,
};

/**
 * Default retention per feed, applied when a host declares no limit
 * for that feed. For tasks/notes the default equals the ceiling. For
 * mail the default is 30 days — the retention Andrew ruled on
 * Dec 11, 2026 (see header note); a host overrides it with the
 * CM_MAIL_RETENTION_DAYS variable. For calendar the default remains
 * one week; the ruled 30 days (Dec 12, 2026) is host configuration,
 * set with CM_CALENDAR_RETENTION_DAYS.
 */
export const RETENTION_DEFAULTS_MS: Readonly<Record<FeedId, number>> = {
  mail: 30 * DAY_MS,
  tasks: 3 * DAY_MS,
  calendar: 7 * DAY_MS,
  notes: 30 * DAY_MS,
};

/** The mail module-config default (30 days) — Andrew's ruled mail retention, Dec 11, 2026. */
export const MAIL_RETENTION_DEFAULT_MS = RETENTION_DEFAULTS_MS.mail;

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
 *  or the feed's default where the host declared none. (For mail the
 *  fallback is the 30-day module default — Andrew's ruled retention;
 *  see header.) */
export function effectiveLimitMs(policy: RetentionPolicy, feed: FeedId): number {
  return policy[feed] ?? RETENTION_DEFAULTS_MS[feed];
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
