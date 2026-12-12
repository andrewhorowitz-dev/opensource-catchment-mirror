/**
 * Shared types for catchment-mirror.
 *
 * Identity is keyed by the Google `sub` ID, never by the email string
 * (spec §4). Every cached item carries its tenant, its account, its feed,
 * and its ingestion class permanently.
 */

export type FeedId = 'mail' | 'calendar' | 'tasks' | 'notes';

export const FEED_IDS: readonly FeedId[] = ['mail', 'calendar', 'tasks', 'notes'];

/**
 * A feed's run state (Dec 12, 2026, §19): 'on' runs the feed,
 * 'hold' pauses its pulls while keeping its registrations warm,
 * 'off' stops it fully. Set per feed by the operator's
 * CM_MAIL_STATE / CM_CALENDAR_STATE vars (src/host/config.ts);
 * the engine compares the configured state against the applied
 * state it persists per account and runs the difference's
 * transition actions once.
 */
export type FeedState = 'on' | 'hold' | 'off';

/** A tenant is one operator-side user of the subsystem (spec §4). */
export type TenantId = string;

/** A connected Google account, identified by its Google `sub` ID. */
export type AccountId = string;

/**
 * Ingestion class (spec §3.5). Google feeds arrive under OAuth consent;
 * private-pipe feeds arrive through the operator's own pipelines and are
 * never part of the Google sync package. The class is recorded on every
 * item and private-pipe content is default-excluded from shared surfaces.
 */
export type IngestionClass = 'google' | 'private-pipe';

/** One cached item, as stored in the durable record and the hot cache. */
export interface CachedItem {
  /** Source-native ID of the item (message ID, event ID, task ID, file ID). */
  id: string;
  tenantId: TenantId;
  accountId: AccountId;
  feed: FeedId;
  ingestionClass: IngestionClass;
  /** Source-side timestamps, epoch milliseconds. */
  sourceCreatedAt: number;
  sourceUpdatedAt: number;
  /** For calendar items: the event end, epoch ms. Drives retention. */
  sourceEndAt?: number;
  /** For tasks: when the task was completed, epoch ms. Drives retention. */
  completedAt?: number;
  /** Named sensitivity class (spec §13.3), e.g. "minors". Optional. */
  sensitivityClass?: string;
  /** Opaque payload as normalized by the feed module. Never logged. */
  payload: unknown;
}

/** Per-feed sync cursors. Security-critical state (spec §8.3). */
export interface SyncCursors {
  /** Gmail historyId (mail). */
  historyId?: string;
  /** Calendar nextSyncToken (calendar). */
  syncToken?: string;
  /** Drive startPageToken (notes). */
  startPageToken?: string;
  /** Tasks poll watermark (tasks). */
  updatedMin?: string;
}

/** Live signals from which freshness is computed (spec §10.1). */
export interface HealthSignals {
  /** Epoch ms of the last successful sync for this account+feed, or null. */
  lastSuccessfulSyncAt: number | null;
  /** Epoch ms of the last failed sync attempt, or null. */
  lastFailedSyncAt: number | null;
  /** Consecutive failed sync attempts since the last success. */
  consecutiveFailures: number;
  /** Whether the underlying Google API is currently reachable/healthy. */
  apiHealthy: boolean;
  /** OAuth/connection state for the account. */
  connectionState: 'connected' | 'revoked' | 'unknown';
  /**
   * The feed's expected sync cadence in ms (how often a success is
   * expected under normal operation). Freshness windows derive from
   * this — freshness is computed from signals, never a fixed TTL (§10.1).
   */
  expectedCadenceMs: number;
}

/** A change arriving from a feed, before it is applied to the cache. */
export type ChangeKind = 'create' | 'update' | 'delete';

export interface Change {
  kind: ChangeKind;
  item: CachedItem;
}
