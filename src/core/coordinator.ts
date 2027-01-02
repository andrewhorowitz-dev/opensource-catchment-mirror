/**
 * AccountCoordinator — the framework-independent core of the
 * per-tenant-account Durable Object (spec §7).
 *
 * One coordinator per tenant-account. It is the two-in-one layer:
 *  1. Coordination: all syncs for the account are serialized through a
 *     single-writer chain, so concurrent pushes cannot race and clobber
 *     the stored cursors.
 *  2. Hot cache: it holds the sync cursors, the freshness signals, and
 *     a recent window of items in front of the durable store.
 *
 * It also owns the revocation semantics (spec §9.4): on revocation a
 * notice issues and the account freezes at once — nothing new is
 * accepted and no updates are applied, EXCEPT deletions, which always
 * continue. A revoked account can only shrink.
 *
 * And it persists the collation scheduler's per-account state
 * (spec §10.5, src/core/collation.ts): the adaptive pull window,
 * the notification markers, and the operator's manual hold. The
 * sync success/failure recordings below are the scheduler's
 * inputs, so every trigger path paces the account identically.
 */

import {
  FEED_IDS,
  type AccountId,
  type CachedItem,
  type Change,
  type FeedId,
  type FeedState,
  type HealthSignals,
  type SyncCursors,
  type TenantId,
} from './types.js';
import { computeFreshness, type FreshnessVerdict } from './freshness.js';
import {
  applyManualHold,
  applyNotification,
  applyPullFailure,
  applyPullSuccess,
  collationGateDecision,
  initialCollationState,
  unsettledPullDue,
  COLLATION_LOG_LIMIT,
  DEFAULT_COLLATION_POLICY,
  type CollationGateDecision,
  type CollationLogEntry,
  type CollationPolicy,
  type CollationState,
} from './collation.js';
import {
  classifyFailureClass,
  classifySyncError,
  failureCode,
  logSyncFailure,
  UnsettledPullError,
  type LastSyncError,
} from './sync-error.js';
import {
  applyPullAttempt,
  applyPullFailure as applyGateFailure,
  applyPullSuccess as applyGateSuccess,
  pullGateDecision,
  EMPTY_FEED_PULL_STATE,
  type FeedPullState,
  type PullGateDecision,
  type PullGateView,
} from './pull-gate.js';

export type { FeedPullState, PullGateDecision, PullGateView } from './pull-gate.js';

export type { LastSyncError } from './sync-error.js';
export type { CollationGateDecision, CollationLogEntry, CollationPolicy, CollationState } from './collation.js';
export { DEFAULT_COLLATION_POLICY } from './collation.js';

/** Minimal key-value storage, satisfied by Durable Object storage. */
export interface KeyValueStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  /**
   * Write several keys as ONE atomic write: either every entry
   * lands or none does. The Durable Object adapter maps this to
   * the storage's multi-key put, which is atomic per call. The
   * failure recording (recordSyncFailure) persists through this
   * and only this, so a recording can never land in halves —
   * the Dec 26, 2026 divergence (signals advanced, collation
   * frozen) came from sequential single-key writes interrupted
   * between keys.
   */
  putMany(entries: Record<string, unknown>): Promise<void>;
  delete(key: string): Promise<boolean>;
  /**
   * List keys under a prefix (the mirror store's enumeration). The
   * Durable Object adapter maps this to storage.list; the in-memory
   * adapter scans its map. Optional so older embedders' adapters
   * keep compiling — the mirror methods throw a clear error when
   * an adapter cannot list, rather than silently under-serving.
   */
  listKeys?(prefix: string): Promise<string[]>;
}

/** In-memory KeyValueStorage, for tests and local development. */
export class MemoryStorage implements KeyValueStorage {
  private readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string, value: unknown): Promise<void> {
    this.map.set(key, value);
  }
  async putMany(entries: Record<string, unknown>): Promise<void> {
    // Synchronous multi-set: no await intervenes, so no reader
    // can observe a half-applied write — the in-memory analogue
    // of the Durable Object multi-key put's atomicity.
    for (const [key, value] of Object.entries(entries)) {
      this.map.set(key, value);
    }
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async listKeys(prefix: string): Promise<string[]> {
    return [...this.map.keys()]
      .filter((k) => k.startsWith(prefix))
      .sort((a, b) => a.localeCompare(b));
  }
  /** Test hook: every key currently held. */
  keys(): string[] {
    return [...this.map.keys()];
  }
}

export interface RevocationNotice {
  type: 'revocation_notice';
  tenantId: TenantId;
  accountId: AccountId;
  /** Epoch ms at which the freeze took effect. */
  at: number;
  reason: 'user' | 'token-death';
}

export class FrozenAccountError extends Error {
  constructor(kind: Change['kind']) {
    super(`account is revoked and frozen: ${kind} changes are not accepted; deletions always continue`);
    this.name = 'FrozenAccountError';
  }
}

const CURSORS_KEY = 'cursors';
const CURSOR_STAMPS_KEY = 'cursor-stamps';
const SIGNALS_KEY = 'signals';
const REVOKED_KEY = 'revoked';
const WINDOW_KEY = 'window';
const BUFFER_FLOORS_KEY = 'buffer-floors';
const BUFFER_APPLIED_KEY = 'buffer-applied';
const TOMBSTONES_KEY = 'tombstones';
const LAST_SYNC_ERROR_KEY = 'last-sync-error';
const COLLATION_KEY = 'collation';
const COLLATION_LOG_KEY = 'collation-log';
const APPLIED_FEED_STATES_KEY = 'applied-feed-states';
const DEBUG_AUTO_KEY = 'debug-auto';
const PAUSE_KEY = 'sync-pause';
const USAGE_KEY = 'usage-counters';
const BUFFER_STATS_KEY = 'buffer-stats';
const CONFIG_STATE_KEY = 'config-state';
const MIRROR_STATE_KEY = 'mirror-state';
const REBUILD_KEY = 'mirror-rebuild';
const PULL_GATE_KEY = 'pull-gate';

/**
 * The interval at which the full reconciliation (watch renewal +
 * sync + retention trim) falls due inside the collation schedule
 * (§10.3/§10.5): the collation timer fires far more often than
 * hourly at the floor, but the heavyweight legs stay hourly.
 */
export const RECONCILE_INTERVAL_MS = 60 * 60 * 1000;

/** Cap on the hot-cache recent window held by the coordinator. */
export const RECENT_WINDOW_LIMIT = 200;

/**
 * Byte ceiling on the hot-cache recent window's serialized form.
 * The window is stored as ONE Durable Object storage value, and
 * the platform caps a single value at 2 MB (SQLite storage) — a
 * count cap alone cannot bound it, because item sizes vary
 * without limit. The Dec 11, 2026 incident: the largest
 * account's 200-item window outgrew the cap and every applying
 * sync threw SQLITE_TOOBIG at the put. The ceiling sits at half
 * the platform cap: the window is measured in UTF-8 JSON bytes,
 * and the headroom absorbs any difference between that measure
 * and the storage layer's own encoding. A safety bound, not a
 * tuning knob.
 */
export const RECENT_WINDOW_MAX_BYTES = 1_000_000;

/**
 * The recent-events buffer policy (Dec 14, 2026, §11.3): the
 * bounds on the coordinator's retained window, which is now a
 * per-feed buffer with a coverage claim, not just a cache. The
 * time bound and the per-feed count bound are operator
 * configuration (CM_BUFFER_WINDOW_DAYS / CM_BUFFER_PER_FEED_LIMIT
 * via src/host/config.ts); the byte ceiling stays the code-level
 * platform safety above. The default time bound — 4 days —
 * covers the widest routine consumer lookback (3 days) with a
 * day of headroom: a consumer whose watermark is younger than
 * the bound is served completely (from the buffer, or via the
 * durable fallback the coverage floor directs it to — see
 * getBufferFloor), and the buffer itself holds everything the
 * syncs applied inside the bound.
 *
 * The time bound runs on APPLY time — how long ago the
 * coordinator last applied the item — not on the item's
 * sourceUpdatedAt. A window sync legitimately applies items
 * whose source timestamps are far older than the bound (a
 * calendar event updated months ago, occurring next month):
 * bounding by source time would evict them in the same apply
 * that fetched them, and the buffer would hold only recently
 * MODIFIED items rather than the recent working set the syncs
 * maintain. Coverage stays sound on the apply axis because
 * every eviction, whatever bound caused it, raises the feed's
 * floor past the evicted item's sourceUpdatedAt.
 */
export interface RecentBufferPolicy {
  /** Items last applied more than windowMs ago are evicted. */
  windowMs: number;
  /** At most this many retained items per feed. */
  perFeedLimit: number;
  /** Serialized byte ceiling over the whole retained window. */
  maxBytes: number;
}

export const DEFAULT_RECENT_BUFFER_POLICY: RecentBufferPolicy = {
  windowMs: 4 * 24 * 60 * 60 * 1000,
  perFeedLimit: RECENT_WINDOW_LIMIT,
  maxBytes: RECENT_WINDOW_MAX_BYTES,
};

const textEncoder = new TextEncoder();

/** UTF-8 byte length of a value's JSON serialization. */
function serializedBytes(value: unknown): number {
  return textEncoder.encode(JSON.stringify(value)).length;
}

/** The apply-stamp record's key for one item (feed-namespaced). */
function bufferStampKey(item: Pick<CachedItem, 'feed' | 'id'>): string {
  return `${item.feed}:${item.id}`;
}

/**
 * Trim the recent-events buffer to its bounds, evicting oldest
 * first under each, and report what was evicted (the caller
 * raises the per-feed coverage floors by the evicted items —
 * see getBufferFloor). `stamps` is the per-item last-applied
 * record, mutated in place: evicted items lose their stamp,
 * and a retained item with no stamp — a legacy window item
 * from before stamps were kept — is stamped at this trim's
 * `now` (its first sighting under the buffer discipline; it
 * ages from there like any other).
 *  1. the time bound — items last applied more than
 *     policy.windowMs ago;
 *  2. the per-feed count bound — while a feed holds more than
 *     policy.perFeedLimit items, its earliest-applied fall out
 *     (other feeds are untouched);
 *  3. the byte ceiling — the whole window's serialized form
 *     stays within policy.maxBytes. An item whose own
 *     serialized size exceeds the ceiling is evicted too: it
 *     is simply never held in the buffer (it lives in the
 *     durable store and reads fall back to it), so no single
 *     item can make the window write throw.
 */
function trimRecentWindow(
  window: CachedItem[],
  stamps: Record<string, number>,
  policy: RecentBufferPolicy,
  now: number,
): { items: CachedItem[]; evicted: CachedItem[] } {
  const evicted: CachedItem[] = [];
  const evict = (item: CachedItem) => {
    evicted.push(item);
    delete stamps[bufferStampKey(item)];
  };
  // 1. Time bound (apply axis — see RecentBufferPolicy).
  const cutoff = now - policy.windowMs;
  let items = window.filter((item) => {
    const key = bufferStampKey(item);
    const appliedAt = stamps[key];
    if (appliedAt === undefined) {
      stamps[key] = now;
      return true;
    }
    if (appliedAt < cutoff) {
      evict(item);
      return false;
    }
    return true;
  });
  // 2. Per-feed count bound, earliest-applied first per feed.
  const counts = new Map<FeedId, number>();
  for (const item of items) counts.set(item.feed, (counts.get(item.feed) ?? 0) + 1);
  const over = new Map<FeedId, number>();
  for (const [feed, count] of counts) {
    if (count > policy.perFeedLimit) over.set(feed, count - policy.perFeedLimit);
  }
  if (over.size > 0) {
    items = items.filter((item) => {
      const excess = over.get(item.feed) ?? 0;
      if (excess > 0) {
        over.set(item.feed, excess - 1);
        evict(item);
        return false;
      }
      return true;
    });
  }
  // 3. Byte ceiling. The serialized array is the items'
  // serializations joined by commas inside brackets; measure
  // each item once and sum.
  const itemBytes = items.map((item) => serializedBytes(item));
  let total = itemBytes.reduce((sum, n) => sum + n, 0) + Math.max(0, items.length - 1) + 2;
  let first = 0;
  for (const bytes of itemBytes) {
    if (total <= policy.maxBytes) break;
    total -= bytes;
    if (items.length - first > 1) total -= 1; // the comma that followed the evicted item
    first += 1;
  }
  if (first > 0) {
    for (const item of items.slice(0, first)) evict(item);
    items = items.slice(first);
  }
  return { items, evicted };
}

/**
 * One tombstone record: a source item ID a sync found permanently
 * gone at fetch time (per-message 404) and treated as deleted.
 * Kept so the ID is identifiable after the fact — the Dec 3, 2026
 * poison-message block ran 3,095 failed syncs without the failing
 * ID being visible on any surface.
 */
export interface TombstoneRecord {
  id: string;
  /** Epoch ms at which the sync tombstoned the ID. */
  at: number;
}

/** Cap on the retained tombstone log (most recent wins). */
export const TOMBSTONE_LOG_LIMIT = 100;

/**
 * Auto-debug policy (Dec 14, 2026): when an account's consecutive
 * sync failures reach `threshold`, the temporary sync diagnostic
 * (src/host/debug-error.ts) turns itself on for that account for
 * at least `minWindowMs` — long enough for the collated retries to
 * run inside the window and the real error text to be captured —
 * even when the operator's manual switch is off. The manual
 * switch still wins: on means on for every account regardless of
 * counts; the auto rule only ADDS capture when it is off.
 */
export interface DebugAutoPolicy {
  /** Consecutive failures at which auto-debug triggers. */
  threshold: number;
  /** Minimum on-window once triggered, in milliseconds. */
  minWindowMs: number;
}

export const DEFAULT_DEBUG_AUTO_POLICY: DebugAutoPolicy = {
  threshold: 5,
  minWindowMs: 120 * 60 * 1000,
};

/** The per-account auto-debug record: fixed shape, timestamps only. */
export interface DebugAutoState {
  triggeredAt: number;
  until: number;
}

/**
 * The hard-failure pause record (§10.7): written by the FIRST
 * failure of a hard class (quota / auth) and cleared only by the
 * operator's manual resume. While it stands, the sync gate
 * refuses every pull for the account — no collation retries, no
 * reader fills — because a hard failure does not heal on retry
 * timescales and every retry spends the resource that is gone.
 * Codes and timestamps only, like every health record.
 */
export interface SyncPauseState {
  /** The hard failure class that engaged the pause. */
  failureClass: 'quota' | 'auth';
  /** The failure's machine code (e.g. RESOURCE_EXHAUSTED). */
  code: string;
  /** When the pause engaged (epoch ms) — the incident start. */
  since: number;
}

/**
 * One config-coherence finding as cached in the config-state
 * record (§10.5): the invariant's stable name and its relational
 * detail — the same shape validateConfig returns (host config
 * layer), carried here structurally so the coordinator never
 * imports the host layer. Names and details only, never values.
 */
export interface ConfigStateIssue {
  invariant: string;
  detail: string;
}

/**
 * The cached config-coherence verdict (§10.5, Dec 14, 2026):
 * the effective config's fingerprint and the validation
 * verdict computed under it, stored in this Object's
 * coordination storage. The sync gate and the health surface
 * read this record instead of re-running the cross-field pass
 * on every call: the fingerprint is recomputed per call (a
 * hash — cheap), and only a fingerprint that differs from the
 * cached one triggers a fresh validation and a store. A var
 * change or a deploy therefore shows up exactly once as a
 * refresh, and the record names what it changed FROM
 * (previousFingerprint) — the signal the deploy verification
 * checks key on. checkedAt is when the standing verdict was
 * computed (epoch ms).
 */
export interface ConfigStateCache {
  /** Fingerprint of the effective config the verdict was computed under. */
  fingerprint: string;
  /** The fingerprint this record replaced, or null when the cache was cold. */
  previousFingerprint: string | null;
  /** Hard failures in the cached verdict: sync refuses while any stand. */
  hard: ConfigStateIssue[];
  /** Soft warnings in the cached verdict. */
  soft: ConfigStateIssue[];
  /** When the cached verdict was computed (epoch ms). */
  checkedAt: number;
}

/** The daily Firestore budget the usage view is measured against (§10.7). */
export interface UsageBudget {
  dailyReads: number;
  dailyWrites: number;
}

/** One UTC day's self-counted Firestore operations for this account (§10.7). */
export interface UsageCounters {
  /** The UTC day the counts belong to, `YYYY-MM-DD`. */
  day: string;
  reads: number;
  writes: number;
}

/** The usage section carried on health (§10.7): today's counts, the budget, the headroom flag. */
export interface UsageView extends UsageCounters {
  readBudget: number;
  writeBudget: number;
  /** True once today's reads cross 80% of the read budget. */
  headroomWarning: boolean;
}

/** The UTC day key a timestamp's usage counts belong to. */
export function usageDay(at: number): string {
  return new Date(at).toISOString().slice(0, 10);
}

/** One feed's buffer outcomes for a day (§11.3): the cheap layer's scoreboard. */
export interface BufferFeedStats {
  /** Requests served entirely from the buffer — no fill, no durable read. */
  served: number;
  /** Requests that fell through to a durable (Firestore) read. */
  fallThrough: number;
  /** Fills (sync pulls) the read paths triggered. */
  fills: number;
}

/**
 * The buffer hit/miss counters (§11.3, Dec 14, 2026): per feed,
 * how today's read/stream requests were served — entirely from
 * the recent-events buffer (the cheap, DO-local layer), by
 * falling through to the durable store (the metered layer), or
 * by triggering a fill. The served-vs-fall-through ratio is the
 * buffer's whole justification, readable at a glance next to
 * the usage counters it exists to keep down. Day-keyed like
 * the usage record: the rollover is the reset.
 */
export interface BufferStatsView {
  day: string;
  feeds: Record<FeedId, BufferFeedStats>;
}

/**
 * One feed's mirror state (§11.4): what the Durable Object mirror
 * holds for the feed and how it got there — counts and timestamps
 * only, like every health record. `coverageStart` is the earliest
 * sourceUpdatedAt the mirror vouches for (set by the rebuild that
 * established the mirror; null = the mirror has never been
 * established for this feed and vouches for nothing — reads that
 * need older coverage are answered as incomplete, never by
 * reaching for Firestore). `verification` is the last rebuild's
 * mirror-vs-Firestore comparison verdict for this feed.
 */
export interface MirrorFeedState {
  /** Items currently held for this feed (computed from the keyspace on read). */
  itemCount: number;
  /** Earliest sourceUpdatedAt the mirror vouches for, or null when unestablished. */
  coverageStart: number | null;
  /** When the last write-through (put or delete) landed in the mirror. */
  lastWriteThroughAt: number | null;
  /** When a rebuild last copied this feed. */
  lastRebuildAt: number | null;
  /** The last rebuild verification verdict for this feed. */
  verification: { at: number; ok: boolean; firestoreCount: number; mirrorCount: number } | null;
  /** Reader requests that signaled a coverage gap in this feed. */
  backfillSignals: number;
  /** The most recent backfill signal, when one has been recorded. */
  lastBackfillSignal: { at: number; since: number; reason: string } | null;
}

export const EMPTY_MIRROR_FEED_STATE: MirrorFeedState = {
  itemCount: 0,
  coverageStart: null,
  lastWriteThroughAt: null,
  lastRebuildAt: null,
  verification: null,
  backfillSignals: 0,
  lastBackfillSignal: null,
};

/**
 * The rebuild state (§11.4): the operator rebuild's progress,
 * persisted so a bounded pass resumes where it stopped — a
 * rebuild of a large tenant is many passes, never one unbounded
 * sweep. `phase` walks copying → verifying → complete (or
 * failed); while the phase is not complete/failed the account's
 * pulls are paused (the rebuild owns the mirror). The frontier
 * is the next feed + item ID to copy.
 */
export interface RebuildState {
  phase: 'copying' | 'verifying' | 'complete' | 'failed';
  startedAt: number;
  updatedAt: number;
  /** Feeds still to copy, in rotation order; the head is being copied. */
  pendingFeeds: FeedId[];
  /** The item ID the current feed's copy resumes after (exclusive), or null. */
  frontierId: string | null;
  /** Items copied so far, across all passes of this rebuild. */
  copiedItems: number;
  /** The verification verdict once the verifying phase lands. */
  verification: { at: number; ok: boolean; detail: string } | null;
  /** Why the rebuild failed, when it did (class/code only). */
  failure: string | null;
  /**
   * When the currently-running pass began, or null between
   * passes. A pass stamps it on entry and clears it on exit; a
   * pass that finds it still standing knows its predecessor
   * died mid-flight (an isolate reset records nothing) and
   * records the interruption before resuming (§11.4). Absent on
   * records written before the field existed.
   */
  passInFlightAt?: number | null;
  /** How many passes of this rebuild died mid-flight. */
  interruptedPasses?: number;
}

/** The health surface's mirror section (§11.4): every feed's state plus the rebuild record. */
export interface MirrorView {
  feeds: Record<FeedId, MirrorFeedState>;
  totalItems: number;
  rebuild: RebuildState | null;
}

const DEFAULT_SIGNALS: HealthSignals = {
  lastSuccessfulSyncAt: null,
  lastFailedSyncAt: null,
  consecutiveFailures: 0,
  apiHealthy: true,
  connectionState: 'unknown',
  expectedCadenceMs: 15 * 60 * 1000,
};

export class AccountCoordinator {
  private chain: Promise<unknown> = Promise.resolve();

  constructor(
    readonly tenantId: TenantId,
    readonly accountId: AccountId,
    private readonly storage: KeyValueStorage,
    private readonly now: () => number = Date.now,
    private readonly collationPolicy: CollationPolicy = DEFAULT_COLLATION_POLICY,
    private readonly debugAutoPolicy: DebugAutoPolicy = DEFAULT_DEBUG_AUTO_POLICY,
    private readonly bufferPolicy: RecentBufferPolicy = DEFAULT_RECENT_BUFFER_POLICY,
  ) {}

  /**
   * Serialize an operation through the single-writer chain. Concurrent
   * calls execute one at a time, in call order; a failing operation
   * does not break the chain for later callers.
   */
  serialize<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async getCursors(): Promise<SyncCursors> {
    return (await this.storage.get<SyncCursors>(CURSORS_KEY)) ?? {};
  }

  /**
   * Advance a feed's cursors. Only the sync path calls this (spec
   * §8.3); cursor movement is monotonic for numeric historyIds —
   * a backward move is rejected unless it goes through re-baseline.
   */
  async advanceCursors(feed: FeedId, next: SyncCursors, opts: { rebaseline?: boolean } = {}): Promise<void> {
    await this.serialize(() => this.advanceCursorsLocked(feed, next, opts));
  }

  /** advanceCursors without the lock — call ONLY inside serialize(). */
  async advanceCursorsLocked(feed: FeedId, next: SyncCursors, opts: { rebaseline?: boolean } = {}): Promise<void> {
    const current = await this.getCursors();
    if (!opts.rebaseline && next.historyId !== undefined && current.historyId !== undefined) {
      if (BigInt(next.historyId) < BigInt(current.historyId)) {
        throw new Error(
          `refusing backward historyId movement for ${feed}: ${current.historyId} -> ${next.historyId} (use the re-baseline path)`,
        );
      }
    }
    await this.storage.put(CURSORS_KEY, { ...current, ...next });
    if (next.historyId !== undefined) {
      // Stamp the write time of the mail cursor under a SEPARATE
      // key, so the cursors record itself keeps its established
      // shape. The stamp is what lets a later sync measure the
      // cursor's age — the one-hour pull cap (mail module) is
      // enforced against it. The cursor value a sync writes
      // reflects the mailbox position at that moment, so the
      // write time is the position's as-of time.
      const stamps = (await this.storage.get<{ historyIdAt?: number }>(CURSOR_STAMPS_KEY)) ?? {};
      await this.storage.put(CURSOR_STAMPS_KEY, { ...stamps, historyIdAt: this.now() });
    }
  }

  /**
   * Epoch ms at which the stored mail historyId was written, or
   * undefined when no stamp exists (a cursor stored before cursor
   * stamps shipped, or no cursor at all).
   */
  async getHistoryIdAt(): Promise<number | undefined> {
    const stamps = await this.storage.get<{ historyIdAt?: number }>(CURSOR_STAMPS_KEY);
    return stamps?.historyIdAt;
  }

  /**
   * The persisted collation state for this account (the pull
   * scheduler, src/core/collation.ts). An account with no stored
   * record — every account predating the scheduler — starts at
   * the initial state: window at the floor, a pull due, no
   * notification pending, no hold.
   */
  async getCollationState(): Promise<CollationState> {
    return (await this.storage.get<CollationState>(COLLATION_KEY)) ?? initialCollationState(this.collationPolicy);
  }

  /**
   * The last-applied feed state for one feed (Dec 12, 2026,
   * §19): the engine compares it against the configured
   * CM_*_STATE var on every cycle and runs the difference's
   * transition actions once, then updates the record through
   * setAppliedFeedState. Absent means the feed has run under
   * its default state since before the record existed — the
   * caller treats absence as that default. The mail record
   * lives here, in the account Object's state, alongside the
   * mail sync state; the calendar record lives in the
   * calendar-state store.
   */
  async getAppliedFeedState(feed: FeedId): Promise<FeedState | undefined> {
    const states = await this.storage.get<Partial<Record<FeedId, FeedState>>>(APPLIED_FEED_STATES_KEY);
    return states?.[feed];
  }

  /** Persist the last-applied feed state (see getAppliedFeedState). */
  async setAppliedFeedState(feed: FeedId, state: FeedState): Promise<void> {
    const states = (await this.storage.get<Partial<Record<FeedId, FeedState>>>(APPLIED_FEED_STATES_KEY)) ?? {};
    await this.storage.put(APPLIED_FEED_STATES_KEY, { ...states, [feed]: state });
  }

  /** The retained collation transition log, oldest first. */
  async getCollationLog(): Promise<CollationLogEntry[]> {
    return (await this.storage.get<CollationLogEntry[]>(COLLATION_LOG_KEY)) ?? [];
  }

  /** Persist a collation transition: the new state plus its log entries. */
  private async persistCollation(state: CollationState, entries: CollationLogEntry[]): Promise<void> {
    if (entries.length === 0) {
      await this.storage.put(COLLATION_KEY, state);
      return;
    }
    // State and log land as one atomic write: a transition and
    // its audit entry can never diverge.
    const next = [...(await this.getCollationLog()), ...entries];
    await this.storage.putMany({
      [COLLATION_KEY]: state,
      [COLLATION_LOG_KEY]: next.slice(-COLLATION_LOG_LIMIT),
    });
  }

  /**
   * The collation gate: may a pull start now? Consulted by the
   * Durable Object on every automatic path — since the circuit
   * breaker's removal (Dec 11, 2026) it is the only pacing gate
   * beside the operator's ingestion switch. The decision may
   * transition the state (an admitted pull consumes the pending
   * notification and stamps the pull time); that transition is
   * persisted before the decision is returned. A denied pull is
   * not a failure and records none — the notifications simply
   * keep collecting, or the silence keeps accumulating toward
   * the probe.
   */
  async collationGate(): Promise<CollationGateDecision> {
    const state = await this.getCollationState();
    const { decision, state: next, entries } = collationGateDecision(state, this.now(), this.collationPolicy);
    if (entries.length > 0 || next !== state) {
      await this.persistCollation(next, entries);
    }
    return decision;
  }

  /**
   * Record a change notification's arrival for this account
   * (src/core/collation.ts): the pending marker keeps the
   * earliest unconsumed arrival. The arrival does NOT re-anchor
   * the probe — since the Dec 14, 2026 ruling the probe
   * measures from the last pull alone, so arrivals can never
   * extend it. Called by the Object's /notify route (the push
   * webhook stamps arrivals as they land) and by the /sync
   * route for push-derived work.
   */
  async noteNotification(): Promise<void> {
    const state = await this.getCollationState();
    const { state: next } = applyNotification(state, this.now());
    await this.storage.put(COLLATION_KEY, next);
  }

  /**
   * Reset the collation state to fresh (operator restart): the
   * initial state under the current policy — window at the
   * floor, no consecutive errors, no notification pending, no
   * pull or notification history — EXCEPT the operator's manual
   * hold, which a reset never lifts: a held account stays held
   * until the operator releases it. The freshness signals'
   * consecutive-failure count resets with it (the restart is a
   * fresh start for the failure run too); the last-success /
   * last-failure timestamps and the last-error record stay —
   * they are history, not state. The transition log is kept:
   * it is the audit of how the window moved, not part of the
   * state being reset. Only the operator routes call this.
   */
  async resetCollationState(): Promise<CollationState> {
    const current = await this.getCollationState();
    const fresh: CollationState = {
      ...initialCollationState(this.collationPolicy),
      manualHold: current.manualHold,
    };
    await this.storage.put(COLLATION_KEY, fresh);
    const signals = await this.getSignals();
    await this.storage.put(SIGNALS_KEY, { ...signals, consecutiveFailures: 0 });
    // The reset zeroes the failure run, so the auto-debug trigger
    // clears with it — the restart is a fresh start for both.
    await this.storage.delete(DEBUG_AUTO_KEY);
    return fresh;
  }

  /**
   * Set or release the operator's manual hold. While held, no
   * pulls run at all; only the operator routes call this.
   */
  async setManualHold(hold: boolean): Promise<CollationState> {
    const state = await this.getCollationState();
    const { state: next, entries } = applyManualHold(state, hold, this.now());
    if (entries.length > 0) {
      await this.persistCollation(next, entries);
    }
    return next;
  }

  /** True when the full reconciliation is due inside the collation schedule. */
  async reconcileDue(at: number = this.now()): Promise<boolean> {
    const state = await this.getCollationState();
    return state.lastReconcileAt === null || at - state.lastReconcileAt >= RECONCILE_INTERVAL_MS;
  }

  /** Record that the full reconciliation ran at `at`. */
  async markReconciled(at: number = this.now()): Promise<void> {
    const state = await this.getCollationState();
    await this.storage.put(COLLATION_KEY, { ...state, lastReconcileAt: at });
  }

  async getSignals(): Promise<HealthSignals> {
    return (await this.storage.get<HealthSignals>(SIGNALS_KEY)) ?? { ...DEFAULT_SIGNALS };
  }

  async recordSyncSuccess(expectedCadenceMs?: number): Promise<void> {
    const signals = await this.getSignals();
    await this.storage.put(SIGNALS_KEY, {
      ...signals,
      lastSuccessfulSyncAt: this.now(),
      consecutiveFailures: 0,
      connectionState: 'connected' as const,
      ...(expectedCadenceMs !== undefined ? { expectedCadenceMs } : {}),
    });
    // A successful (or empty) pull steps the collation window
    // down toward the floor (src/core/collation.ts):
    // recordSyncSuccess is the one recording every successful
    // pull on every path funnels through, so the scheduler's
    // step-down lives here.
    const collation = applyPullSuccess(await this.getCollationState(), this.now(), this.collationPolicy);
    await this.persistCollation(collation.state, collation.entries);
  }

  async recordSyncFailure(
    opts: { apiHealthy?: boolean; error?: unknown; collationStep?: boolean } = {},
  ): Promise<LastSyncError | null> {
    // The recording is computed in full, then persisted as ONE
    // atomic multi-key write (Dec 26, 2026). It used to be a
    // sequence of single-key writes — signals, then the error
    // record, then the collation transition — and an invocation
    // dying between them (the timeout-abort class) left the
    // halves diverged: signals advanced while the collation
    // window never stepped, so the designed pause never engaged
    // and the account retried on the ordinary cadence for a
    // week (the Dec 19–26, 2026 fourpshot stall). All-or-nothing
    // makes that divergence impossible: a recording lands whole
    // or not at all, and a recording that never lands is exactly
    // what the unsettled-pull settle (settleUnsettledPull)
    // detects and re-records on a later contact.
    const now = this.now();
    const signals = await this.getSignals();
    const consecutiveFailures = signals.consecutiveFailures + 1;
    const writes: Record<string, unknown> = {
      [SIGNALS_KEY]: {
        ...signals,
        lastFailedSyncAt: now,
        consecutiveFailures,
        ...(opts.apiHealthy !== undefined ? { apiHealthy: opts.apiHealthy } : {}),
      },
    };
    // The last-sync-error record (§10.6): when the caller hands
    // over the thrown value, persist its class marker — class
    // name and machine code only, never the message (see
    // src/core/sync-error.ts) — so the health surface can answer
    // "what's the error?" A recording without the error (a caller
    // that never had it) leaves the previous record untouched.
    // The record is the most recent failure's: it survives later
    // successes, like the tombstone log, so a recovered failure
    // stays identifiable after the fact; only purge clears it.
    // Returns the record after this call, for the tracing surface.
    let errorRecord: LastSyncError | null = null;
    let hardClass: 'quota' | 'auth' | null = null;
    if (opts.error !== undefined) {
      const marker = classifySyncError(opts.error);
      const failureClass = classifyFailureClass(marker);
      const code = failureCode(marker);
      errorRecord = {
        class: marker.class,
        ...(code !== undefined ? { code } : {}),
        failureClass,
        at: now,
      };
      writes[LAST_SYNC_ERROR_KEY] = errorRecord;
      if (failureClass === 'quota' || failureClass === 'auth') hardClass = failureClass;
    }
    // The hard-class pause (§10.7): the FIRST failure of a hard
    // class engages the pause — quota exhaustion and dead
    // credentials do not heal on retry timescales, so there is
    // no threshold to reach first. An already-standing pause
    // keeps its original record: its `since` is the incident
    // start the alert leg dedupes on. The pause is cleared only
    // by the operator's manual resume (resumeSyncPause).
    if (hardClass !== null) {
      const existingPause = await this.storage.get<SyncPauseState>(PAUSE_KEY);
      if (!existingPause) {
        writes[PAUSE_KEY] = {
          failureClass: hardClass,
          code: errorRecord?.code ?? hardClass,
          since: now,
        };
      }
    }
    // The auto-debug trigger (Dec 14, 2026): the failure that
    // reaches the threshold opens the minimum capture window. An
    // existing record is left untouched — the window does not
    // slide forward on each failure; debugAutoActive keeps
    // capture on while the failure run continues past the window.
    // A HARD-class failure opens the window from the FIRST such
    // failure, regardless of the count threshold (§10.7): the
    // failures that pause an account are exactly the ones whose
    // error text the operator will need.
    if (consecutiveFailures >= this.debugAutoPolicy.threshold || hardClass !== null) {
      const existing = await this.storage.get<DebugAutoState>(DEBUG_AUTO_KEY);
      if (!existing) {
        writes[DEBUG_AUTO_KEY] = {
          triggeredAt: now,
          until: now + this.debugAutoPolicy.minWindowMs,
        };
      }
    }
    // The same recording drives the collation scheduler (src/
    // core/collation.ts) — since the circuit breaker's removal
    // (Dec 11, 2026) it is the only failure-backoff mechanism:
    // the window steps up geometrically per failed pull, capped
    // at the max window — the capped window is the pause. Same
    // choke point, same per-account, path-independent recording.
    // The step is a FAILED PULL's penalty, so a caller recording
    // a non-pull step's failure (the reconciliation's watch or
    // trim leg) passes collationStep: false — the failure still
    // lands in the signals and the error record above, but it
    // must not pace pulls: stepping the window would move
    // nextPullAt past the gate check of the very fire the leg
    // failed in, denying the pull that fire was admitted for
    // and re-creating, one level down, the preemption the leg
    // isolation exists to remove (Dec 11, 2026). The transition
    // also clears the outstanding-pull marker: this recording
    // IS the admitted pull's outcome.
    if (opts.collationStep !== false) {
      const collation = applyPullFailure(await this.getCollationState(), now, this.collationPolicy);
      writes[COLLATION_KEY] = collation.state;
      if (collation.entries.length > 0) {
        const next = [...(await this.getCollationLog()), ...collation.entries];
        writes[COLLATION_LOG_KEY] = next.slice(-COLLATION_LOG_LIMIT);
      }
    }
    await this.storage.putMany(writes);
    if (errorRecord !== null) {
      // The error-level emission (§10.9): recording alone leaves
      // a handled failure invisible to Workers Issues — emit the
      // sanitized record at error level so the platform alert
      // path sees it. Sanitized fields only (see sync-error.ts).
      // Emitted after the write lands, so the alert never names
      // a recording that failed to persist.
      logSyncFailure(errorRecord);
    }
    return errorRecord ?? (await this.getLastSyncError());
  }

  /**
   * Settle an admitted pull whose outcome was never recorded
   * (Dec 26, 2026). Gate admission stamps the collation state's
   * pullOutstandingAt marker before any work runs, and both
   * outcome recordings clear it — so a marker still standing
   * past the staleness bound (one probe interval, far beyond
   * the whole-pull deadline) belongs to a pull whose invocation
   * died before recording: a timeout abort or an isolate kill,
   * the class whose catch block by construction may never run.
   * This records that pull, here on a later living contact,
   * through the ordinary failure path — class `unsettled-pull`,
   * transient, window stepped, marker cleared — so the designed
   * pause engages for the failure class that cannot record
   * itself. Returns true when a pull was settled. Called at the
   * top of every alarm fire and on every fetch contact (via
   * the Object's alarm heal); a fresh marker and no marker are
   * both no-ops.
   */
  async settleUnsettledPull(): Promise<boolean> {
    const state = await this.getCollationState();
    if (!unsettledPullDue(state, this.now(), this.collationPolicy)) return false;
    await this.recordSyncFailure({ error: new UnsettledPullError() });
    return true;
  }

  /** The persisted last-sync-error record (§10.6), or null when no failure has recorded one. */
  async getLastSyncError(): Promise<LastSyncError | null> {
    return (await this.storage.get<LastSyncError>(LAST_SYNC_ERROR_KEY)) ?? null;
  }

  /** The persisted auto-debug record, or null when auto-debug has not triggered (or has switched off). */
  async getDebugAutoState(): Promise<DebugAutoState | null> {
    return (await this.storage.get<DebugAutoState>(DEBUG_AUTO_KEY)) ?? null;
  }

  /**
   * Whether auto-debug capture is on for this account right now.
   * Inside the minimum window it is on unconditionally — a success
   * inside the window does not switch it off, because the window
   * exists so the collated retries land inside it. Past the
   * window it stays on only while the failure run is still at or
   * over the threshold; the first evaluation that finds the
   * window past AND the run broken clears the record, so capture
   * can never outlive the recovery that ended it.
   */
  async debugAutoActive(at: number = this.now()): Promise<boolean> {
    // While a hard-class pause stands, capture stays on (§10.7):
    // the effective log floor is raised to debug for at least the
    // auto window OR the pause, whichever lasts longer. The pause
    // check comes first so the lazy clear below can never switch
    // capture off mid-incident.
    if ((await this.getSyncPause()) !== null) return true;
    const state = await this.getDebugAutoState();
    if (!state) return false;
    if (at < state.until) return true;
    const signals = await this.getSignals();
    if (signals.consecutiveFailures >= this.debugAutoPolicy.threshold) return true;
    await this.storage.delete(DEBUG_AUTO_KEY);
    return false;
  }

  /** The cached config-coherence verdict (§10.5), or null when the cache is cold. */
  async getConfigState(): Promise<ConfigStateCache | null> {
    return (await this.storage.get<ConfigStateCache>(CONFIG_STATE_KEY)) ?? null;
  }

  /** Store the config-coherence verdict (§10.5) under its fingerprint. */
  async putConfigState(state: ConfigStateCache): Promise<void> {
    await this.storage.put(CONFIG_STATE_KEY, state);
  }

  /** The standing hard-class pause (§10.7), or null when the account is not paused. */
  async getSyncPause(): Promise<SyncPauseState | null> {
    return (await this.storage.get<SyncPauseState>(PAUSE_KEY)) ?? null;
  }

  /**
   * The operator's manual resume (§10.7): clear the pause, zero
   * the consecutive-failure count, and reset the collation window
   * to fresh (preserving a manual hold, exactly as
   * resetCollationState does) so the next scheduled or
   * notification pull proceeds immediately rather than waiting
   * out a backoff the pause made moot. Returns the pause record
   * that stood, or null when the account was not paused. There
   * is deliberately no automatic caller of this method: resume
   * is a human decision, taken through the operator route only.
   * The last-error record stays — it is history, not state.
   */
  async resumeSyncPause(): Promise<SyncPauseState | null> {
    const pause = await this.getSyncPause();
    if (pause === null) return null;
    await this.storage.delete(PAUSE_KEY);
    const signals = await this.getSignals();
    await this.storage.put(SIGNALS_KEY, { ...signals, consecutiveFailures: 0 });
    const current = await this.getCollationState();
    const fresh: CollationState = {
      ...initialCollationState(this.collationPolicy),
      manualHold: current.manualHold,
    };
    await this.storage.put(COLLATION_KEY, fresh);
    return pause;
  }

  /**
   * Add self-counted Firestore operations to today's record
   * (§10.7). The record is keyed by UTC day: a write whose day
   * differs from the stored record starts a fresh day — the
   * daily reset is the rollover itself, no timer needed.
   */
  async recordUsage(reads: number, writes: number, at: number = this.now()): Promise<void> {
    if (reads <= 0 && writes <= 0) return;
    const day = usageDay(at);
    const current = await this.storage.get<UsageCounters>(USAGE_KEY);
    const base: UsageCounters =
      current && current.day === day ? current : { day, reads: 0, writes: 0 };
    await this.storage.put(USAGE_KEY, {
      day,
      reads: base.reads + Math.max(0, Math.floor(reads)),
      writes: base.writes + Math.max(0, Math.floor(writes)),
    });
  }

  /** Today's self-counted usage (§10.7); a stale-day record reads as a fresh day. */
  async getUsage(at: number = this.now()): Promise<UsageCounters> {
    const day = usageDay(at);
    const current = await this.storage.get<UsageCounters>(USAGE_KEY);
    if (current && current.day === day) return current;
    return { day, reads: 0, writes: 0 };
  }

  /** Today's usage measured against the budget (§10.7): the health surface's usage section. */
  async usageView(budget: UsageBudget, at: number = this.now()): Promise<UsageView> {
    const counters = await this.getUsage(at);
    return {
      ...counters,
      readBudget: budget.dailyReads,
      writeBudget: budget.dailyWrites,
      headroomWarning: counters.reads >= Math.ceil(budget.dailyReads * 0.8),
    };
  }

  /**
   * Record one read/stream request's buffer outcome (§11.3).
   * The read services call this at their decision points: a
   * request counts exactly one of 'served' (answered entirely
   * from the buffer) or neither — 'fall-through' and 'fill' are
   * counted additionally as they happen, so a request that fell
   * through AND filled shows in both of those columns and never
   * in 'served'.
   */
  async recordBufferOutcome(
    feed: FeedId,
    outcome: 'served' | 'fall-through' | 'fill',
    at: number = this.now(),
  ): Promise<void> {
    const view = await this.getBufferStats(at);
    const stats = view.feeds[feed];
    if (outcome === 'served') stats.served += 1;
    else if (outcome === 'fall-through') stats.fallThrough += 1;
    else stats.fills += 1;
    await this.storage.put(BUFFER_STATS_KEY, view);
  }

  /** Today's buffer counters (§11.3), every feed present; a stale-day record reads as a fresh day. */
  async getBufferStats(at: number = this.now()): Promise<BufferStatsView> {
    const day = usageDay(at);
    const current = await this.storage.get<BufferStatsView>(BUFFER_STATS_KEY);
    if (current && current.day === day) return current;
    const feeds = {} as Record<FeedId, BufferFeedStats>;
    for (const feed of FEED_IDS) feeds[feed] = { served: 0, fallThrough: 0, fills: 0 };
    return { day, feeds };
  }

  // ------------------------------------------------------------------
  // The Durable Object mirror (§11.4, Dec 15, 2026 — Andrew's
  // strict-mirror ruling, superseding §11.3's tiered buffer).
  //
  // The mirror is a COMPLETE clone of this account's Firestore
  // item set, held in this Object's own storage, one storage key
  // per item (`mirror:<feed>:<id>`), plus the per-feed mirror
  // state record below. Every item write lands in Firestore
  // first and is written through to the mirror in the same
  // operation (the host's MirrorWriter owns that pairing and its
  // rollback); every read in the system is served from the
  // mirror — no read path touches Firestore, and there is no
  // fall-through. The ONLY Firestore item reads in the system
  // happen inside the operator rebuild (src/core/rebuild.ts),
  // which pauses the account, re-copies, verifies, and unpauses.
  //
  // The recent window above remains what it always was — the
  // hot working set the pull bookkeeping (floors, stamps) runs
  // on — but it no longer decides what a read may serve: reads
  // enumerate the mirror.
  // ------------------------------------------------------------------

  /** The mirror item key for one item. */
  private mirrorItemKey(feed: FeedId, id: string): string {
    return `mirror:${feed}:${id}`;
  }

  private async listMirrorKeys(feed?: FeedId): Promise<string[]> {
    if (!this.storage.listKeys) {
      throw new Error('mirror storage adapter cannot list keys (listKeys not implemented)');
    }
    return this.storage.listKeys(feed ? `mirror:${feed}:` : 'mirror:');
  }

  /** Write one item into the mirror (the write-through's second half). */
  async mirrorPut(item: CachedItem): Promise<void> {
    await this.storage.put(this.mirrorItemKey(item.feed, item.id), item);
    const state = await this.getMirrorState(item.feed);
    await this.putMirrorState(item.feed, { ...state, lastWriteThroughAt: this.now() });
  }

  /** Remove one item from the mirror (the write-through delete's second half). */
  async mirrorDelete(feed: FeedId, id: string): Promise<boolean> {
    const existed = await this.storage.delete(this.mirrorItemKey(feed, id));
    if (existed) {
      const state = await this.getMirrorState(feed);
      await this.putMirrorState(feed, { ...state, lastWriteThroughAt: this.now() });
    }
    return existed;
  }

  /** One mirrored item, or undefined when the mirror does not hold it. */
  async mirrorGet(feed: FeedId, id: string): Promise<CachedItem | undefined> {
    return this.storage.get<CachedItem>(this.mirrorItemKey(feed, id));
  }

  /** Every mirrored item for one feed (the read paths' enumeration). */
  async mirrorList(feed: FeedId): Promise<CachedItem[]> {
    const keys = await this.listMirrorKeys(feed);
    const out: CachedItem[] = [];
    for (const key of keys) {
      const item = await this.storage.get<CachedItem>(key);
      if (item) out.push(item);
    }
    return out;
  }

  /**
   * The mirror's items for one feed, yielded ONE AT A TIME in
   * key order (board 999): the enumeration the bounded read
   * paths run on, so serving a feed never holds the feed's
   * whole payload set in memory at once — only the key strings
   * accumulate (listMirrorKeys), and each item is loaded,
   * yielded, and released before the next is fetched. An item
   * deleted between the key listing and its fetch is skipped,
   * exactly as mirrorList skips it.
   *
   * `afterId` resumes strictly after the named item — the
   * cursor a bounded read hands back when its page filled
   * before the feed ran out. The named item need not still
   * exist: iteration resumes at the first key past it, so a
   * cursor stays valid across deletions.
   */
  async *mirrorIterate(
    feed: FeedId,
    opts: { afterId?: string } = {},
  ): AsyncGenerator<CachedItem> {
    const keys = await this.listMirrorKeys(feed);
    const afterKey = opts.afterId !== undefined ? this.mirrorItemKey(feed, opts.afterId) : undefined;
    for (const key of keys) {
      if (afterKey !== undefined && key <= afterKey) continue;
      const item = await this.storage.get<CachedItem>(key);
      if (item) yield item;
    }
  }

  /**
   * One feed's (id, sourceUpdatedAt) pairs — the rebuild
   * verification's fingerprint input — gathered one item at a
   * time, so verifying a large mirror never holds the whole
   * feed's payloads in memory at once.
   */
  async mirrorPairs(feed: FeedId): Promise<{ id: string; sourceUpdatedAt: number }[]> {
    const keys = await this.listMirrorKeys(feed);
    const out: { id: string; sourceUpdatedAt: number }[] = [];
    for (const key of keys) {
      const item = await this.storage.get<CachedItem>(key);
      if (item) out.push({ id: item.id, sourceUpdatedAt: item.sourceUpdatedAt });
    }
    return out;
  }

  /** The mirror's item IDs for one feed, without loading the items. */
  async mirrorIds(feed: FeedId): Promise<string[]> {
    const prefix = `mirror:${feed}:`;
    const keys = await this.listMirrorKeys(feed);
    return keys.map((k) => k.slice(prefix.length));
  }

  /** The per-feed mirror state record (§11.4): counts and markers only. */
  async getMirrorState(feed: FeedId): Promise<MirrorFeedState> {
    const states = await this.storage.get<Partial<Record<FeedId, MirrorFeedState>>>(MIRROR_STATE_KEY);
    return states?.[feed] ?? { ...EMPTY_MIRROR_FEED_STATE };
  }

  /** Persist one feed's mirror state record. */
  async putMirrorState(feed: FeedId, state: MirrorFeedState): Promise<void> {
    const states =
      (await this.storage.get<Partial<Record<FeedId, MirrorFeedState>>>(MIRROR_STATE_KEY)) ?? {};
    await this.storage.put(MIRROR_STATE_KEY, { ...states, [feed]: state });
  }

  /** Every feed's mirror state (the health surface's mirror section). */
  async getMirrorView(): Promise<MirrorView> {
    const feeds = {} as Record<FeedId, MirrorFeedState>;
    let totalItems = 0;
    for (const feed of FEED_IDS) {
      // The count is computed from the keyspace, never trusted
      // from a counter: the health surface must report what the
      // mirror actually holds.
      const count = (await this.listMirrorKeys(feed)).length;
      const state = await this.getMirrorState(feed);
      feeds[feed] = { ...state, itemCount: count };
      totalItems += count;
    }
    const rebuild = await this.getRebuildState();
    return { feeds, totalItems, rebuild };
  }

  /**
   * Record that a reader asked for coverage the mirror cannot
   * vouch for (§11.4): the backfill signal. The reader is answered
   * from mirror-held state (known-empty / known-failure /
   * incomplete) — the signal is how the sync machinery and the
   * operator learn the mirror wants attention; it never turns
   * into a reader-side Firestore read. The latest signal per feed
   * is kept, with a running count.
   */
  async recordBackfillSignal(feed: FeedId, since: number, reason: string): Promise<void> {
    const state = await this.getMirrorState(feed);
    await this.putMirrorState(feed, {
      ...state,
      backfillSignals: state.backfillSignals + 1,
      lastBackfillSignal: { at: this.now(), since, reason },
    });
  }

  /** The rebuild state record (§11.4), or null when no rebuild has ever run. */
  async getRebuildState(): Promise<RebuildState | null> {
    return (await this.storage.get<RebuildState>(REBUILD_KEY)) ?? null;
  }

  /** Persist the rebuild state record. */
  async putRebuildState(state: RebuildState | null): Promise<void> {
    if (state === null) {
      await this.storage.delete(REBUILD_KEY);
      return;
    }
    await this.storage.put(REBUILD_KEY, state);
  }

  /** True while a rebuild holds the account paused (§11.4). */
  async rebuildActive(): Promise<boolean> {
    const state = await this.getRebuildState();
    return state !== null && state.phase !== 'complete' && state.phase !== 'failed';
  }

  /** Drop every mirrored item (purge / rebuild restart). Returns how many were dropped. */
  async mirrorClear(): Promise<number> {
    const keys = await this.listMirrorKeys();
    let dropped = 0;
    for (const key of keys) {
      if (await this.storage.delete(key)) dropped++;
    }
    await this.storage.delete(MIRROR_STATE_KEY);
    return dropped;
  }

  // ------------------------------------------------------------------
  // The per-feed pull gate (Dec 15, 2026, src/core/pull-gate.ts):
  // the probe cadence and the failure record the health surface
  // serves. Persisted per feed in this Object's storage — the
  // gate's state is DO state, so a probe decision never needs a
  // Firestore read, and the failure a pull records is the same
  // record the next gate consults.
  // ------------------------------------------------------------------

  /** One feed's pull-gate record. */
  async getFeedPullState(feed: FeedId): Promise<FeedPullState> {
    const states = await this.storage.get<Partial<Record<FeedId, FeedPullState>>>(PULL_GATE_KEY);
    return states?.[feed] ?? { ...EMPTY_FEED_PULL_STATE };
  }

  private async putFeedPullState(feed: FeedId, state: FeedPullState): Promise<void> {
    const states = (await this.storage.get<Partial<Record<FeedId, FeedPullState>>>(PULL_GATE_KEY)) ?? {};
    await this.storage.put(PULL_GATE_KEY, { ...states, [feed]: state });
  }

  /** Every feed's pull-gate record (the health surface's pulls section). */
  async getPullGateView(): Promise<PullGateView> {
    const view = {} as PullGateView;
    for (const feed of FEED_IDS) view[feed] = await this.getFeedPullState(feed);
    return view;
  }

  /**
   * Consult the pull gate for one feed AND, on admission, stamp
   * the attempt — the stamp is what holds the probe cadence for
   * the next hour even when the attempt's outcome is never
   * recorded. Notification pendingness is the collation state's
   * marker (account-level: the push channels stamp one marker —
   * either feed's channel arriving is push evidence).
   */
  async pullGate(feed: FeedId, opts: { notificationPending?: boolean } = {}): Promise<PullGateDecision> {
    const state = await this.getFeedPullState(feed);
    // The pending marker may be captured by the caller BEFORE
    // the collation gate consumes it (the sync gate and the
    // alarm both admit through collation first, and admission
    // clears the marker): a notification that was pending when
    // the path started must still count at this gate.
    const notificationPending =
      opts.notificationPending ??
      ((await this.getCollationState()).pendingNotificationAt ?? null) !== null;
    const decision = pullGateDecision(state, this.now(), {
      notificationPending,
    });
    if (decision.allowed) {
      await this.putFeedPullState(
        feed,
        applyPullAttempt(state, this.now(), this.collationPolicy.probeAfterMs),
      );
    }
    return decision;
  }

  /** Record one feed's failed pull in the gate state (alongside the account-level recording). */
  async recordFeedPullFailure(feed: FeedId, error: unknown): Promise<void> {
    const marker = classifySyncError(error);
    const code = failureCode(marker);
    const state = await this.getFeedPullState(feed);
    await this.putFeedPullState(
      feed,
      applyGateFailure(state, this.now(), this.collationPolicy.probeAfterMs, {
        class: marker.class,
        ...(code !== undefined ? { code } : {}),
        failureClass: classifyFailureClass(marker),
      }),
    );
  }

  /** Record one feed's successful pull in the gate state. */
  async recordFeedPullSuccess(feed: FeedId): Promise<void> {
    const state = await this.getFeedPullState(feed);
    await this.putFeedPullState(
      feed,
      applyGateSuccess(state, this.now(), this.collationPolicy.probeAfterMs),
    );
  }

  async freshness(feedSignals?: Partial<HealthSignals>): Promise<FreshnessVerdict> {
    const signals = { ...(await this.getSignals()), ...feedSignals };
    return computeFreshness(signals, this.now());
  }

  async isRevoked(): Promise<boolean> {
    return (await this.storage.get<boolean>(REVOKED_KEY)) ?? false;
  }

  /**
   * Revoke the account: issue the notice and freeze immediately.
   * The physical purge is separate work the host runs directly
   * after the freeze (§9.4); this method performs only the freeze
   * and the notice.
   */
  async revoke(reason: RevocationNotice['reason']): Promise<RevocationNotice> {
    await this.storage.put(REVOKED_KEY, true);
    const signals = await this.getSignals();
    await this.storage.put(SIGNALS_KEY, { ...signals, connectionState: 'revoked' as const });
    return { type: 'revocation_notice', tenantId: this.tenantId, accountId: this.accountId, at: this.now(), reason };
  }

  /**
   * Apply a change to the hot-cache window, honoring the freeze:
   * while revoked, creates and updates are refused and deletions are
   * applied. Returns the window after the change.
   */
  async applyChange(change: Change): Promise<CachedItem[]> {
    return this.serialize(() => this.applyChangeLocked(change));
  }

  /** applyChange without the lock — call ONLY inside serialize(). */
  async applyChangeLocked(change: Change): Promise<CachedItem[]> {
    if ((await this.isRevoked()) && change.kind !== 'delete') {
      throw new FrozenAccountError(change.kind);
    }
    const window = await this.getWindow();
    const idx = window.findIndex(
      (i) => i.feed === change.item.feed && i.id === change.item.id,
    );
    // The apply stamps (§11.3): a create/update (re)stamps the
    // item at this moment — the time bound measures from the
    // last apply — and a delete drops the stamp with the item.
    const stamps =
      (await this.storage.get<Record<string, number>>(BUFFER_APPLIED_KEY)) ?? {};
    if (change.kind === 'delete') {
      if (idx >= 0) window.splice(idx, 1);
      delete stamps[bufferStampKey(change.item)];
    } else if (idx >= 0) {
      window[idx] = change.item;
      stamps[bufferStampKey(change.item)] = this.now();
    } else {
      window.push(change.item);
      stamps[bufferStampKey(change.item)] = this.now();
    }
    const { items: trimmed, evicted } = trimRecentWindow(
      window,
      stamps,
      this.bufferPolicy,
      this.now(),
    );
    await this.storage.put(WINDOW_KEY, trimmed);
    await this.storage.put(BUFFER_APPLIED_KEY, stamps);
    // Coverage bookkeeping (§11.3): the changed feed's floor
    // starts at this apply's moment when it has no record yet
    // (the buffer's epoch for that feed — before it, the
    // buffer vouches for nothing) and every floor rises past
    // the sourceUpdatedAt of any item this trim evicted. An
    // evicted item whose feed has NO floor record — a legacy
    // window item from before floors were kept — leaves the
    // record absent: that feed keeps vouching for nothing
    // (+Infinity) rather than claiming a floor earlier
    // evictions, which were never recorded, could falsify.
    // Deletes do not move the floor: a deleted item is gone
    // from the durable store too, so no fallback needs to
    // vouch for it.
    const floors = await this.getBufferFloors();
    const feed = change.item.feed;
    if (floors[feed] === undefined) floors[feed] = this.now();
    for (const item of evicted) {
      const current = floors[item.feed];
      if (current !== undefined) {
        floors[item.feed] = Math.max(current, item.sourceUpdatedAt);
      }
    }
    await this.storage.put(BUFFER_FLOORS_KEY, floors);
    return trimmed;
  }

  /** The persisted per-feed coverage floors (§11.3). */
  private async getBufferFloors(): Promise<Partial<Record<FeedId, number>>> {
    return (await this.storage.get<Partial<Record<FeedId, number>>>(BUFFER_FLOORS_KEY)) ?? {};
  }

  /**
   * The buffer's coverage floor for one feed (§11.3): the
   * buffer vouches that every item the syncs applied with a
   * sourceUpdatedAt ABOVE this value is either still in the
   * buffer or was deleted (deletions land in both stores, so
   * the durable store agrees). A stream whose `since` is at or
   * above the floor is therefore complete from the buffer
   * alone — zero durable-store reads. A `since` below the
   * floor may name items the buffer has evicted (or never
   * held), and the read falls back to the durable store.
   *
   * A feed with no floor record — the buffer is cold for it:
   * no apply has landed since the record began — vouches for
   * nothing: the floor is +Infinity and every read falls back
   * until applies establish an epoch and the caller's
   * watermark advances past it. The floor never moves
   * backwards.
   */
  async getBufferFloor(feed: FeedId): Promise<number> {
    const floors = await this.getBufferFloors();
    return floors[feed] ?? Number.POSITIVE_INFINITY;
  }

  async getWindow(feed?: FeedId): Promise<CachedItem[]> {
    const window = (await this.storage.get<CachedItem[]>(WINDOW_KEY)) ?? [];
    return feed ? window.filter((i) => i.feed === feed) : window;
  }

  /** The retained tombstone log, oldest first. */
  async getTombstones(): Promise<TombstoneRecord[]> {
    return (await this.storage.get<TombstoneRecord[]>(TOMBSTONES_KEY)) ?? [];
  }

  /** recordTombstones without the lock — call ONLY inside serialize(). */
  async recordTombstonesLocked(ids: readonly string[]): Promise<void> {
    if (ids.length === 0) return;
    const at = this.now();
    const next = [...(await this.getTombstones()), ...ids.map((id) => ({ id, at }))];
    await this.storage.put(TOMBSTONES_KEY, next.slice(-TOMBSTONE_LOG_LIMIT));
  }

  /**
   * Clear all local state (hot window, cursors, signals, tombstone
   * log, collation state) — the local half of a revocation purge (§9.4). The durable
   * half is the store's purgeAccount. The revoked flag itself is
   * kept: a purged account stays frozen, it does not silently
   * resurrect.
   */
  async purgeLocal(): Promise<void> {
    await this.serialize(async () => {
      // The mirror is part of the local state (§11.4): a purge
      // drops every mirrored item and the rebuild record with
      // the rest — the durable half is purged by the caller.
      await this.mirrorClear();
      await this.storage.delete(REBUILD_KEY);
      await this.storage.delete(WINDOW_KEY);
      await this.storage.delete(BUFFER_FLOORS_KEY);
      await this.storage.delete(BUFFER_APPLIED_KEY);
      await this.storage.delete(CURSORS_KEY);
      await this.storage.delete(CURSOR_STAMPS_KEY);
      await this.storage.delete(SIGNALS_KEY);
      await this.storage.delete(TOMBSTONES_KEY);
      // Legacy circuit-breaker record: the mechanism was removed
      // (Dec 11, 2026) and nothing reads the key anymore; a purge
      // still clears any pre-removal residue.
      await this.storage.delete('breaker');
      await this.storage.delete(LAST_SYNC_ERROR_KEY);
      await this.storage.delete(COLLATION_KEY);
      await this.storage.delete(COLLATION_LOG_KEY);
      await this.storage.delete(APPLIED_FEED_STATES_KEY);
      await this.storage.delete(DEBUG_AUTO_KEY);
      await this.storage.delete(PAUSE_KEY);
      await this.storage.delete(USAGE_KEY);
      await this.storage.delete(BUFFER_STATS_KEY);
      await this.storage.delete(CONFIG_STATE_KEY);
      await this.storage.delete(PULL_GATE_KEY);
    });
  }
}
