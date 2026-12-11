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
 * the auto-pause, and the operator's manual hold. The sync
 * success/failure recordings below are the scheduler's inputs, so
 * every trigger path paces the account identically.
 */

import type {
  AccountId,
  CachedItem,
  Change,
  FeedId,
  HealthSignals,
  SyncCursors,
  TenantId,
} from './types.js';
import { computeFreshness, type FreshnessVerdict } from './freshness.js';
import {
  applyFailure,
  applyProbeStart,
  applyReset,
  applySuccess,
  gateDecision,
  initialBreakerState,
  DEFAULT_BREAKER_POLICY,
  type BreakerState,
  type GateDecision,
} from './breaker.js';
import {
  applyManualHold,
  applyPullFailure,
  applyPullSuccess,
  collationGateDecision,
  initialCollationState,
  COLLATION_LOG_LIMIT,
  DEFAULT_COLLATION_POLICY,
  type CollationGateDecision,
  type CollationLogEntry,
  type CollationPolicy,
  type CollationState,
} from './collation.js';
import { classifySyncError, type LastSyncError } from './sync-error.js';

export type { BreakerState, GateDecision } from './breaker.js';
export { DEFAULT_BREAKER_POLICY } from './breaker.js';
export type { LastSyncError } from './sync-error.js';
export type { CollationGateDecision, CollationLogEntry, CollationPolicy, CollationState } from './collation.js';
export { DEFAULT_COLLATION_POLICY } from './collation.js';

/** Minimal key-value storage, satisfied by Durable Object storage. */
export interface KeyValueStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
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
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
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
const TOMBSTONES_KEY = 'tombstones';
const BREAKER_KEY = 'breaker';
const LAST_SYNC_ERROR_KEY = 'last-sync-error';
const COLLATION_KEY = 'collation';
const COLLATION_LOG_KEY = 'collation-log';

/**
 * The interval at which the full reconciliation (watch renewal +
 * sync + retention trim) falls due inside the collation schedule
 * (§10.3/§10.5): the collation timer fires far more often than
 * hourly at the floor, but the heavyweight legs stay hourly.
 */
export const RECONCILE_INTERVAL_MS = 60 * 60 * 1000;

/**
 * Minimum interval between persisted skip records: a gated path can
 * be hit by a queue burst, and the skip record is visibility state,
 * not an audit log — one write per minute per account is plenty.
 */
const SKIP_RECORD_INTERVAL_MS = 60_000;

/** Cap on the hot-cache recent window held by the coordinator. */
export const RECENT_WINDOW_LIMIT = 200;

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
   * the initial state: window at the floor, a pull due, no pause,
   * no hold.
   */
  async getCollationState(): Promise<CollationState> {
    return (await this.storage.get<CollationState>(COLLATION_KEY)) ?? initialCollationState(this.collationPolicy);
  }

  /** The retained collation transition log, oldest first. */
  async getCollationLog(): Promise<CollationLogEntry[]> {
    return (await this.storage.get<CollationLogEntry[]>(COLLATION_LOG_KEY)) ?? [];
  }

  /** Persist a collation transition: the new state plus its log entries. */
  private async persistCollation(state: CollationState, entries: CollationLogEntry[]): Promise<void> {
    await this.storage.put(COLLATION_KEY, state);
    if (entries.length > 0) {
      const next = [...(await this.getCollationLog()), ...entries];
      await this.storage.put(COLLATION_LOG_KEY, next.slice(-COLLATION_LOG_LIMIT));
    }
  }

  /**
   * The collation gate: may a pull start now? Consulted by the
   * Durable Object alongside the circuit-breaker gate on every
   * automatic path. The decision may transition the state (an
   * elapsed auto-pause resumes here); that transition is
   * persisted before the decision is returned. A denied pull is
   * not a failure and records none — the notifications simply
   * keep collecting until the window fires.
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
   * Set or release the operator's manual hold. While held, no
   * pulls run and an elapsed auto-pause does not resume the
   * account; only the operator routes call this.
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
    // A success closes the circuit breaker from any state — the
    // closed state is what a half-open probe is trying to earn.
    const breaker = await this.getBreakerState();
    if (breaker.status !== 'closed' || breaker.consecutiveFailures !== 0 || breaker.nextAttemptAt !== 0) {
      await this.storage.put(BREAKER_KEY, applySuccess(breaker));
    }
    // A successful (or empty) pull also steps the collation
    // window down toward the floor (src/core/collation.ts):
    // recordSyncSuccess is the one recording every successful
    // pull on every path funnels through, so the scheduler's
    // step-down lives here beside the breaker's.
    const collation = applyPullSuccess(await this.getCollationState(), this.now(), this.collationPolicy);
    await this.persistCollation(collation.state, collation.entries);
  }

  async recordSyncFailure(
    opts: { apiHealthy?: boolean; error?: unknown } = {},
  ): Promise<LastSyncError | null> {
    const signals = await this.getSignals();
    const consecutiveFailures = signals.consecutiveFailures + 1;
    await this.storage.put(SIGNALS_KEY, {
      ...signals,
      lastFailedSyncAt: this.now(),
      consecutiveFailures,
      ...(opts.apiHealthy !== undefined ? { apiHealthy: opts.apiHealthy } : {}),
    });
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
    if (opts.error !== undefined) {
      errorRecord = { ...classifySyncError(opts.error), at: this.now() };
      await this.storage.put(LAST_SYNC_ERROR_KEY, errorRecord);
    }
    // The same recording drives the circuit breaker (src/core/
    // breaker.ts): backoff below the threshold, self-pause at it.
    // Every trigger path records failures through here, so the
    // breaker state is per-account and path-independent.
    const breaker = await this.getBreakerState();
    await this.storage.put(
      BREAKER_KEY,
      applyFailure(breaker, consecutiveFailures, this.now(), DEFAULT_BREAKER_POLICY),
    );
    // And it drives the collation scheduler (src/core/
    // collation.ts): the window steps up per failed pull, and at
    // the pause threshold the account auto-pauses. Same choke
    // point, same per-account, path-independent recording.
    const collation = applyPullFailure(await this.getCollationState(), this.now(), this.collationPolicy);
    await this.persistCollation(collation.state, collation.entries);
    return errorRecord ?? (await this.getLastSyncError());
  }

  /** The persisted last-sync-error record (§10.6), or null when no failure has recorded one. */
  async getLastSyncError(): Promise<LastSyncError | null> {
    return (await this.storage.get<LastSyncError>(LAST_SYNC_ERROR_KEY)) ?? null;
  }

  /** The persisted circuit-breaker state for this account. */
  async getBreakerState(): Promise<BreakerState> {
    return (await this.storage.get<BreakerState>(BREAKER_KEY)) ?? initialBreakerState();
  }

  /**
   * The single gate every automatic sync attempt must pass (the
   * Durable Object calls this on the queue, alarm, and read-fill
   * paths alike). A skipped attempt is NOT a failure and records
   * none — it only leaves a throttled visibility trace in the
   * breaker state for the health surface. An allowed probe takes
   * its lease immediately, so a concurrent path skips instead of
   * doubling the probe.
   */
  async checkSyncGate(): Promise<GateDecision> {
    const state = await this.getBreakerState();
    const now = this.now();
    const decision = gateDecision(state, now);
    if (decision.allowed) {
      if (decision.probe) {
        await this.storage.put(BREAKER_KEY, applyProbeStart(state, now, DEFAULT_BREAKER_POLICY));
      }
      return decision;
    }
    if (
      state.lastSkippedAt === null ||
      now - state.lastSkippedAt >= SKIP_RECORD_INTERVAL_MS ||
      state.lastSkipReason !== decision.reason
    ) {
      await this.storage.put(BREAKER_KEY, {
        ...state,
        lastSkippedAt: now,
        lastSkipReason: decision.reason,
      });
    }
    return decision;
  }

  /**
   * Operator reset of the circuit breaker (the manual leg of the
   * reset pair — the other is a successful cooldown probe). Also
   * zeroes the signals failure counter: leaving it high would make
   * the very next failure re-trip the breaker instantly, which
   * would make the reset meaningless. Last-failure history is kept.
   */
  async resetBreaker(): Promise<BreakerState> {
    const next = applyReset(await this.getBreakerState());
    await this.storage.put(BREAKER_KEY, next);
    const signals = await this.getSignals();
    if (signals.consecutiveFailures !== 0) {
      await this.storage.put(SIGNALS_KEY, { ...signals, consecutiveFailures: 0 });
    }
    return next;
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
   * The physical purge is separate, lowest-tier queued work (§9.4);
   * this method performs only the freeze and the notice.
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
    if (change.kind === 'delete') {
      if (idx >= 0) window.splice(idx, 1);
    } else if (idx >= 0) {
      window[idx] = change.item;
    } else {
      window.push(change.item);
    }
    const trimmed = window.slice(-RECENT_WINDOW_LIMIT);
    await this.storage.put(WINDOW_KEY, trimmed);
    return trimmed;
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
   * log, breaker state) — the local half of a revocation purge (§9.4). The durable
   * half is the store's purgeAccount. The revoked flag itself is
   * kept: a purged account stays frozen, it does not silently
   * resurrect.
   */
  async purgeLocal(): Promise<void> {
    await this.serialize(async () => {
      await this.storage.delete(WINDOW_KEY);
      await this.storage.delete(CURSORS_KEY);
      await this.storage.delete(CURSOR_STAMPS_KEY);
      await this.storage.delete(SIGNALS_KEY);
      await this.storage.delete(TOMBSTONES_KEY);
      await this.storage.delete(BREAKER_KEY);
      await this.storage.delete(LAST_SYNC_ERROR_KEY);
      await this.storage.delete(COLLATION_KEY);
      await this.storage.delete(COLLATION_LOG_KEY);
    });
  }
}
