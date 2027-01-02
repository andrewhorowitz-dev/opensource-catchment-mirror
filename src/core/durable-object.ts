/**
 * AccountSyncDO — the Durable Object binding for one tenant-account
 * (spec §7). One Object per tenant-account: it serializes all syncs
 * for its account (single-writer), holds the hot cache in front of
 * Firestore, serves the read contract, and owns the collation
 * timer via its alarm (§10.5 — the hourly reconciliation cadence
 * runs inside that schedule, §10.3).
 *
 * The Object's identity comes from its name — `${tenantId}:${accountId}`
 * via idFromName — never from request data. Behavior lives in
 * AccountCoordinator + the account engine so it can be tested without
 * the runtime; this class is the Cloudflare shell plus wiring.
 *
 * Routes (internal — reached only through the Worker surface, never
 * directly by clients):
 *   GET  /health                  freshness verdict + signals + collation + stream counters
 *   POST /sync {kind}             kind: sync | reconcile | renew-watch | purge
 *   POST /read {feed}             the §11 read contract for one feed
 *   POST /read/stream {feed, since}  the §11 streaming read (SSE)
 *   POST /notify                  record a change notification's arrival
 *   POST /revoke                  freeze the account (§9.4)
 *   POST /cursor-rebaseline       operator cursor re-baseline to now
 *   POST /collation-hold          operator manual hold on pulls
 *   POST /collation-release       operator release of the manual hold
 *   POST /collation-reset         operator reset of the collation state
 *   POST /schedule-reconciliation arm the next collation timer fire
 *
 * Failure discipline (§10.4): every AUTOMATIC sync attempt —
 * direct-call /sync, the collation alarm, and read fills — passes
 * the sync gate (the operator's ingestion switch, then the
 * collation gate) before any engine work runs. The circuit
 * breaker that also gated these paths was removed on Dec 11,
 * 2026 at the operator's direction: the collation window — its
 * geometric error step and its max-window cap — is now the only
 * failure-backoff mechanism. Purge and stop-watch are never
 * gated — deletions and revocation always continue, exactly as
 * under the §9.4 freeze.
 *
 * Collation scheduler (Dec 11, 2026, §10.5): pulls are
 * notification-gated. The Object's alarm is the collation timer,
 * but a timer fire only ASKS: a pull runs when a change
 * notification is pending (notifications collect here as they
 * arrive — the push webhook stamps them through /notify, and a
 * drained push hint re-stamps its own arrival) or when the
 * probe interval has elapsed since the last pull (the cursor's
 * age — arrivals never extend it, Dec 14, 2026); otherwise the fire
 * makes no external call at all. The window paces the pulls
 * that do run and adapts per pull outcome through the
 * coordinator's success / failure recordings; capped at the max
 * window, the window IS the pause — there is no separate pause
 * state — unless the operator's manual hold stops pulls
 * outright. The hourly reconciliation runs inside the schedule:
 * its watch-renewal and retention-trim legs are never gated
 * (watches must not expire), only its sync leg obeys the gate.
 * The arm is self-healing: any fetch re-arms a missing or
 * legacy-scheduled alarm, so the cadence never depends on a
 * notification or an operator action to (re)start.
 */

import {
  AccountCoordinator,
  RECONCILE_INTERVAL_MS,
  type ConfigStateCache,
  type KeyValueStorage,
} from './coordinator.js';
import { collationJitterMs, probeDueAt } from './collation.js';
import { withPullDeadline } from './watchdog.js';
import { nextReconciliationDelayMs } from './jitter.js';
import { ReadService } from './read.js';
import { createBoundedAnswer, READ_MAX_ITEMS, type ReadFilters } from './bounded-read.js';
import { MirrorRebuild } from './rebuild.js';
import { StreamReadService, type SessionEnding } from './stream-read.js';
import {
  createReadEncryption,
  loadReadKeyPair,
  validateClientPublicKey,
  type ReadEncryption,
  type ReadKeyPair,
} from './read-encrypt.js';
import { streamReadResponse } from './stream-response.js';
import { StreamStatsTracker } from './stream-stats.js';
import { isReadContractError } from './errors.js';
import type { RetentionPolicy } from './retention.js';
import type { AccountId, CachedItem, FeedId, TenantId } from './types.js';
import { GoogleOAuthClient, type GoogleOAuthHttp } from '../auth/oauth.js';
import { TokenVault, TokenDeadError } from '../auth/token-vault.js';
import { DEFAULT_PULL_BATCH_SIZE } from '../google/gmail-rest.js';
import { buildAccountEngine, type AccountEngine } from '../host/engine.js';
import type { CalendarCoverage } from '../feeds/calendar/calendar.js';
import type { StoreBundle } from '../host/stores.js';
import { fetchGoogleOAuthHttp } from '../host/google-http.js';
import {
  configFingerprint,
  configFromEnv,
  effectiveFeedState,
  redirectUri,
  secretsFromEnv,
  validateConfig,
  type CollectorEnv,
  type ConfigValidation,
} from '../host/config.js';
import { CALENDAR_SCOPES } from '../feeds/calendar/calendar.js';
import { createFirestoreStores } from '../store/firestore-rest.js';
import { isClientSessionLive } from '../host/client-tokens.js';
import { syncLogFloor, describeErrorForDebug } from '../host/debug-error.js';
import { levelEnabled, moreVerboseFloor } from './log-level.js';
import { classifySyncError } from './sync-error.js';
import { recordSpanSyncError, setSpanAttributes } from '../host/tracing.js';

type FirestoreStores = StoreBundle;

export interface CoordinatorEnv extends CollectorEnv {
  /** Host-declared retention policy (module configuration, §13.1). */
  CM_RETENTION_POLICY?: RetentionPolicy;
  /**
   * Test-only injection points (object-valued env cannot be set by
   * wrangler; production deploys never carry this). Lets the test
   * suite run the real Object against in-memory stores and fake
   * Google transports.
   */
  __test?: {
    stores?: FirestoreStores;
    oauthHttp?: GoogleOAuthHttp;
    gmailFetch?: typeof fetch;
    calendarFetch?: typeof fetch;
  };
}

/**
 * Key enumeration pages at the pull's batch size (see
 * DOStorageAdapter.listKeys): the page is the bound on how much
 * mirrored payload the platform materializes at once, so it
 * rides the SAME knob as the mail pull's sub-batch size —
 * CM_PULL_BATCH_SIZE, resolved once in host config
 * (configFromEnv().pullBatchSize) and handed to the adapter at
 * construction; the adapter's own default is the shared
 * DEFAULT_PULL_BATCH_SIZE. One knob: retuning the pull batch
 * retunes the enumeration page with it, so the two can never
 * drift apart.
 */
export class DOStorageAdapter implements KeyValueStorage {
  constructor(
    private readonly storage: DurableObjectStorage,
    private readonly listPageSize: number = DEFAULT_PULL_BATCH_SIZE,
  ) {}
  async get<T>(key: string): Promise<T | undefined> {
    return this.storage.get<T>(key);
  }
  async put(key: string, value: unknown): Promise<void> {
    await this.storage.put(key, value);
  }
  async putMany(entries: Record<string, unknown>): Promise<void> {
    // The storage's multi-key put form: one call, atomic — the
    // failure recording's all-or-nothing write rides on it.
    await this.storage.put(entries);
  }
  async delete(key: string): Promise<boolean> {
    return this.storage.delete(key);
  }
  /**
   * Key enumeration for the mirror store (§11.4): DO storage list,
   * prefix-scoped and PAGED. storage.list returns key→value pairs,
   * so a single unbounded list materializes every value under the
   * prefix before the caller can discard them — for a mirror feed
   * that is the feed's whole payload (tens to hundreds of MB for
   * the large accounts) inside the isolate. #116 made the
   * coordinator ask for ids only (mirrorIds), but the values were
   * still loaded here, underneath it: every reconcile's retention
   * trim enumerated both feeds this way ahead of the sync legs, so
   * when a leg failed, the failure recording's own small storage
   * read was the allocation that tripped the isolate memory limit
   * — the isolate reset mid-recording and the pull died unsettled
   * (Dec 27, 2026; the dashboard stack names getSignals, the
   * victim allocation, not the consumer). Paging bounds the
   * materialization to one page of values at a time; only the key
   * strings accumulate.
   */
  async listKeys(prefix: string): Promise<string[]> {
    const keys: string[] = [];
    let startAfter: string | undefined;
    for (;;) {
      const page = await this.storage.list({
        prefix,
        limit: this.listPageSize,
        ...(startAfter !== undefined ? { startAfter } : {}),
      });
      for (const key of page.keys()) keys.push(key);
      if (page.size < this.listPageSize) return keys;
      startAfter = keys[keys.length - 1];
    }
  }
}

export class AccountSyncDO implements DurableObject {
  private readonly coordinator: AccountCoordinator;
  private engine: AccountEngine | null = null;
  private readService: ReadService | null = null;
  private streamReadService: StreamReadService | null = null;
  private streamStatsTracker: StreamStatsTracker | null = null;
  private stores: FirestoreStores | null = null;

  /**
   * The stream observability counters (§11.2): cumulative counts
   * persisted in this Object's storage, live follower counts in
   * memory — the Object owns its streams, so it owns their count.
   */
  private streamStats(): StreamStatsTracker {
    if (!this.streamStatsTracker) {
      this.streamStatsTracker = new StreamStatsTracker(
        new DOStorageAdapter(this.state.storage, configFromEnv(this.env).pullBatchSize),
      );
    }
    return this.streamStatsTracker;
  }
  /**
   * The stored read-encryption pair (§11.2), loaded once per
   * Object instance from the secret slots; undefined is a real
   * outcome (no pair deposited) and is cached the same way.
   */
  private readKeyPairPromise: Promise<ReadKeyPair | undefined> | null = null;

  /** Load (once) the deposited read-encryption pair from this Object's env. */
  private readKeyPair(): Promise<ReadKeyPair | undefined> {
    if (!this.readKeyPairPromise) {
      const secrets = secretsFromEnv(this.env);
      this.readKeyPairPromise = loadReadKeyPair(secrets.streamPrivateKey, secrets.streamPublicKey);
    }
    return this.readKeyPairPromise;
  }

  /**
   * Build one request's sealer (§11.2) from the stored pair and
   * the caller's validated ephemeral public key — or return
   * undefined when no pair is deposited, which the read routes
   * turn into the plain SOMETHING_WORSE refusal (an encrypted
   * request is never silently served in the clear).
   */
  private async readEncryption(args: {
    clientPublicKey: Uint8Array;
    clientId: string;
    feed: FeedId;
  }): Promise<ReadEncryption | undefined> {
    const pair = await this.readKeyPair();
    if (!pair) return undefined;
    return createReadEncryption({
      keyPair: pair,
      clientPublicKey: args.clientPublicKey,
      clientId: args.clientId,
      accountId: this.accountId,
      feed: args.feed,
    });
  }
  /**
   * TEMPORARY diagnostic (Nov 30, 2026): the sanitized description
   * of the most recent fill failure, surfaced on the /read error
   * response only while CM_DEBUG_SYNC_ERRORS=1. The ReadService
   * contract collapses a fill throw into SOMETHING_WORSE, so the
   * description is captured here, where the error still exists.
   * Removed with the diagnostic (src/host/debug-error.ts).
   */
  private debugLastSyncError: string | null = null;

  /**
   * TEMPORARY diagnostic extension (Nov 30, 2026): the same
   * sanitized description, persisted in DO storage so the /health
   * probe can surface the most recent failure from ANY sync path —
   * including the alarm and direct-call paths, whose errors no
   * response ever carries. Written only while the gate is on; read only
   * while the gate is on. Removed with the diagnostic.
   */
  private async stashDebugError(err: unknown): Promise<void> {
    if (!(await this.debugCapture()).on) return;
    try {
      await this.state.storage.put('cmDebugLastSyncError', describeErrorForDebug(err));
    } catch {
      // The diagnostic must never break the path it observes.
    }
  }

  /**
   * Self-counted Firestore usage (§10.7), pending flush: the
   * Firestore client's sink accumulates here synchronously as
   * calls bill, and flushUsage persists the deltas into the
   * coordinator's daily record at request boundaries (fetch
   * entry, the /health read, the alarm's finally). Batching
   * keeps metering off the hot path; an Object eviction between
   * boundaries loses at most one request's counts — acceptable
   * for a spend guard, and the loss direction is undercount,
   * never phantom spend.
   */
  private usagePending = { reads: 0, writes: 0 };

  private async flushUsage(): Promise<void> {
    const { reads, writes } = this.usagePending;
    if (reads <= 0 && writes <= 0) return;
    this.usagePending = { reads: 0, writes: 0 };
    try {
      await this.coordinator.recordUsage(reads, writes);
    } catch {
      // Metering must never break the path it observes.
    }
  }

  /**
   * The effective diagnostic gate for THIS account, expressed
   * in the log-level model (§10.8): the sync surface's
   * configured floor (CM_LOG_LEVEL, with the legacy
   * CM_DEBUG_SYNC_ERRORS=1 mapping layered in — syncLogFloor)
   * is lowered to debug while this account's auto-debug window
   * stands (the count threshold, a hard-class first failure, or
   * a standing pause, §10.7). The capture calls sit at debug
   * level: they run when the effective floor passes debug.
   * `auto` marks which lane opened the gate — on, and not on
   * from the configured floor alone — so the Worker surfaces
   * can pass a debug field through their own manual-gate checks
   * only when it arrived via the auto lane (the DO marks it
   * `debugAuto`).
   */
  private async debugCapture(): Promise<{ on: boolean; auto: boolean }> {
    const configuredFloor = syncLogFloor(this.env);
    const autoActive = await this.coordinator.debugAutoActive();
    const floor = autoActive ? moreVerboseFloor(configuredFloor, 'debug') : configuredFloor;
    const on = levelEnabled('debug', floor);
    const auto = on && autoActive && !levelEnabled('debug', configuredFloor);
    return { on, auto };
  }

  /**
   * The /read error surfaces' debug fields: the captured in-memory
   * description when the effective gate is on, marked `debugAuto`
   * when the auto lane opened it. Empty when the gate is off or
   * nothing has been captured on this Object instance.
   */
  private async debugErrorFields(): Promise<{ debug?: string; debugAuto?: true }> {
    const capture = await this.debugCapture();
    if (!capture.on || !this.debugLastSyncError) return {};
    return capture.auto
      ? { debug: this.debugLastSyncError, debugAuto: true as const }
      : { debug: this.debugLastSyncError };
  }

  readonly tenantId: TenantId;
  readonly accountId: AccountId;

  constructor(
    private readonly state: DurableObjectState,
    private readonly env: CoordinatorEnv,
  ) {
    const name = state.id.name ?? '';
    const [nameTenant, nameAccount] = name.split(':');
    this.tenantId = (nameTenant || env.CM_TENANT_ID || 'unknown-tenant') as TenantId;
    this.accountId = (nameAccount || env.CM_ACCOUNT_ID || 'unknown-account') as AccountId;
    this.coordinator = new AccountCoordinator(
      this.tenantId,
      this.accountId,
      new DOStorageAdapter(state.storage, configFromEnv(env).pullBatchSize),
      Date.now,
      configFromEnv(env).collation,
      configFromEnv(env).debugAuto,
      configFromEnv(env).recentBuffer,
    );
  }

  /** Lazily build the wiring (needs env secrets at call time). */
  private wiring(): {
    engine: AccountEngine;
    readService: ReadService;
    streamReadService: StreamReadService;
    stores: FirestoreStores;
  } {
    if (this.engine && this.readService && this.streamReadService && this.stores) {
      return {
        engine: this.engine,
        readService: this.readService,
        streamReadService: this.streamReadService,
        stores: this.stores,
      };
    }
    const cfg = configFromEnv(this.env);
    const secrets = secretsFromEnv(this.env);
    const stores =
      this.env.__test?.stores ??
      createFirestoreStores({
        projectId: cfg.projectId,
        saKeyJson: secrets.ingestSaKeyJson,
        slotName: 'CM_INGEST_SA_KEY',
        timeoutMs: cfg.httpTimeoutMs,
        // Self-counted usage (§10.7): this Object's Firestore
        // traffic accumulates into the pending counters the
        // flush points persist (see usagePending).
        onUsage: (kind, count) => {
          if (kind === 'read') this.usagePending.reads += count;
          else this.usagePending.writes += count;
        },
      });
    const oauth = new GoogleOAuthClient({
      clientId: cfg.oauthClientId,
      ...(secrets.oauthClientSecret ? { clientSecret: secrets.oauthClientSecret } : {}),
      redirectUri: redirectUri(cfg),
      http: this.env.__test?.oauthHttp ?? fetchGoogleOAuthHttp(fetch, cfg.httpTimeoutMs),
    });
    const vault = new TokenVault({
      store: stores.tokenStore,
      ...(secrets.tokenKek ? { kekBase64: secrets.tokenKek } : {}),
      exchanger: oauth,
    });
    this.stores = stores;
    this.engine = buildAccountEngine({
      cfg,
      tenantId: this.tenantId,
      accountId: this.accountId,
      coordinator: this.coordinator,
      stores: {
        tenantStore: stores.tenantStore,
        audit: stores.auditLog,
        registry: stores.registry,
        calendarStateStore: stores.calendarStateStore,
      },
      vault,
      oauth,
      // The configured retentions (CM_MAIL_RETENTION_DAYS and
      // CM_CALENDAR_RETENTION_DAYS via cfg) are the base policy; an
      // explicitly injected host policy still wins per feed (§13.1).
      retentionPolicy: {
        mail: cfg.mailRetentionMs,
        calendar: cfg.calendarRetentionMs,
        ...(this.env.CM_RETENTION_POLICY ?? {}),
      },
      ...(this.env.__test?.gmailFetch ? { fetchFn: this.env.__test.gmailFetch } : {}),
      ...(this.env.__test?.calendarFetch ? { calendarFetchFn: this.env.__test.calendarFetch } : {}),
    });
    // The one fill both read shapes share (§11): a read that finds
    // the cache wanting pulls the feed it asked for, through the
    // sync gate, with failures recorded exactly like any sync's.
    const fill = async (feed: FeedId) => {
        // Read fills are automatic attempts too: the same sync
        // gate applies. A gated fill is not an error and records
        // no failure — the read is served from whatever the cache
        // holds (or the contract's retry-later outcomes), and no
        // attempt reaches the upstream API.
        // Capture the notification marker BEFORE the sync gate:
        // the gate's collation admission consumes it, and the
        // pull gate below must judge by the state the path
        // started with.
        const notificationPending =
          ((await this.coordinator.getCollationState()).pendingNotificationAt ?? null) !== null;
        const gate = await this.syncGate();
        if (!gate.allowed) return;
        // The per-feed pull gate (Dec 15, 2026): without a push
        // notification, this feed was already probed inside the
        // probe interval — the fill does not run, and the read
        // serves the cache as it stands. This is the gate that
        // stops reader traffic from re-probing a rate-limited
        // account into its own rate limit.
        const pullGate = await this.coordinator.pullGate(feed, { notificationPending });
        if (!pullGate.allowed) return;
        try {
          setSpanAttributes({ 'trigger.kind': 'read-fill' });
          // The fill pulls the feed the read asked for (Phase 2):
          // a calendar read fills the calendar cache, a mail read
          // fills mail. A feed with no pull wired returns without
          // work — the read serves whatever the cache holds.
          // The fill is a pull, so the whole-pull watchdog bounds
          // it (§10.4): a never-settling fill expires as a
          // TimeoutError and is recorded by the catch below
          // exactly like any other fill failure, instead of
          // hanging the read behind it.
          if (feed === 'calendar') {
            await withPullDeadline(
              (signal) => Promise.resolve(this.engine?.syncCalendar(signal)),
              cfg.pullDeadlineMs,
            );
          } else if (feed === 'mail') {
            await withPullDeadline((signal) => Promise.resolve(this.engine?.syncMail(signal)), cfg.pullDeadlineMs);
          }
          await this.coordinator.recordFeedPullSuccess(feed);
        } catch (err) {
          // A failed fill IS a failed sync: record it in the health
          // signals, the same recording the alarm path has always
          // made. Before this, a read-path failure was invisible to
          // /health — it surfaced only as the read contract's
          // SOMETHING_WORSE, and the account looked merely stale
          // while every fill threw (Nov 30, 2026 sync fault).
          // The recording also keeps the failure's class marker
          // (§10.6), which the span records here as well.
          const errorRecord = await this.coordinator.recordSyncFailure({ error: err });
          if (errorRecord) recordSpanSyncError(errorRecord);
          // The per-feed gate record (§pull-gate): the failure
          // lands in the feed's own state — class/code, time,
          // count, next retry — the record the gate and the
          // health surface both read.
          await this.coordinator.recordFeedPullFailure(feed, err);
          if ((await this.debugCapture()).on) {
            this.debugLastSyncError = describeErrorForDebug(err);
          }
          await this.stashDebugError(err);
          throw err;
        }
    };
    this.readService = new ReadService({ coordinator: this.coordinator, fill });
    // §11.4: the stream read is mirror-only. There is no durable
    // tier and no Firestore read anywhere in the read path — the
    // service sweeps the coordinator's mirror and answers
    // incomplete coverage from mirror state (see stream-read.ts).
    this.streamReadService = new StreamReadService({
      coordinator: this.coordinator,
      fill,
    });
    return {
      engine: this.engine,
      readService: this.readService,
      streamReadService: this.streamReadService,
      stores,
    };
  }

  /**
   * The config-coherence verdict this Object acts on (§10.5):
   * the cached verdict from the coordinator's config-state
   * record, refreshed only when the effective config's
   * fingerprint has moved. The fingerprint is recomputed on
   * every call — it is a hash of the effective config, cheap by
   * design — and compared against the cached record: a match
   * serves the stored verdict without re-running the
   * cross-field pass; a mismatch (a var change, a deploy)
   * recomputes the verdict, stores it with the fingerprint it
   * replaced, and reports the change, so the health surface can
   * name the drift and the deploy verification checks can key
   * on it. A cold cache computes and stores, reporting no
   * change — there was no prior config to change FROM. The
   * resolution never throws on the config's account:
   * validateConfig is pure and total, and a storage failure
   * propagates like any other coordination failure.
   */
  private async configValidation(): Promise<{
    validation: ConfigValidation;
    cachedFingerprint: string | null;
    currentFingerprint: string;
    changed: boolean;
  }> {
    const cfg = configFromEnv(this.env);
    const currentFingerprint = configFingerprint(cfg);
    const cached: ConfigStateCache | null = await this.coordinator.getConfigState();
    if (cached !== null && cached.fingerprint === currentFingerprint) {
      return {
        validation: {
          fingerprint: cached.fingerprint,
          hard: cached.hard,
          soft: cached.soft,
        },
        cachedFingerprint: cached.fingerprint,
        currentFingerprint,
        changed: false,
      };
    }
    const validation = validateConfig(cfg);
    await this.coordinator.putConfigState({
      fingerprint: validation.fingerprint,
      previousFingerprint: cached?.fingerprint ?? null,
      hard: validation.hard,
      soft: validation.soft,
      checkedAt: Date.now(),
    });
    return {
      validation,
      cachedFingerprint: cached?.fingerprint ?? null,
      currentFingerprint,
      changed: cached !== null,
    };
  }

  /**
   * The single choke point for automatic sync attempts. Every
   * trigger path — direct-call /sync, the collation alarm, read
   * fills — consults this gate before any engine work. The checks
   * live here, in order: config coherence, the operator's
   * ingestion switch, the hard-class pause (§10.7), and the
   * collation gate (§10.5: manual hold, then the window, then the
   * notification gate — a pending notification or a due probe)
   * — so no path can hammer the upstream API around either of
   * them: before the gate, the ingestion switch alone did NOT
   * gate the direct-call path, and nothing gated retries at all
   * (Dec 2–8, 2026: ~150 hours of unbounded retries per
   * account); before collation, every push hint pulled
   * immediately, however close together they arrived; before
   * notification gating, the timer pulled on every fire whether
   * or not anything had changed. The circuit breaker that also
   * stood here was removed on Dec 11, 2026 (§10.4): the
   * collation window's geometric error step and max-window cap
   * are the failure discipline now.
   */
  private async syncGate(): Promise<
    | { allowed: true }
    | {
        allowed: false;
        reason:
          | 'config-invalid'
          | 'ingestion-disabled'
          | 'paused-hard-failure'
          | 'mirror-rebuild'
          | 'collating'
          | 'manual-hold'
          | 'no-notification';
        retryAt: number | null;
      }
  > {
    const cfg = configFromEnv(this.env);
    // Config coherence (Dec 14, 2026): a hard cross-field
    // failure refuses every sync at this same choke point —
    // fail closed — until the operator fixes the config. The
    // verdict is the coordinator's cached one (§10.5): the
    // gate consults the cache and refreshes it only when the
    // config's fingerprint has moved, so a fixed config is
    // picked up on the very next gate call. The failures
    // themselves are named on /health; reads are not gated
    // here and keep serving the cache.
    if ((await this.configValidation()).validation.hard.length > 0) {
      return { allowed: false, reason: 'config-invalid', retryAt: null };
    }
    if (!cfg.ingestionEnabled) {
      return { allowed: false, reason: 'ingestion-disabled', retryAt: null };
    }
    // The hard-class pause (§10.7): while a pause stands, no
    // pull runs at all — not the collation timer's, not a
    // reader fill's, not a direct call's. The pause is checked
    // before the collation gate: a paused account does not
    // consume collation decisions, and its skip names the pause
    // (with no retryAt — there is no time-based retry; resume
    // is the operator's manual action only).
    if ((await this.coordinator.getSyncPause()) !== null) {
      return { allowed: false, reason: 'paused-hard-failure', retryAt: null };
    }
    // The mirror rebuild (§11.4): while the operator rebuild
    // owns the mirror, no pull runs — a pull would write
    // through into a mirror being re-copied wholesale. The
    // rebuild state IS the pause; it lifts when the rebuild
    // verifies (or fails, leaving the failure on record for
    // the operator).
    if (await this.coordinator.rebuildActive()) {
      return { allowed: false, reason: 'mirror-rebuild', retryAt: null };
    }
    const collation = await this.coordinator.collationGate();
    if (!collation.allowed) {
      return { allowed: false, reason: collation.reason, retryAt: collation.retryAt };
    }
    return { allowed: true };
  }

  /**
   * The moment the collation timer should next fire, plus one
   * jitter sample so accounts never fire in lockstep. The
   * candidates are the moments worth firing at: the end of the
   * current collation window (a pending notification becomes
   * pullable there, and one that lands during the window is
   * consumed at its end), the probe deadline (a pull becomes
   * admissible there even in silence), and the hourly
   * reconciliation's due time (its ungated legs run there).
   *
   * When a pull is admissible RIGHT NOW — the window has
   * elapsed and a notification is pending or the probe is due —
   * the fire clamps to now, the earliest alarm opportunity:
   * a past-due probe deadline is never discarded in favor of a
   * later candidate and never re-anchored into the future
   * (Dec 14, 2026 ruling). The pre-ruling computation filtered
   * past candidates out and fell back to one window out when
   * all were past: a stalled account whose one due fire was
   * lost saw its past-due window end dropped on every re-arm,
   * while its probe deadline — then anchored on notification
   * arrivals — slid an hour per arrival, so no recovery fire
   * ever landed (Dec 14, 2026: the fourpshot account sat dead
   * ~4 hours on exactly this chain). The probe now anchors on
   * the last pull (the cursor's age), so its deadline is fixed
   * the moment a pull lands; arrivals cannot slide it.
   *
   * Otherwise the earliest future candidate wins, as before.
   * When no candidate is future and no pull is admissible —
   * only the reconciliation is overdue (its legs failed and
   * stay due) — the legacy pacing holds: one window out, so a
   * persistently failing leg retries at window pace instead of
   * spinning the alarm. While manually held, nothing can
   * become due: a slow re-check at the max window (the release
   * route re-arms anyway).
   */
  private async collationAlarmTime(): Promise<number> {
    const policy = configFromEnv(this.env).collation;
    const state = await this.coordinator.getCollationState();
    const now = Date.now();
    if (state.manualHold) {
      return now + policy.maxWindowMs + collationJitterMs(policy);
    }
    const probeAt = probeDueAt(state, policy);
    const pullDueAt =
      (state.pendingNotificationAt ?? null) !== null
        ? state.nextPullAt
        : Math.max(state.nextPullAt, probeAt);
    if (pullDueAt <= now) {
      return now + collationJitterMs(policy);
    }
    const candidates = [
      state.nextPullAt,
      probeAt,
      (state.lastReconcileAt ?? 0) + RECONCILE_INTERVAL_MS,
    ].filter((t) => t > now);
    const at = candidates.length > 0 ? Math.min(...candidates) : now + state.windowMs;
    return at + collationJitterMs(policy);
  }

  /** Arm the Object's alarm as the collation timer. */
  private async armCollationAlarm(): Promise<void> {
    await this.state.storage.setAlarm(await this.collationAlarmTime());
  }

  /**
   * Self-healing arm (Dec 11, 2026): the collation timer is
   * otherwise armed only at bind time, after a non-skipped /sync,
   * and by the alarm's own finally — so an Object with NO alarm
   * pending (bound before the scheduler shipped, or an alarm
   * lost to any one-off) sits dormant forever while health and
   * reads keep answering: nothing in those paths ever re-arms
   * it. Every fetch therefore checks the actual
   * alarm: when none is set, when the one set is PAST-DUE (at
   * or before now — the fire it named evidently never ran, or
   * ran and its re-arm never landed, and a stored past time is
   * never re-delivered on its own), or when the one set is
   * later than the collation schedule allows (a legacy hourly
   * arm from before the scheduler), the timer is (re)armed at
   * the collation time, and the alarm's finally perpetuates it
   * from there. The past-due case is the Dec 15, 2026 blind
   * spot: this heal previously only moved a stored alarm that
   * was LATER than desired, so an account whose alarm had been
   * consumed with no re-arm sat frozen while fetches kept
   * passing the heal by. An alarm the scheduler itself set is
   * never moved — the comparison tolerates one full jitter
   * span, which covers the fresh jitter sample in the desired
   * time. Revoked accounts and a disabled ingestion switch are
   * left alone: the former are frozen (§9.4), and the latter
   * re-arms on the first fetch after the switch flips back on.
   */
  private async ensureCollationAlarm(): Promise<void> {
    try {
      const cfg = configFromEnv(this.env);
      if (!cfg.ingestionEnabled) return;
      if (await this.coordinator.isRevoked()) return;
      // Settle an unsettled pull on the same contact (Dec 26,
      // 2026): an admitted pull whose invocation died before
      // recording leaves its marker standing, and this heal
      // rides every fetch, so the settle lands on the first
      // contact after the staleness bound — before the desired
      // alarm time is computed, so a settle's stepped window is
      // the schedule the re-arm reads.
      await this.coordinator.settleUnsettledPull();
      const desired = await this.collationAlarmTime();
      const current = await this.state.storage.getAlarm();
      if (
        current === null ||
        current <= Date.now() ||
        current > desired + cfg.collation.jitterMaxMs
      ) {
        await this.state.storage.setAlarm(desired);
      }
    } catch {
      // Healing must never break the request it rides on; the
      // next fetch or fire retries it.
    }
  }

  /** Re-arm after a pull or an operator action; arming must never break the path it serves. */
  private async rearmQuietly(): Promise<void> {
    try {
      await this.armCollationAlarm();
    } catch {
      // The next fire or operator action re-arms; a failed arm is
      // not worth failing a completed pull over.
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    // Tracing context (§10.6): every route runs under this
    // account's identity — annotate the invocation's active span
    // so a trace names the tenant, the account, and the route.
    // Best-effort only; the helpers never throw.
    setSpanAttributes({
      'tenant.id': this.tenantId,
      'account.id': this.accountId,
      'cm.route': url.pathname,
      ...([
        '/revoke',
        '/cursor-rebaseline',
        '/collation-hold',
        '/collation-release',
        '/collation-reset',
        '/sync-resume',
      ].includes(url.pathname)
        ? { 'trigger.kind': 'operator' }
        : {}),
      ...(url.pathname === '/notify' ? { 'trigger.kind': 'push' } : {}),
    });
    // First contact re-arms a dormant collation timer (see
    // ensureCollationAlarm): the heal rides every route, health
    // included, so a dormant account rejoins the cadence as soon
    // as anything — an operator probe, a read, a push stamp —
    // touches its Object.
    await this.ensureCollationAlarm();
    // Persist the previous requests' usage counts (§10.7) before
    // this request adds its own.
    await this.flushUsage();
    try {
      switch (url.pathname) {
        case '/health': {
          const verdict = await this.coordinator.freshness();
          const signals = await this.coordinator.getSignals();
          // TEMPORARY diagnostic: while the effective gate is on
          // (the manual switch, or this account's auto-debug),
          // surface the last stashed sync error (any path) for the
          // operator. The auto lane marks the field `debugAuto` so
          // the Worker surface passes it through its own gate.
          let debug: string | undefined;
          let debugAuto: boolean | undefined;
          const capture = await this.debugCapture();
          if (capture.on) {
            const stashed = await this.state.storage.get<string>('cmDebugLastSyncError');
            if (typeof stashed === 'string') {
              debug = stashed;
              if (capture.auto) debugAuto = true;
            }
          }
          // The most recent tombstones (source IDs a sync found
          // permanently gone at fetch and treated as deleted), so a
          // poisoned ID is identifiable from the operator's health
          // surface — it was visible on no surface during the
          // Dec 3, 2026 block. IDs only, never content.
          const tombstones = await this.coordinator.getTombstones();
          const recentTombstones = tombstones.slice(-5);
          // The collation scheduler state (§10.5), always present:
          // the current window, the hold state, the notification
          // markers, and the most recent window transitions — a
          // window that keeps climbing must be visible here, not
          // inferable only from failure counts. Codes, counts, and
          // timestamps only.
          const collationState = await this.coordinator.getCollationState();
          const collationLog = await this.coordinator.getCollationLog();
          // The last-sync-error record (§10.6): the most recent
          // failure's class marker, present only when a failure
          // has recorded one. Class/code/timestamp only — this is
          // what lets the health surface answer "what's the error?"
          const lastSyncError = await this.coordinator.getLastSyncError();
          // The stream counters (§11.2): per feed — followers open
          // now, streams served, terminal dones by reason, and
          // reconnect offers by reason. Counts only: no client IDs,
          // no token material, no content.
          const streams = await this.streamStats().snapshot();
          // The hard-class pause (§10.7), present only while one
          // stands: the class, the code that engaged it, and the
          // incident start. This is the state the publisher's
          // alert leg fires on.
          const pause = await this.coordinator.getSyncPause();
          // Self-counted usage (§10.7): flush first so the counts
          // include everything up to this probe, then read
          // today's record against the configured budget.
          await this.flushUsage();
          const usage = await this.coordinator.usageView(configFromEnv(this.env).usageBudget);
          // The buffer scoreboard (§11.3): today's served /
          // fall-through / fill counts per feed, beside the
          // usage section — the cheap layer's ratio against the
          // metered layer it protects.
          const bufferStats = await this.coordinator.getBufferStats();
          // The per-feed pull-gate records (Dec 15, 2026): last
          // attempt / success / failure per feed, the failure
          // marker, the consecutive count, and the next-retry
          // time — all from this Object's own state, so the
          // failing account's discipline is visible exactly
          // where the failure is recorded.
          const pulls = await this.coordinator.getPullGateView();
          // The config-coherence state (§10.5): the cached
          // verdict this Object's gate acts on, the fingerprint
          // it was stored under, the fingerprint the effective
          // config hashes to now, and whether this very read
          // found the two apart and refreshed the cache — the
          // drift signal the deploy verification checks key
          // on. Invariant names and relational details only,
          // like everything on this surface.
          const configState = await this.configValidation();
          const config = {
            cachedFingerprint: configState.cachedFingerprint,
            currentFingerprint: configState.currentFingerprint,
            changed: configState.changed,
            hardFailures: configState.validation.hard,
            warnings: configState.validation.soft,
          };
          // The account's EFFECTIVE per-feed states (§19,
          // Dec 15, 2026): the global vars composed with this
          // account's CM_ACCOUNT_FEEDS entry and — for
          // calendar — its recorded scope grant, each with the
          // layer that set it. Computed from the registry
          // record the same way the engine computes it, so the
          // surface reports the states the sync paths run
          // under: an account-config-off or scope-off feed
          // names its layer here instead of looking broken.
          const feedCfg = configFromEnv(this.env);
          let feeds:
            | {
                mail: ReturnType<typeof effectiveFeedState>;
                calendar: ReturnType<typeof effectiveFeedState>;
              }
            | undefined;
          try {
            const accountRecord = await this.wiring().stores.registry.getAccount(
              this.tenantId,
              this.accountId,
            );
            const grantedScopes = accountRecord?.grantedScopes ?? [];
            feeds = {
              mail: effectiveFeedState(feedCfg, 'mail', accountRecord?.email),
              calendar: effectiveFeedState(feedCfg, 'calendar', accountRecord?.email, {
                scopeGranted: CALENDAR_SCOPES.every((scope) => grantedScopes.includes(scope)),
              }),
            };
          } catch {
            // Best-effort like the coverage block below: a
            // failed registry read omits the section rather
            // than failing health.
            feeds = undefined;
          }
          // The calendar coverage (Dec 15, 2026): every calendar
          // the account can see with its effective status under
          // the live configuration, computed at read time from
          // the live calendar list — the per-calendar signal
          // whose absence let a coverage hole sit behind green
          // freshness. Best-effort by construction: a failed
          // list read omits the section rather than failing
          // health; an account that never granted the scope
          // still answers, with listState 'scope-not-granted'
          // naming why its list is empty.
          let calendars: CalendarCoverage | undefined;
          try {
            const { engine } = this.wiring();
            calendars = await engine.calendarCoverage();
          } catch {
            calendars = undefined;
          }
          return Response.json({
            tenantId: this.tenantId,
            accountId: this.accountId,
            streams,
            revoked: await this.coordinator.isRevoked(),
            freshness: verdict,
            lastSuccessfulSyncAt: signals.lastSuccessfulSyncAt,
            lastFailedSyncAt: signals.lastFailedSyncAt,
            consecutiveFailures: signals.consecutiveFailures,
            ...(lastSyncError !== null ? { lastSyncError } : {}),
            ...(pause !== null ? { pause } : {}),
            usage,
            bufferStats,
            pulls,
            config,
            ...(feeds !== undefined ? { feeds } : {}),
            collation: {
              windowMs: collationState.windowMs,
              nextPullAt: collationState.nextPullAt,
              manualHold: collationState.manualHold,
              pendingNotificationAt: collationState.pendingNotificationAt ?? null,
              lastNotificationAt: collationState.lastNotificationAt ?? null,
              lastPullAt: collationState.lastPullAt ?? null,
              log: collationLog.slice(-10),
            },
            // The mirror section (§11.4): per feed — item
            // count, coverage start, last write-through, last
            // rebuild, the verification verdict, backfill
            // signals — plus the rebuild record. All of it is
            // Object-held state; this probe reads no Firestore.
            mirror: await this.coordinator.getMirrorView(),
            ...(recentTombstones.length > 0 ? { recentTombstones } : {}),
            ...(calendars !== undefined ? { calendars } : {}),
            ...(debug !== undefined ? { debug } : {}),
            ...(debugAuto !== undefined ? { debugAuto } : {}),
          });
        }
        case '/revoke': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const notice = await this.coordinator.revoke('user');
          return Response.json(notice);
        }
        case '/cursor-rebaseline': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // NOT an automatic attempt, so the sync gate does not
          // apply: the operator must be able to re-baseline a paused
          // or self-paused account — that is the resume path. The
          // engine reads only the mailbox profile (no listing, no
          // message fetch) and adopts its historyId as the cursor.
          const { engine } = this.wiring();
          const result = await engine.rebaselineCursorToNow();
          return Response.json({ kind: 'cursor-rebaseline', historyId: result.historyId });
        }
        case '/notify': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // A change notification arrived for this account (the
          // Worker calls this from the OIDC-verified push webhook,
          // after registry resolution): stamp the arrival so the
          // notification gate can see it. Recording is all this
          // route does — a notification never pulls by itself; it
          // makes the account pullable at the window, through the
          // same gate as every other path. The arm is re-checked
          // by the fetch-level heal, so a pending notification is
          // picked up at the window's end.
          // While the mail feed state is 'off' (§19), a delivery
          // is acked and ignored — NOT stamped: nothing collates
          // against a stopped feed, so a later return to 'on'
          // starts from the cursor and the cap precondition, not
          // from a backlog of stamps. In 'hold' the stamp still
          // lands: collating without pulling is hold's definition.
          if (configFromEnv(this.env).mailState !== 'off') {
            await this.coordinator.noteNotification();
          }
          return Response.json({ kind: 'notification' });
        }
        case '/sync': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const body = (await request.json().catch(() => ({}))) as { kind?: string };
          setSpanAttributes({ 'trigger.kind': 'sync', 'sync.kind': body.kind ?? 'sync' });
          // A 'sync' call asserts a change arrived for this
          // account: the route re-stamps the notification arrival
          // before the gate, so the call carries the same signal
          // the /notify stamp records when a push lands — a notify
          // lost in transit can never strand a caller at a gate
          // that denies the very notification it embodies.
          if (body.kind === undefined || body.kind === 'sync') {
            await this.coordinator.noteNotification();
          }
          // Automatic work passes the sync gate first (direct-call
          // path — the path the ingestion switch alone never
          // gated). A skip is a SUCCESS outcome, answered 200: the
          // caller treats it as done, not as a retry signal —
          // retrying a gated call would recreate the hammering
          // the gate exists to stop. stop-watch and purge are
          // exempt: revocation work always continues.
          // Capture the notification marker before the sync
          // gate consumes it (the pull gate below judges by the
          // state the path started with).
          const notificationPending =
            ((await this.coordinator.getCollationState()).pendingNotificationAt ?? null) !== null;
          if (body.kind !== 'stop-watch' && body.kind !== 'purge') {
            const gate = await this.syncGate();
            if (!gate.allowed) {
              return Response.json({
                ok: true,
                kind: body.kind ?? 'sync',
                skipped: gate.reason,
                ...(gate.retryAt !== null ? { retryAt: gate.retryAt } : {}),
              });
            }
          }
          const { engine, stores } = this.wiring();
          // The per-feed pull gate (Dec 15, 2026) on the
          // pull-shaped kinds: a direct /sync is an automatic
          // attempt too — without a notification it obeys the
          // probe cadence exactly like a fill. Kinds that are
          // not pulls (stop-watch, purge, renewals) are exempt,
          // as they are from the sync gate above. A gated kind
          // answers the same success-shaped skip.
          const kindFeed: FeedId | null =
            body.kind === 'sync-calendar'
              ? 'calendar'
              : body.kind === undefined || body.kind === 'sync' || body.kind === 'reconcile'
                ? 'mail'
                : null;
          if (kindFeed !== null) {
            const pullGate = await this.coordinator.pullGate(kindFeed, { notificationPending });
            if (!pullGate.allowed) {
              return Response.json({
                ok: true,
                kind: body.kind ?? 'sync',
                skipped: pullGate.reason,
                retryAt: pullGate.retryAt,
              });
            }
          }
          // The pull-shaped legs run under the whole-pull
          // watchdog (§10.4): a never-settling leg expires as a
          // TimeoutError and is recorded by the catch below,
          // instead of holding this route — and the Object —
          // open forever. The watch legs are not pulls and stay
          // unbounded here, as in the alarm.
          const pullDeadlineMs = configFromEnv(this.env).pullDeadlineMs;
          try {
            switch (body.kind) {
              case 'stop-watch':
                await engine.stopWatch();
                await engine.stopCalendarChannels();
                return Response.json({ ok: true, kind: 'stop-watch' });
              case 'renew-watch':
                await engine.ensureWatch();
                return Response.json({ ok: true, kind: 'renew-watch' });
              case 'renew-calendar-channels':
                await engine.ensureCalendarChannels();
                return Response.json({ ok: true, kind: 'renew-calendar-channels' });
              case 'sync-calendar': {
                const summary = await withPullDeadline((signal) => engine.syncCalendar(signal), pullDeadlineMs);
                await this.coordinator.recordFeedPullSuccess('calendar');
                await this.rearmQuietly();
                return Response.json({ ok: true, kind: 'sync-calendar', ...summary });
              }
              case 'reconcile': {
                const summary = await withPullDeadline((signal) => engine.reconcile(signal), pullDeadlineMs);
                await this.coordinator.recordFeedPullSuccess('mail');
                await this.coordinator.markReconciled();
                await this.rearmQuietly();
                return Response.json({ ok: true, kind: 'reconcile', ...summary });
              }
              case 'purge': {
                const purged = await stores.tenantStore.purgeAccount(this.tenantId, this.accountId);
                await stores.calendarStateStore.purgeAccount(this.tenantId, this.accountId);
                await stores.pushDeliveryStore.deleteSeenMessageIds(this.tenantId, this.accountId);
                await this.coordinator.purgeLocal();
                return Response.json({ ok: true, kind: 'purge', purged });
              }
              default: {
                const summary = await withPullDeadline((signal) => engine.syncMail(signal), pullDeadlineMs);
                await this.coordinator.recordFeedPullSuccess('mail');
                await this.rearmQuietly();
                return Response.json({ ok: true, kind: 'sync', ...summary });
              }
            }
          } catch (err) {
            // Record the failure in the health signals before it
            // propagates — the same recording the alarm path has
            // always made. This route is also how host-called work
            // reaches the engine, so before this, direct-call
            // failures were invisible to /health too (Nov 30, 2026
            // sync fault).
            // Token death additionally freezes the account at once,
            // mirroring alarm() (Compliance C-F4); the outer catch
            // still turns it into the 409 TOKEN_DEAD response.
            if (err instanceof TokenDeadError) {
              await this.coordinator.revoke('token-death');
            }
            const errorRecord = await this.coordinator.recordSyncFailure({ error: err });
            if (errorRecord) recordSpanSyncError(errorRecord);
            if (kindFeed !== null) {
              await this.coordinator.recordFeedPullFailure(kindFeed, err);
            }
            await this.rearmQuietly();
            throw err;
          }
        }
        case '/read': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const body = (await request.json().catch(() => ({}))) as {
            feed?: FeedId;
            encrypt?: boolean;
            clientPublicKey?: string;
            clientId?: string;
            limit?: number;
            cursor?: string;
            from?: string;
            subject?: string;
            since?: number;
          };
          if (!body.feed) return Response.json({ error: 'feed required' }, { status: 400 });
          // Encryption opt-in (§11.2): the reader layer validated
          // the consumer's ephemeral public key and the deposited
          // pair before forwarding; the checks repeat here so this
          // route never seals under an unvalidated key or serves
          // an encrypted request in the clear when the pair is
          // gone. The answer's items are sealed in place (envelope
          // clear, body sealed) exactly as the stream's are.
          let encryption: ReadEncryption | undefined;
          if (body.encrypt === true) {
            const clientPublicKey = await validateClientPublicKey(body.clientPublicKey);
            if (!clientPublicKey || typeof body.clientId !== 'string') {
              return Response.json({ error: 'clientPublicKey required' }, { status: 400 });
            }
            try {
              encryption = await this.readEncryption({
                clientPublicKey,
                clientId: body.clientId,
                feed: body.feed,
              });
            } catch {
              return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
            }
            if (!encryption) {
              return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
            }
          }
          const { readService } = this.wiring();
          try {
            // The bounded answer (board 999): the gates run in
            // openRead; the page is then cut by the bounded
            // writer, which serializes per item into a stream —
            // the whole feed is never materialized as one array
            // or one string, sealed or plain. The request's
            // limit narrows the page (never past the writer's
            // hard budget); its filters apply per item during
            // iteration; its cursor resumes a truncated page.
            const filters: ReadFilters = {
              ...(typeof body.from === 'string' && body.from ? { from: body.from } : {}),
              ...(typeof body.subject === 'string' && body.subject
                ? { subject: body.subject }
                : {}),
              ...(typeof body.since === 'number' && Number.isFinite(body.since)
                ? { since: body.since }
                : {}),
            };
            const source = await readService.openRead(body.feed, {
              filters,
              ...(typeof body.cursor === 'string' ? { cursor: body.cursor } : {}),
            });
            const answer = await createBoundedAnswer(source, {
              ...(typeof body.limit === 'number' && Number.isFinite(body.limit) && body.limit > 0
                ? { maxItems: Math.min(READ_MAX_ITEMS, Math.floor(body.limit)) }
                : {}),
              ...(encryption
                ? { mapItem: (item: CachedItem) => encryption.sealItem(item) }
                : {}),
            });
            return new Response(answer.stream, {
              headers: { 'content-type': 'application/json' },
            });
          } catch (err) {
            if (isReadContractError(err)) {
              // TEMPORARY diagnostic (Nov 30, 2026): while the
              // effective gate is on, carry the sanitized fill
              // error captured in wiring() so the operator can see
              // the failing step.
              const fields = await this.debugErrorFields();
              if (fields.debug) {
                return Response.json({ kind: 'error', code: err.code, ...fields });
              }
              return Response.json({ kind: 'error', code: err.code });
            }
            throw err;
          }
        }
        case '/read/stream': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const body = (await request.json().catch(() => ({}))) as {
            feed?: FeedId;
            since?: number;
            follow?: boolean;
            thin?: boolean;
            encrypt?: boolean;
            clientPublicKey?: string;
            clientId?: string;
            sessionExpiresAt?: number;
          };
          if (!body.feed) return Response.json({ error: 'feed required' }, { status: 400 });
          const feed = body.feed;
          const follow = body.follow === true;
          const thin = body.thin === true;
          // Encryption opt-in (§11.2): the reader layer has already
          // validated the consumer's ephemeral public key and 400'd
          // a bad one; the checks repeat here so this route never
          // seals under an unvalidated key.
          const encrypt = body.encrypt === true;
          let clientPublicKey: Uint8Array | undefined;
          if (encrypt) {
            clientPublicKey = await validateClientPublicKey(body.clientPublicKey);
            if (!clientPublicKey || typeof body.clientId !== 'string') {
              return Response.json({ error: 'clientPublicKey required' }, { status: 400 });
            }
          }
          // The session bound (§11.2): a follow ends at the client
          // token's expiry when that precedes its own bound.
          const followUntilMs =
            typeof body.sessionExpiresAt === 'number' && Number.isFinite(body.sessionExpiresAt)
              ? body.sessionExpiresAt
              : undefined;
          const since =
            typeof body.since === 'number' && Number.isFinite(body.since) && body.since > 0
              ? Math.floor(body.since)
              : 0;
          const { streamReadService, stores } = this.wiring();
          // Service-side endings (§11.2): before every push sweep
          // the stream probes why the service might end it, and
          // ends as done with the truthful reason — 'revoked' (the
          // client record, its session, or its reader is gone or
          // revoked), 'service-off' (ingestion or this feed was
          // switched off), or 'key-rotated' (the deposited public
          // key changed under an encrypted stream, which cannot
          // continue under the old pair). Only when a clientId
          // crossed — the reader layer always sends one.
          const openedPairPublic = encrypt ? secretsFromEnv(this.env).streamPublicKey : undefined;
          const sessionEnding: (() => Promise<SessionEnding | undefined>) | undefined =
            typeof body.clientId === 'string'
              ? async () => {
                  if (
                    !(await isClientSessionLive(
                      stores.clientTokenStore,
                      stores.readerKeyStore,
                      this.tenantId,
                      body.clientId as string,
                    ))
                  ) {
                    return 'revoked';
                  }
                  const cfgNow = configFromEnv(this.env);
                  if (!cfgNow.ingestionEnabled) return 'service-off';
                  if (feed === 'mail' && cfgNow.mailState === 'off') return 'service-off';
                  if (feed === 'calendar' && cfgNow.calendarState === 'off') return 'service-off';
                  if (
                    openedPairPublic !== undefined &&
                    secretsFromEnv(this.env).streamPublicKey !== openedPairPublic
                  ) {
                    return 'key-rotated';
                  }
                  return undefined;
                }
              : undefined;
          // The pre-stream refusal is the plain contract, exactly
          // like /read's: a down feed answers the error JSON and no
          // stream opens. Anything that fails AFTER this point is
          // the stream's terminal error event (§11 addition).
          try {
            await streamReadService.preflight(feed);
          } catch (err) {
            if (isReadContractError(err)) {
              const fields = await this.debugErrorFields();
              if (fields.debug) {
                return Response.json({ kind: 'error', code: err.code, ...fields });
              }
              return Response.json({ kind: 'error', code: err.code });
            }
            throw err;
          }
          // The encryption setup runs after the pre-stream refusal
          // point and before the stream opens: a failure (pair not
          // deposited, derivation error) is still the plain
          // pre-stream error contract. No handshake crosses the
          // stream — the stored pair (§11.2) is the server side.
          let encryption;
          if (encrypt) {
            try {
              encryption = await this.readEncryption({
                clientPublicKey: clientPublicKey as Uint8Array,
                clientId: body.clientId as string,
                feed,
              });
            } catch (err) {
              const fields = await this.debugErrorFields();
              if (fields.debug) {
                return Response.json({ kind: 'error', code: 'SOMETHING_WORSE', ...fields });
              }
              return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
            }
            if (!encryption) {
              return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
            }
          }
          // The stream opens here — past every pre-stream refusal —
          // so the counters (§11.2) register it now: served +1, and
          // a follow joins the live registry until its terminal
          // report lands through the transport's onTerminal.
          const stats = this.streamStats();
          await stats.open(feed, follow);
          return streamReadResponse(
            (sink) =>
              streamReadService.stream(feed, since, sink, {
                follow,
                thin,
                followUntilMs,
                sessionClientId: typeof body.clientId === 'string' ? body.clientId : undefined,
                sessionEnding,
              }),
            {
              encryption,
              onTerminal: (event) => stats.terminal(feed, follow, event),
            },
          );
        }
        case '/collation-hold': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // The manual hold stops all pulls outright until the
          // operator releases it.
          const collation = await this.coordinator.setManualHold(true);
          await this.rearmQuietly();
          return Response.json({ kind: 'collation-hold', collation });
        }
        case '/collation-release': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — same gating as /collation-hold.
          // Releasing the hold re-arms the timer from the current
          // state: the next pull is due at the end of the current
          // window, gated as always by notification or probe.
          const collation = await this.coordinator.setManualHold(false);
          await this.rearmQuietly();
          return Response.json({ kind: 'collation-release', collation });
        }
        case '/collation-reset': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // The restart primitive: the collation state goes back
          // to fresh (window at the floor, failure run cleared)
          // and the timer re-arms, so the account rejoins the
          // cadence from a clean state. A manual hold is NOT
          // lifted by a reset — only the release route lifts one.
          const collation = await this.coordinator.resetCollationState();
          await this.rearmQuietly();
          return Response.json({ kind: 'collation-reset', collation });
        }
        case '/sync-resume': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // The manual resume (§10.7): clears a hard-class pause
          // and resets the failure count + collation window, so
          // the next scheduled or notification pull proceeds.
          // There is no automatic resume anywhere in the system:
          // this route is the only path that clears a pause.
          const cleared = await this.coordinator.resumeSyncPause();
          await this.rearmQuietly();
          return Response.json({
            kind: 'sync-resume',
            resumed: cleared !== null,
            ...(cleared !== null ? { pause: cleared } : {}),
          });
        }
        case '/mirror-rebuild': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // The rebuild (§11.4): the ONLY Firestore item-read
          // path left in the system. Each call begins a rebuild
          // when none is in flight (a completed or failed one
          // restarts) and advances it by one bounded pass; the
          // operator repeats the call until `done` — progress is
          // persisted, so a large tenant's rebuild is many small
          // passes, never one unbounded sweep. While a rebuild
          // is in flight the sync gate pauses the account.
          const { stores } = this.wiring();
          const rebuild = new MirrorRebuild({
            coordinator: this.coordinator,
            store: stores.tenantStore,
            tenantId: this.tenantId,
            accountId: this.accountId,
          });
          const existing = await this.coordinator.getRebuildState();
          if (existing === null || existing.phase === 'complete' || existing.phase === 'failed') {
            await rebuild.begin();
          }
          const result = await rebuild.advance();
          return Response.json({
            kind: 'mirror-rebuild',
            rebuild: result.state,
            copiedThisPass: result.copiedThisPass,
            done: result.done,
          });
        }
        case '/mirror-rebuild-status': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — same gating as /mirror-rebuild.
          // The standing rebuild record plus the mirror view,
          // both from Object state.
          return Response.json({
            kind: 'mirror-rebuild-status',
            rebuild: await this.coordinator.getRebuildState(),
            mirror: await this.coordinator.getMirrorView(),
          });
        }
        case '/schedule-reconciliation': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Arm the collation timer (§10.5): the next fire lands
          // at the end of the current collation window (+ jitter),
          // from which the hourly reconciliation cadence runs as
          // the schedule's due-check. The route name is kept from
          // the hourly-alarm era — the Worker calls it at bind
          // time to arm a fresh account.
          await this.armCollationAlarm();
          const at = await this.state.storage.getAlarm();
          return Response.json({ nextReconciliationAt: at });
        }
        default:
          return new Response('not found', { status: 404 });
      }
    } catch (err) {
      // Tracing (§10.6): a failure that escapes a route without its
      // own recording still lands its class marker on the span.
      // The /sync route's catch records its own before rethrowing,
      // so it is excluded here to keep one record per failure.
      if (url.pathname !== '/sync') {
        recordSpanSyncError(classifySyncError(err));
      }
      // TEMPORARY diagnostic: stash for the /health probe (covers
      // the direct-call /sync path, whose response nobody reads).
      await this.stashDebugError(err);
      // A dead refresh token is a first-class signal, not a generic
      // failure: the Worker turns it into the §9.4 revocation path.
      if (err instanceof TokenDeadError) {
        return Response.json({ kind: 'error', code: 'TOKEN_DEAD' }, { status: 409 });
      }
      // TEMPORARY diagnostic (Nov 30, 2026): while the effective
      // gate is on, a /sync failure carries the sanitized error
      // description. The status and the minimal shape are
      // otherwise unchanged.
      if (url.pathname === '/sync' && (await this.debugCapture()).on) {
        return Response.json(
          { error: 'request failed', debug: describeErrorForDebug(err) },
          { status: 500 },
        );
      }
      // Identical, minimal rejection surface (spec §8.2): no oracles.
      return Response.json({ error: 'request failed' }, { status: 500 });
    }
  }

  async alarm(): Promise<void> {
    // The alarm IS the collation timer (§10.5). Whatever happens
    // below — a gated skip, a failed pull, a dead token — the
    // finally re-arms from the state the fire leaves behind, so
    // the cadence survives every outcome (the §10.3 rule, carried
    // into the collation schedule).
    setSpanAttributes({
      'tenant.id': this.tenantId,
      'account.id': this.accountId,
      'trigger.kind': 'alarm',
    });
    const cfg = configFromEnv(this.env);
    let revoked = false;
    // Record one failed step of this fire. Token death is a
    // revocation trigger, not an ordinary failure (Compliance
    // C-F4): freeze locally at once — the Worker completes the
    // §9.4 path (token destroy + purge) when it next processes
    // work for this account and observes the TOKEN_DEAD / revoked
    // state. Returns true when the failure was token death, so
    // the caller stops the fire there.
    const recordFailure = async (
      err: unknown,
      opts: { collationStep?: boolean } = {},
    ): Promise<boolean> => {
      if (err instanceof TokenDeadError) {
        await this.coordinator.revoke('token-death');
        revoked = true;
        return true;
      }
      const errorRecord = await this.coordinator.recordSyncFailure({ error: err, ...opts });
      if (errorRecord) recordSpanSyncError(errorRecord);
      await this.stashDebugError(err);
      return false;
    };
    try {
      if (!cfg.ingestionEnabled) return;
      if (await this.coordinator.isRevoked()) {
        revoked = true;
        return;
      }
      // Settle an unsettled pull before anything else (Dec 26,
      // 2026): a previous fire's admitted pull whose invocation
      // died before recording is recorded now, through the
      // ordinary failure path, so its stepped window paces THIS
      // fire's gate check below — the pause engages on the
      // first fire after the staleness bound instead of the
      // account retrying the dead pull's work on schedule.
      await this.coordinator.settleUnsettledPull();
      const { engine } = this.wiring();
      // The hourly reconciliation's non-sync legs run when due,
      // gate or no gate (§10.5): the watch renewal keeps the
      // Gmail watch from expiring and the retention trim touches
      // only the cache — neither is a pull, so neither waits for
      // a notification. Only the sync leg obeys the gate below.
      if (await this.coordinator.reconcileDue()) {
        // Each non-sync leg is ISOLATED: a failing leg is recorded
        // exactly as a cycle failure has always been recorded, but
        // it no longer aborts the fire — the sync leg below still
        // runs, so the one-hour cursor cap (§3.1), a precondition
        // of consuming the cursor, is evaluated on every admitted
        // cycle even while a leg keeps failing. Before this, one
        // try block covered both legs and the sync: a persistently
        // failing leg preempted every pull for hours, its failure
        // recorded indistinguishably as a sync failure, and —
        // because markReconciled runs only after both legs — the
        // reconciliation stayed due and stood in front of the
        // sync leg on every subsequent fire (Dec 11, 2026: the
        // fourpshot account, ~5 hours of pulls never reaching the
        // cap). Reconciliation is marked only when both legs
        // succeed, so a failing leg keeps its hourly retry. And a
        // leg's recording does not step the collation window
        // (collationStep: false): the window paces pulls, the leg
        // is not a pull, and a step here would move nextPullAt
        // past the gate check below and deny the pull this fire
        // was admitted for — the same preemption, one level down.
        let reconciled = true;
        try {
          await engine.ensureWatch();
        } catch (err) {
          reconciled = false;
          if (await recordFailure(err, { collationStep: false })) return;
        }
        try {
          // Calendar channel renewal rides the same leg discipline
          // (Phase 2, §3.2): channels expire like Gmail watches, so
          // they renew in the hourly reconciliation, ungated, and
          // a failing renewal is isolated exactly like a failing
          // watch renewal — it never preempts the sync legs below.
          await engine.ensureCalendarChannels();
        } catch (err) {
          reconciled = false;
          if (await recordFailure(err, { collationStep: false })) return;
        }
        try {
          await engine.trimRetention();
        } catch (err) {
          reconciled = false;
          if (await recordFailure(err, { collationStep: false })) return;
        }
        if (reconciled) await this.coordinator.markReconciled();
      }
      // The collation gate (§10.5): before the window elapses the
      // notifications keep collecting; while manually held, no
      // pull runs; and with no notification pending and the probe
      // not due, the fire does nothing external at all — there
      // is no reason to make the call.
      // Capture the notification marker before the collation
      // gate consumes it (see the fill path): the pull gate
      // below judges by the state this fire started with.
      const notificationPending =
        ((await this.coordinator.getCollationState()).pendingNotificationAt ?? null) !== null;
      const collation = await this.coordinator.collationGate();
      if (!collation.allowed) return;
      // The hard-class pause (§10.7): the alarm's sync leg
      // consults the coordinator's collation gate directly, so
      // the pause check stands here beside it — while a pause
      // stands, the fire does its reconciliation legs above and
      // NO pull. The timer keeps firing (the finally re-arms):
      // the legs keep the watch alive, and the operator's
      // resume is what restarts pulls, never a timer.
      if ((await this.coordinator.getSyncPause()) !== null) return;
      // The sync legs are isolated per feed (Phase 2): a calendar
      // pull failing must not starve mail, and a mail failure must
      // not starve calendar — the same leg-isolation discipline
      // as the reconciliation legs above. Each failing leg records
      // once through recordFailure (token death still stops the
      // fire); the calendar module itself never records, so no
      // failure is double-counted.
      // Each leg runs under the whole-pull watchdog (§10.4): a
      // leg that never settles expires at the deadline as a
      // TimeoutError, is recorded through recordFailure like any
      // other leg failure (transient — the window steps, the
      // cadence backs off), and the fire completes so the
      // finally re-arms. Before the watchdog, one parked leg
      // froze the whole account for ~1 hour with no failure on
      // record (Dec 15, 2026).
      // The per-feed pull gate (Dec 15, 2026) on the alarm's
      // sync legs: a leg whose feed was already probed inside
      // the interval (and has no notification pending) is
      // skipped WITHOUT recording anything — a gated skip is
      // not a failure, and the leg runs at the next due probe.
      // The gate admission stamps the attempt, so the cadence
      // holds even when a leg's outcome goes unrecorded.
      if ((await this.coordinator.pullGate('mail', { notificationPending })).allowed) {
        try {
          await withPullDeadline((signal) => engine.syncMail(signal), cfg.pullDeadlineMs);
          await this.coordinator.recordFeedPullSuccess('mail');
        } catch (err) {
          await this.coordinator.recordFeedPullFailure('mail', err);
          if (await recordFailure(err)) return;
        }
      }
      if ((await this.coordinator.pullGate('calendar', { notificationPending })).allowed) {
        try {
          await withPullDeadline((signal) => engine.syncCalendar(signal), cfg.pullDeadlineMs);
          await this.coordinator.recordFeedPullSuccess('calendar');
        } catch (err) {
          await this.coordinator.recordFeedPullFailure('calendar', err);
          await recordFailure(err);
        }
      }
    } catch (err) {
      await recordFailure(err);
    } finally {
      // Persist this fire's usage counts (§10.7) whatever its
      // outcome — a fire that failed on quota is exactly the
      // spend the counters exist to make visible.
      await this.flushUsage();
      try {
        if (!cfg.ingestionEnabled || revoked) {
          // Off or frozen: keep only the slow hourly wake-up, as
          // the pre-collation alarm did.
          await this.state.storage.setAlarm(Date.now() + nextReconciliationDelayMs());
        } else {
          await this.armCollationAlarm();
        }
      } catch {
        // Arming must never throw out of the alarm handler.
      }
    }
  }
}
