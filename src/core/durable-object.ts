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
 *   GET  /health                  freshness verdict + signals + breaker + collation
 *   POST /sync {kind}             kind: sync | reconcile | renew-watch | purge
 *   POST /read {feed}             the §11 read contract for one feed
 *   POST /revoke                  freeze the account (§9.4)
 *   POST /breaker-reset           operator reset of the circuit breaker
 *   POST /cursor-rebaseline       operator cursor re-baseline to now
 *   POST /collation-hold          operator manual hold on pulls
 *   POST /collation-release       operator release of the manual hold
 *   POST /schedule-reconciliation arm the next collation timer fire
 *
 * Circuit breaker (Dec 8, 2026): every AUTOMATIC sync attempt —
 * queue-driven /sync, the hourly alarm, and read fills — passes the
 * coordinator's sync gate before any engine work runs. Attempts
 * back off exponentially per consecutive failure, and at the
 * threshold the account self-pauses: all three paths skip it until
 * a single cooldown probe succeeds or the operator resets the
 * breaker. Purge and stop-watch are never gated — deletions and
 * revocation always continue, exactly as under the §9.4 freeze.
 *
 * Collation scheduler (Dec 11, 2026, §10.5): pulls are
 * timer-driven. The Object's alarm IS the collation timer: it
 * fires at the account's current collation window (+ jitter),
 * and each fire makes ONE pull covering everything since the
 * cursor — push hints and read demand collect in between and
 * never pull early, because the same gate denies a pull before
 * the window elapses. The full reconciliation (watch renewal +
 * sync + retention trim) runs when it falls due inside the
 * schedule (hourly); lighter fires run a plain sync. The window
 * adapts per pull outcome through the coordinator's success /
 * failure recordings; at the pause threshold the account
 * auto-pauses and later resumes itself, unless the operator's
 * manual hold is set. The arm is self-healing: any fetch
 * re-arms a missing or legacy-scheduled alarm, so the cadence
 * never depends on a notification, a queue delivery, or an
 * operator action to (re)start.
 */

import { AccountCoordinator, type KeyValueStorage } from './coordinator.js';
import { collationJitterMs } from './collation.js';
import { nextReconciliationDelayMs } from './jitter.js';
import { ReadService } from './read.js';
import { isReadContractError } from './errors.js';
import type { RetentionPolicy } from './retention.js';
import type { AccountId, FeedId, TenantId } from './types.js';
import { GoogleOAuthClient, type GoogleOAuthHttp } from '../auth/oauth.js';
import { TokenVault, TokenDeadError } from '../auth/token-vault.js';
import { buildAccountEngine, type AccountEngine } from '../host/engine.js';
import type { StoreBundle } from '../host/stores.js';
import { fetchGoogleOAuthHttp } from '../host/google-http.js';
import {
  configFromEnv,
  redirectUri,
  secretsFromEnv,
  type CollectorEnv,
} from '../host/config.js';
import { createFirestoreStores } from '../store/firestore-rest.js';
import { debugSyncErrorsEnabled, describeErrorForDebug } from '../host/debug-error.js';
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
  };
}

class DOStorageAdapter implements KeyValueStorage {
  constructor(private readonly storage: DurableObjectStorage) {}
  async get<T>(key: string): Promise<T | undefined> {
    return this.storage.get<T>(key);
  }
  async put(key: string, value: unknown): Promise<void> {
    await this.storage.put(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.storage.delete(key);
  }
}

export class AccountSyncDO implements DurableObject {
  private readonly coordinator: AccountCoordinator;
  private engine: AccountEngine | null = null;
  private readService: ReadService | null = null;
  private stores: FirestoreStores | null = null;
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
   * including the alarm and queue paths, whose errors no response
   * ever carries. Written only while the gate is on; read only
   * while the gate is on. Removed with the diagnostic.
   */
  private async stashDebugError(err: unknown): Promise<void> {
    if (!debugSyncErrorsEnabled(this.env)) return;
    try {
      await this.state.storage.put('cmDebugLastSyncError', describeErrorForDebug(err));
    } catch {
      // The diagnostic must never break the path it observes.
    }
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
      new DOStorageAdapter(state.storage),
      Date.now,
      configFromEnv(env).collation,
    );
  }

  /** Lazily build the wiring (needs env secrets at call time). */
  private wiring(): { engine: AccountEngine; readService: ReadService; stores: FirestoreStores } {
    if (this.engine && this.readService && this.stores) {
      return { engine: this.engine, readService: this.readService, stores: this.stores };
    }
    const cfg = configFromEnv(this.env);
    const secrets = secretsFromEnv(this.env);
    const stores =
      this.env.__test?.stores ??
      createFirestoreStores({
        projectId: cfg.projectId,
        saKeyJson: secrets.ingestSaKeyJson,
        slotName: 'CM_INGEST_SA_KEY',
      });
    const oauth = new GoogleOAuthClient({
      clientId: cfg.oauthClientId,
      ...(secrets.oauthClientSecret ? { clientSecret: secrets.oauthClientSecret } : {}),
      redirectUri: redirectUri(cfg),
      http: this.env.__test?.oauthHttp ?? fetchGoogleOAuthHttp(),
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
      stores: { tenantStore: stores.tenantStore, audit: stores.auditLog, registry: stores.registry },
      vault,
      oauth,
      retentionPolicy: this.env.CM_RETENTION_POLICY ?? {},
      ...(this.env.__test?.gmailFetch ? { fetchFn: this.env.__test.gmailFetch } : {}),
    });
    this.readService = new ReadService({
      coordinator: this.coordinator,
      fill: async () => {
        // Read fills are automatic attempts too: the same sync
        // gate applies. A gated fill is not an error and records
        // no failure — the read is served from whatever the cache
        // holds (or the contract's retry-later outcomes), and no
        // attempt reaches the upstream API.
        const gate = await this.syncGate();
        if (!gate.allowed) return;
        try {
          setSpanAttributes({ 'trigger.kind': 'read-fill' });
          await this.engine?.syncMail();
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
          if (debugSyncErrorsEnabled(this.env)) {
            this.debugLastSyncError = describeErrorForDebug(err);
          }
          await this.stashDebugError(err);
          throw err;
        }
      },
    });
    return { engine: this.engine, readService: this.readService, stores };
  }

  /**
   * The single choke point for automatic sync attempts. Every
   * trigger path — queue-driven /sync, the collation alarm, read
   * fills — consults this gate before any engine work. Three
   * independent checks live here, in order: the operator's
   * ingestion switch, the circuit breaker (§10.4), and the
   * collation window (§10.5) — so no path can hammer the upstream
   * API around any of them: before the breaker, the ingestion
   * switch alone did NOT gate the queue path, and nothing gated
   * retries at all (Dec 2–8, 2026: ~150 hours of unbounded
   * retries per account); before collation, every push hint
   * pulled immediately, however close together they arrived.
   */
  private async syncGate(): Promise<
    | { allowed: true; probe: boolean }
    | {
        allowed: false;
        reason:
          | 'ingestion-disabled'
          | 'backoff'
          | 'circuit-open'
          | 'collating'
          | 'auto-pause'
          | 'manual-hold';
        retryAt: number | null;
      }
  > {
    const cfg = configFromEnv(this.env);
    if (!cfg.ingestionEnabled) {
      return { allowed: false, reason: 'ingestion-disabled', retryAt: null };
    }
    const decision = await this.coordinator.checkSyncGate();
    if (!decision.allowed) {
      return { allowed: false, reason: decision.reason, retryAt: decision.retryAt };
    }
    const collation = await this.coordinator.collationGate();
    if (!collation.allowed) {
      return { allowed: false, reason: collation.reason, retryAt: collation.retryAt };
    }
    return { allowed: true, probe: decision.probe };
  }

  /**
   * The moment the collation timer should next fire: the end of
   * the current collation window (the pause deadline while
   * auto-paused; a slow re-check while manually held), plus one
   * jitter sample so accounts never fire in lockstep — and never
   * earlier than the circuit breaker's next allowed attempt, so
   * a tripped account's timer sleeps at the breaker's cadence
   * instead of spinning at the floor.
   */
  private async collationAlarmTime(): Promise<number> {
    const policy = configFromEnv(this.env).collation;
    const state = await this.coordinator.getCollationState();
    const breaker = await this.coordinator.getBreakerState();
    const now = Date.now();
    let at: number;
    if (state.manualHold) {
      at = now + policy.pauseDurationMs + collationJitterMs(policy);
    } else if (state.pausedUntil !== null && state.pausedUntil > now) {
      at = state.pausedUntil + collationJitterMs(policy);
    } else {
      at = (state.nextPullAt > now ? state.nextPullAt : now + state.windowMs) + collationJitterMs(policy);
    }
    if (breaker.nextAttemptAt > at) {
      at = breaker.nextAttemptAt + collationJitterMs(policy);
    }
    return at;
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
   * it, and the queue — its other would-be trigger — may be
   * paused by design. Every fetch therefore checks the actual
   * alarm: when none is set, or the one set is later than the
   * collation schedule allows (a legacy hourly arm from before
   * the scheduler), the timer is (re)armed at the collation
   * time, and the alarm's finally perpetuates it from there.
   * An alarm the scheduler itself set is never moved — the
   * comparison tolerates one full jitter span, which covers the
   * fresh jitter sample in the desired time. Revoked accounts
   * and a disabled ingestion switch are left alone: the former
   * are frozen (§9.4), and the latter re-arms on the first
   * fetch after the switch flips back on.
   */
  private async ensureCollationAlarm(): Promise<void> {
    try {
      const cfg = configFromEnv(this.env);
      if (!cfg.ingestionEnabled) return;
      if (await this.coordinator.isRevoked()) return;
      const desired = await this.collationAlarmTime();
      const current = await this.state.storage.getAlarm();
      if (current === null || current > desired + cfg.collation.jitterMaxMs) {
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
        '/breaker-reset',
        '/cursor-rebaseline',
        '/collation-hold',
        '/collation-release',
      ].includes(url.pathname)
        ? { 'trigger.kind': 'operator' }
        : {}),
    });
    // First contact re-arms a dormant collation timer (see
    // ensureCollationAlarm): the heal rides every route, health
    // included, so a dormant account rejoins the cadence as soon
    // as anything — an operator probe, a read, a queue hint —
    // touches its Object.
    await this.ensureCollationAlarm();
    try {
      switch (url.pathname) {
        case '/health': {
          const verdict = await this.coordinator.freshness();
          const signals = await this.coordinator.getSignals();
          // TEMPORARY diagnostic: while the gate is on, surface the
          // last stashed sync error (any path) for the operator.
          let debug: string | undefined;
          if (debugSyncErrorsEnabled(this.env)) {
            const stashed = await this.state.storage.get<string>('cmDebugLastSyncError');
            if (typeof stashed === 'string') debug = stashed;
          }
          // The most recent tombstones (source IDs a sync found
          // permanently gone at fetch and treated as deleted), so a
          // poisoned ID is identifiable from the operator's health
          // surface — it was visible on no surface during the
          // Dec 3, 2026 block. IDs only, never content.
          const tombstones = await this.coordinator.getTombstones();
          const recentTombstones = tombstones.slice(-5);
          // The circuit-breaker state, always present: an open
          // breaker is the account's self-pause escalation, and the
          // operator's health surface must show the state and the
          // trip reason — not just a failure count. Codes, counts,
          // and timestamps only.
          const breakerState = await this.coordinator.getBreakerState();
          // The collation scheduler state (§10.5), always present:
          // the current window, the pause/hold state, and the most
          // recent window transitions — a window that keeps
          // climbing must be visible here, not inferable only from
          // failure counts. Codes, counts, and timestamps only.
          const collationState = await this.coordinator.getCollationState();
          const collationLog = await this.coordinator.getCollationLog();
          // The last-sync-error record (§10.6): the most recent
          // failure's class marker, present only when a failure
          // has recorded one. Class/code/timestamp only — this is
          // what lets the health surface answer "what's the error?"
          const lastSyncError = await this.coordinator.getLastSyncError();
          return Response.json({
            tenantId: this.tenantId,
            accountId: this.accountId,
            revoked: await this.coordinator.isRevoked(),
            freshness: verdict,
            lastSuccessfulSyncAt: signals.lastSuccessfulSyncAt,
            lastFailedSyncAt: signals.lastFailedSyncAt,
            consecutiveFailures: signals.consecutiveFailures,
            ...(lastSyncError !== null ? { lastSyncError } : {}),
            breaker: {
              status: breakerState.status,
              consecutiveFailures: breakerState.consecutiveFailures,
              trippedAt: breakerState.trippedAt,
              tripReason: breakerState.tripReason,
              tripCount: breakerState.tripCount,
              nextAttemptAt: breakerState.nextAttemptAt,
              lastSkippedAt: breakerState.lastSkippedAt,
              lastSkipReason: breakerState.lastSkipReason,
            },
            collation: {
              windowMs: collationState.windowMs,
              nextPullAt: collationState.nextPullAt,
              pausedUntil: collationState.pausedUntil,
              manualHold: collationState.manualHold,
              log: collationLog.slice(-10),
            },
            ...(recentTombstones.length > 0 ? { recentTombstones } : {}),
            ...(debug !== undefined ? { debug } : {}),
          });
        }
        case '/revoke': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const notice = await this.coordinator.revoke('user');
          return Response.json(notice);
        }
        case '/breaker-reset': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          const breaker = await this.coordinator.resetBreaker();
          return Response.json({ kind: 'breaker-reset', breaker });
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
        case '/sync': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const body = (await request.json().catch(() => ({}))) as { kind?: string };
          setSpanAttributes({ 'trigger.kind': 'sync', 'sync.kind': body.kind ?? 'sync' });
          // Automatic work passes the sync gate first (queue path —
          // the path the ingestion switch alone never gated).
          // A skip is a SUCCESS outcome, answered 200: the queue
          // consumer must ack the message, not retry it — retrying
          // a gated message would recreate the hammering the gate
          // exists to stop. stop-watch and purge are exempt:
          // revocation work always continues.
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
          try {
            switch (body.kind) {
              case 'stop-watch':
                await engine.stopWatch();
                return Response.json({ ok: true, kind: 'stop-watch' });
              case 'renew-watch':
                await engine.ensureWatch();
                return Response.json({ ok: true, kind: 'renew-watch' });
              case 'reconcile': {
                const summary = await engine.reconcile();
                await this.coordinator.markReconciled();
                await this.rearmQuietly();
                return Response.json({ ok: true, kind: 'reconcile', ...summary });
              }
              case 'purge': {
                const purged = await stores.tenantStore.purgeAccount(this.tenantId, this.accountId);
                await this.coordinator.purgeLocal();
                return Response.json({ ok: true, kind: 'purge', purged });
              }
              default: {
                const summary = await engine.syncMail();
                await this.rearmQuietly();
                return Response.json({ ok: true, kind: 'sync', ...summary });
              }
            }
          } catch (err) {
            // Record the failure in the health signals before it
            // propagates — the same recording the alarm path has
            // always made. This route is also how queued work reaches
            // the engine, so before this, queue-driven failures were
            // invisible to /health too (Nov 30, 2026 sync fault).
            // Token death additionally freezes the account at once,
            // mirroring alarm() (Compliance C-F4); the outer catch
            // still turns it into the 409 TOKEN_DEAD response.
            if (err instanceof TokenDeadError) {
              await this.coordinator.revoke('token-death');
            }
            const errorRecord = await this.coordinator.recordSyncFailure({ error: err });
            if (errorRecord) recordSpanSyncError(errorRecord);
            await this.rearmQuietly();
            throw err;
          }
        }
        case '/read': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const body = (await request.json().catch(() => ({}))) as { feed?: FeedId };
          if (!body.feed) return Response.json({ error: 'feed required' }, { status: 400 });
          const { readService } = this.wiring();
          try {
            const items = await readService.read(body.feed);
            return Response.json({ kind: 'answer', items });
          } catch (err) {
            if (isReadContractError(err)) {
              // TEMPORARY diagnostic (Nov 30, 2026): while the gate
              // is on, carry the sanitized fill error captured in
              // wiring() so the operator can see the failing step.
              if (debugSyncErrorsEnabled(this.env) && this.debugLastSyncError) {
                return Response.json({ kind: 'error', code: err.code, debug: this.debugLastSyncError });
              }
              return Response.json({ kind: 'error', code: err.code });
            }
            throw err;
          }
        }
        case '/collation-hold': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — the Worker route that reaches
          // this is operator-key gated, like /revoke (Security S2).
          // The manual hold stops all pulls and overrides the
          // auto-pause's self-resume until the operator releases it.
          const collation = await this.coordinator.setManualHold(true);
          await this.rearmQuietly();
          return Response.json({ kind: 'collation-hold', collation });
        }
        case '/collation-release': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action only — same gating as /collation-hold.
          // Releasing the hold re-arms the timer from the current
          // state: an auto-pause still in force keeps the account
          // paused until its deadline; otherwise the next pull is
          // due at the end of the current window.
          const collation = await this.coordinator.setManualHold(false);
          await this.rearmQuietly();
          return Response.json({ kind: 'collation-release', collation });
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
      // the queue-driven /sync path, whose response nobody reads).
      await this.stashDebugError(err);
      // A dead refresh token is a first-class signal, not a generic
      // failure: the Worker turns it into the §9.4 revocation path.
      if (err instanceof TokenDeadError) {
        return Response.json({ kind: 'error', code: 'TOKEN_DEAD' }, { status: 409 });
      }
      // TEMPORARY diagnostic (Nov 30, 2026): while the gate is on, a
      // /sync failure carries the sanitized error description. The
      // status and the minimal shape are otherwise unchanged.
      if (url.pathname === '/sync' && debugSyncErrorsEnabled(this.env)) {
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
    try {
      if (!cfg.ingestionEnabled) return;
      if (await this.coordinator.isRevoked()) {
        revoked = true;
        return;
      }
      // The circuit breaker gates the timer exactly like every
      // other automatic path (§10.4). A skip records no failure.
      const gate = await this.coordinator.checkSyncGate();
      if (!gate.allowed) return;
      // The collation gate (§10.5): before the window elapses the
      // notifications keep collecting; while auto-paused or
      // manually held, no pull runs. An elapsed auto-pause
      // resumes inside the gate (window back to the floor).
      const collation = await this.coordinator.collationGate();
      if (!collation.allowed) return;
      const { engine } = this.wiring();
      // The full reconciliation (watch renewal + sync + retention
      // trim) runs when due — hourly, as before; lighter fires
      // run the plain sync the collation window paces.
      if (await this.coordinator.reconcileDue()) {
        await engine.reconcile();
        await this.coordinator.markReconciled();
      } else {
        await engine.syncMail();
      }
    } catch (err) {
      // Token death on the alarm path is a revocation trigger, not
      // an ordinary failure (Compliance C-F4): freeze locally at
      // once. The Worker completes the §9.4 path (token destroy +
      // purge) when it next processes work for this account and
      // observes the TOKEN_DEAD / revoked state.
      if (err instanceof TokenDeadError) {
        await this.coordinator.revoke('token-death');
        revoked = true;
      }
      const errorRecord = await this.coordinator.recordSyncFailure({ error: err });
      if (errorRecord) recordSpanSyncError(errorRecord);
      await this.stashDebugError(err);
    } finally {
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
