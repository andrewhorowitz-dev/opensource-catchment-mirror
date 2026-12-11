/**
 * AccountSyncDO — the Durable Object binding for one tenant-account
 * (spec §7). One Object per tenant-account: it serializes all syncs
 * for its account (single-writer), holds the hot cache in front of
 * Firestore, serves the read contract, and owns the hourly
 * reconciliation wake-up via its alarm (jittered, §10.3).
 *
 * The Object's identity comes from its name — `${tenantId}:${accountId}`
 * via idFromName — never from request data. Behavior lives in
 * AccountCoordinator + the account engine so it can be tested without
 * the runtime; this class is the Cloudflare shell plus wiring.
 *
 * Routes (internal — reached only through the Worker surface, never
 * directly by clients):
 *   GET  /health                  freshness verdict + signals + breaker
 *   POST /sync {kind}             kind: sync | reconcile | renew-watch | purge
 *   POST /read {feed}             the §11 read contract for one feed
 *   POST /revoke                  freeze the account (§9.4)
 *   POST /breaker-reset           operator reset of the circuit breaker
 *   POST /cursor-rebaseline       operator cursor re-baseline to now
 *   POST /schedule-reconciliation arm the next jittered alarm
 *
 * Circuit breaker (Dec 8, 2026): every AUTOMATIC sync attempt —
 * queue-driven /sync, the hourly alarm, and read fills — passes the
 * coordinator's sync gate before any engine work runs. Attempts
 * back off exponentially per consecutive failure, and at the
 * threshold the account self-pauses: all three paths skip it until
 * a single cooldown probe succeeds or the operator resets the
 * breaker. Purge and stop-watch are never gated — deletions and
 * revocation always continue, exactly as under the §9.4 freeze.
 */

import { AccountCoordinator, type KeyValueStorage } from './coordinator.js';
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
          await this.engine?.syncMail();
        } catch (err) {
          // A failed fill IS a failed sync: record it in the health
          // signals, the same recording the alarm path has always
          // made. Before this, a read-path failure was invisible to
          // /health — it surfaced only as the read contract's
          // SOMETHING_WORSE, and the account looked merely stale
          // while every fill threw (Nov 30, 2026 sync fault).
          await this.coordinator.recordSyncFailure();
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
   * trigger path — queue-driven /sync, the hourly alarm, read
   * fills — consults this gate before any engine work. Operator
   * pauses (the ingestion switch) and the circuit breaker both
   * live here, so no path can hammer the upstream API around them:
   * before this, the ingestion switch alone did NOT gate the queue
   * path, and nothing gated retries at all (Dec 2–8, 2026: ~150
   * hours of unbounded retries per account).
   */
  private async syncGate(): Promise<
    | { allowed: true; probe: boolean }
    | { allowed: false; reason: 'ingestion-disabled' | 'backoff' | 'circuit-open'; retryAt: number | null }
  > {
    const cfg = configFromEnv(this.env);
    if (!cfg.ingestionEnabled) {
      return { allowed: false, reason: 'ingestion-disabled', retryAt: null };
    }
    const decision = await this.coordinator.checkSyncGate();
    if (decision.allowed) return { allowed: true, probe: decision.probe };
    return { allowed: false, reason: decision.reason, retryAt: decision.retryAt };
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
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
          return Response.json({
            tenantId: this.tenantId,
            accountId: this.accountId,
            revoked: await this.coordinator.isRevoked(),
            freshness: verdict,
            lastSuccessfulSyncAt: signals.lastSuccessfulSyncAt,
            lastFailedSyncAt: signals.lastFailedSyncAt,
            consecutiveFailures: signals.consecutiveFailures,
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
                return Response.json({ ok: true, kind: 'reconcile', ...summary });
              }
              case 'purge': {
                const purged = await stores.tenantStore.purgeAccount(this.tenantId, this.accountId);
                await this.coordinator.purgeLocal();
                return Response.json({ ok: true, kind: 'purge', purged });
              }
              default: {
                const summary = await engine.syncMail();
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
            await this.coordinator.recordSyncFailure();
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
        case '/schedule-reconciliation': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const at = Date.now() + nextReconciliationDelayMs();
          await this.state.storage.setAlarm(at);
          return Response.json({ nextReconciliationAt: at });
        }
        default:
          return new Response('not found', { status: 404 });
      }
    } catch (err) {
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
    // Reschedule FIRST with fresh jitter, so a failing reconciliation
    // never kills the cadence (§10.3).
    const at = Date.now() + nextReconciliationDelayMs();
    await this.state.storage.setAlarm(at);
    try {
      const cfg = configFromEnv(this.env);
      if (!cfg.ingestionEnabled) return;
      if (await this.coordinator.isRevoked()) return;
      // The alarm is an automatic attempt: the circuit breaker
      // gates it exactly like the queue and read-fill paths. A
      // skip records no failure — the alarm was already
      // rescheduled above, so the cadence survives (§10.3) and the
      // next wake-up re-checks the gate.
      const gate = await this.coordinator.checkSyncGate();
      if (!gate.allowed) return;
      const { engine } = this.wiring();
      await engine.reconcile();
    } catch (err) {
      // Token death on the alarm path is a revocation trigger, not
      // an ordinary failure (Compliance C-F4): freeze locally at
      // once. The Worker completes the §9.4 path (token destroy +
      // purge) when it next processes work for this account and
      // observes the TOKEN_DEAD / revoked state.
      if (err instanceof TokenDeadError) {
        await this.coordinator.revoke('token-death');
      }
      await this.coordinator.recordSyncFailure();
      await this.stashDebugError(err);
    }
  }
}
