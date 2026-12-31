/**
 * The collector Worker surface (Phase 1: Bridge's private collector,
 * the maximal mail configuration of spec §6.4, run as its own Worker).
 *
 * Routes:
 *   GET  /                  identity line (mechanism only, no claims)
 *   GET  /connect/start     begin the §4 connect flow (invite-gated)
 *   GET  /oauth/callback    OAuth callback → confirmation page
 *   POST /connect/confirm   complete a pending bind
 *   POST /pubsub/push       Pub/Sub push webhook (OIDC-verified)
 *   POST /calendar/notify   Calendar channel webhook (§3.2; verified against stored registrations)
 *   POST /authenticate      the §11.2 token exchange (reader-key auth — its only remaining use)
 *   POST /read              the §11 reader API (client-token auth)
 *   POST /read/stream       the §11 streaming read — point-in-time, SSE (client-token auth)
 *   GET  /health            health surface (reader-key auth)
 *   POST /revoke            revoke an account (operator-key auth)
 *   POST /cursors/rebaseline  re-baseline an account's sync cursor to now (operator-key auth)
 *   POST /collation/hold    set an account's manual pull hold (operator-key auth)
 *   POST /collation/release release an account's manual pull hold (operator-key auth)
 *   POST /collation/reset   reset an account's collation state to fresh (operator-key auth)
 *   POST /sync/resume       clear an account's hard-class sync pause (operator-key auth)
 *   POST /intake            fleet new-user notify (§11.5; Access service-auth at the edge,
 *                           CM_INTAKE_ENABLED-gated)
 *   GET  /intake            pending-isolate read-back (§11.5; same gates)
 *
 * Plus the daily scheduled watch-renewal sweep (§3.1, extended to
 * calendar channels in Phase 2), which reaches each account's
 * Object directly — there is no work queue (removed Dec 11, 2026,
 * §12). Sync execution itself lives in the per-account Durable
 * Objects.
 *
 * Wiring is dependency-injected (createCollectorWorker) so the whole
 * surface is testable against in-memory stores and fake transports;
 * the default export wires the Firestore-backed production stores.
 */

import { sha256Hex, timingSafeEqual } from '../auth/crypto.js';
import type { AccountId, TenantId } from '../core/types.js';
import type { RetentionPolicy } from '../core/retention.js';
import {
  ConnectFlow,
  GoogleOAuthClient,
  InviteCodec,
  type GoogleOAuthHttp,
} from '../auth/oauth.js';
import { TokenVault } from '../auth/token-vault.js';
import { PubSubOidcVerifier } from '../google/oidc.js';
import { createFirestoreStores } from '../store/firestore-rest.js';
import type { StoreBundle } from './stores.js';

type FirestoreStores = StoreBundle;
import {
  configFromEnv,
  pushEndpoint,
  redirectUri,
  secretsFromEnv,
  validateConfig,
  type CollectorEnv,
  type EffectiveFeedState,
} from './config.js';
import { fetchGoogleOAuthHttp } from './google-http.js';
import { debugSyncErrorsEnabled, describeErrorForDebug } from './debug-error.js';
import {
  buildHealth,
  buildIsolateSummaries,
  type AccountCollationHealth,
  type AccountConfigHealth,
  type CalendarCoverage,
  type AccountStreamStats,
  type BufferStatsView,
  type MirrorView,
  type PullGateView,
  type SyncPauseState,
  type UsageView,
} from './health.js';
import { renderHealthHtml } from './health-html.js';
import { classifySyncError, type LastSyncError } from '../core/sync-error.js';
import { setSpanAttributes } from './tracing.js';
import { handlePubSubPush } from './push.js';
import { handleCalendarWebhook } from './calendar-webhook.js';
import { handleAuthenticate, handleRead, handleReadStream } from './reader.js';
import { handleIntakeGet, handleIntakePost } from './intake.js';
import {
  activeTenantIds,
  isolateRecordsByTenant,
  provisionPendingIsolates,
} from './isolates.js';
import { AccessJwtVerifier } from './access-jwt.js';
import { resolveReaderKey } from './reader-keys.js';
import { TokenResolutionCache } from './token-cache.js';
import { loadReadKeyPair, type ReadKeyPair } from '../core/read-encrypt.js';

export interface CollectorWorkerDeps {
  /** Store bundles; default: Firestore (writer = ingest SA, reader = reader SA). */
  stores?: { writer: FirestoreStores; reader: FirestoreStores };
  /** Google OAuth transport; default: live fetch. */
  oauthHttp?: GoogleOAuthHttp;
  /** Pub/Sub verifier override (tests). */
  verifier?: { verify(authorization: string | null): Promise<{ email: string }> };
  /** Intake Access-JWT verifier override (tests). */
  accessVerifier?: { verify(token: string | null): Promise<unknown> };
  /** Operator's own account emails for the §5.2 health monitor. */
  knownEmails?: readonly string[];
  retentionPolicy?: RetentionPolicy;
}

/**
 * The operator's own account emails for the §5.2 health monitor come
 * from the deployment's CM_KNOWN_EMAILS var (comma-separated) or the
 * knownEmails dep override — never from a list committed here. With
 * neither set, no account is "known" and every bound account reports
 * as an unknown identity on the health surface (fail-loud).
 */
function knownEmailsFromEnv(env: CollectorEnv): readonly string[] {
  return (env.CM_KNOWN_EMAILS ?? '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter((e) => e.length > 0);
}

function esc(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
}

function htmlPage(title: string, body: string): Response {
  return new Response(
    `<!doctype html><meta charset="utf-8"><title>${esc(title)}</title><h1>${esc(title)}</h1>${body}`,
    { headers: { 'content-type': 'text/html; charset=utf-8' } },
  );
}

export function createCollectorWorker(overrides: CollectorWorkerDeps = {}) {
  // The token-resolution cache (#846): one instance per Worker
  // (isolate) — it fronts the Firestore-backed token stores for
  // /authenticate, the data routes, and /health's auth leg, so a
  // warm isolate stops paying Firestore reads per request. Its
  // TTL is the revocation bound for new resolutions; see
  // token-cache.ts for the tradeoff and what is NOT cached
  // (stream liveness, negative results).
  const tokenCache = new TokenResolutionCache();
  // The intake Access-JWT verifiers (§11.5): one per
  // (team domain, AUD) pair, kept for the isolate's life so the
  // JWKS cache inside each verifier survives across requests
  // instead of refetching the Access certs per call.
  const accessVerifiers = new Map<string, AccessJwtVerifier>();
  function accessVerifierFor(teamDomain: string, audience: string): AccessJwtVerifier {
    const cacheKey = `${teamDomain}|${audience}`;
    let verifier = accessVerifiers.get(cacheKey);
    if (!verifier) {
      verifier = new AccessJwtVerifier({ teamDomain, audience });
      accessVerifiers.set(cacheKey, verifier);
    }
    return verifier;
  }
  // The stored read-encryption pair (§11.2), loaded lazily and
  // memoized per deposited value: key loading involves a WebCrypto
  // import + a correspondence check, and the pair changes only
  // when the operator rotates the secret bindings. An absent or
  // malformed pair loads as undefined — encrypted requests then
  // fail closed; plain reads are unaffected.
  let keyPairMemo: { fingerprint: string; pair: Promise<ReadKeyPair | undefined> } | undefined;
  function readKeyPair(secrets: { streamPrivateKey?: string; streamPublicKey?: string }) {
    const fingerprint = `${secrets.streamPrivateKey ?? ''}|${secrets.streamPublicKey ?? ''}`;
    if (!keyPairMemo || keyPairMemo.fingerprint !== fingerprint) {
      keyPairMemo = {
        fingerprint,
        pair: loadReadKeyPair(secrets.streamPrivateKey, secrets.streamPublicKey),
      };
    }
    return keyPairMemo.pair;
  }

  function wiring(env: CollectorEnv) {
    const cfg = configFromEnv(env);
    const secrets = secretsFromEnv(env);
    const stores =
      overrides.stores ??
      (() => {
        const writer = createFirestoreStores({
          projectId: cfg.projectId,
          saKeyJson: secrets.ingestSaKeyJson,
          slotName: 'CM_INGEST_SA_KEY',
          timeoutMs: cfg.httpTimeoutMs,
        });
        const reader = createFirestoreStores({
          projectId: cfg.projectId,
          saKeyJson: secrets.readerSaKeyJson,
          slotName: 'CM_READER_SA_KEY',
          timeoutMs: cfg.httpTimeoutMs,
        });
        return { writer, reader };
      })();
    const oauth = new GoogleOAuthClient({
      clientId: cfg.oauthClientId,
      ...(secrets.oauthClientSecret ? { clientSecret: secrets.oauthClientSecret } : {}),
      redirectUri: redirectUri(cfg),
      http: overrides.oauthHttp ?? fetchGoogleOAuthHttp(fetch, cfg.httpTimeoutMs),
    });
    const vault = new TokenVault({
      store: stores.writer.tokenStore,
      ...(secrets.tokenKek ? { kekBase64: secrets.tokenKek } : {}),
      exchanger: oauth,
    });
    const flow = new ConnectFlow({
      oauth,
      invites: new InviteCodec(secrets.tokenKek),
      states: stores.writer.stateStore,
      registry: stores.writer.registry,
      vault,
      audit: stores.writer.auditLog,
      retentionPolicy: overrides.retentionPolicy ?? { mail: cfg.mailRetentionMs },
    });
    const verifier =
      overrides.verifier ??
      new PubSubOidcVerifier({
        audience: pushEndpoint(cfg),
        expectedEmail: cfg.serviceAccounts.pubsubPush,
      });
    // The intake witness (§11.5): null when the deployment has
    // not configured the Access team domain + intake AUD — an
    // unconfigured witness refuses every intake request.
    const intakeVerifier =
      overrides.accessVerifier ??
      (cfg.accessTeamDomain && cfg.intakeAccessAud
        ? accessVerifierFor(cfg.accessTeamDomain, cfg.intakeAccessAud)
        : null);
    const accountStub = (tenantId: TenantId, accountId: AccountId) => {
      if (!env.ACCOUNT_SYNC) throw new Error('ACCOUNT_SYNC binding is not configured');
      const stub = env.ACCOUNT_SYNC.get(env.ACCOUNT_SYNC.idFromName(`${tenantId}:${accountId}`));
      return { fetch: (input: string, init?: RequestInit) => stub.fetch(input, init) };
    };
    // The isolate directory (Step 3): the tenants this deployment
    // serves — the configured tenant plus every provisioned
    // isolate — resolved from the isolate records on the reader
    // bundle. Every tenant-scoped resolution below searches this
    // set; the tenant always comes from a stored record, never
    // from the request (§14.2).
    const activeTenants = (): Promise<TenantId[]> =>
      activeTenantIds(stores.reader.pendingIsolateStore, cfg.tenantId);
    // Which active tenant holds an account record. Operator
    // routes name an accountId only; the account's own registry
    // record names its tenant. Falls back to the configured
    // tenant when no active tenant holds the account (the
    // pre-Step-3 behavior for the configured tenant's surface).
    const tenantForAccount = async (accountId: AccountId): Promise<TenantId> => {
      for (const tenantId of await activeTenants()) {
        const record = await stores.reader.registry.getAccount(tenantId, accountId);
        if (record) return tenantId;
      }
      return cfg.tenantId;
    };
    return {
      cfg,
      secrets,
      stores,
      oauth,
      vault,
      flow,
      verifier,
      intakeVerifier,
      accountStub,
      activeTenants,
      tenantForAccount,
    };
  }

  async function fetchHandler(request: Request, env: CollectorEnv): Promise<Response> {
    const url = new URL(request.url);
    const w = wiring(env);
    // Tracing context (§10.6): annotate the invocation's active
    // span with the tenant and route. The per-account Object adds
    // the account and trigger context on its own paths.
    setSpanAttributes({
      'tenant.id': w.cfg.tenantId,
      'cm.route': url.pathname,
      'trigger.kind': 'request',
    });
    try {
      switch (url.pathname) {
        case '/': {
          return new Response('catchment-mirror collector: sync subsystem (private use)', {
            headers: { 'content-type': 'text/plain' },
          });
        }
        case '/connect/start': {
          const invite = url.searchParams.get('invite');
          if (!invite) return new Response('invite required', { status: 400 });
          const { authorizeUrl } = await w.flow.begin(invite);
          return Response.redirect(authorizeUrl, 302);
        }
        case '/oauth/callback': {
          const code = url.searchParams.get('code');
          const state = url.searchParams.get('state');
          if (!code || !state) return new Response('callback parameters missing', { status: 400 });
          const pending = await w.flow.handleCallback(code, state);
          const statements = pending.statements
            .map(
              (s) => `<section><h2>${esc(s.feed)}</h2><p>${esc(s.caches)}</p><p>${esc(s.retention)}</p></section>`,
            )
            .join('');
          if (pending.kind === 'reconsent') {
            // A re-consent completes in the callback itself: the
            // grant was refreshed in place, there is nothing to
            // confirm, and nothing is re-armed — sync state is
            // untouched and mail sync continues as before.
            return htmlPage(
              'Account re-connected',
              `<p><strong>${esc(pending.email)}</strong> was already connected; its permission grant has been refreshed.</p>${statements}` +
                `<p>No action is needed. Mail sync continues unchanged, and calendar caching starts only when the calendar feed is enabled for the account.</p>`,
            );
          }
          return htmlPage(
            'Confirm this connection',
            `<p>You are binding <strong>${esc(pending.email)}</strong> to this collector.</p>${statements}` +
              `<form method="post" action="/connect/confirm">` +
              `<input type="hidden" name="accountId" value="${esc(pending.accountId)}">` +
              `<input type="hidden" name="confirmToken" value="${esc(pending.confirmToken)}">` +
              `<p>${esc(pending.sharedAccountQuestion)}</p>` +
              `<label><input type="radio" name="sharedAccount" value="no" checked> No — this account is only mine</label><br>` +
              `<label><input type="radio" name="sharedAccount" value="yes"> Yes — someone else also uses this account</label>` +
              `<p><em>If yes: connecting a shared account also caches the other person's mail and calendar events. Scoping down is recommended.</em></p>` +
              `<button type="submit">Bind this account</button></form>`,
          );
        }
        case '/connect/confirm': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const form = await request.formData();
          const accountId = String(form.get('accountId') ?? '') as AccountId;
          const confirmToken = String(form.get('confirmToken') ?? '');
          const sharedAccount = String(form.get('sharedAccount') ?? 'no') === 'yes';
          // Per-isolate binding (Step 3): the pending bind lives
          // under the tenant its invite named — the invite codec
          // carried that tenantId into the state record, and the
          // callback stored the pending bind under it. The
          // confirmation names only the account, so the tenant is
          // resolved from the pending record itself, searching
          // the active tenants; no tenant is taken from the
          // request. With no pending record anywhere, confirm()
          // refuses under the configured tenant exactly as before.
          let bindTenant = w.cfg.tenantId;
          for (const tenantId of await w.activeTenants()) {
            const pending = await w.stores.reader.registry.getAccount(tenantId, accountId);
            if (pending?.status === 'pending') {
              bindTenant = tenantId;
              break;
            }
          }
          const bound = await w.flow.confirm(accountId, bindTenant, sharedAccount, confirmToken);
          // Arm the account: schedule reconciliation — the
          // collation timer's first fire runs the reconciliation
          // legs and the initial backfill pull (a fresh account is
          // probe-due immediately, §10.5).
          const stub = w.accountStub(bindTenant, bound.accountId);
          await stub.fetch('https://do/schedule-reconciliation', { method: 'POST' });
          return htmlPage(
            'Account bound',
            `<p><strong>${esc(bound.email)}</strong> is connected. Mail sync will begin shortly.</p>`,
          );
        }
        case '/pubsub/push': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          return handlePubSubPush(request, {
            verifier: w.verifier,
            registry: w.stores.reader.registry,
            tenantId: w.cfg.tenantId,
            tenantIds: await w.activeTenants(),
            // Seen-delivery record for messageId dedupe (audit
            // item 5): written on the writer bundle (the reader
            // bundle is read-only), read back on each delivery.
            deliveries: w.stores.writer.pushDeliveryStore,
            // Stamp the arrival on the account's Object (§10.5):
            // pulls are notification-gated, and the stamp is the
            // gate's only arrival signal — the handler reaches
            // the Object directly.
            notify: async (tenantId, accountId) => {
              const stub = w.accountStub(tenantId, accountId);
              await stub.fetch('https://do/notify', { method: 'POST' });
            },
          });
        }
        case '/calendar/notify': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Calendar channel notifications (§3.2): verification
          // against the stored channel registrations happens in
          // the handler; the reader bundle's state store is the
          // lookup. A verified notification stamps the account
          // exactly as a Pub/Sub push does; probing is audited
          // with a HASH of the channel ID — channel IDs are
          // bearer secrets and are never logged raw (§14.5).
          return handleCalendarWebhook(request, {
            tenantId: w.cfg.tenantId,
            tenantIds: await w.activeTenants(),
            calendarStateStore: w.stores.reader.calendarStateStore,
            notify: async (tenantId, accountId) => {
              const stub = w.accountStub(tenantId, accountId);
              await stub.fetch('https://do/notify', { method: 'POST' });
            },
            onProbing: async ({ channelId, accountId, tenantId }) => {
              await w.stores.writer.auditLog.append({
                type: 'calendar-probe',
                tenantId: tenantId ?? w.cfg.tenantId,
                ...(accountId !== undefined ? { accountId } : {}),
                at: Date.now(),
                detail: { channelIdHash: (await sha256Hex(channelId)).slice(0, 16) },
              });
            },
          });
        }
        case '/authenticate': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          return handleAuthenticate(request, {
            cfg: w.cfg,
            readerKeyStore: w.stores.reader.readerKeyStore,
            clientTokenStore: w.stores.writer.clientTokenStore,
            tokenCache,
            auditLog: w.stores.writer.auditLog,
            tenantIds: await w.activeTenants(),
            accountStub: w.accountStub,
            readKeyPair: () => readKeyPair(w.secrets),
            debugSyncErrors: debugSyncErrorsEnabled(env),
          });
        }
        case '/read': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          return handleRead(request, {
            cfg: w.cfg,
            readerKeyStore: w.stores.reader.readerKeyStore,
            clientTokenStore: w.stores.writer.clientTokenStore,
            tokenCache,
            tenantIds: await w.activeTenants(),
            accountStub: w.accountStub,
            readKeyPair: () => readKeyPair(w.secrets),
            debugSyncErrors: debugSyncErrorsEnabled(env),
          });
        }
        case '/read/stream': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          return handleReadStream(request, {
            cfg: w.cfg,
            readerKeyStore: w.stores.reader.readerKeyStore,
            clientTokenStore: w.stores.writer.clientTokenStore,
            tokenCache,
            tenantIds: await w.activeTenants(),
            accountStub: w.accountStub,
            readKeyPair: () => readKeyPair(w.secrets),
            debugSyncErrors: debugSyncErrorsEnabled(env),
          });
        }
        case '/health': {
          // Per-isolate health (Step 3): the reader key resolves
          // against every active tenant, and the health built is
          // the RESOLVED tenant's — the isolate the credential
          // belongs to, never the configured tenant by default.
          // The payload also carries the per-isolate summaries
          // for every isolate the deployment serves.
          const tenants = await w.activeTenants();
          const resolved = await resolveReaderKey(
            w.stores.reader.readerKeyStore,
            tenants,
            request.headers.get('authorization'),
            tokenCache,
          );
          if (!resolved) return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          const isolateRecords = await isolateRecordsByTenant(w.stores.reader.pendingIsolateStore);
          const isolates = await buildIsolateSummaries({
            registry: w.stores.reader.registry,
            tenantIds: tenants,
            labels: new Map(
              [...isolateRecords.entries()].map(([tenantId, r]) => [tenantId, r.label]),
            ),
          });
          // The §5.2 known set is the deployment's own accounts
          // for the configured tenant. For any other isolate the
          // known set is the isolate's own notified email — its
          // accounts are what its registry says they are, and a
          // bound account that is not that email surfaces as
          // unknown on its own isolate's health, fail-loud.
          const isolateEmail = isolateRecords.get(resolved.tenantId)?.email;
          const health = await buildHealth({
            registry: w.stores.reader.registry,
            tenantId: resolved.tenantId,
            ingestionEnabled: w.cfg.ingestionEnabled,
            knownEmails:
              resolved.tenantId === w.cfg.tenantId
                ? (overrides.knownEmails ?? knownEmailsFromEnv(env))
                : isolateEmail
                  ? [isolateEmail]
                  : [],
            isolates,
            debugSyncErrors: debugSyncErrorsEnabled(env),
            configValidation: validateConfig(w.cfg, {
              debugSyncErrors: debugSyncErrorsEnabled(env),
            }),
            feedStates: { mail: w.cfg.mailState, calendar: w.cfg.calendarState },
            probe: async (tenantId, accountId) => {
              const stub = w.accountStub(tenantId, accountId);
              const res = await stub.fetch('https://do/health');
              return (await res.json()) as {
                freshness: never;
                lastSuccessfulSyncAt: number | null;
                lastFailedSyncAt: number | null;
                consecutiveFailures: number;
                lastSyncError?: LastSyncError | null;
                pause?: SyncPauseState | null;
                usage?: UsageView;
                bufferStats?: BufferStatsView;
                mirror?: MirrorView;
                pulls?: PullGateView;
                config?: AccountConfigHealth;
                feeds?: { mail: EffectiveFeedState; calendar: EffectiveFeedState };
                calendars?: CalendarCoverage;
                collation?: AccountCollationHealth;
                streams?: AccountStreamStats;
                recentTombstones?: { id: string; at: number }[];
                debug?: string;
                debugAuto?: boolean;
              };
            },
          });
          // Two presentations of the one payload (Dec 15,
          // 2026): JSON for machines, a readable page for a
          // person — a browser's Accept header asks for the
          // page; API clients keep the JSON.
          if ((request.headers.get('accept') ?? '').includes('text/html')) {
            return new Response(renderHealthHtml(health), {
              headers: { 'content-type': 'text/html; charset=utf-8' },
            });
          }
          return Response.json(health);
        }
        case '/revoke': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Destructive endpoint: the OPERATOR key only. A reader key
          // is read-only by design and must never authorize token
          // destruction or a purge (Security S2). Fail closed when
          // the operator slot is not deposited.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          await revokeAccount(w, body.accountId, 'user', tenantId);
          return Response.json({ kind: 'revoked', accountId: body.accountId });
        }
        case '/cursors/rebaseline': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /revoke discipline (Security S2) —
          // moving an account's sync cursor decides what the
          // collector will and will not ingest, so a read-only
          // reader key must never authorize it. Fail closed when
          // the operator slot is not deposited.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/cursor-rebaseline', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'REBASELINE_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { historyId?: string };
          // The audit event is the engine's own 'rebaseline'
          // record (§8.3: every re-baseline is logged), appended
          // inside the account's single-writer Object — this route
          // adds none of its own.
          return Response.json({ kind: 'cursor-rebaseline', accountId: body.accountId, historyId: payload.historyId });
        }
        case '/collation/hold': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /revoke discipline (Security S2) — holding an
          // account stops its pulls outright, so a read-only
          // reader key must never authorize it. Fail closed when
          // the operator slot is not deposited.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/collation-hold', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'HOLD_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { collation?: unknown };
          await w.stores.writer.auditLog.append({
            type: 'collation-hold',
            tenantId,
            accountId: body.accountId,
            at: Date.now(),
            detail: { via: 'operator' },
          });
          return Response.json({ kind: 'collation-hold', accountId: body.accountId, collation: payload.collation });
        }
        case '/collation/release': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /collation/hold discipline (Security S2). Fail
          // closed when the operator slot is not deposited.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/collation-release', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'RELEASE_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { collation?: unknown };
          await w.stores.writer.auditLog.append({
            type: 'collation-release',
            tenantId,
            accountId: body.accountId,
            at: Date.now(),
            detail: { via: 'operator' },
          });
          return Response.json({ kind: 'collation-release', accountId: body.accountId, collation: payload.collation });
        }
        case '/collation/reset': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /collation/hold discipline (Security S2) — a reset
          // restarts an account's pull schedule from a clean
          // state, so a read-only reader key must never authorize
          // it. Fail closed when the operator slot is not
          // deposited. A reset never lifts a manual hold.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/collation-reset', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'RESET_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { collation?: unknown };
          await w.stores.writer.auditLog.append({
            type: 'collation-reset',
            tenantId,
            accountId: body.accountId,
            at: Date.now(),
            detail: { via: 'operator' },
          });
          return Response.json({ kind: 'collation-reset', accountId: body.accountId, collation: payload.collation });
        }
        case '/mirror/rebuild': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /collation/reset discipline (Security S2) — the
          // rebuild reads Firestore wholesale and pauses the
          // account while it works, so a read-only reader key
          // must never authorize it. Fail closed when the
          // operator slot is not deposited. Each call advances
          // the rebuild by one bounded pass; the operator
          // repeats until the response says done.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer\s+/, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/mirror-rebuild', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'REBUILD_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { rebuild?: unknown; copiedThisPass?: number; done?: boolean };
          await w.stores.writer.auditLog.append({
            type: 'mirror-rebuild',
            tenantId,
            accountId: body.accountId,
            at: Date.now(),
            detail: { via: 'operator' },
          });
          return Response.json({
            kind: 'mirror-rebuild',
            accountId: body.accountId,
            rebuild: payload.rebuild,
            copiedThisPass: payload.copiedThisPass,
            done: payload.done,
          });
        }
        case '/mirror/rebuild-status': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, same
          // discipline as /mirror/rebuild — the mirror's
          // contents metadata is owner-surface data.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer\s+/, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/mirror-rebuild-status', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'STATUS_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { rebuild?: unknown; mirror?: unknown };
          return Response.json({
            kind: 'mirror-rebuild-status',
            accountId: body.accountId,
            rebuild: payload.rebuild,
            mirror: payload.mirror,
          });
        }
        case '/sync/resume': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          // Operator action: the OPERATOR key only, under exactly
          // the /revoke discipline (Security S2) — resuming an
          // account restarts its pulls against a resource whose
          // exhaustion a human has judged recovered, so a
          // read-only reader key must never authorize it. Fail
          // closed when the operator slot is not deposited. This
          // route is the ONLY resume path (§10.7): no timer, no
          // probe, no automatic caller exists.
          if (!w.secrets.operatorKey) {
            return Response.json({ kind: 'error', code: 'OPERATOR_KEY_NOT_SET' }, { status: 503 });
          }
          const presented = (request.headers.get('authorization') ?? '').replace(/^Bearer /, '');
          const presentedHash = await sha256Hex(presented);
          const expectedHash = await sha256Hex(w.secrets.operatorKey);
          if (
            !presented ||
            !timingSafeEqual(new TextEncoder().encode(presentedHash), new TextEncoder().encode(expectedHash))
          ) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          const body = (await request.json().catch(() => ({}))) as { accountId?: AccountId };
          if (!body.accountId) return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
          const tenantId = await w.tenantForAccount(body.accountId);
          const stub = w.accountStub(tenantId, body.accountId);
          const res = await stub.fetch('https://do/sync-resume', { method: 'POST' });
          if (!res.ok) return Response.json({ kind: 'error', code: 'RESUME_FAILED' }, { status: 502 });
          const payload = (await res.json()) as { resumed?: boolean; pause?: unknown };
          await w.stores.writer.auditLog.append({
            type: 'sync-resume',
            tenantId,
            accountId: body.accountId,
            at: Date.now(),
            detail: { via: 'operator' },
          });
          return Response.json({
            kind: 'sync-resume',
            accountId: body.accountId,
            resumed: payload.resumed === true,
            ...(payload.pause !== undefined ? { pause: payload.pause } : {}),
          });
        }
        case '/intake': {
          if (request.method !== 'POST' && request.method !== 'GET') {
            return new Response('method not allowed', { status: 405 });
          }
          // Fleet intake (§11.5): the credential boundary is the
          // Cloudflare Access application in front of this path
          // (Service Auth, the fleet caller token). Access
          // consumes the caller's client-id/secret headers at the
          // edge and forwards only its signed JWT, so the
          // in-Worker witness verifies the Cf-Access-Jwt-Assertion
          // header — signature, issuer, expiry, and the intake
          // application's AUD — and refuses on any failure. The
          // whole route is gated fail-closed behind
          // CM_INTAKE_ENABLED, flipped on only once that Access
          // coverage exists. The record holds identity + stream
          // names only; no collection starts here.
          if (!w.cfg.intakeEnabled) {
            return Response.json({ kind: 'error', code: 'INTAKE_DISABLED' }, { status: 503 });
          }
          let witnessed = false;
          if (w.intakeVerifier) {
            try {
              await w.intakeVerifier.verify(request.headers.get('cf-access-jwt-assertion'));
              witnessed = true;
            } catch {
              witnessed = false;
            }
          }
          if (!witnessed) {
            return Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
          }
          if (request.method === 'POST') {
            return handleIntakePost(request, { store: w.stores.writer.pendingIsolateStore });
          }
          return handleIntakeGet(request, { store: w.stores.reader.pendingIsolateStore });
        }
        default:
          return new Response('not found', { status: 404 });
      }
    } catch (err) {
      // Minimal surface (§8.2): no internal detail in responses.
      // The failure is still EMITTED at error level (§10.9) with
      // the sanitized class marker only — class name and machine
      // code, never the message — so Workers Issues and the
      // account alert policy see a handled failure that the bare
      // 500 alone would leave invisible.
      const marker = classifySyncError(err);
      console.error(
        `request failed: class=${marker.class} code=${marker.code ?? 'none'}`,
      );
      return new Response('request failed', { status: 500 });
    }
  }

  /** The §9.4 revocation path: freeze at once, then purge directly. */
  async function revokeAccount(
    w: ReturnType<typeof wiring>,
    accountId: AccountId,
    reason: 'user' | 'token-death',
    tenantId: TenantId = w.cfg.tenantId,
  ): Promise<void> {
    const record = await w.stores.writer.registry.getAccount(tenantId, accountId);
    // Stop the Gmail watch first (best effort — the token may already
    // be dead, which is one of the reasons we are here), then freeze
    // (DO), mark the registry, destroy the token, audit, and run
    // the physical purge by calling the account's Object directly
    // (Compliance C-F4). The purge used to ride the work queue at
    // the lowest tier; with the queue removed (Dec 11, 2026) the
    // direct call is what guarantees it executes at all.
    const stub = w.accountStub(tenantId, accountId);
    try {
      await stub.fetch('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'stop-watch' }),
      });
    } catch {
      // Best effort only; revocation proceeds regardless.
    }
    await stub.fetch('https://do/revoke', { method: 'POST' });
    if (record) {
      await w.stores.writer.registry.putAccount({ ...record, status: 'revoked' });
    }
    await w.vault.destroyAccountToken(tenantId, accountId);
    await w.stores.writer.auditLog.append({
      type: 'revocation-freeze',
      tenantId,
      accountId,
      at: Date.now(),
      detail: { reason },
    });
    const res = await stub.fetch('https://do/sync', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ kind: 'purge' }),
    });
    if (res.ok) {
      await w.stores.writer.auditLog.append({
        type: 'purge-complete',
        tenantId,
        accountId,
        at: Date.now(),
      });
    }
  }

  async function scheduledHandler(_event: ScheduledEvent, env: CollectorEnv): Promise<void> {
    // Daily watch renewal sweep (§3.1): watches expire after 7 days;
    // ensureWatch renews any registration inside its renewal margin.
    // Each bound account's Object is called directly (the Object
    // also renews inside its hourly reconciliation leg; this sweep
    // is the daily backstop). Calendar channels ride the same sweep
    // (Phase 2, §3.2): the DO call is a no-op for accounts whose
    // calendar feed is not enabled.
    const w = wiring(env);
    // Step 3 provisioning backstop: any isolate record Step 2 left
    // 'pending' is provisioned here, so a lost notify heals on the
    // daily sweep without a caller re-notifying. The writer bundle
    // owns the write; provisioning binds nothing and starts no
    // collection (see isolates.ts).
    await provisionPendingIsolates(w.stores.writer.pendingIsolateStore);
    // The sweep covers every active isolate (Step 3): each
    // tenant's bound accounts get their renewals from their own
    // tenant-scoped Objects, exactly as the single tenant's did.
    for (const tenantId of await w.activeTenants()) {
      const accounts = await w.stores.reader.registry.listAccounts(tenantId);
      for (const account of accounts) {
        if (account.status !== 'bound') continue;
        const stub = w.accountStub(tenantId, account.accountId);
        await stub.fetch('https://do/sync', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'renew-watch' }),
        });
        await stub.fetch('https://do/sync', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'renew-calendar-channels' }),
        });
      }
    }
  }

  return { fetch: fetchHandler, scheduled: scheduledHandler };
}

const handlers = createCollectorWorker();

export default {
  fetch: (request: Request, env: CollectorEnv) => handlers.fetch(request, env),
  scheduled: (event: ScheduledEvent, env: CollectorEnv) => handlers.scheduled(event, env),
};
