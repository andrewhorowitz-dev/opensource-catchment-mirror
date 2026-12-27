/**
 * The per-account sync engine: the assembly the Durable Object runs.
 *
 * One engine per tenant-account. It wires the vault (§14.1/§14.3),
 * the tenant-scoped store (§14.2), the real Gmail and Calendar
 * clients, and the feed modules + coordinator together. All sync
 * execution happens inside the account's Durable Object
 * (single-writer), and all cache writes go through the
 * write-through pairing (§11.4): Firestore first, then the
 * coordinator's mirror, in the same operation, with rollback on
 * a mirror failure — the modules write through the MirrorWriter
 * below, so their store calls ARE the pairing. The read contract
 * serves the mirror; the store is the durable record (§7).
 */

import { AccountCoordinator } from '../core/coordinator.js';
import { MirrorWriter } from '../core/mirror-writer.js';
import { BURST_THRESHOLD } from '../core/queue.js';
import { combineAbortSignals } from '../core/http.js';
import {
  DAY_MS,
  effectiveLimitMs,
  shouldTrim,
  validateHostPolicy,
  type RetentionPolicy,
} from '../core/retention.js';
import type { AccountId, CachedItem, FeedId, TenantId } from '../core/types.js';
import type { AuditLog } from '../auth/audit.js';
import type { AccountRegistry } from '../auth/oauth.js';
import { TokenVault } from '../auth/token-vault.js';
import type { TenantStore } from '../store/firestore.js';
import type { CalendarStateStore, CalendarWindowEdges } from '../store/calendar-state.js';
import type { SyncResult } from '../feeds/types.js';
import { MailModule } from '../feeds/mail/mail.js';
import {
  CALENDAR_SCOPES,
  CALENDAR_WINDOW_EDGE_DEFAULT_MS,
  CalendarModule,
  type CalendarCoverage,
  type CalendarSelectionWarning,
  type CalendarSyncOutcome,
} from '../feeds/calendar/calendar.js';
import { RestGmailClient } from '../google/gmail-rest.js';
import { RestCalendarClient } from '../google/calendar-rest.js';
import type { GoogleOAuthClient } from '../auth/oauth.js';
import {
  accountCalendarIncludeList,
  calendarWebhookAddress,
  effectiveFeedState,
  topicName,
  type CollectorConfig,
  type EffectiveFeedState,
} from './config.js';

/** The store bundle the engine needs (Firestore impl or in-memory). */
export interface EngineStores {
  tenantStore: TenantStore;
  audit: AuditLog;
  registry: AccountRegistry;
  /** Per-calendar sync state (Phase 2): syncTokens + channel registrations. */
  calendarStateStore: CalendarStateStore;
}

export interface AccountEngine {
  readonly tenantId: TenantId;
  readonly accountId: AccountId;
  readonly coordinator: AccountCoordinator;
  /**
   * Run one incremental mail sync (or a bounded re-baseline on
   * 404). A no-op returning zeroes unless this account's
   * EFFECTIVE mail state is 'on' (§19: the CM_MAIL_STATE var
   * composed with the account's CM_ACCOUNT_FEEDS entry — the
   * per-account map can only narrow the global state): in
   * 'hold' the account's notifications keep collating in the
   * coordinator but nothing pulls; in 'off' nothing runs at
   * all. A config-disabled feed skips as a success-shaped
   * no-op — zeroes, no throw — so no failure is ever recorded
   * for a feed the operator turned off.
   */
  syncMail(signal?: AbortSignal): Promise<{ upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] }>;
  /**
   * Operator cursor re-baseline to now (fresh-start resume): adopt
   * the mailbox's current profile historyId as the sync cursor
   * without listing or fetching any messages, so the next sync
   * requests only mail that arrives afterwards. Audit-logged as a
   * re-baseline (§8.3), like every cursor re-baseline.
   */
  rebaselineCursorToNow(): Promise<{ historyId: string }>;
  /**
   * Register/renew the INBOX watch if it is near expiry (§3.1).
   * Runs in effective mail states 'on' and 'hold' (hold keeps
   * the watch — and with it the notification stream — warm);
   * a no-op in state 'off'.
   */
  ensureWatch(): Promise<void>;
  /** Stop the Gmail watch (revocation path). */
  stopWatch(): Promise<void>;
  /**
   * Run one calendar sync over the account's selected calendars
   * (Phase 2, §3.2): incremental per calendar from its stored
   * syncToken, bounded window re-sync on 410 — plus, when a
   * configured window edge has widened past the applied record,
   * the one-time catch-up window sync per token-holding
   * calendar (§3.2). A no-op returning zeroes unless this
   * account's EFFECTIVE calendar state is 'on' (§19: global
   * var composed with the per-account map) AND the account's
   * recorded grant carries the calendar scope (§14.4).
   */
  syncCalendar(signal?: AbortSignal): Promise<{ upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] }>;
  /**
   * Register/renew the calendar push channels if any is missing
   * or inside its renewal margin (§3.2). Runs in the hourly
   * reconciliation leg, ungated. Runs in effective states 'on'
   * and 'hold' (hold keeps the channels warm for an instant
   * resume); a no-op in state 'off' or when the account never
   * granted the calendar scope.
   */
  ensureCalendarChannels(): Promise<void>;
  /**
   * The account's calendar coverage for the health surface
   * (Dec 15, 2026): every calendar the account can see with
   * its effective status under the live configuration,
   * computed at read time from the live calendar list. When
   * the account never granted the calendar scope (§14.4) the
   * list cannot be read at all: the coverage object still
   * answers, with an empty list whose listState is
   * 'scope-not-granted' — a named state, never confusable
   * with a genuinely empty account.
   */
  calendarCoverage(): Promise<CalendarCoverage>;
  /** Stop the calendar push channels and clear their state (revocation path). Never throws. */
  stopCalendarChannels(): Promise<void>;
  /**
   * Hourly reconciliation (§10.3): renew the watch if needed, sync,
   * then apply the retention trim. Returns a small factual summary
   * (counts only — never content, never timing).
   */
  reconcile(signal?: AbortSignal): Promise<{
    upserted: number;
    deleted: number;
    trimmed: number;
    rebaselined: boolean;
    tombstonedIds?: string[];
  }>;
  /** Apply the retention trim (mail + calendar) on its own. Chunked at BURST_THRESHOLD. */
  trimRetention(): Promise<number>;
}

export function buildAccountEngine(deps: {
  cfg: CollectorConfig;
  tenantId: TenantId;
  accountId: AccountId;
  coordinator: AccountCoordinator;
  stores: EngineStores;
  vault: TokenVault;
  oauth: GoogleOAuthClient;
  retentionPolicy: RetentionPolicy;
  fetchFn?: typeof fetch;
  /** Calendar transport injection (tests); defaults to the global fetch. */
  calendarFetchFn?: typeof fetch;
}): AccountEngine {
  const { cfg, tenantId, accountId, coordinator, stores, vault, retentionPolicy } = deps;
  // §13.1, wired live (Compliance C-F3): the module does not run on
  // an invalid policy. The collector's declared policy is the
  // effective mail limit (module default unless the host overrode
  // it) plus any host-declared feeds — validated against the
  // system-max ceilings at engine construction, so a bad policy
  // fails loudly at startup, never silently at trim time.
  validateHostPolicy({
    mail: effectiveLimitMs(retentionPolicy, 'mail'),
    calendar: effectiveLimitMs(retentionPolicy, 'calendar'),
    ...retentionPolicy,
  });
  // The write-through store (§11.4): every feed-module write to
  // the tenant store lands in the coordinator's mirror in the
  // same operation. The engine keeps the RAW store for the two
  // operations that are not item writes — the purge (whose
  // mirror half is the coordinator's purgeLocal) and nothing
  // else: retention enumeration and coverage counts read the
  // mirror now, never Firestore.
  const mirrorStore = new MirrorWriter(stores.tenantStore, coordinator);
  // The leg abort signal (Dec 26, 2026): the whole-pull
  // watchdog hands each pull-shaped leg an AbortSignal (see
  // withPullDeadline's factory form); the leg entry points
  // below (syncMail / syncCalendar / reconcile) publish it in
  // this cell for the leg's duration, and the fetch wrapper
  // combines it into every transport call the leg makes — so
  // when the deadline expires and the watchdog aborts, the
  // abandoned leg's fetches reject at once instead of
  // allocating on in the isolate while its failure is
  // recorded. Legs run one at a time per account in every
  // caller (alarm legs sequentially, /sync and read fills one
  // leg per invocation); the save/restore in inLeg keeps even
  // an overlapping leg's signal from leaking into another's.
  const legSignal: { current: AbortSignal | undefined } = { current: undefined };
  const bindLegSignal = (fetchFn: typeof fetch): typeof fetch =>
    (async (input: RequestInfo | URL, init?: RequestInit) => {
      const leg = legSignal.current;
      if (leg === undefined) return fetchFn(input, init);
      const own = init?.signal ?? undefined;
      const signal = own === undefined || own === leg ? leg : combineAbortSignals([own, leg]);
      return fetchFn(input, { ...init, signal });
    }) as typeof fetch;
  async function inLeg<T>(signal: AbortSignal | undefined, run: () => Promise<T>): Promise<T> {
    if (signal === undefined) return run();
    const previous = legSignal.current;
    legSignal.current = signal;
    try {
      return await run();
    } finally {
      legSignal.current = previous;
    }
  }
  const gmail = new RestGmailClient({
    accessToken: () => vault.getAccessToken(tenantId, accountId),
    pullBatchSize: cfg.pullBatchSize,
    pullMaxRecords: cfg.pullMaxRecords,
    subBatchPauseMs: cfg.pullSubBatchPauseMs,
    timeoutMs: cfg.httpTimeoutMs,
    fetchFn: bindLegSignal(deps.fetchFn ?? fetch),
  });
  const mail = new MailModule({
    client: gmail,
    store: mirrorStore,
    coordinator,
    topicName: topicName(cfg),
    maxPullWindowMs: cfg.cursorMaxAgeMs,
  });
  /**
   * This account's registry record, read fresh at each entry
   * point — the same discipline the scope check has always
   * used. The record carries the account's email (the key the
   * per-account feed map is indexed by) and its granted
   * scopes (the §14.4 capability proof).
   */
  async function accountRecord() {
    return stores.registry.getAccount(tenantId, accountId);
  }

  /** This account's effective mail state (§19): global var composed with its per-account entry. */
  async function mailEffectiveState(): Promise<EffectiveFeedState> {
    const record = await accountRecord();
    return effectiveFeedState(cfg, 'mail', record?.email);
  }

  /** This account's effective calendar state (§19), before the scope layer. */
  async function calendarEffectiveState(): Promise<EffectiveFeedState> {
    const record = await accountRecord();
    return effectiveFeedState(cfg, 'calendar', record?.email);
  }

  const calendarClient = new RestCalendarClient({
    accessToken: () => vault.getAccessToken(tenantId, accountId),
    timeoutMs: cfg.httpTimeoutMs,
    fetchFn: bindLegSignal(deps.calendarFetchFn ?? fetch),
  });
  const calendar = new CalendarModule({
    client: calendarClient,
    store: mirrorStore,
    stateStore: stores.calendarStateStore,
    coordinator,
    excludedCalendarNames: cfg.calendarExcludeNames,
    noPushCalendarNames: cfg.calendarNoPushNames,
    // This account's calendar include list (Dec 27, 2026),
    // resolved per pass from the account record's email — the
    // same per-account key the feed map above is indexed by.
    // An account the include map does not name resolves
    // undefined and keeps the sweep derivation; a named
    // account (an explicitly empty list included) is governed
    // by its list entirely.
    includedCalendarIds: async () => {
      const record = await accountRecord();
      return accountCalendarIncludeList(cfg, record?.email);
    },
    // Coverage reports against this account's EFFECTIVE
    // calendar state (§19), resolved per read: the state the
    // sync paths below actually run under, with the
    // per-account layer named when it is the one limiting.
    feedState: async () => {
      const effective = await calendarEffectiveState();
      return {
        state: effective.state,
        limitedByAccountConfig: effective.limitedBy === 'account',
      };
    },
    // Coverage counts come from the mirror (§11.4): the
    // calendar module asks the coordinator what the mirror
    // holds instead of listing Firestore — streamed one item
    // at a time, never a whole-feed payload array (Dec 26,
    // 2026: the unbounded enumeration is the isolate
    // memory-limit kill).
    mirrorIds: async (feed) => coordinator.mirrorIds(feed),
    mirrorGet: async (feed, id) => coordinator.mirrorGet(feed, id),
    windowBackMs: cfg.calendarWindowBackMs,
    windowForwardMs: cfg.calendarWindowForwardMs,
    passMaxCalendars: cfg.calendarPassMaxCalendars,
    fillPageBudget: cfg.calendarFillPageBudget,
  });
  const ctx = { tenantId, accountId };

  /**
   * Whether this account's recorded grant carries the calendar
   * scope. The CM_CALENDAR_STATE var is the operative switch
   * (§19), but it is deployment-wide, so this per-account check
   * is the fail-closed half (§14.4): an account whose bind never
   * granted calendar.readonly — its recorded grantedScopes are
   * the proof — skips every calendar entry point cleanly,
   * whatever the var says, instead of failing every sync against
   * an ungranted scope. The registry record's feeds list plays
   * no part: it is informational only since the var landed.
   */
  async function calendarScopeGranted(): Promise<boolean> {
    const record = await accountRecord();
    const granted = record?.grantedScopes ?? [];
    return CALENDAR_SCOPES.every((scope) => granted.includes(scope));
  }

  /** Audit-log an outcome's calendar re-baselines (§8.3). */
  async function auditCalendarRebaselines(outcome: CalendarSyncOutcome): Promise<void> {
    // Every calendar re-baseline is audit-logged (§8.3), like
    // every mail one: which calendar, and why it re-anchored.
    for (const entry of outcome.perCalendar) {
      if (!entry.rebaselined) continue;
      await stores.audit.append({
        type: 'rebaseline',
        tenantId,
        accountId,
        at: Date.now(),
        detail: {
          feed: 'calendar',
          calendarId: entry.calendarId,
          ...(entry.rebaselineReason !== undefined ? { reason: entry.rebaselineReason } : {}),
        },
      });
    }
  }

  /**
   * Audit-log a calendar pass's selection warnings (§8.3
   * pattern, Dec 15, 2026): a configured exclusion name that
   * resolved to no calendar at all, or one that named the
   * primary and was ignored — and, since the include lists
   * (Dec 27, 2026), a calendar an account's list leaves out
   * and a listed ID that resolved to nothing. Identifiers and
   * facts only — the name is the operator's own configuration
   * value or the calendar's own display name.
   */
  async function auditCalendarSelectionWarnings(
    warnings: CalendarSelectionWarning[] | undefined,
  ): Promise<void> {
    for (const warning of warnings ?? []) {
      const name =
        warning.kind === 'exclusion-unmatched' ||
        warning.kind === 'primary-exclusion-ignored' ||
        warning.kind === 'calendar-not-included'
          ? (warning.name ?? undefined)
          : undefined;
      const calendarId =
        warning.kind === 'primary-exclusion-ignored' ||
        warning.kind === 'calendar-not-included' ||
        warning.kind === 'include-unmatched'
          ? warning.calendarId
          : undefined;
      await stores.audit.append({
        type: 'calendar-selection-warning',
        tenantId,
        accountId,
        at: Date.now(),
        detail: {
          feed: 'calendar',
          warning: warning.kind,
          ...(name !== undefined ? { name } : {}),
          ...(calendarId !== undefined ? { calendarId } : {}),
        },
      });
    }
  }

  /** Run the calendar sync and audit-log its rebaselines (§8.3). */
  async function runCalendarSync(): Promise<{
    upserted: number;
    deleted: number;
    rebaselined: boolean;
    tombstonedIds?: string[];
  }> {
    const outcome = await calendar.syncAccount(ctx);
    await auditCalendarRebaselines(outcome);
    await auditCalendarSelectionWarnings(outcome.selectionWarnings);
    return outcome.result;
  }

  /**
   * The window-widening catch-up (Dec 12, 2026, §3.2), checked
   * on the same cycles as the feed-state transitions. The
   * engine persists the last-applied window edges per account
   * alongside the calendar applied-state record and compares
   * them against the configured CM_CALENDAR_WINDOW_* edges: if
   * either edge WIDENED, one catch-up window sync runs for
   * each token-holding calendar of the account — covering the
   * newly widened band's pre-existing, unchanged events, which
   * incremental sync can never reach — and the record then
   * updates to the configured edges. A narrowing or an
   * unchanged window triggers nothing. An absent record reads
   * as the module's default edges (the window every pre-record
   * token was issued under) and is established on first sight,
   * so a later widening has a baseline to compare against. If
   * the catch-up throws, the record is NOT updated and the
   * error propagates to the caller's failure recording, so the
   * next cycle retries the catch-up — the feed-state
   * transition discipline, verbatim. The same stale-record
   * discipline covers a catch-up that ends bounded-but-
   * unfinished (fills in progress, Dec 15, 2026): no error
   * propagates — budget exhaustion is never a failure — but
   * the record waits for the cycle that completes it. The check runs only in
   * state 'on' with the calendar scope granted: 'hold' pulls
   * nothing and 'off' is fully stopped, and a widening that
   * lands in either is caught up on the cycle the feed returns
   * to 'on'. Returns the catch-up's sync summary, or null when
   * no catch-up was due.
   */
  async function applyCalendarWindowCatchup(
    effectiveState: EffectiveFeedState,
  ): Promise<{
    upserted: number;
    deleted: number;
    rebaselined: boolean;
    tombstonedIds?: string[];
  } | null> {
    if (effectiveState.state !== 'on' || !(await calendarScopeGranted())) return null;
    const configured: CalendarWindowEdges = {
      backDays: cfg.calendarWindowBackMs / DAY_MS,
      forwardDays: cfg.calendarWindowForwardMs / DAY_MS,
    };
    const record = await stores.calendarStateStore.getAppliedCalendarWindow(tenantId, accountId);
    const applied: CalendarWindowEdges = record ?? {
      backDays: CALENDAR_WINDOW_EDGE_DEFAULT_MS / DAY_MS,
      forwardDays: CALENDAR_WINDOW_EDGE_DEFAULT_MS / DAY_MS,
    };
    const widened =
      configured.backDays > applied.backDays || configured.forwardDays > applied.forwardDays;
    if (!widened) {
      if (record === undefined) {
        await stores.calendarStateStore.putAppliedCalendarWindow(tenantId, accountId, configured);
      }
      return null;
    }
    const outcome = await calendar.syncWindowCatchup(ctx);
    await auditCalendarRebaselines(outcome);
    // A bounded catch-up can end with fills still in progress
    // (Dec 15, 2026): that is not a failure, but it is not
    // done either — the record stays stale on the outcome's
    // fillIncomplete signal exactly as it does on a throw, so
    // the next cycle resumes the catch-up where it stopped.
    // Only a complete catch-up earns the record update.
    if (outcome.fillIncomplete !== true) {
      await stores.calendarStateStore.putAppliedCalendarWindow(tenantId, accountId, configured);
    }
    return outcome.result;
  }

  /** Merge two calendar sync summaries (a catch-up rides alongside a cycle's own sync). */
  function mergeCalendarResults(
    a: { upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] },
    b: { upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] },
  ): { upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] } {
    const tombstonedIds = [...(a.tombstonedIds ?? []), ...(b.tombstonedIds ?? [])];
    return {
      upserted: a.upserted + b.upserted,
      deleted: a.deleted + b.deleted,
      rebaselined: a.rebaselined || b.rebaselined,
      ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
    };
  }

  /**
   * Feed-state transitions (Dec 12, 2026, §19). Every engine
   * entry point compares the configured state against the
   * applied record first; a difference runs the transition
   * actions ONCE and then updates the record. Detection is per
   * cycle, not per deploy: a var flipped on the operator's
   * dashboard is seen by the next cycle exactly like one
   * carried by a deploy. An absent record reads as the feed's
   * default state (mail 'on', calendar 'off') — the state every
   * account was already running under before the record
   * existed. If a transition action throws, the record is NOT
   * updated and the error propagates to the caller's failure
   * recording, so the next cycle retries the transition.
   */
  async function applyMailTransition(effectiveState: EffectiveFeedState): Promise<void> {
    const applied = (await coordinator.getAppliedFeedState('mail')) ?? 'on';
    if (applied === effectiveState.state) return;
    // Mail transitions carry no actions of their own: the
    // steady-state behavior produces each state — hold and off
    // stop pulls where they stand (notifications keep collating
    // in the coordinator in hold; in 'off' the Object does not
    // even stamp them), and a return to 'on' pulls through the
    // module's cursor-cap precondition (§3.1), so a long pause
    // never becomes a giant catch-up. The record IS the
    // transition. The record tracks the EFFECTIVE state (§19):
    // a per-account map flip runs the same transition a global
    // var flip does.
    await coordinator.setAppliedFeedState('mail', effectiveState.state);
  }

  /**
   * The calendar transition, if one is due. Returns the sync
   * summary when the transition itself synced (a move into
   * 'on'), so the detecting syncCalendar call can answer with
   * it instead of syncing twice; null when no transition ran
   * or the transition carried no sync.
   */
  async function applyCalendarTransition(
    effectiveState: EffectiveFeedState,
  ): Promise<{
    upserted: number;
    deleted: number;
    rebaselined: boolean;
    tombstonedIds?: string[];
  } | null> {
    const applied = (await stores.calendarStateStore.getAppliedFeedState(tenantId, accountId)) ?? 'off';
    // The configured state for THIS account (§19): the global
    // var composed with the account's per-account entry. The
    // applied record tracks the effective state, so a map flip
    // runs the same transition actions a var flip does.
    const configured = effectiveState.state;
    if (applied === configured) return null;
    let syncResult: Awaited<ReturnType<typeof runCalendarSync>> | null = null;
    if (configured === 'on' && (await calendarScopeGranted())) {
      // Into 'on' — from 'off' or from 'hold'. The module's sync
      // IS the initial sync: a calendar with no stored syncToken
      // window-syncs (±30 days, §3.2), one whose token survived
      // syncs incrementally from it, and a 410 falls back to the
      // window re-sync — so off→on gets its window sync and
      // hold→on its incremental catch-up from the same call.
      // Channels register once the sync lands.
      syncResult = await runCalendarSync();
      const channels = await calendar.ensureChannels(ctx, calendarWebhookAddress(cfg));
      await auditCalendarSelectionWarnings(channels.selectionWarnings);
    } else if (configured === 'off') {
      // Into 'off': actively stop the channels, but keep the
      // stored sync state — a later 'on' resumes from the kept
      // tokens where Google still honors them. Cached events
      // are untouched; the retention trim still applies.
      await calendar.stopChannelsKeepingState(ctx);
    }
    // Into 'hold' carries no action: the steady-state gates stop
    // the pulls, and the renewal leg keeps the channels warm. An
    // 'on' whose account never granted the scope likewise
    // carries no action: the account skips cleanly (§14.4), and
    // the steady-state scope check starts its syncs on the
    // cycle the grant lands.
    await stores.calendarStateStore.putAppliedFeedState(tenantId, accountId, configured);
    return syncResult;
  }

  /**
   * The §8.3 audit detail for a re-baseline. When the sync
   * re-anchored under the one-hour pull cap, the skip rides
   * along — old cursor, anchor cursor, and the skipped window —
   * so the miss is visible after the fact, never silent.
   */
  function rebaselineAuditDetail(result: { skip?: SyncResult['skip'] }, extra: Record<string, string> = {}) {
    const detail: Record<string, string | number | boolean> = { feed: 'mail', ...extra };
    if (result.skip) {
      detail.reason = result.skip.reason;
      if (result.skip.oldHistoryId !== undefined) detail.oldHistoryId = result.skip.oldHistoryId;
      detail.newHistoryId = result.skip.newHistoryId;
      detail.skippedWindowStart = result.skip.windowStart;
      detail.skippedWindowEnd = result.skip.windowEnd;
    }
    return detail;
  }

  async function trimRetention(): Promise<number> {
    const now = Date.now();
    let trimmed = 0;
    // The trim runs per feed over the feeds this engine syncs;
    // calendar tombstones trim by the same rule as live events
    // (a week past their end at the default, §13.2).
    for (const feed of ['mail', 'calendar'] as const satisfies readonly FeedId[]) {
      // The trim enumerates the MIRROR (§11.4) — the sync
      // machinery's own bookkeeping reads the Object-local clone,
      // never Firestore — and deletes through the write-through
      // pairing, so a trim lands in both stores or neither.
      //
      // The enumeration STREAMS (Dec 26, 2026): ids first, then
      // one item at a time through mirrorGet — the mirrorPairs
      // pattern. The previous shape materialized every mirrored
      // item's full payload in one array (mirrorList); on the
      // largest account that is 50–150 MB of parsed Gmail
      // payloads and the isolate died on the 128 MB limit
      // before the sync legs even ran — the failure then landed
      // inside the failure recording itself. Doomed items are
      // gathered only until a burst slice fills, deleted, and
      // dropped, so peak retention is one slice, not the feed.
      const ids = await coordinator.mirrorIds(feed);
      let slice: CachedItem[] = [];
      const flushSlice = async () => {
        for (const item of slice) {
          if (await mirrorStore.deleteItem(tenantId, feed, item.id)) trimmed++;
          await coordinator.applyChangeLocked({ kind: 'delete', item });
        }
        slice = [];
      };
      for (const id of ids) {
        const item = await coordinator.mirrorGet(feed, id);
        if (!item || !shouldTrim(item, retentionPolicy, now)) continue;
        slice.push(item);
        // Chunked under the anti-starvation rule (§12): deletes
        // land in slices of at most BURST_THRESHOLD items.
        if (slice.length >= BURST_THRESHOLD) await flushSlice();
      }
      await flushSlice();
    }
    return trimmed;
  }

  async function syncMailImpl() {
    const effective = await mailEffectiveState();
    await applyMailTransition(effective);
    // Feed-state gate (§19): only 'on' pulls. In 'hold' the
    // coordinator keeps collating this account's notifications
    // (they accrue against the cursor, un-pulled), and in 'off'
    // nothing accrues a pull either — both answer zeroes, and
    // no success is recorded, so the collation window is left
    // exactly as it was. The gate reads the account's
    // EFFECTIVE state: a per-account 'off' or 'hold' skips
    // exactly as cleanly as a global one.
    if (effective.state !== 'on') {
      return { upserted: 0, deleted: 0, rebaselined: false };
    }
    const result = await mail.sync(ctx);
    if (result.rebaselined) {
      await stores.audit.append({
        type: 'rebaseline',
        tenantId,
        accountId,
        at: Date.now(),
        detail: rebaselineAuditDetail(result),
      });
    }
    return result;
  }

  async function syncCalendarImpl() {
    const effective = await calendarEffectiveState();
    // A due transition runs first (§19); a move into 'on'
    // already synced, and its summary feeds this call's answer.
    const transitionSync = await applyCalendarTransition(effective);
    // Feed-state gate (§19): only 'on' syncs, and only for an
    // account whose recorded grant carries the scope (§14.4).
    // The state is the account's EFFECTIVE state — a
    // per-account config-off answers zeroes here, a
    // success-shaped no-op, never a failure.
    if (effective.state !== 'on' || !(await calendarScopeGranted())) {
      return transitionSync ?? { upserted: 0, deleted: 0, rebaselined: false };
    }
    // A widened window edge is caught up on this cycle too
    // (§3.2): one window sync per token-holding calendar,
    // riding alongside the cycle's own sync — which, when the
    // transition already synced, is the transition's summary.
    const catchup = await applyCalendarWindowCatchup(effective);
    const own = transitionSync ?? (await runCalendarSync());
    return catchup ? mergeCalendarResults(catchup, own) : own;
  }

  async function reconcileImpl() {
    const effective = await mailEffectiveState();
    await applyMailTransition(effective);
    // Feed-state gate (§19), leg by leg as in the alarm: the
    // watch leg runs unless the account's effective mail
    // state is 'off', the sync leg runs only in 'on', and the
    // retention trim below runs in every state — it touches
    // only the cache, and cached data must not outlive its
    // retention because a feed is paused or stopped.
    if (effective.state !== 'off') await mail.ensureWatch();
    const result: SyncResult =
      effective.state === 'on'
        ? await mail.sync(ctx)
        : { feed: 'mail', upserted: 0, deleted: 0, rebaselined: false };
    if (result.rebaselined) {
      await stores.audit.append({
        type: 'rebaseline',
        tenantId,
        accountId,
        at: Date.now(),
        detail: rebaselineAuditDetail(result, { via: 'reconciliation' }),
      });
    }
    const trimmed = await coordinator.serialize(() => trimRetention());
    return { ...result, trimmed };
  }

  return {
    tenantId,
    accountId,
    coordinator,
    async syncMail(signal?: AbortSignal) {
      return inLeg(signal, syncMailImpl);
    },
    async rebaselineCursorToNow() {
      const result = await mail.rebaselineCursorToNow();
      await stores.audit.append({
        type: 'rebaseline',
        tenantId,
        accountId,
        at: Date.now(),
        detail: { feed: 'mail', via: 'operator' },
      });
      return result;
    },
    async stopWatch() {
      await mail.stopWatch();
    },
    async ensureWatch() {
      const effective = await mailEffectiveState();
      await applyMailTransition(effective);
      // Feed-state gate (§19): the watch renews in 'on' and in
      // 'hold' — in hold it is what keeps the notification stream
      // (and so the collation) alive. In 'off' the watch is left
      // to expire with the feed fully stopped.
      if (effective.state === 'off') return;
      await mail.ensureWatch();
    },
    async syncCalendar(signal?: AbortSignal) {
      return inLeg(signal, syncCalendarImpl);
    },
    async ensureCalendarChannels() {
      const effective = await calendarEffectiveState();
      // A due transition runs first (§19) — a move into 'on'
      // registers the channels as part of its actions, and the
      // steady-state pass below then simply keeps them.
      await applyCalendarTransition(effective);
      // Feed-state gate (§19): channels renew in 'on' and in
      // 'hold' — hold keeps the registrations warm so a return
      // to 'on' resumes without re-registering. In 'off', and
      // for an account that never granted the scope (§14.4),
      // nothing is registered. The state is the account's
      // EFFECTIVE state, as in syncCalendar.
      if (effective.state === 'off' || !(await calendarScopeGranted())) return;
      // The window check rides this leg too (§3.2), as the
      // transition check does: a dashboard var flip is seen
      // within the hour even when no notification drives a sync
      // first. The applied record makes a repeat check a no-op.
      await applyCalendarWindowCatchup(effective);
      const channels = await calendar.ensureChannels(ctx, calendarWebhookAddress(cfg));
      await auditCalendarSelectionWarnings(channels.selectionWarnings);
    },
    async calendarCoverage() {
      if (!(await calendarScopeGranted())) {
        // The list cannot be read without the scope (§14.4),
        // but the coverage surface still answers — with the
        // reason named. An empty list under
        // listState 'scope-not-granted' is NOT the genuinely
        // empty state ('no-calendars-listed'), and consumers
        // must not alert on it as one.
        return {
          calendars: [],
          warnings: [],
          scopeGranted: false,
          listState: 'scope-not-granted' as const,
          summary: {
            listedCalendarCount: 0,
            collectedCalendarCount: 0,
            realButEmptyCalendarCount: 0,
            skippedByClassCalendarCount: 0,
            disabledByConfigCalendarCount: 0,
          },
        };
      }
      return calendar.calendarCoverage(ctx);
    },
    async stopCalendarChannels() {
      await calendar.stopChannels(ctx);
    },
    async trimRetention() {
      return coordinator.serialize(() => trimRetention());
    },
    async reconcile(signal?: AbortSignal) {
      return inLeg(signal, reconcileImpl);
    },
  };
}
