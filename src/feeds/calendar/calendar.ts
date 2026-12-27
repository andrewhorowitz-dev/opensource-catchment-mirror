/**
 * The calendar feed module (spec §3.2) — Phase 2's feed.
 *
 * Mechanics implemented here:
 *  - Push notifications are headers-only and go directly to the
 *    webhook (no Pub/Sub). The initial `sync` handshake is answered
 *    200 with NO parsing (§3.2).
 *  - Notifications are hints only (§8.1): a notification says THAT
 *    a resource changed, never what to fetch; truth is pulled with
 *    the stored per-calendar syncToken.
 *  - Channel IDs are high-entropy bearer secrets, verified against
 *    the stored registration before anything is recorded (§8.2).
 *    Unknown channels are treated as probing.
 *  - Channels live at most ~30 days and are renewed on schedule:
 *    ensureChannels runs in the reconciliation leg and re-registers
 *    any channel inside its renewal margin (7 days), stopping the
 *    old one — the same shape as the Gmail watch renewal (§3.1).
 *  - Incremental sync uses the per-calendar syncToken, persisted
 *    in the calendar state store. A stale token (HTTP 410 Gone)
 *    triggers a bounded re-sync over a time window, adopting the
 *    final nextSyncToken — the calendar form of the bounded
 *    re-baseline (§9.3): never an unbounded full-history sync.
 *  - A widened window edge triggers a one-time catch-up window
 *    sync per token-holding calendar (Dec 12, 2026, §3.2): the
 *    engine detects the widening against its applied-window
 *    record and calls syncWindowCatchup; the catch-up adopts
 *    the window sync's token like any window path, so the
 *    token chain continues across it.
 *  - Deletion propagation (§9.2): a cancelled event's CONTENT
 *    leaves the cache on the sync that reports it. What remains is
 *    a content-free tombstone — event ID, calendar ID, status, and
 *    update time only; no title, description, location, or
 *    attendees — so readers can see THAT the event was cancelled
 *    without the cache becoming a shadow archive of deleted data
 *    (§9.2, §13.3). Tombstones trim on the ordinary calendar
 *    retention schedule (a week past the event's end, §13.2).
 *  - Cached item IDs are composite (`calendarId:eventId`): event
 *    IDs are unique only within their calendar, so keying the
 *    cache by the bare event ID would let two calendars overwrite
 *    — or cancel away — each other's events.
 *  - Which calendars are cached is a full sweep minus named
 *    exclusions (Dec 15, 2026): the collector is collection
 *    only, and collection mirrors EVERY calendar the account
 *    can see — owner, writer, and reader alike — minus the
 *    exclusions the host names in its configuration
 *    (CM_CALENDAR_EXCLUDE_NAMES — calendar names, resolved
 *    against the live calendar list on every pass). The
 *    account's primary calendar is always cached, even if
 *    named in the exclusions. An exclusion naming no calendar
 *    at all (a typo, a rename) is reported on the pass's
 *    outcome and audit-logged by the engine — never a silent
 *    no-op. Andrew's rule that read-only calendars should not
 *    derive travel events lives DOWNSTREAM, in the readers
 *    that consume the cache, not in collection. (This
 *    supersedes the primary-plus-CM_CALENDAR_IDS selection the
 *    module shipped with, whose ID list never carried usable
 *    values live, so only the primary ever synced.)
 *
 * Recording discipline (§10.4): this module never records sync
 * success or failure itself. The account's freshness signals and
 * collation window are one recording per path, owned by the
 * existing choke points (the Durable Object's sync/alarm/read
 * paths, which the mail module's recordings also funnel through)
 * — a second feed recording its own successes would reset the
 * account's failure count and step the window down for pulls it
 * did not pace. Calendar failures surface by throwing to those
 * paths, exactly as a mail failure does.
 *
 * Bounded, fair passes (Dec 15, 2026, §3.2 — Andrew's rule:
 * sync passes carry limits even in rebuild/baseline, and
 * scheduling is fair across accounts and calendars): an
 * account sync pass works at most a capped number of calendars
 * and gives each window fill a capped number of pages; the
 * window listing is applied PAGE BY PAGE with the frontier
 * persisted in the calendar's sync state, so a baseline too
 * large for one pass resumes on the next instead of
 * restarting; and the pass order ROTATES — the store carries
 * the last-worked calendar per account, and the next pass
 * resumes after it, so every selected calendar gets a turn
 * before any calendar gets a second one and no heavy calendar
 * can monopolize or kill a pass. A calendar whose page budget
 * runs out is left in progress — recorded as such, never as a
 * failure — and the pass moves on to the next calendar.
 * (Account-level fairness needs no mechanism here: each
 * account runs in its own Durable Object, so one account's
 * pass can never block another account's.)
 */

import type { CachedItem, FeedId, FeedState } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type {
  CalendarChannelRegistration,
  CalendarFillProgress,
  CalendarFillReason,
  CalendarStateStore,
  CalendarSyncState,
} from '../../store/calendar-state.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';

export const CALENDAR_SCOPES = ['https://www.googleapis.com/auth/calendar.readonly'] as const;

export class SyncTokenGoneError extends Error {
  constructor() {
    super('syncToken is no longer valid (410 Gone): a bounded re-sync is required');
    this.name = 'SyncTokenGoneError';
  }
}

/**
 * Google refuses push channels for some resources outright
 * (reason pushNotSupportedForRequestedResource — imported/ICS
 * feeds are the common case). That is a permanent property of
 * the calendar, not a failure: the calendar is pull-only and
 * stays current because every account sync covers the whole
 * selection. ensureChannels records it and moves on.
 */
export class PushNotSupportedError extends Error {
  constructor() {
    super('push notifications are not supported for this calendar: it is covered by pull sync instead');
    this.name = 'PushNotSupportedError';
  }
}

export interface CalendarEvent {
  /** The event's ID within its calendar (unique per calendar only). */
  id: string;
  calendarId: string;
  status: 'confirmed' | 'cancelled';
  /** Source creation time, epoch ms, when Google reports one. */
  created?: number;
  /** Source last-update time, epoch ms. */
  updated: number;
  start: number;
  end: number;
  /** The event resource as served by Google. Never logged. */
  payload: unknown;
}

export interface CalendarListEntry {
  id: string;
  primary: boolean;
  summary?: string;
  /**
   * The account's access to the calendar ('owner' | 'writer' |
   * 'reader' | 'freeBusyReader'), as Google reports it. The
   * selection never reads this — collection is a sweep — but
   * the coverage surface publishes it: downstream consumers
   * (travel logic, the tracker, status pages) key their own
   * rules off it, Andrew's read-only/travel rule among them.
   */
  accessRole?: string;
}

export interface CalendarClient {
  /** The account's calendars (reader access or better). */
  calendarList(): Promise<CalendarListEntry[]>;
  /** One full incremental pass for a calendar. Throws SyncTokenGoneError on 410. */
  eventsList(
    calendarId: string,
    syncToken: string,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }>;
  /** Bounded full listing over a time window, for the initial baseline and re-sync after 410. */
  eventsListWindow(
    calendarId: string,
    timeMin: number,
    timeMax: number,
  ): Promise<{ events: CalendarEvent[]; nextSyncToken: string }>;
  /**
   * ONE page of the window listing (Dec 15, 2026): the module's
   * bounded fill applies each page as it lands and persists
   * the continuation token, so a baseline too large for one
   * pass resumes on the next. The final page carries
   * nextSyncToken instead of nextPageToken. A 410 (the stored
   * page token was invalidated) throws SyncTokenGoneError.
   * Optional: a client that cannot page is served through
   * eventsListWindow, whose full listing the fill treats as a
   * single page — the REST client pages natively.
   */
  eventsListWindowPage?(
    calendarId: string,
    timeMin: number,
    timeMax: number,
    pageToken?: string,
  ): Promise<{ events: CalendarEvent[]; nextPageToken?: string; nextSyncToken?: string }>;
  /** Register a push channel for a calendar. Returns Google's resource ID and the channel expiry. */
  watch(
    calendarId: string,
    channelId: string,
    address: string,
  ): Promise<{ resourceId: string; expiration: number }>;
  /** Stop a push channel (renewal replacement, revocation). */
  stopChannel(channelId: string, resourceId: string): Promise<void>;
}

export type ChannelRegistration = CalendarChannelRegistration;

export type NotificationVerdict =
  | { action: 'ack-handshake' }
  | { action: 'enqueue-sync'; calendarId: string }
  | { action: 'reject-probing' };

/**
 * The default for each edge of the bounded window sync (the
 * initial baseline and the re-sync after a 410): 30 days. The
 * host configures the two edges separately —
 * CM_CALENDAR_WINDOW_BACK_DAYS / CM_CALENDAR_WINDOW_FORWARD_DAYS
 * (§3.2, Dec 12, 2026) — and the engine passes them in as module
 * deps; absent configuration, each edge is this default, which
 * is the symmetric ±30-day window the module shipped with.
 */
export const CALENDAR_WINDOW_EDGE_DEFAULT_MS = 30 * 24 * 60 * 60 * 1000;

/** Retained for compatibility: the window's edges are configured per edge now (CALENDAR_WINDOW_EDGE_DEFAULT_MS). */
export const RESYNC_WINDOW_MS = CALENDAR_WINDOW_EDGE_DEFAULT_MS;

/** Renew a channel when it has less than this long left to live (channels live at most ~30 days). */
export const CHANNEL_RENEWAL_MARGIN_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * The default per-pass calendar cap (Dec 15, 2026, §3.2): one
 * account sync pass works at most this many calendars, then
 * stops — the rotation cursor carries the frontier to the
 * next pass. The host configures it via
 * CM_CALENDAR_PASS_MAX_CALENDARS; absent configuration, this
 * default is the bound, so no pass is ever unbounded. The
 * default is deliberately small — the pace arithmetic (and
 * how to slow the backfill further via the vars) is in
 * spec §3.2's bounded-passes note.
 */
export const CALENDAR_PASS_MAX_CALENDARS_DEFAULT = 2;

/**
 * The default per-calendar page budget (Dec 15, 2026, §3.2):
 * one pass applies at most this many window-listing pages to
 * a single calendar's fill before moving on, leaving the
 * frontier persisted for the next pass. The host configures
 * it via CM_CALENDAR_FILL_PAGE_BUDGET; absent configuration,
 * this default is the bound. The two defaults are a pair,
 * chosen together against the daily Firestore budget (§3.2).
 */
export const CALENDAR_FILL_PAGE_BUDGET_DEFAULT = 2;

/** The cache key for one event: event IDs are unique per calendar only, so the key is composite. */
export function calendarItemId(calendarId: string, eventId: string): string {
  return `${calendarId}:${eventId}`;
}

/**
 * The content-free tombstone payload for a cancelled event: the
 * fact of the cancellation and nothing else — no title,
 * description, location, or attendees survive (§9.2, §13.3).
 */
export function tombstonePayload(ev: CalendarEvent): {
  id: string;
  calendarId: string;
  status: 'cancelled';
  updated: number;
} {
  return { id: ev.id, calendarId: ev.calendarId, status: 'cancelled', updated: ev.updated };
}

export interface CalendarModuleDeps {
  client: CalendarClient;
  store: TenantStore;
  stateStore: CalendarStateStore;
  coordinator: AccountCoordinator;
  /**
   * Calendar NAMES to leave out of the cache (host configuration,
   * CM_CALENDAR_EXCLUDE_NAMES). Matched against each calendar's
   * summary — trimmed, case-insensitively — on every pass. Any
   * calendar can be excluded except the primary, which never is.
   */
  excludedCalendarNames?: readonly string[];
  /**
   * The calendar IDs this account's collection is limited to
   * (host configuration, CM_ACCOUNT_CALENDAR_INCLUDES —
   * Dec 27, 2026): the account's positive include list. When
   * the host wires a list for the account (an empty list
   * included), the list IS the selection: a calendar is
   * selected exactly when its ID is on the list, the name
   * exclusions and the primary-always-selected guard do not
   * apply, and every calendar the list leaves out reports as
   * not-included. When no list is wired (undefined), the
   * sweep derivation above runs unchanged. Like feedState,
   * the host may pass the list itself or a resolver for it —
   * the engine resolves the account's list from the account
   * record's email, which only an async read can supply.
   */
  includedCalendarIds?: readonly string[] | (() => Promise<readonly string[] | undefined>);
  /**
   * Calendar NAMES the host pre-marks as push-unsupported
   * (CM_CALENDAR_NO_PUSH_NAMES): no watch is ever attempted
   * for them and they report pull-only. This is an override,
   * not the mechanism — the default is learning: a calendar
   * Google refuses a watch for earns a persisted marker in
   * its sync state and is never tried again. Names here are
   * derived per pass and never persisted.
   */
  noPushCalendarNames?: readonly string[];
  /**
   * The calendar feed's configured state (host configuration,
   * CM_CALENDAR_STATE — §19). Coverage reports against it: a
   * feed that is not 'on' collects nothing, so a selected
   * calendar reports 'not-collecting', never 'mirrored'
   * (Dec 15, 2026: a silently-off calendar feed left health
   * claiming every calendar mirrored while sync returned
   * zeros — the coverage surface must not be able to say
   * 'mirrored' for a feed that cannot collect). Defaults to
   * 'on' when the host does not wire it.
   *
   * The host may instead pass a resolver for the ACCOUNT's
   * effective state (the global var composed with the
   * per-account feed map, CM_ACCOUNT_FEEDS — §19): coverage
   * then reports against the state the account's sync paths
   * actually run under, and a feed the account layer keeps
   * off reports 'disabled-by-config' rather than the global
   * 'not-collecting', so the surface names which layer is off.
   */
  feedState?: FeedState | (() => Promise<CalendarFeedView>);
  /**
   * The window sync's back edge, in milliseconds before now
   * (host configuration, CM_CALENDAR_WINDOW_BACK_DAYS). Defaults
   * to CALENDAR_WINDOW_EDGE_DEFAULT_MS.
   */
  windowBackMs?: number;
  /**
   * The window sync's forward edge, in milliseconds after now
   * (host configuration, CM_CALENDAR_WINDOW_FORWARD_DAYS).
   * Defaults to CALENDAR_WINDOW_EDGE_DEFAULT_MS.
   */
  windowForwardMs?: number;
  /**
   * The per-pass calendar cap (host configuration,
   * CM_CALENDAR_PASS_MAX_CALENDARS): one sync pass works at
   * most this many calendars, in rotation order, and leaves
   * the rest for the next pass. Defaults to
   * CALENDAR_PASS_MAX_CALENDARS_DEFAULT.
   */
  passMaxCalendars?: number;
  /**
   * The per-calendar page budget (host configuration,
   * CM_CALENDAR_FILL_PAGE_BUDGET): one pass applies at most
   * this many window-listing pages to one calendar's fill
   * before moving on. Defaults to
   * CALENDAR_FILL_PAGE_BUDGET_DEFAULT.
   */
  fillPageBudget?: number;
  /**
   * The Durable Object mirror's item access for a feed (§11.4):
   * the ONLY source coverage counts are computed from. The
   * health path is a read path — it never reads Firestore, and
   * there is deliberately no fallback to the store here: the
   * host wires this to the coordinator's mirror, always.
   * Access is ids-then-one-item-at-a-time (the mirrorPairs
   * pattern), never a whole-feed payload array: coverage runs
   * inside the account Object, where materializing every
   * mirrored payload at once is the Dec 26, 2026 isolate
   * memory-limit kill.
   */
  mirrorIds: (feed: FeedId) => Promise<string[]>;
  mirrorGet: (feed: FeedId, id: string) => Promise<CachedItem | undefined>;
  now?: () => number;
  /** Channel ID generator; injectable for tests. Defaults to crypto.randomUUID. */
  newChannelId?: () => string;
}

export interface SingleCalendarSync {
  result: SyncResult;
  rebaselined: boolean;
  /** Why the sync went through the window path, when it did. */
  rebaselineReason?: 'initial' | 'sync-token-gone' | 'window-widened';
  /**
   * True when this calendar's window fill is still in progress
   * at the end of the call — its page budget ran out with the
   * frontier persisted, to resume on a later pass. An
   * in-progress fill is NOT a failure and never throws: it is
   * the bounded shape working as designed (Dec 15, 2026).
   */
  fillIncomplete?: boolean;
}

/**
 * A selection fact an operator needs to see (Dec 15, 2026):
 * the configured exclusions are names typed by a human, and a
 * name that resolves to nothing would otherwise fail exactly
 * the way the old ID list did — silently. The include lists
 * (Dec 27, 2026) carry the same discipline in the other
 * direction: a listed ID that resolves to nothing, and a
 * calendar the list leaves out, both report. The module
 * reports these on the sync and channel outcomes; the engine
 * audit-logs them (§8.3 pattern).
 */
export type CalendarSelectionWarning =
  /** The name matched no calendar on the account (misspelled or renamed). */
  | { kind: 'exclusion-unmatched'; name: string }
  /** The name matched the primary calendar, which is always cached: the exclusion was ignored. */
  | { kind: 'primary-exclusion-ignored'; name: string; calendarId: string }
  /**
   * The account is governed by an include list (Dec 27, 2026)
   * and this calendar is not on it: it is excluded by default.
   * This is the new-calendar signal — a calendar that appears
   * on the account (newly created, newly shared) lands here
   * until the operator adds its ID to the account's list.
   */
  | { kind: 'calendar-not-included'; calendarId: string; name: string | null }
  /**
   * The account's include list names an ID that matches no
   * calendar on the account (mistyped, or the calendar was
   * deleted or unshared): the listed entry collects nothing
   * and reports itself rather than failing silently.
   */
  | { kind: 'include-unmatched'; calendarId: string };

export interface CalendarSelection {
  selected: CalendarListEntry[];
  warnings: CalendarSelectionWarning[];
}

/**
 * One calendar's effective status in the cache, for the health
 * surface (Dec 15, 2026 — the first form of the per-calendar
 * coverage signal): every calendar the account can see, with
 * the status the selection gives it. Computed from the live
 * calendar list and the live configuration at read time —
 * never stored — so the surface cannot drift from the rule
 * the sync paths actually apply.
 */
/**
 * A calendar's writability class (Andrew's definition,
 * Dec 15, 2026) — the vocabulary downstream consumers (the
 * travel exclusion switch, item 835) mean by "read-only":
 *
 * - 'writable': the account can write now (owner/writer).
 * - 'shared-read': another person or org shared their
 *   calendar as reader. NOT read-only in the reference
 *   sense — write is grantable there by the owner.
 * - 'reference': TRULY read-only — the account could NEVER
 *   hold write access: subscribed/imported feeds
 *   (`@import.calendar.google.com` — a feed has no owner to
 *   grant anything), resource calendars
 *   (`@resource.calendar.google.com`), and free/busy-only
 *   shares (accessRole freeBusyReader).
 * - 'super-public': Google's own public/browse calendars
 *   (Holidays in United States, Jewish Holidays, and their
 *   kin — `@group.v.calendar.google.com`). Google-curated:
 *   never writable, and no push either — they are covered
 *   by polling by definition, so no watch is ever attempted
 *   for them.
 */
export type CalendarAccessClass = 'writable' | 'shared-read' | 'reference' | 'super-public';

/**
 * Classify a calendar list entry by its writability class.
 * Derived from the access role and the calendar ID's shape —
 * the two signals the list itself carries. An unreported
 * role falls back to the ID patterns (a primary is the
 * account's own, hence writable).
 */
export function classifyCalendar(entry: CalendarListEntry): CalendarAccessClass {
  if (entry.accessRole === 'owner' || entry.accessRole === 'writer') return 'writable';
  const id = entry.id.toLowerCase();
  if (id.endsWith('@group.v.calendar.google.com')) return 'super-public';
  if (entry.accessRole === 'freeBusyReader') return 'reference';
  if (
    id.endsWith('@import.calendar.google.com') ||
    id.endsWith('@resource.calendar.google.com')
  ) {
    return 'reference';
  }
  if (entry.accessRole === 'reader') return 'shared-read';
  return entry.primary ? 'writable' : 'shared-read';
}

/**
 * The calendar feed's effective state for one account, as a
 * resolver reports it to coverage: the composed state plus
 * whether the per-account layer (CM_ACCOUNT_FEEDS) is the one
 * keeping it from 'on'.
 */
export interface CalendarFeedView {
  state: FeedState;
  limitedByAccountConfig?: boolean;
}

export type CalendarCoverageStatus =
  | 'mirrored'
  | 'excluded'
  | 'not-collecting'
  | 'disabled-by-config';

/**
 * The richer per-calendar disposition consumers use when a
 * calendar contributes no events or no push channel. It is
 * deliberately separate from `status`: collection, content,
 * push, and class are different facts, and collapsing them
 * into one word is how a real-but-empty primary or a
 * class-skipped browse calendar gets misread as a coverage
 * hole.
 *
 * - 'collected': selected, collecting, and the cache holds
 *   at least one live event for it.
 * - 'real-but-empty': selected and collecting, a sync state
 *   exists (so a baseline has run), and the cache holds no
 *   live events for it. The calendar is real; it is simply
 *   empty. Valid — not an incident.
 * - 'not-yet-collected': selected and collecting, but no sync
 *   state exists yet, so emptiness is not yet established.
 * - 'skipped-by-class': the calendar's class disposition —
 *   see classDisposition below.
 */
export type CalendarCoverageDisposition =
  | 'collected'
  | 'real-but-empty'
  | 'not-yet-collected'
  | 'excluded'
  | 'not-collecting'
  | 'disabled-by-config';

export type CalendarPushStatus = 'push' | 'polling' | 'skipped-by-class' | 'not-collected';

export type CalendarListState =
  | 'listed'
  | 'no-calendars-listed'
  | 'scope-not-granted'
  | 'disabled-by-config'
  | 'not-collecting';

export interface CalendarCoverageSummary {
  listedCalendarCount: number;
  collectedCalendarCount: number;
  realButEmptyCalendarCount: number;
  /** Calendars whose class disposition is skipped-by-class (super-public or reference). */
  skippedByClassCalendarCount: number;
  disabledByConfigCalendarCount: number;
}

export interface CalendarCoverageEntry {
  calendarId: string;
  /** The calendar's display name, when Google reports one. */
  name: string | null;
  /** The account's access to the calendar, when Google reports it (published for downstream consumers). */
  accessRole: string | null;
  /** The calendar's writability class (see classifyCalendar) — 'reference' is the truly read-only class. */
  accessClass: CalendarAccessClass;
  primary: boolean;
  /**
   * The collection status:
   * 'mirrored' — selected and the feed is collecting.
   * 'excluded' — left out of the selection: by the configured
   * name exclusions, or — for an account governed by an
   * include list (Dec 27, 2026) — by not being on the list
   * (onIncludeList below carries which).
   * 'not-collecting' — selected but the feed is not 'on' at
   * the global layer. 'disabled-by-config' — selected but
   * the account's own per-account feed entry
   * (CM_ACCOUNT_FEEDS) keeps its calendar feed off.
   */
  status: CalendarCoverageStatus;
  /**
   * Whether the account's include list carries this calendar
   * (Dec 27, 2026) — present only when an include list
   * governs the account (see CalendarCoverage.includeList).
   * For a governed account this is the whole selection rule:
   * true collects, false reports 'excluded'. Absent for
   * sweep-governed accounts, whose entries are selected by
   * the name-exclusion derivation instead.
   */
  onIncludeList?: boolean;
  /** The richer disposition (see CalendarCoverageDisposition). */
  coverageStatus?: CalendarCoverageDisposition;
  /**
   * How this calendar's class is treated by consumers that
   * skip whole classes: super-public and reference calendars
   * are 'skipped-by-class'. This does NOT change collection
   * `status` — Catchment still pull-collects a selected
   * super-public calendar and reports it 'mirrored' — it is
   * the attribution a consumer must use when such a calendar
   * contributes nothing downstream: skipped because of its
   * class, never evidence that the account is empty.
   */
  classDisposition?: 'skipped-by-class' | 'included-by-class';
  /**
   * Push coverage, distinct from collection: 'push' (a watch
   * is the coverage path), 'polling' (push unsupported, pull
   * covers it), 'skipped-by-class' (super-public calendars
   * never get a watch attempt), or 'not-collected' (excluded
   * or the feed is not collecting, so neither path covers it).
   */
  pushStatus?: CalendarPushStatus;
  /** Live (non-tombstone) calendar events currently held in the cache for this calendar. */
  cachedEventCount?: number;
  /**
   * The in-progress window fill's frontier (Dec 15, 2026),
   * present only while a fill is running for this calendar:
   * counts and timestamps, never content. It rides alongside
   * coverageStatus without changing its meaning — a calendar
   * mid-baseline still reports 'not-yet-collected' until the
   * fill completes and its sync token lands; this field is
   * how a consumer can see the baseline ADVANCING instead of
   * merely not-yet-done.
   */
  fillProgress?: {
    appliedEvents: number;
    pagesApplied: number;
    startedAt: number;
    updatedAt: number;
  };
  /**
   * True when the calendar is covered by polling only because
   * push is unsupported for it — learned (a persisted refusal
   * marker in its sync state), pre-marked by the host
   * (CM_CALENDAR_NO_PUSH_NAMES), or super-public by class
   * (Google's browse calendars take no push by definition).
   * Always false for an excluded calendar: it is not
   * collected at all. Always false for a not-collecting
   * calendar too: with the feed off there is no polling
   * either — nothing covers it.
   */
  pushUnsupported: boolean;
}

export interface CalendarCoverage {
  calendars: CalendarCoverageEntry[];
  /** Selection warnings from the same computation (unmatched names, the primary guard). */
  warnings: CalendarSelectionWarning[];
  /**
   * The account's effective calendar include list (Dec 27,
   * 2026) — present only when an include list governs the
   * account (CM_ACCOUNT_CALENDAR_INCLUDES names it). The
   * calendars the list leaves out are the entries reporting
   * 'excluded' with onIncludeList false, and each one also
   * rides the warnings above as calendar-not-included, so a
   * consumer can read both the rule and its effect from this
   * one surface. Absent for sweep-governed accounts.
   */
  includeList?: { calendarIds: readonly string[] };
  /** Whether the account's recorded grant carries the calendar scope (§14.4). */
  scopeGranted?: boolean;
  /**
   * The account-level list state, distinct from the mere
   * length of `calendars`: 'no-calendars-listed' is the only
   * genuinely-empty state (Google's list itself came back
   * empty). A scope refusal, a per-account config disablement,
   * and a global off each name themselves instead — none of
   * them is an empty-coverage incident, and consumers (the
   * calendars publisher's alert leg in particular) must key
   * the empty incident on this field, not on a zero-length
   * list alone.
   */
  listState?: CalendarListState;
  /** Counts by disposition, so a consumer need not re-derive the taxonomy from the entries. */
  summary?: CalendarCoverageSummary;
}

export interface CalendarSyncOutcome {
  /** Aggregate over the account's selected calendars. */
  result: SyncResult;
  perCalendar: {
    calendarId: string;
    rebaselined: boolean;
    rebaselineReason?: 'initial' | 'sync-token-gone' | 'window-widened';
    /** This calendar's window fill is still in progress (frontier persisted; not a failure). */
    fillIncomplete?: boolean;
  }[];
  /**
   * True when any worked calendar's window fill is still in
   * progress, or the pass's cap left eligible calendars
   * unworked: the work is bounded, not finished, and a later
   * pass continues it. Never an error signal.
   */
  fillIncomplete?: boolean;
  /** Selection warnings from this pass; absent when every configured exclusion resolved. */
  selectionWarnings?: CalendarSelectionWarning[];
}

export class CalendarModule implements FeedModule {
  readonly id = 'calendar' as const;
  readonly scopes = CALENDAR_SCOPES;
  private readonly now: () => number;
  private readonly newChannelId: () => string;

  constructor(private readonly deps: CalendarModuleDeps) {
    this.now = deps.now ?? Date.now;
    this.newChannelId =
      deps.newChannelId ??
      (() => (globalThis as unknown as { crypto: Crypto }).crypto.randomUUID());
  }

  /**
   * Handle a push notification. The `sync` handshake is acked without
   * parsing; other notifications are verified against the stored
   * channel registration before a sync is enqueued.
   */
  handleNotification(
    headers: { channelId?: string; resourceId?: string; resourceState?: string },
    registration: ChannelRegistration | undefined,
  ): NotificationVerdict {
    if (headers.resourceState === 'sync') {
      return { action: 'ack-handshake' };
    }
    if (
      registration === undefined ||
      headers.channelId !== registration.channelId ||
      headers.resourceId !== registration.resourceId
    ) {
      return { action: 'reject-probing' };
    }
    return { action: 'enqueue-sync', calendarId: registration.calendarId };
  }

  /** The calendars this host caches for an account (see planSelection). */
  selectCalendars(entries: readonly CalendarListEntry[]): CalendarListEntry[] {
    return this.planSelection(entries).selected;
  }

  /**
   * Resolve the account's wired include list, if any: the
   * deps accept the list itself or a resolver for it (the
   * engine's form — the account's list is keyed by an email
   * only the account record can supply). Undefined means no
   * list governs this account.
   */
  private async resolveIncludedIds(): Promise<readonly string[] | undefined> {
    const dep = this.deps.includedCalendarIds;
    return typeof dep === 'function' ? await dep() : dep;
  }

  /**
   * Resolve the selection against one live calendar list.
   *
   * The sweep derivation (Dec 15, 2026): every calendar on
   * the list, minus the configured name exclusions; the
   * primary is always selected — an exclusion naming it is
   * ignored and reported. An exclusion naming no calendar at
   * all is reported as unmatched. Name matching is trimmed
   * and case-insensitive: the list is operator-typed
   * configuration, and a case slip must not silently change
   * the selection.
   *
   * The include-list derivation (Dec 27, 2026): when the
   * caller hands over the account's include list (an empty
   * list included), the list IS the selection — a calendar
   * is selected exactly when its ID is on the list. The name
   * exclusions and the primary guard do not apply: the list
   * is positive and complete, so a second rule second-guessing
   * it would only make the effective selection unreadable.
   * The primary carries no privilege here either — it is
   * collected when listed, like any other calendar. Every
   * calendar the list leaves out reports as not-included
   * (the new-calendar signal: a calendar that appears on the
   * account is excluded by default and visible until the
   * operator lists it), and every listed ID that matches no
   * calendar reports as include-unmatched, so a mistyped or
   * stale ID is a report, never a silent narrowing.
   */
  planSelection(
    entries: readonly CalendarListEntry[],
    includedIds?: readonly string[],
  ): CalendarSelection {
    if (includedIds !== undefined) {
      const wanted = new Set(includedIds);
      const matched = new Set<string>();
      const warnings: CalendarSelectionWarning[] = [];
      const selected: CalendarListEntry[] = [];
      for (const entry of entries) {
        if (wanted.has(entry.id)) {
          matched.add(entry.id);
          selected.push(entry);
        } else {
          warnings.push({
            kind: 'calendar-not-included',
            calendarId: entry.id,
            name: entry.summary ?? null,
          });
        }
      }
      for (const id of includedIds) {
        if (!matched.has(id)) warnings.push({ kind: 'include-unmatched', calendarId: id });
      }
      return { selected, warnings };
    }
    const excluded = new Map<string, string>();
    for (const raw of this.deps.excludedCalendarNames ?? []) {
      const name = raw.trim();
      if (name.length > 0) excluded.set(name.toLowerCase(), name);
    }
    const matched = new Set<string>();
    const warnings: CalendarSelectionWarning[] = [];
    const selected: CalendarListEntry[] = [];
    for (const entry of entries) {
      const key = entry.summary !== undefined ? entry.summary.trim().toLowerCase() : undefined;
      const named = key !== undefined && excluded.has(key);
      if (entry.primary) {
        if (named) {
          matched.add(key);
          warnings.push({
            kind: 'primary-exclusion-ignored',
            name: excluded.get(key)!,
            calendarId: entry.id,
          });
        }
        selected.push(entry);
        continue;
      }
      if (named) {
        matched.add(key!);
        continue;
      }
      selected.push(entry);
    }
    for (const [key, name] of excluded) {
      if (!matched.has(key)) warnings.push({ kind: 'exclusion-unmatched', name });
    }
    return { selected, warnings };
  }

  /** Normalized name key for config name matching (trimmed, case-insensitive). */
  private nameKey(summary: string | undefined): string | undefined {
    return summary !== undefined ? summary.trim().toLowerCase() : undefined;
  }

  /** The host's pre-marked no-push calendar names, normalized (CM_CALENDAR_NO_PUSH_NAMES). */
  private noPushNameSet(): Set<string> {
    const names = new Set<string>();
    for (const raw of this.deps.noPushCalendarNames ?? []) {
      const name = raw.trim();
      if (name.length > 0) names.add(name.toLowerCase());
    }
    return names;
  }

  /**
   * The account's calendar coverage for the health surface:
   * the live calendar list with each calendar's effective
   * status under the current configuration. Read-time only —
   * this lists and plans, it never syncs. A mirrored
   * calendar's pushUnsupported reflects the learned markers
   * in the stored sync states plus the host's pre-marked
   * names, so the published list shows polling calendars as
   * polling.
   */
  async calendarCoverage(ctx: FeedContext): Promise<CalendarCoverage> {
    const entries = await this.deps.client.calendarList();
    const includedIds = await this.resolveIncludedIds();
    const plan = this.planSelection(entries, includedIds);
    const selectedIds = new Set(plan.selected.map((entry) => entry.id));
    const states = await this.deps.stateStore.listCalendarStates(ctx.tenantId, ctx.accountId);
    const stateByCalendar = new Map(states.map((s) => [s.calendarId, s]));
    const learnedNoPush = new Set(
      states.filter((s) => s.pushUnsupported === true).map((s) => s.calendarId),
    );
    const namedNoPush = this.noPushNameSet();
    // Live cached-event counts per calendar (tombstones are
    // not events): the difference between a calendar that is
    // real but empty and one whose contents simply have not
    // been established yet. Counts come from the mirror
    // (§11.4) — this is a read path and never touches
    // Firestore. The enumeration streams one item at a time
    // (mirrorIds + mirrorGet): only each item's id and payload
    // status are read, and no whole-feed payload array is ever
    // held (Dec 26, 2026 — the unbounded enumeration is the
    // isolate memory-limit kill).
    const cachedEventCounts = new Map<string, number>();
    for (const id of await this.deps.mirrorIds('calendar')) {
      const item = await this.deps.mirrorGet('calendar', id);
      if (!item) continue;
      const payload = item.payload as { status?: unknown } | null;
      if (payload !== null && typeof payload === 'object' && payload.status === 'cancelled') continue;
      const entry = entries.find((e) => item.id.startsWith(`${e.id}:`));
      if (entry !== undefined) {
        cachedEventCounts.set(entry.id, (cachedEventCounts.get(entry.id) ?? 0) + 1);
      }
    }
    // The feed-state gate (§19): 'mirrored' is a claim that
    // collection is happening. When the feed is not 'on' the
    // sync paths collect nothing, so a selected calendar is
    // 'not-collecting' — the claim this surface exists to keep
    // honest (Dec 15, 2026). When the host wires the account
    // resolver, the state is the account's EFFECTIVE state and
    // a state the per-account layer set reports
    // 'disabled-by-config' instead, naming the layer that is
    // off (§19, Dec 15, 2026).
    const feedView: CalendarFeedView =
      typeof this.deps.feedState === 'function'
        ? await this.deps.feedState()
        : { state: this.deps.feedState ?? 'on' };
    const collecting = feedView.state === 'on';
    const disabledByConfig = !collecting && feedView.limitedByAccountConfig === true;
    const calendars: CalendarCoverageEntry[] = entries.map((entry) => {
      const selected = selectedIds.has(entry.id);
      const mirrored = selected && collecting;
      const key = this.nameKey(entry.summary);
      const accessClass = classifyCalendar(entry);
      const pushUnsupported =
        mirrored &&
        (learnedNoPush.has(entry.id) ||
          accessClass === 'super-public' ||
          (key !== undefined && namedNoPush.has(key)));
      const cachedEventCount = cachedEventCounts.get(entry.id) ?? 0;
      const state = stateByCalendar.get(entry.id);
      const hasSyncState = state?.syncToken !== undefined;
      const fill = state?.fillInProgress ?? undefined;
      const status: CalendarCoverageStatus = !selected
        ? 'excluded'
        : collecting
          ? 'mirrored'
          : disabledByConfig
            ? 'disabled-by-config'
            : 'not-collecting';
      const coverageStatus: CalendarCoverageDisposition = !selected
        ? 'excluded'
        : disabledByConfig
          ? 'disabled-by-config'
          : !collecting
            ? 'not-collecting'
            : !hasSyncState
              ? 'not-yet-collected'
              : cachedEventCount === 0
                ? 'real-but-empty'
                : 'collected';
      return {
        calendarId: entry.id,
        name: entry.summary ?? null,
        accessRole: entry.accessRole ?? null,
        accessClass,
        primary: entry.primary,
        status,
        ...(includedIds !== undefined ? { onIncludeList: selected } : {}),
        coverageStatus,
        classDisposition:
          accessClass === 'super-public' || accessClass === 'reference'
            ? ('skipped-by-class' as const)
            : ('included-by-class' as const),
        pushStatus: !mirrored
          ? ('not-collected' as const)
          : accessClass === 'super-public'
            ? ('skipped-by-class' as const)
            : pushUnsupported
              ? ('polling' as const)
              : ('push' as const),
        cachedEventCount,
        ...(fill !== undefined
          ? {
              fillProgress: {
                appliedEvents: fill.appliedEvents,
                pagesApplied: fill.pagesApplied,
                startedAt: fill.startedAt,
                updatedAt: fill.updatedAt,
              },
            }
          : {}),
        pushUnsupported,
      };
    });
    return {
      calendars,
      warnings: plan.warnings,
      ...(includedIds !== undefined ? { includeList: { calendarIds: [...includedIds] } } : {}),
      scopeGranted: true,
      listState: disabledByConfig
        ? 'disabled-by-config'
        : !collecting
          ? 'not-collecting'
          : entries.length === 0
            ? 'no-calendars-listed'
            : 'listed',
      summary: {
        listedCalendarCount: calendars.length,
        collectedCalendarCount: calendars.filter((c) => c.status === 'mirrored').length,
        realButEmptyCalendarCount: calendars.filter((c) => c.coverageStatus === 'real-but-empty')
          .length,
        skippedByClassCalendarCount: calendars.filter(
          (c) => c.classDisposition === 'skipped-by-class',
        ).length,
        disabledByConfigCalendarCount: calendars.filter((c) => c.status === 'disabled-by-config')
          .length,
      },
    };
  }

  private toCachedItem(ctx: FeedContext, ev: CalendarEvent): CachedItem {
    return {
      id: calendarItemId(ev.calendarId, ev.id),
      tenantId: ctx.tenantId,
      accountId: ctx.accountId,
      feed: 'calendar',
      ingestionClass: 'google',
      sourceCreatedAt: ev.created ?? ev.start,
      sourceUpdatedAt: ev.updated,
      sourceEndAt: ev.end,
      payload: ev.payload,
    };
  }

  private toTombstoneItem(ctx: FeedContext, ev: CalendarEvent): CachedItem {
    return {
      id: calendarItemId(ev.calendarId, ev.id),
      tenantId: ctx.tenantId,
      accountId: ctx.accountId,
      feed: 'calendar',
      ingestionClass: 'google',
      sourceCreatedAt: ev.created ?? ev.start,
      sourceUpdatedAt: ev.updated,
      sourceEndAt: ev.end,
      payload: tombstonePayload(ev),
    };
  }

  /** Map a finished or in-progress fill slice to a single-calendar outcome. */
  private fillOutcome(slice: {
    result: SyncResult;
    complete: boolean;
    reason: CalendarFillReason;
  }): SingleCalendarSync {
    return {
      result: { ...slice.result, rebaselined: slice.complete },
      rebaselined: slice.complete,
      ...(slice.complete
        ? { rebaselineReason: slice.reason }
        : { fillIncomplete: true }),
    };
  }

  /**
   * Sync one calendar for one account. A window fill already in
   * progress owns the calendar and resumes first — its baseline
   * is not established, and the token it adopts is the fill's
   * to earn. Otherwise, with a stored syncToken the sync is
   * incremental; a 410 (or no stored token) starts a window
   * fill, which adopts the listing's final token when it
   * completes — in this call or a later one, as its page
   * budget allows. State is persisted through the state store
   * inside the coordinator's serialization, so a state write
   * can never interleave with another sync for the account
   * (§7, §8.3).
   */
  async syncCalendar(ctx: FeedContext, calendarId: string): Promise<SingleCalendarSync> {
    const { client, stateStore } = this.deps;
    const state = await stateStore.getCalendarState(ctx.tenantId, ctx.accountId, calendarId);
    const inProgress = this.fillOf(state);
    if (inProgress !== undefined) {
      return this.fillOutcome(await this.fillWindowSlice(ctx, calendarId, state, inProgress.reason));
    }
    if (state?.syncToken !== undefined) {
      try {
        const page = await client.eventsList(calendarId, state.syncToken);
        const result = await this.applyEvents(ctx, calendarId, page, state);
        return { result: { ...result, rebaselined: false }, rebaselined: false };
      } catch (err) {
        if (!(err instanceof SyncTokenGoneError)) throw err;
        return this.fillOutcome(await this.fillWindowSlice(ctx, calendarId, state, 'sync-token-gone'));
      }
    }
    return this.fillOutcome(await this.fillWindowSlice(ctx, calendarId, state, 'initial'));
  }

  /**
   * Run the window-widening catch-up for one calendar (Dec 12,
   * 2026, §3.2) as one bounded fill slice (Dec 15, 2026). The
   * stored token is never discarded: it stays in the record
   * for the fill's whole run, and the fill's completion adopts
   * the window listing's final nextSyncToken — incremental
   * sync continues from that token, so the token chain is
   * preserved across the catch-up. A slice that runs out of
   * page budget leaves the fill in progress (fillIncomplete),
   * to resume on the next cycle — the catch-up is bounded
   * like every other pass, never an unbounded listing.
   */
  async catchUpCalendar(ctx: FeedContext, calendarId: string): Promise<SingleCalendarSync> {
    const state = await this.deps.stateStore.getCalendarState(ctx.tenantId, ctx.accountId, calendarId);
    return this.fillOutcome(await this.fillWindowSlice(ctx, calendarId, state, 'window-widened'));
  }

  /**
   * The window-widening catch-up for one account (Dec 12, 2026,
   * §3.2): one window sync for each calendar holding a stored
   * syncToken, covering the configured window. A calendar with
   * no stored token was never baselined — its first sync takes
   * the window path anyway — so this path leaves it untouched.
   * Per-calendar isolation matches syncAccount: one calendar's
   * failure does not block the others, and the first failure is
   * thrown after the loop, so the caller (the engine) can leave
   * its applied-window record stale and retry the whole
   * catch-up on the next cycle.
   *
   * The catch-up is bounded and rotating like every pass
   * (Dec 15, 2026): at most the per-pass cap of calendars is
   * worked, each through one page-budgeted fill slice, in
   * rotation order. Calendars the cap leaves unworked, and
   * fills still in progress, report fillIncomplete on the
   * outcome — NOT a failure — and the engine leaves its
   * applied-window record stale on that signal too, so the
   * next cycle resumes the catch-up where this one stopped.
   */
  async syncWindowCatchup(ctx: FeedContext): Promise<CalendarSyncOutcome> {
    const states = await this.deps.stateStore.listCalendarStates(ctx.tenantId, ctx.accountId);
    const eligibleIds = states
      .filter((state) => state.syncToken !== undefined)
      .map((state) => state.calendarId);
    const ordered = await this.rotateIds(ctx, eligibleIds);
    const batch = ordered.slice(0, this.passCap());
    const perCalendar: CalendarSyncOutcome['perCalendar'] = [];
    let upserted = 0;
    const tombstonedIds: string[] = [];
    let firstError: unknown;
    let failed = false;
    let incomplete = batch.length < ordered.length;
    for (const calendarId of batch) {
      try {
        const single = await this.catchUpCalendar(ctx, calendarId);
        upserted += single.result.upserted;
        if (single.result.tombstonedIds) tombstonedIds.push(...single.result.tombstonedIds);
        if (single.fillIncomplete === true) incomplete = true;
        perCalendar.push({
          calendarId,
          rebaselined: single.rebaselined,
          ...(single.rebaselineReason !== undefined
            ? { rebaselineReason: single.rebaselineReason }
            : {}),
          ...(single.fillIncomplete === true ? { fillIncomplete: true } : {}),
        });
      } catch (err) {
        if (!failed) {
          firstError = err;
          failed = true;
        }
      }
    }
    if (batch.length > 0) {
      await this.deps.stateStore.putSyncRotation(ctx.tenantId, ctx.accountId, {
        lastWorkedCalendarId: batch[batch.length - 1],
      });
    }
    if (failed) throw firstError;
    return {
      result: {
        feed: 'calendar',
        upserted,
        deleted: 0,
        rebaselined: perCalendar.some((c) => c.rebaselined),
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      },
      perCalendar,
      ...(incomplete ? { fillIncomplete: true } : {}),
    };
  }

  /** The per-pass calendar cap in force (host-configured or the module default). */
  private passCap(): number {
    const cap = this.deps.passMaxCalendars;
    return cap !== undefined && Number.isSafeInteger(cap) && cap >= 1
      ? cap
      : CALENDAR_PASS_MAX_CALENDARS_DEFAULT;
  }

  /** The per-calendar page budget in force (host-configured or the module default). */
  private pageBudget(): number {
    const budget = this.deps.fillPageBudget;
    return budget !== undefined && Number.isSafeInteger(budget) && budget >= 1
      ? budget
      : CALENDAR_FILL_PAGE_BUDGET_DEFAULT;
  }

  /** A stored fill, normalized: a stored null (the explicit clear) is no fill. */
  private fillOf(state: CalendarSyncState | undefined): CalendarFillProgress | undefined {
    return state?.fillInProgress ?? undefined;
  }

  /**
   * Order calendar IDs for a pass under the rotation rule
   * (Dec 15, 2026): the pass resumes AFTER the calendar the
   * last pass worked most recently (wrapping to the head), so
   * every calendar gets a turn before any calendar gets a
   * second one. An absent cursor — or one naming a calendar
   * no longer in the list — starts at the head.
   */
  private async rotateIds(ctx: FeedContext, ids: string[]): Promise<string[]> {
    if (ids.length === 0) return ids;
    const rotation = await this.deps.stateStore.getSyncRotation(ctx.tenantId, ctx.accountId);
    const last = rotation?.lastWorkedCalendarId;
    if (last === undefined) return ids;
    const idx = ids.indexOf(last);
    if (idx < 0) return ids;
    return [...ids.slice(idx + 1), ...ids.slice(0, idx + 1)];
  }

  /**
   * Resolve the complete sync-state record a write persists.
   * Every module state write is built here, so no path can
   * silently drop a sibling field: the channel registration,
   * the learned no-push marker, and an in-progress fill carry
   * forward from the prior state unless the caller replaces
   * them. The syncToken is the exception — it carries only
   * when the caller replaces it or explicitly keeps it,
   * because the fill paths must be able to DROP a dead token:
   * a 410'd cursor left in the record would read as an
   * established baseline on the coverage surface. A fill clear
   * is written as an explicit null (and only when a fill was
   * actually there to clear): the Firestore store patches by
   * field mask, so merely omitting the field would leave the
   * stale frontier in the record.
   */
  private resolveState(
    ctx: FeedContext,
    calendarId: string,
    prior: CalendarSyncState | undefined,
    patch: {
      syncToken?: string;
      keepSyncToken?: boolean;
      channel?: CalendarChannelRegistration;
      dropChannel?: boolean;
      fill?: CalendarFillProgress | null;
      pushUnsupported?: boolean;
    },
  ): CalendarSyncState {
    const channel =
      patch.dropChannel === true ? undefined : (patch.channel ?? prior?.channel);
    const pushUnsupported = patch.pushUnsupported ?? prior?.pushUnsupported;
    const fill = patch.fill !== undefined ? patch.fill : this.fillOf(prior);
    return {
      tenantId: ctx.tenantId,
      accountId: ctx.accountId,
      calendarId,
      ...(patch.syncToken !== undefined
        ? { syncToken: patch.syncToken }
        : patch.keepSyncToken === true && prior?.syncToken !== undefined
          ? { syncToken: prior.syncToken }
          : {}),
      ...(channel !== undefined ? { channel } : {}),
      ...(pushUnsupported !== undefined ? { pushUnsupported } : {}),
      ...(fill !== undefined
        ? { fillInProgress: fill }
        : patch.fill === null && this.fillOf(prior) !== undefined
          ? { fillInProgress: null }
          : {}),
    };
  }

  /**
   * Apply one batch of events under the single-writer chain,
   * then persist the resolved next state in the same
   * serialization — so a frontier never claims pages the cache
   * did not take, and a token never lands ahead of its events.
   */
  private async applyBatch(
    ctx: FeedContext,
    calendarId: string,
    events: CalendarEvent[],
    nextState: CalendarSyncState,
  ): Promise<SyncResult> {
    const { store, stateStore, coordinator } = this.deps;
    return coordinator.serialize(async () => {
      let upserted = 0;
      const tombstonedIds: string[] = [];
      for (const ev of events) {
        if (ev.status === 'cancelled') {
          // Deletion propagation (§9.2): the event's content leaves
          // the cache; a content-free tombstone records the fact.
          const tombstone = this.toTombstoneItem(ctx, ev);
          await store.putItem(ctx.tenantId, tombstone);
          await coordinator.applyChangeLocked({ kind: 'update', item: tombstone });
          tombstonedIds.push(ev.id);
          continue;
        }
        const item = this.toCachedItem(ctx, ev);
        await store.putItem(ctx.tenantId, item);
        await coordinator.applyChangeLocked({ kind: 'update', item });
        upserted++;
      }
      await coordinator.recordTombstonesLocked(tombstonedIds);
      await stateStore.putCalendarState(nextState);
      return {
        feed: 'calendar' as const,
        upserted,
        deleted: 0,
        rebaselined: false,
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      };
    });
  }

  /** Apply one completed listing under the single-writer chain, then persist the adopted token. */
  private async applyEvents(
    ctx: FeedContext,
    calendarId: string,
    page: { events: CalendarEvent[]; nextSyncToken: string },
    priorState: CalendarSyncState | undefined,
  ): Promise<SyncResult> {
    const nextState = this.resolveState(ctx, calendarId, priorState, {
      syncToken: page.nextSyncToken,
      fill: null,
    });
    return this.applyBatch(ctx, calendarId, page.events, nextState);
  }

  /** The configured window bounds for a fill starting now (each edge defaults to 30 days). */
  private windowBounds(): { timeMin: number; timeMax: number } {
    const now = this.now();
    const backMs = this.deps.windowBackMs ?? CALENDAR_WINDOW_EDGE_DEFAULT_MS;
    const forwardMs = this.deps.windowForwardMs ?? CALENDAR_WINDOW_EDGE_DEFAULT_MS;
    return { timeMin: now - backMs, timeMax: now + forwardMs };
  }

  /**
   * Fetch one page of a fill's window listing. The REST client
   * pages natively; a client without the page method is served
   * its full listing as the fill's single (final) page — and a
   * stored continuation such a client cannot use is reported
   * as gone, so the fill restarts its listing through the full
   * call rather than stranding on a token it cannot spend.
   */
  private async fetchWindowPage(
    calendarId: string,
    fill: CalendarFillProgress,
  ): Promise<{ events: CalendarEvent[]; nextPageToken?: string; nextSyncToken?: string }> {
    const { client } = this.deps;
    if (client.eventsListWindowPage !== undefined) {
      return client.eventsListWindowPage(calendarId, fill.timeMin, fill.timeMax, fill.nextPageToken);
    }
    if (fill.nextPageToken !== undefined) throw new SyncTokenGoneError();
    const full = await client.eventsListWindow(calendarId, fill.timeMin, fill.timeMax);
    return { events: full.events, nextSyncToken: full.nextSyncToken };
  }

  /**
   * Run one bounded slice of a calendar's window fill
   * (Dec 15, 2026): apply up to the page budget of pages,
   * persisting the frontier after EACH page, and adopt the
   * listing's nextSyncToken only when the final page lands.
   * A fill that already exists resumes from its persisted
   * frontier — same frozen window, same reason; a new fill
   * starts over the configured window around now. Either way
   * the listing is bounded: this is the initial baseline, the
   * re-sync after a 410, and the window-widening catch-up,
   * and none of them lists unbounded ever again.
   *
   * While a fill runs, the record's syncToken follows the
   * fill's reason: a window-widened fill KEEPS the prior token
   * (it is still valid; the chain must survive the catch-up),
   * while an initial or sync-token-gone fill carries none —
   * the token is dead or never existed, and leaving it in the
   * record would let coverage claim a baseline that is not
   * established.
   *
   * A 410 from a page fetch means Google invalidated the
   * stored page token: the fill restarts its listing over a
   * fresh window (counts reset; the reason and the original
   * start are kept — it is the same baseline, re-listed), at
   * most once per slice; a second 410 surfaces as the real
   * error it is. Budget exhaustion is not an error at all:
   * the slice returns complete=false with the frontier
   * persisted, and the next pass resumes it.
   */
  private async fillWindowSlice(
    ctx: FeedContext,
    calendarId: string,
    priorState: CalendarSyncState | undefined,
    reason: CalendarFillReason,
  ): Promise<{
    result: SyncResult;
    complete: boolean;
    reason: CalendarFillReason;
    /** The latest persisted state, when this slice wrote any. */
    state: CalendarSyncState | undefined;
  }> {
    const budget = this.pageBudget();
    let state = priorState;
    let fill = this.fillOf(state);
    if (fill === undefined) {
      const now = this.now();
      fill = {
        ...this.windowBounds(),
        appliedEvents: 0,
        pagesApplied: 0,
        startedAt: now,
        updatedAt: now,
        reason,
      };
    }
    const fillReason = fill.reason;
    let upserted = 0;
    const tombstonedIds: string[] = [];
    let pagesThisSlice = 0;
    let restarted = false;
    for (;;) {
      if (pagesThisSlice >= budget) break;
      let page: { events: CalendarEvent[]; nextPageToken?: string; nextSyncToken?: string };
      try {
        page = await this.fetchWindowPage(calendarId, fill);
      } catch (err) {
        if (err instanceof SyncTokenGoneError && !restarted) {
          restarted = true;
          pagesThisSlice++;
          fill = {
            ...this.windowBounds(),
            appliedEvents: 0,
            pagesApplied: 0,
            startedAt: fill.startedAt,
            updatedAt: this.now(),
            reason: fill.reason,
          };
          continue;
        }
        throw err;
      }
      pagesThisSlice++;
      const isFinal = page.nextSyncToken !== undefined;
      const nextFill: CalendarFillProgress | null = isFinal
        ? null
        : {
            ...fill,
            ...(page.nextPageToken !== undefined ? { nextPageToken: page.nextPageToken } : {}),
            appliedEvents: fill.appliedEvents + page.events.length,
            pagesApplied: fill.pagesApplied + 1,
            updatedAt: this.now(),
          };
      const nextState = this.resolveState(ctx, calendarId, state, {
        ...(isFinal
          ? { syncToken: page.nextSyncToken! }
          : { keepSyncToken: fillReason === 'window-widened' }),
        fill: nextFill,
      });
      const applied = await this.applyBatch(ctx, calendarId, page.events, nextState);
      state = nextState;
      upserted += applied.upserted;
      if (applied.tombstonedIds) tombstonedIds.push(...applied.tombstonedIds);
      if (isFinal) {
        return {
          result: {
            feed: 'calendar',
            upserted,
            deleted: 0,
            rebaselined: false,
            ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
          },
          complete: true,
          reason: fillReason,
          state,
        };
      }
      fill = nextFill!;
    }
    return {
      result: {
        feed: 'calendar',
        upserted,
        deleted: 0,
        rebaselined: false,
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      },
      complete: false,
      reason: fillReason,
      // A slice whose only fetch was a 410 restart wrote no
      // state; the record then still holds whatever it held,
      // and the next pass re-attempts the listing.
      state,
    };
  }

  /**
   * Sync the account's selected calendars — a bounded, rotating
   * slice of them (Dec 15, 2026). The pass works at most the
   * per-pass cap of calendars, starting after the calendar the
   * last pass worked most recently (the persisted rotation
   * cursor), and records the last calendar it worked as the
   * new cursor — spent turns count even when a calendar fails,
   * so a failing calendar cannot hold the head of the list
   * hostage either. Calendars the cap leaves unworked are not
   * an error and not in perCalendar: their turn comes on a
   * later pass, and the outcome's fillIncomplete names the
   * pass as bounded-not-finished when any work remains (an
   * unworked calendar, or a worked calendar whose fill is
   * still in progress).
   *
   * Calendars are isolated from each other: one calendar's
   * failure (an unshare mid-flight, a per-calendar refusal)
   * does not block the others — their results still land — and
   * the first failure is thrown after the loop so the caller's
   * failure recording sees the pull as failed (§10.4, and the
   * Dec 11, 2026 leg-isolation pattern). The aggregate result's
   * `rebaselined` is true when any calendar re-baselined; the
   * engine audit-logs each one from perCalendar (§8.3).
   */
  async syncAccount(ctx: FeedContext): Promise<CalendarSyncOutcome> {
    const plan = this.planSelection(
      await this.deps.client.calendarList(),
      await this.resolveIncludedIds(),
    );
    const byId = new Map(plan.selected.map((entry) => [entry.id, entry]));
    const ordered = await this.rotateIds(
      ctx,
      plan.selected.map((entry) => entry.id),
    );
    const batch = ordered
      .slice(0, this.passCap())
      .map((id) => byId.get(id))
      .filter((entry): entry is CalendarListEntry => entry !== undefined);
    const perCalendar: CalendarSyncOutcome['perCalendar'] = [];
    let upserted = 0;
    const tombstonedIds: string[] = [];
    let firstError: unknown;
    let failed = false;
    let incomplete = batch.length < ordered.length;
    for (const calendar of batch) {
      try {
        const single = await this.syncCalendar(ctx, calendar.id);
        upserted += single.result.upserted;
        if (single.result.tombstonedIds) tombstonedIds.push(...single.result.tombstonedIds);
        if (single.fillIncomplete === true) incomplete = true;
        perCalendar.push({
          calendarId: calendar.id,
          rebaselined: single.rebaselined,
          ...(single.rebaselineReason !== undefined
            ? { rebaselineReason: single.rebaselineReason }
            : {}),
          ...(single.fillIncomplete === true ? { fillIncomplete: true } : {}),
        });
      } catch (err) {
        if (!failed) {
          firstError = err;
          failed = true;
        }
      }
    }
    if (batch.length > 0) {
      await this.deps.stateStore.putSyncRotation(ctx.tenantId, ctx.accountId, {
        lastWorkedCalendarId: batch[batch.length - 1]!.id,
      });
    }
    if (failed) throw firstError;
    return {
      result: {
        feed: 'calendar',
        upserted,
        deleted: 0,
        rebaselined: perCalendar.some((c) => c.rebaselined),
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      },
      perCalendar,
      ...(incomplete ? { fillIncomplete: true } : {}),
      ...(plan.warnings.length > 0 ? { selectionWarnings: plan.warnings } : {}),
    };
  }

  /**
   * Register or renew the push channel for every selected
   * calendar. Runs in the reconciliation leg (hourly, ungated —
   * channels must not expire, §10.5): a channel inside its
   * renewal margin is replaced (old channel stopped best-effort,
   * new one registered and persisted); a healthy channel is left
   * alone. Per-calendar isolation matches syncAccount: one
   * calendar's failure does not block the others, and the first
   * failure is thrown after the loop for the caller's recording.
   * A calendar Google refuses push for (PushNotSupportedError)
   * is NOT a failure: it is recorded in `pullOnly` and skipped —
   * the full sweep selects imported/ICS feeds that can never
   * hold a channel, and one such calendar must not fail the
   * account's whole pass (Dec 15, 2026: it did — 8 consecutive
   * failures on the first swept account). The refusal is
   * LEARNED: a marker is persisted in the calendar's sync
   * state, and later passes skip the watch attempt entirely —
   * push support is a stable property of the calendar, so
   * there is no re-probing. The host can also pre-mark
   * calendars by name (noPushCalendarNames); those are
   * skipped the same way but never persisted.
   */
  async ensureChannels(
    ctx: FeedContext,
    webhookAddress: string,
  ): Promise<{
    registered: string[];
    renewed: string[];
    kept: string[];
    pullOnly?: string[];
    selectionWarnings?: CalendarSelectionWarning[];
  }> {
    const { client, stateStore } = this.deps;
    const plan = this.planSelection(await client.calendarList(), await this.resolveIncludedIds());
    const calendars = plan.selected;
    const namedNoPush = this.noPushNameSet();
    const registered: string[] = [];
    const renewed: string[] = [];
    const kept: string[] = [];
    const pullOnly: string[] = [];
    let firstError: unknown;
    let failed = false;
    for (const calendar of calendars) {
      let state: CalendarSyncState | undefined;
      try {
        state = await stateStore.getCalendarState(ctx.tenantId, ctx.accountId, calendar.id);
        // No-push calendars — learned (persisted marker) or
        // pre-marked by name — never get a watch attempt.
        const nameKey = this.nameKey(calendar.summary);
        if (
          state?.pushUnsupported === true ||
          classifyCalendar(calendar) === 'super-public' ||
          (nameKey !== undefined && namedNoPush.has(nameKey))
        ) {
          pullOnly.push(calendar.id);
          continue;
        }
        const channel = state?.channel;
        if (channel !== undefined && channel.expiration - this.now() > CHANNEL_RENEWAL_MARGIN_MS) {
          kept.push(calendar.id);
          continue;
        }
        if (channel !== undefined) {
          // Best effort: a stop failure must not block the
          // replacement — the old channel expires on its own.
          await client.stopChannel(channel.channelId, channel.resourceId).catch(() => undefined);
        }
        const channelId = this.newChannelId();
        const watch = await client.watch(calendar.id, channelId, webhookAddress);
        await stateStore.putCalendarState(
          this.resolveState(ctx, calendar.id, state, {
            keepSyncToken: true,
            channel: {
              channelId,
              resourceId: watch.resourceId,
              calendarId: calendar.id,
              expiration: watch.expiration,
            },
          }),
        );
        (channel !== undefined ? renewed : registered).push(calendar.id);
      } catch (err) {
        if (err instanceof PushNotSupportedError) {
          // Learn it: persist the marker (keeping the sync
          // cursor; the dead registration is dropped) so no
          // later pass ever attempts a watch for this
          // calendar again.
          await stateStore.putCalendarState(
            this.resolveState(ctx, calendar.id, state, {
              keepSyncToken: true,
              dropChannel: true,
              pushUnsupported: true,
            }),
          );
          pullOnly.push(calendar.id);
          continue;
        }
        if (!failed) {
          firstError = err;
          failed = true;
        }
      }
    }
    if (failed) throw firstError;
    return {
      registered,
      renewed,
      kept,
      ...(pullOnly.length > 0 ? { pullOnly } : {}),
      ...(plan.warnings.length > 0 ? { selectionWarnings: plan.warnings } : {}),
    };
  }

  /**
   * Stop every channel held for the account and clear the stored
   * calendar state (revocation path, §9.4). Best effort by
   * construction: revocation proceeds regardless of any single
   * channel's stop outcome, so this never throws.
   */
  async stopChannels(ctx: FeedContext): Promise<void> {
    const { client, stateStore } = this.deps;
    const states = await stateStore.listCalendarStates(ctx.tenantId, ctx.accountId);
    for (const state of states) {
      if (state.channel !== undefined) {
        await client.stopChannel(state.channel.channelId, state.channel.resourceId).catch(() => undefined);
      }
      await stateStore.deleteCalendarState(ctx.tenantId, ctx.accountId, state.calendarId);
    }
  }

  /**
   * Stop every live channel but KEEP the stored sync state
   * (feed-state 'off', §19): the channel registration is dropped
   * — the record is rewritten carrying only its syncToken — so
   * a later return to 'on' resumes from the stored token where
   * Google still honors it, rather than from a cleared state.
   * Best effort per channel, like stopChannels: a stop failure
   * never blocks the rest, and the registration is dropped
   * regardless — a channel Google still holds expires on its
   * own, and a late notification on it resolves against a
   * registration that no longer exists (probing, §8.2).
   */
  async stopChannelsKeepingState(ctx: FeedContext): Promise<void> {
    const { client, stateStore } = this.deps;
    const states = await stateStore.listCalendarStates(ctx.tenantId, ctx.accountId);
    for (const state of states) {
      if (state.channel === undefined) continue;
      await client.stopChannel(state.channel.channelId, state.channel.resourceId).catch(() => undefined);
      await stateStore.deleteCalendarState(ctx.tenantId, ctx.accountId, state.calendarId);
      if (state.syncToken !== undefined) {
        await stateStore.putCalendarState({
          tenantId: state.tenantId,
          accountId: state.accountId,
          calendarId: state.calendarId,
          syncToken: state.syncToken,
        });
      }
    }
  }
}
