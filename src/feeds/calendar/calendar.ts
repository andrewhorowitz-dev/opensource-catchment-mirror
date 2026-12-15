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
 */

import type { CachedItem, FeedState } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type {
  CalendarChannelRegistration,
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
  now?: () => number;
  /** Channel ID generator; injectable for tests. Defaults to crypto.randomUUID. */
  newChannelId?: () => string;
}

export interface SingleCalendarSync {
  result: SyncResult;
  rebaselined: boolean;
  /** Why the sync went through the window path, when it did. */
  rebaselineReason?: 'initial' | 'sync-token-gone' | 'window-widened';
}

/**
 * A selection fact an operator needs to see (Dec 15, 2026):
 * the configured exclusions are names typed by a human, and a
 * name that resolves to nothing would otherwise fail exactly
 * the way the old ID list did — silently. The module reports
 * these on the sync and channel outcomes; the engine
 * audit-logs them (§8.3 pattern).
 */
export type CalendarSelectionWarning =
  /** The name matched no calendar on the account (misspelled or renamed). */
  | { kind: 'exclusion-unmatched'; name: string }
  /** The name matched the primary calendar, which is always cached: the exclusion was ignored. */
  | { kind: 'primary-exclusion-ignored'; name: string; calendarId: string };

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
   * 'excluded' — left out by the configured name exclusions.
   * 'not-collecting' — selected but the feed is not 'on' at
   * the global layer. 'disabled-by-config' — selected but
   * the account's own per-account feed entry
   * (CM_ACCOUNT_FEEDS) keeps its calendar feed off.
   */
  status: CalendarCoverageStatus;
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
  }[];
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
   * Resolve the selection against one live calendar list
   * (Dec 15, 2026): every calendar on the list, minus the
   * configured name exclusions; the primary is always
   * selected — an exclusion naming it is ignored and
   * reported. An exclusion naming no calendar at all is
   * reported as unmatched. Name matching is trimmed and
   * case-insensitive: the list is operator-typed
   * configuration, and a case slip must not silently change
   * the selection.
   */
  planSelection(entries: readonly CalendarListEntry[]): CalendarSelection {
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
    const plan = this.planSelection(entries);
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
    // been established yet.
    const cachedItems = await this.deps.store.listByAccount(ctx.tenantId, ctx.accountId, 'calendar');
    const cachedEventCounts = new Map<string, number>();
    for (const item of cachedItems) {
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
      const hasSyncState = stateByCalendar.get(entry.id)?.syncToken !== undefined;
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
        pushUnsupported,
      };
    });
    return {
      calendars,
      warnings: plan.warnings,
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

  /**
   * Sync one calendar for one account. With a stored syncToken the
   * sync is incremental; a 410 (or no stored token) takes the
   * bounded window path and adopts its final token. The token is
   * persisted through the state store inside the coordinator's
   * serialization, so a token write can never interleave with
   * another sync for the account (§7, §8.3).
   */
  async syncCalendar(ctx: FeedContext, calendarId: string): Promise<SingleCalendarSync> {
    const { client, stateStore } = this.deps;
    const state = await stateStore.getCalendarState(ctx.tenantId, ctx.accountId, calendarId);
    let page: { events: CalendarEvent[]; nextSyncToken: string };
    let rebaselined = false;
    let rebaselineReason: SingleCalendarSync['rebaselineReason'];
    if (state?.syncToken !== undefined) {
      try {
        page = await client.eventsList(calendarId, state.syncToken);
      } catch (err) {
        if (!(err instanceof SyncTokenGoneError)) throw err;
        page = await this.windowSync(calendarId);
        rebaselined = true;
        rebaselineReason = 'sync-token-gone';
      }
    } else {
      page = await this.windowSync(calendarId);
      rebaselined = true;
      rebaselineReason = 'initial';
    }
    const result = await this.applyEvents(ctx, calendarId, page, state);
    return {
      result: { ...result, rebaselined },
      rebaselined,
      ...(rebaselineReason !== undefined ? { rebaselineReason } : {}),
    };
  }

  /**
   * Force the bounded window sync for one calendar, whatever
   * token it holds (the window-widening catch-up, Dec 12, 2026,
   * §3.2). The stored token is never discarded: the window
   * page is applied through the same path as a baseline or a
   * 410 re-sync, which adopts the window sync's final
   * nextSyncToken — incremental sync continues from that token,
   * so the token chain is preserved across the catch-up.
   */
  async catchUpCalendar(ctx: FeedContext, calendarId: string): Promise<SingleCalendarSync> {
    const state = await this.deps.stateStore.getCalendarState(ctx.tenantId, ctx.accountId, calendarId);
    const page = await this.windowSync(calendarId);
    const result = await this.applyEvents(ctx, calendarId, page, state);
    return {
      result: { ...result, rebaselined: true },
      rebaselined: true,
      rebaselineReason: 'window-widened',
    };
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
   */
  async syncWindowCatchup(ctx: FeedContext): Promise<CalendarSyncOutcome> {
    const states = await this.deps.stateStore.listCalendarStates(ctx.tenantId, ctx.accountId);
    const perCalendar: CalendarSyncOutcome['perCalendar'] = [];
    let upserted = 0;
    const tombstonedIds: string[] = [];
    let firstError: unknown;
    let failed = false;
    for (const state of states) {
      if (state.syncToken === undefined) continue;
      try {
        const single = await this.catchUpCalendar(ctx, state.calendarId);
        upserted += single.result.upserted;
        if (single.result.tombstonedIds) tombstonedIds.push(...single.result.tombstonedIds);
        perCalendar.push({
          calendarId: state.calendarId,
          rebaselined: true,
          rebaselineReason: 'window-widened',
        });
      } catch (err) {
        if (!failed) {
          firstError = err;
          failed = true;
        }
      }
    }
    if (failed) throw firstError;
    return {
      result: {
        feed: 'calendar',
        upserted,
        deleted: 0,
        rebaselined: perCalendar.length > 0,
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      },
      perCalendar,
    };
  }

  /**
   * The bounded window listing over the configured window around
   * now (each edge defaults to 30 days), never a full-history
   * sync. Both window paths — the initial baseline and the
   * re-sync after a 410 — come through here, so both honor the
   * configured edges.
   */
  private async windowSync(calendarId: string): Promise<{ events: CalendarEvent[]; nextSyncToken: string }> {
    const now = this.now();
    const backMs = this.deps.windowBackMs ?? CALENDAR_WINDOW_EDGE_DEFAULT_MS;
    const forwardMs = this.deps.windowForwardMs ?? CALENDAR_WINDOW_EDGE_DEFAULT_MS;
    return this.deps.client.eventsListWindow(calendarId, now - backMs, now + forwardMs);
  }

  /** Apply one calendar page under the single-writer chain, then persist the adopted token. */
  private async applyEvents(
    ctx: FeedContext,
    calendarId: string,
    page: { events: CalendarEvent[]; nextSyncToken: string },
    priorState: CalendarSyncState | undefined,
  ): Promise<SyncResult> {
    const { store, stateStore, coordinator } = this.deps;
    return coordinator.serialize(async () => {
      let upserted = 0;
      const tombstonedIds: string[] = [];
      for (const ev of page.events) {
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
      await stateStore.putCalendarState({
        tenantId: ctx.tenantId,
        accountId: ctx.accountId,
        calendarId,
        ...(priorState?.channel !== undefined ? { channel: priorState.channel } : {}),
        syncToken: page.nextSyncToken,
      });
      return {
        feed: 'calendar' as const,
        upserted,
        deleted: 0,
        rebaselined: false,
        ...(tombstonedIds.length > 0 ? { tombstonedIds } : {}),
      };
    });
  }

  /**
   * Sync every selected calendar for the account. Calendars are
   * isolated from each other: one calendar's failure (an unshare
   * mid-flight, a per-calendar refusal) does not block the others —
   * their results still land — and the first failure is thrown
   * after the loop so the caller's failure recording sees the
   * pull as failed (§10.4, and the Dec 11, 2026 leg-isolation
   * pattern). The aggregate result's `rebaselined` is true when
   * any calendar re-baselined; the engine audit-logs each one
   * from perCalendar (§8.3).
   */
  async syncAccount(ctx: FeedContext): Promise<CalendarSyncOutcome> {
    const plan = this.planSelection(await this.deps.client.calendarList());
    const calendars = plan.selected;
    const perCalendar: CalendarSyncOutcome['perCalendar'] = [];
    let upserted = 0;
    const tombstonedIds: string[] = [];
    let firstError: unknown;
    let failed = false;
    for (const calendar of calendars) {
      try {
        const single = await this.syncCalendar(ctx, calendar.id);
        upserted += single.result.upserted;
        if (single.result.tombstonedIds) tombstonedIds.push(...single.result.tombstonedIds);
        perCalendar.push({
          calendarId: calendar.id,
          rebaselined: single.rebaselined,
          ...(single.rebaselineReason !== undefined
            ? { rebaselineReason: single.rebaselineReason }
            : {}),
        });
      } catch (err) {
        if (!failed) {
          firstError = err;
          failed = true;
        }
      }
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
    const plan = this.planSelection(await client.calendarList());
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
        await stateStore.putCalendarState({
          tenantId: ctx.tenantId,
          accountId: ctx.accountId,
          calendarId: calendar.id,
          ...(state?.syncToken !== undefined ? { syncToken: state.syncToken } : {}),
          channel: {
            channelId,
            resourceId: watch.resourceId,
            calendarId: calendar.id,
            expiration: watch.expiration,
          },
        });
        (channel !== undefined ? renewed : registered).push(calendar.id);
      } catch (err) {
        if (err instanceof PushNotSupportedError) {
          // Learn it: persist the marker (keeping the sync
          // cursor; the dead registration is dropped) so no
          // later pass ever attempts a watch for this
          // calendar again.
          await stateStore.putCalendarState({
            tenantId: ctx.tenantId,
            accountId: ctx.accountId,
            calendarId: calendar.id,
            ...(state?.syncToken !== undefined ? { syncToken: state.syncToken } : {}),
            pushUnsupported: true,
          });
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
