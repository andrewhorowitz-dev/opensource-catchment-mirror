/**
 * Per-calendar sync state (spec §3.2, Phase 2).
 *
 * Calendar sync state is per CALENDAR, not per account: each
 * calendar carries its own syncToken (Google's incremental-sync
 * cursor) and its own push-channel registration. The state lives
 * in the durable store (Firestore in production) behind this
 * tenant-scoped interface — the same mechanical isolation rule as
 * every other store (§14.2): every method takes a tenantId and
 * addresses only that tenant's records, and the Firestore
 * implementation additionally verifies each record's tenant field
 * before trusting it.
 *
 * Channel registrations double as the webhook's resolution table:
 * a notification arrives carrying only a channel ID, and
 * findByChannelId resolves it to the stored registration (tenant,
 * account, calendar, resource ID) — context is always re-resolved
 * against stored registrations, never taken from notification
 * fields (§8.2).
 */

import type { AccountId, FeedState, TenantId } from '../core/types.js';

/** One calendar's push-channel registration (§3.2, §8.2). */
export interface CalendarChannelRegistration {
  /** High-entropy channel ID — a bearer secret (§8.2). Never logged raw. */
  channelId: string;
  /** Google's resource ID for the watched calendar. */
  resourceId: string;
  calendarId: string;
  /** Epoch ms when the channel expires (TTL at most ~30 days, §3.2). */
  expiration: number;
  /**
   * The highest X-Goog-Message-Number processed on this channel
   * (request-ID audit item 5, Dec 21, 2026). Google numbers each
   * channel's notifications in sequence, so a delivery at or below
   * this mark is a replay of one already acted on and is acked
   * without a stamp. The mark lives on the registration because
   * the sequence is per-channel: a re-registered channel starts a
   * new sequence, and its fresh registration carries no mark.
   */
  lastMessageNumber?: number;
}

/**
 * The calendar window sync's edges, in whole days (spec §3.2):
 * how far back and how far forward a window sync lists. The
 * configured edges come from the host vars; the APPLIED edges
 * (below) are what an account's token-holding calendars were
 * last caught up to.
 */
export interface CalendarWindowEdges {
  backDays: number;
  forwardDays: number;
}

/** Why a window fill is running: the baseline it is establishing. */
export type CalendarFillReason = 'initial' | 'sync-token-gone' | 'window-widened';

/**
 * An in-progress window fill (Dec 15, 2026, §3.2): a window
 * listing too large for one pass is applied page by page, and
 * the frontier persists here so the next pass resumes where
 * this one stopped instead of restarting the listing. The
 * window bounds are frozen at the fill's start — a resumed
 * fill lists the SAME window it began, never a drifting one.
 * The Google page token is a listing cursor, in the same
 * custody class as the syncToken beside it. The fill's
 * nextSyncToken is adopted (and this record cleared) only
 * when the listing completes: a calendar with a fill in
 * progress has NOT established its baseline, whatever events
 * the cache already holds for it.
 */
export interface CalendarFillProgress {
  /** The frozen window the listing is walking, epoch ms. */
  timeMin: number;
  timeMax: number;
  /** Google's continuation token for the next page; absent before the first page lands. */
  nextPageToken?: string;
  /** Events applied so far by this fill (upserts and tombstones). */
  appliedEvents: number;
  /** Pages applied so far by this fill. */
  pagesApplied: number;
  /** Epoch ms when the fill began (a 410 restart of the listing keeps the original start). */
  startedAt: number;
  /** Epoch ms of the most recent page application. */
  updatedAt: number;
  /** The baseline this fill is establishing. */
  reason: CalendarFillReason;
}

/**
 * The account's sync rotation cursor (Dec 15, 2026, §3.2):
 * the calendar the last sync pass worked most recently.
 * Passes are bounded, so the next pass resumes AFTER this
 * calendar (wrapping) — every selected calendar gets a turn
 * before any calendar gets a second one. Account-level, like
 * the applied feed state and window edges; it lives with
 * those records and never appears in listCalendarStates.
 */
export interface CalendarSyncRotation {
  lastWorkedCalendarId?: string;
}

/** Everything the sync path persists for one calendar of one account. */
export interface CalendarSyncState {
  tenantId: TenantId;
  accountId: AccountId;
  calendarId: string;
  /** The per-calendar incremental-sync cursor; absent before the first sync. */
  syncToken?: string;
  /**
   * The in-progress window fill, when one is running (see
   * CalendarFillProgress). `null` is the explicit clear: the
   * Firestore store writes through an update mask that only
   * touches named fields, so a completed fill is cleared by
   * writing null, never by omitting the field. Readers treat
   * null exactly as absent.
   */
  fillInProgress?: CalendarFillProgress | null;
  /** The live push-channel registration, when one is registered. */
  channel?: CalendarChannelRegistration;
  /**
   * Learned no-push marker (Dec 15, 2026): Google refused a
   * watch for this calendar (pushNotSupportedForRequestedResource).
   * Once set, channel registration is never attempted again —
   * push support is treated as a stable property of the
   * calendar — and the calendar is covered by pull sync only.
   * Its absence means nothing: support is presumed until a
   * refusal teaches otherwise (or the host pre-marks the
   * calendar by name in CM_CALENDAR_NO_PUSH_NAMES, which is
   * derived per pass and never persisted).
   */
  pushUnsupported?: boolean;
}

export interface CalendarStateStore {
  getCalendarState(
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): Promise<CalendarSyncState | undefined>;
  putCalendarState(state: CalendarSyncState): Promise<void>;
  /** All calendar states held for one account. Never crosses tenants or accounts. */
  listCalendarStates(tenantId: TenantId, accountId: AccountId): Promise<CalendarSyncState[]>;
  /**
   * Resolve a webhook channel ID to its stored registration,
   * within one tenant. Returns undefined for an unknown channel —
   * the caller treats that as probing (§8.2).
   */
  findByChannelId(
    tenantId: TenantId,
    channelId: string,
  ): Promise<{ accountId: AccountId; state: CalendarSyncState } | undefined>;
  deleteCalendarState(tenantId: TenantId, accountId: AccountId, calendarId: string): Promise<boolean>;
  /** Delete every calendar state held for one account (revocation purge, §9.4). */
  purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number>;
  /**
   * The last-applied calendar feed state for one account
   * (Dec 12, 2026, §19): the engine compares it against the
   * configured CM_CALENDAR_STATE var on every cycle and runs
   * the difference's transition actions once, then updates the
   * record. Absent means the feed has run under its default
   * ('off') since before the record existed. The record lives
   * in this store, alongside the per-calendar sync state — it
   * is account-level, not per-calendar, and never appears in
   * listCalendarStates.
   */
  getAppliedFeedState(tenantId: TenantId, accountId: AccountId): Promise<FeedState | undefined>;
  /** Persist the last-applied calendar feed state (see getAppliedFeedState). */
  putAppliedFeedState(tenantId: TenantId, accountId: AccountId, state: FeedState): Promise<void>;
  /**
   * The last-applied calendar window edges for one account
   * (Dec 12, 2026, §3.2): the engine compares them against the
   * configured CM_CALENDAR_WINDOW_* edges on every cycle and,
   * when either edge has widened, runs one catch-up window sync
   * per token-holding calendar before updating the record —
   * the same applied-record discipline as the feed state above.
   * The edges live in the SAME account-level record as the
   * applied feed state (fields on the calendarFeedStates doc),
   * never in listCalendarStates. Absent means no window was
   * ever recorded for the account: the engine reads it as the
   * module's default edges, the window every pre-record token
   * was issued under.
   */
  getAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
  ): Promise<CalendarWindowEdges | undefined>;
  /** Persist the last-applied calendar window edges (see getAppliedCalendarWindow). */
  putAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
    edges: CalendarWindowEdges,
  ): Promise<void>;
  /**
   * The account's sync rotation cursor (see
   * CalendarSyncRotation): which calendar the last bounded
   * sync pass worked most recently, so the next pass can
   * resume after it. Absent means no pass has recorded one
   * yet — the next pass starts at the head of the list.
   */
  getSyncRotation(tenantId: TenantId, accountId: AccountId): Promise<CalendarSyncRotation | undefined>;
  /** Persist the account's sync rotation cursor (see getSyncRotation). */
  putSyncRotation(tenantId: TenantId, accountId: AccountId, rotation: CalendarSyncRotation): Promise<void>;
}

/**
 * The store document ID for one calendar state. Calendar IDs are
 * email-shaped or opaque Google IDs; they never contain '/' or
 * ':' in practice, but the ID is encoded anyway so the document
 * key can never escape its collection: base64url of the calendar
 * ID, prefixed by the account (`sub`) it belongs to.
 */
export function calendarStateDocId(accountId: AccountId, calendarId: string): string {
  let bin = '';
  for (const b of new TextEncoder().encode(calendarId)) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${accountId}:${b64}`;
}

/** The Firestore document path a calendar state would occupy. Exported so the scoping rule is itself testable. */
export function calendarStatePath(tenantId: TenantId, accountId: AccountId, calendarId: string): string {
  return `tenants/${tenantId}/calendarStates/${calendarStateDocId(accountId, calendarId)}`;
}

/**
 * The Firestore document path of an account's applied
 * calendar feed-state record (§19). A sibling collection, not
 * a pseudo-calendar inside calendarStates: the record is
 * account-level, and listCalendarStates must never see it.
 * The accountId (a Google `sub`) is the document ID, as in the
 * sibling stores' account-keyed records.
 */
export function calendarFeedStatePath(tenantId: TenantId, accountId: AccountId): string {
  return `tenants/${tenantId}/calendarFeedStates/${accountId}`;
}

/** In-memory CalendarStateStore, for tests and local development. */
export class InMemoryCalendarStateStore implements CalendarStateStore {
  private readonly data = new Map<string, CalendarSyncState>();
  private readonly appliedFeedStates = new Map<string, FeedState>();
  private readonly appliedWindows = new Map<string, CalendarWindowEdges>();
  private readonly syncRotations = new Map<string, CalendarSyncRotation>();

  private key(tenantId: TenantId, accountId: AccountId, calendarId: string): string {
    return calendarStatePath(tenantId, accountId, calendarId);
  }

  async getCalendarState(
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): Promise<CalendarSyncState | undefined> {
    return this.data.get(this.key(tenantId, accountId, calendarId));
  }

  async putCalendarState(state: CalendarSyncState): Promise<void> {
    this.data.set(this.key(state.tenantId, state.accountId, state.calendarId), { ...state });
  }

  async listCalendarStates(tenantId: TenantId, accountId: AccountId): Promise<CalendarSyncState[]> {
    return [...this.data.values()].filter((s) => s.tenantId === tenantId && s.accountId === accountId);
  }

  async findByChannelId(
    tenantId: TenantId,
    channelId: string,
  ): Promise<{ accountId: AccountId; state: CalendarSyncState } | undefined> {
    for (const state of this.data.values()) {
      if (state.tenantId !== tenantId) continue;
      if (state.channel?.channelId === channelId) return { accountId: state.accountId, state };
    }
    return undefined;
  }

  async deleteCalendarState(
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): Promise<boolean> {
    return this.data.delete(this.key(tenantId, accountId, calendarId));
  }

  async purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number> {
    const states = await this.listCalendarStates(tenantId, accountId);
    for (const state of states) {
      await this.deleteCalendarState(tenantId, accountId, state.calendarId);
    }
    this.appliedFeedStates.delete(calendarFeedStatePath(tenantId, accountId));
    this.appliedWindows.delete(calendarFeedStatePath(tenantId, accountId));
    this.syncRotations.delete(calendarFeedStatePath(tenantId, accountId));
    return states.length;
  }

  async getAppliedFeedState(tenantId: TenantId, accountId: AccountId): Promise<FeedState | undefined> {
    return this.appliedFeedStates.get(calendarFeedStatePath(tenantId, accountId));
  }

  async putAppliedFeedState(tenantId: TenantId, accountId: AccountId, state: FeedState): Promise<void> {
    this.appliedFeedStates.set(calendarFeedStatePath(tenantId, accountId), state);
  }

  async getAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
  ): Promise<CalendarWindowEdges | undefined> {
    const edges = this.appliedWindows.get(calendarFeedStatePath(tenantId, accountId));
    return edges ? { ...edges } : undefined;
  }

  async putAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
    edges: CalendarWindowEdges,
  ): Promise<void> {
    this.appliedWindows.set(calendarFeedStatePath(tenantId, accountId), { ...edges });
  }

  async getSyncRotation(tenantId: TenantId, accountId: AccountId): Promise<CalendarSyncRotation | undefined> {
    const rotation = this.syncRotations.get(calendarFeedStatePath(tenantId, accountId));
    return rotation ? { ...rotation } : undefined;
  }

  async putSyncRotation(tenantId: TenantId, accountId: AccountId, rotation: CalendarSyncRotation): Promise<void> {
    this.syncRotations.set(calendarFeedStatePath(tenantId, accountId), { ...rotation });
  }
}
