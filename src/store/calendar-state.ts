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

/** Everything the sync path persists for one calendar of one account. */
export interface CalendarSyncState {
  tenantId: TenantId;
  accountId: AccountId;
  calendarId: string;
  /** The per-calendar incremental-sync cursor; absent before the first sync. */
  syncToken?: string;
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
}
