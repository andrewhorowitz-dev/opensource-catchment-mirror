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

import type { AccountId, TenantId } from '../core/types.js';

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

/** Everything the sync path persists for one calendar of one account. */
export interface CalendarSyncState {
  tenantId: TenantId;
  accountId: AccountId;
  calendarId: string;
  /** The per-calendar incremental-sync cursor; absent before the first sync. */
  syncToken?: string;
  /** The live push-channel registration, when one is registered. */
  channel?: CalendarChannelRegistration;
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

/** In-memory CalendarStateStore, for tests and local development. */
export class InMemoryCalendarStateStore implements CalendarStateStore {
  private readonly data = new Map<string, CalendarSyncState>();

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
    return states.length;
  }
}
