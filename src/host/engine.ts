/**
 * The per-account sync engine: the assembly the Durable Object runs.
 *
 * One engine per tenant-account. It wires the vault (§14.1/§14.3),
 * the tenant-scoped store (§14.2), the real Gmail and Calendar
 * clients, and the feed modules + coordinator together. All sync
 * execution happens inside the account's Durable Object
 * (single-writer), and all cache writes go through both the
 * durable store and the coordinator's hot window — the read
 * contract serves the window, the store is the durable record (§7).
 */

import { AccountCoordinator } from '../core/coordinator.js';
import { BURST_THRESHOLD } from '../core/queue.js';
import { effectiveLimitMs, shouldTrim, validateHostPolicy, type RetentionPolicy } from '../core/retention.js';
import type { AccountId, FeedId, TenantId } from '../core/types.js';
import type { AuditLog } from '../auth/audit.js';
import type { AccountRegistry } from '../auth/oauth.js';
import { TokenVault } from '../auth/token-vault.js';
import type { TenantStore } from '../store/firestore.js';
import type { CalendarStateStore } from '../store/calendar-state.js';
import type { SyncResult } from '../feeds/types.js';
import { MailModule } from '../feeds/mail/mail.js';
import { CalendarModule } from '../feeds/calendar/calendar.js';
import { RestGmailClient } from '../google/gmail-rest.js';
import { RestCalendarClient } from '../google/calendar-rest.js';
import type { GoogleOAuthClient } from '../auth/oauth.js';
import { calendarWebhookAddress, topicName, type CollectorConfig } from './config.js';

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
  /** Run one incremental mail sync (or a bounded re-baseline on 404). */
  syncMail(): Promise<{ upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] }>;
  /**
   * Operator cursor re-baseline to now (fresh-start resume): adopt
   * the mailbox's current profile historyId as the sync cursor
   * without listing or fetching any messages, so the next sync
   * requests only mail that arrives afterwards. Audit-logged as a
   * re-baseline (§8.3), like every cursor re-baseline.
   */
  rebaselineCursorToNow(): Promise<{ historyId: string }>;
  /** Register/renew the INBOX watch if it is near expiry (§3.1). */
  ensureWatch(): Promise<void>;
  /** Stop the Gmail watch (revocation path). */
  stopWatch(): Promise<void>;
  /**
   * Run one calendar sync over the account's selected calendars
   * (Phase 2, §3.2): incremental per calendar from its stored
   * syncToken, bounded window re-sync on 410. A no-op returning
   * zeroes when the calendar feed is not enabled for the account
   * (the bind's feed list governs, §4/§14.4).
   */
  syncCalendar(): Promise<{ upserted: number; deleted: number; rebaselined: boolean; tombstonedIds?: string[] }>;
  /**
   * Register/renew the calendar push channels if any is missing
   * or inside its renewal margin (§3.2). Runs in the hourly
   * reconciliation leg, ungated. No-op when the feed is disabled.
   */
  ensureCalendarChannels(): Promise<void>;
  /** Stop the calendar push channels and clear their state (revocation path). Never throws. */
  stopCalendarChannels(): Promise<void>;
  /**
   * Hourly reconciliation (§10.3): renew the watch if needed, sync,
   * then apply the retention trim. Returns a small factual summary
   * (counts only — never content, never timing).
   */
  reconcile(): Promise<{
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
  const gmail = new RestGmailClient({
    accessToken: () => vault.getAccessToken(tenantId, accountId),
    pullBatchSize: cfg.pullBatchSize,
    pullMaxRecords: cfg.pullMaxRecords,
    subBatchPauseMs: cfg.pullSubBatchPauseMs,
    timeoutMs: cfg.httpTimeoutMs,
    ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
  });
  const mail = new MailModule({
    client: gmail,
    store: stores.tenantStore,
    coordinator,
    topicName: topicName(cfg),
    maxPullWindowMs: cfg.cursorMaxAgeMs,
  });
  const calendarClient = new RestCalendarClient({
    accessToken: () => vault.getAccessToken(tenantId, accountId),
    timeoutMs: cfg.httpTimeoutMs,
    ...(deps.calendarFetchFn ? { fetchFn: deps.calendarFetchFn } : {}),
  });
  const calendar = new CalendarModule({
    client: calendarClient,
    store: stores.tenantStore,
    stateStore: stores.calendarStateStore,
    coordinator,
    extraCalendarIds: cfg.calendarIds,
  });
  const ctx = { tenantId, accountId };

  /**
   * Whether the calendar feed is enabled for this account. The
   * bind's feed list governs (§4): a bind enables mail only, a
   * re-consent enables nothing new, and the calendar feed is
   * switched on per account by the /feeds/enable operator route
   * (§14.4, §19) —
   * until then every calendar entry point below is a no-op, so a
   * deployment carrying this code changes nothing for accounts
   * that have not been enabled.
   */
  async function calendarEnabled(): Promise<boolean> {
    const record = await stores.registry.getAccount(tenantId, accountId);
    return record?.feeds.includes('calendar') ?? false;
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
      const items = await stores.tenantStore.listByAccount(tenantId, accountId, feed);
      const doomed = items.filter((item) => shouldTrim(item, retentionPolicy, now));
      // Chunked under the anti-starvation rule (§12): no single pass
      // deletes more than BURST_THRESHOLD items.
      for (let i = 0; i < doomed.length; i += BURST_THRESHOLD) {
        const slice = doomed.slice(i, i + BURST_THRESHOLD);
        for (const item of slice) {
          if (await stores.tenantStore.deleteItem(tenantId, feed, item.id)) trimmed++;
          await coordinator.applyChangeLocked({ kind: 'delete', item });
        }
      }
    }
    return trimmed;
  }

  return {
    tenantId,
    accountId,
    coordinator,
    async syncMail() {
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
      await mail.ensureWatch();
    },
    async syncCalendar() {
      if (!(await calendarEnabled())) {
        return { upserted: 0, deleted: 0, rebaselined: false };
      }
      const outcome = await calendar.syncAccount(ctx);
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
      return outcome.result;
    },
    async ensureCalendarChannels() {
      if (!(await calendarEnabled())) return;
      await calendar.ensureChannels(ctx, calendarWebhookAddress(cfg));
    },
    async stopCalendarChannels() {
      await calendar.stopChannels(ctx);
    },
    async trimRetention() {
      return coordinator.serialize(() => trimRetention());
    },
    async reconcile() {
      await mail.ensureWatch();
      const result = await mail.sync(ctx);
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
    },
  };
}
