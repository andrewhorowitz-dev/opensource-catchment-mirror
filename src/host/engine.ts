/**
 * The per-account sync engine: the assembly the Durable Object runs.
 *
 * One engine per tenant-account. It wires the vault (§14.1/§14.3),
 * the tenant-scoped store (§14.2), the real Gmail client, and the
 * Phase 0 mail module + coordinator together. All sync execution
 * happens inside the account's Durable Object (single-writer), and
 * all cache writes go through both the durable store and the
 * coordinator's hot window — the read contract serves the window,
 * the store is the durable record (§7).
 */

import { AccountCoordinator } from '../core/coordinator.js';
import { BURST_THRESHOLD } from '../core/queue.js';
import { effectiveLimitMs, shouldTrim, validateHostPolicy, type RetentionPolicy } from '../core/retention.js';
import type { AccountId, TenantId } from '../core/types.js';
import type { AuditLog } from '../auth/audit.js';
import type { AccountRegistry } from '../auth/oauth.js';
import { TokenVault } from '../auth/token-vault.js';
import type { TenantStore } from '../store/firestore.js';
import type { SyncResult } from '../feeds/types.js';
import { MailModule } from '../feeds/mail/mail.js';
import { RestGmailClient } from '../google/gmail-rest.js';
import type { GoogleOAuthClient } from '../auth/oauth.js';
import { topicName, type CollectorConfig } from './config.js';

/** The store bundle the engine needs (Firestore impl or in-memory). */
export interface EngineStores {
  tenantStore: TenantStore;
  audit: AuditLog;
  registry: AccountRegistry;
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
  /** Apply the mail retention trim on its own. Chunked at BURST_THRESHOLD. */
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
}): AccountEngine {
  const { cfg, tenantId, accountId, coordinator, stores, vault, retentionPolicy } = deps;
  // §13.1, wired live (Compliance C-F3): the module does not run on
  // an invalid policy. The collector's declared policy is the
  // effective mail limit (module default unless the host overrode
  // it) plus any host-declared feeds — validated against the
  // system-max ceilings at engine construction, so a bad policy
  // fails loudly at startup, never silently at trim time.
  validateHostPolicy({ mail: effectiveLimitMs(retentionPolicy, 'mail'), ...retentionPolicy });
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
  const ctx = { tenantId, accountId };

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
    const items = await stores.tenantStore.listByAccount(tenantId, accountId, 'mail');
    const now = Date.now();
    const doomed = items.filter((item) => shouldTrim(item, retentionPolicy, now));
    let trimmed = 0;
    // Chunked under the anti-starvation rule (§12): no single pass
    // deletes more than BURST_THRESHOLD items.
    for (let i = 0; i < doomed.length; i += BURST_THRESHOLD) {
      const slice = doomed.slice(i, i + BURST_THRESHOLD);
      for (const item of slice) {
        if (await stores.tenantStore.deleteItem(tenantId, 'mail', item.id)) trimmed++;
        await coordinator.applyChangeLocked({ kind: 'delete', item });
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
