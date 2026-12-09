/**
 * The health surface (spec §10, §15.2).
 *
 * Per app/feed section: up/down, last seen, errors — and, as the
 * primary signal per feed, the AGE OF LAST SUCCESSFUL SYNC with an
 * explicit freshness verdict. A feed is never rendered healthy on
 * "no errors" alone: the verdict comes from the freshness contract.
 *
 * Standing rule: processing times are NOT measured anywhere in this
 * system. This payload contains no durations, no latencies, no
 * timing metrics — only state, timestamps of last success/failure,
 * counts, and error classes.
 *
 * Health also carries the §5.2 precondition monitor: the authorized-
 * user count for the OAuth client (every authorizing user must be
 * Andrew; an unknown identity is a same-day surface event), and
 * revocation/purge status (§9.4).
 */

import { computeFreshness, type FreshnessVerdict } from '../core/freshness.js';
import type { TombstoneRecord } from '../core/coordinator.js';
import type { AccountId, TenantId } from '../core/types.js';
import type { AccountRegistry } from '../auth/oauth.js';

export interface AccountHealth {
  accountId: AccountId;
  email: string;
  status: 'pending' | 'bound' | 'revoked';
  /** True when the bind was confirmed as a shared account (§4). */
  sharedAccount?: boolean;
  freshness: FreshnessVerdict;
  lastSuccessfulSyncAt: number | null;
  lastFailedSyncAt: number | null;
  consecutiveFailures: number;
  /**
   * The account's most recent tombstones — source message IDs a
   * sync found permanently gone at fetch (404) and treated as
   * deleted — present only when the log is non-empty. IDs only,
   * never content: this is what makes a poisoned ID identifiable
   * (it was visible on no surface during the Dec 3, 2026 block).
   */
  recentTombstones?: TombstoneRecord[];
  /**
   * TEMPORARY diagnostic (Nov 30, 2026): the sanitized description
   * of the account's most recent sync failure, present only while
   * the CM_DEBUG_SYNC_ERRORS gate is on. Removed with the
   * diagnostic.
   */
  debug?: string;
}

export interface CollectorHealth {
  tenantId: TenantId;
  /** Ingestion epoch (§13.4): false = the cache is closed. */
  ingestionEnabled: boolean;
  accounts: AccountHealth[];
  /**
   * §5.2 monitor: total accounts that have authorized this OAuth
   * client (bound + pending). Must equal the operator's own accounts;
   * `unknownIdentities` lists any bound account whose email is not on
   * the operator's known list — the §5.4 response trigger.
   */
  authorizedUserCount: number;
  unknownIdentities: AccountId[];
}

export interface HealthDeps {
  registry: AccountRegistry;
  tenantId: TenantId;
  ingestionEnabled: boolean;
  /** Emails of the operator's own accounts (the §5.2 known set). */
  knownEmails: readonly string[];
  /** TEMPORARY diagnostic gate: pass the probe's `debug` through only while on. */
  debugSyncErrors?: boolean;
  /** Per-account DO health probe. */
  probe: (tenantId: TenantId, accountId: AccountId) => Promise<{
    freshness: FreshnessVerdict;
    lastSuccessfulSyncAt: number | null;
    lastFailedSyncAt: number | null;
    consecutiveFailures: number;
    recentTombstones?: TombstoneRecord[];
    debug?: string;
  }>;
}

export async function buildHealth(deps: HealthDeps): Promise<CollectorHealth> {
  const accounts = await deps.registry.listAccounts(deps.tenantId);
  const known = new Set(deps.knownEmails.map((e) => e.toLowerCase()));
  const out: AccountHealth[] = [];
  const unknownIdentities: AccountId[] = [];
  let authorizedUserCount = 0;

  for (const account of accounts) {
    if (account.status === 'bound' || account.status === 'pending') authorizedUserCount++;
    if (account.status === 'bound' && !known.has(account.email.toLowerCase())) {
      unknownIdentities.push(account.accountId);
    }
    let probeResult: Awaited<ReturnType<HealthDeps['probe']>> | null = null;
    try {
      probeResult = await deps.probe(deps.tenantId, account.accountId);
    } catch {
      probeResult = null;
    }
    if (probeResult) {
      out.push({
        accountId: account.accountId,
        email: account.email,
        status: account.status,
        ...(account.sharedAccount !== undefined ? { sharedAccount: account.sharedAccount } : {}),
        freshness: probeResult.freshness,
        lastSuccessfulSyncAt: probeResult.lastSuccessfulSyncAt,
        lastFailedSyncAt: probeResult.lastFailedSyncAt,
        consecutiveFailures: probeResult.consecutiveFailures,
        ...(probeResult.recentTombstones !== undefined && probeResult.recentTombstones.length > 0
          ? { recentTombstones: probeResult.recentTombstones }
          : {}),
        ...(deps.debugSyncErrors && typeof probeResult.debug === 'string'
          ? { debug: probeResult.debug }
          : {}),
      });
    } else {
      // A probe failure is itself a health signal: never-synced reads
      // as stale/unknown, never as healthy (§10.2).
      out.push({
        accountId: account.accountId,
        email: account.email,
        status: account.status,
        ...(account.sharedAccount !== undefined ? { sharedAccount: account.sharedAccount } : {}),
        freshness: computeFreshness(
          {
            lastSuccessfulSyncAt: null,
            lastFailedSyncAt: null,
            consecutiveFailures: 0,
            apiHealthy: false,
            connectionState: account.status === 'revoked' ? 'revoked' : 'unknown',
            expectedCadenceMs: 15 * 60 * 1000,
          },
          Date.now(),
        ),
        lastSuccessfulSyncAt: null,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
      });
    }
  }

  return {
    tenantId: deps.tenantId,
    ingestionEnabled: deps.ingestionEnabled,
    accounts: out,
    authorizedUserCount,
    unknownIdentities,
  };
}
