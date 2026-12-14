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
import type { CollationLogEntry, TombstoneRecord } from '../core/coordinator.js';
import type { AccountStreamStats } from '../core/stream-stats.js';

export type { AccountStreamStats } from '../core/stream-stats.js';
import type { LastSyncError } from '../core/sync-error.js';
import type { AccountId, TenantId } from '../core/types.js';
import type { AccountRegistry } from '../auth/oauth.js';
import type { ConfigIssue, ConfigValidation } from './config.js';

/**
 * The collation scheduler state as carried on the health surface
 * (§10.5): the account's current pull window, when the next pull
 * is due, its manual-hold flag, the notification markers (the
 * earliest pending arrival, the most recent arrival, the most
 * recent pull — the probe interval's anchors), and the most
 * recent window transitions. Codes, counts, and timestamps
 * only — a window that keeps climbing is visible here, which is
 * the point of logging every change.
 */
export interface AccountCollationHealth {
  windowMs: number;
  nextPullAt: number;
  manualHold: boolean;
  pendingNotificationAt: number | null;
  lastNotificationAt: number | null;
  lastPullAt: number | null;
  log: CollationLogEntry[];
}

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
   * The account's most recent sync failure as a class marker
   * (§10.6) — present when a failure has recorded one. Class,
   * machine code, and timestamp only, never a message: this is
   * what lets the reader surface answer "what's the error?"
   * The record is the most recent failure's and survives later
   * successes, so a recovered failure stays identifiable.
   */
  lastSyncError?: LastSyncError;
  /**
   * The account's collation scheduler state (§10.5) — present
   * when the probe reports it: the current pull window, the
   * manual-hold state, the notification markers, and the recent
   * window transition log.
   */
  collation?: AccountCollationHealth;
  /**
   * The account's stream counters (§11.2) — present when the
   * probe reports them: per feed, the followers open now, the
   * streams served, the terminal dones by reason, and the
   * reconnect offers by reason. Counts only — no client IDs, no
   * token material, no content: the surface discloses that
   * streams happened and how they ended, nothing about who held
   * them or what they carried.
   */
  streams?: AccountStreamStats;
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
   * the effective gate is on — the CM_DEBUG_SYNC_ERRORS switch, or
   * the account's auto-debug (Dec 14, 2026). Removed with the
   * diagnostic.
   */
  debug?: string;
}

/**
 * The config-coherence verdict as carried on the health surface
 * (Dec 14, 2026): WHICH effective config is live (the
 * fingerprint — a hash, never values), the hard failures sync
 * is refusing on, and the soft warnings. Invariant names and
 * relational details only, like everything else on this
 * surface: the operator can see that a rule is broken and
 * which, never a config dump.
 */
export interface ConfigHealth {
  fingerprint: string;
  hardFailures: ConfigIssue[];
  warnings: ConfigIssue[];
}

export interface CollectorHealth {
  tenantId: TenantId;
  /** Ingestion epoch (§13.4): false = the cache is closed. */
  ingestionEnabled: boolean;
  /** Config coherence — present when the host wires the validation in. */
  config?: ConfigHealth;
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
  /**
   * TEMPORARY diagnostic gate: pass the probe's `debug` through
   * while the operator switch is on — or whenever the probe
   * marked the field `debugAuto` (the account's own auto-debug
   * opened its gate, Dec 14, 2026).
   */
  debugSyncErrors?: boolean;
  /** The config-coherence validation of the effective config, when computed. */
  configValidation?: ConfigValidation;
  /** Per-account DO health probe. */
  probe: (tenantId: TenantId, accountId: AccountId) => Promise<{
    freshness: FreshnessVerdict;
    lastSuccessfulSyncAt: number | null;
    lastFailedSyncAt: number | null;
    consecutiveFailures: number;
    lastSyncError?: LastSyncError | null;
    collation?: AccountCollationHealth;
    streams?: AccountStreamStats;
    recentTombstones?: TombstoneRecord[];
    debug?: string;
    debugAuto?: boolean;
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
        ...(probeResult.lastSyncError ? { lastSyncError: probeResult.lastSyncError } : {}),
        ...(probeResult.collation !== undefined ? { collation: probeResult.collation } : {}),
        ...(probeResult.streams !== undefined ? { streams: probeResult.streams } : {}),
        ...(probeResult.recentTombstones !== undefined && probeResult.recentTombstones.length > 0
          ? { recentTombstones: probeResult.recentTombstones }
          : {}),
        ...((deps.debugSyncErrors || probeResult.debugAuto === true) &&
        typeof probeResult.debug === 'string'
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
    ...(deps.configValidation
      ? {
          config: {
            fingerprint: deps.configValidation.fingerprint,
            hardFailures: deps.configValidation.hard,
            warnings: deps.configValidation.soft,
          },
        }
      : {}),
    accounts: out,
    authorizedUserCount,
    unknownIdentities,
  };
}
