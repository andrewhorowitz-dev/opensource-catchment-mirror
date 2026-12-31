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
import type {
  BufferStatsView, MirrorView,
  CollationLogEntry,
  SyncPauseState,
  TombstoneRecord,
  UsageView,
} from '../core/coordinator.js';

export type { BufferStatsView, MirrorView, SyncPauseState, UsageView } from '../core/coordinator.js';
import type { AccountStreamStats } from '../core/stream-stats.js';
import type { PullGateView } from '../core/pull-gate.js';

export type { PullGateView } from '../core/pull-gate.js';

export type { AccountStreamStats } from '../core/stream-stats.js';
import type { LastSyncError } from '../core/sync-error.js';
import type { AccountId, FeedState, TenantId } from '../core/types.js';
import type { AccountRegistry } from '../auth/oauth.js';
import type { CalendarCoverage } from '../feeds/calendar/calendar.js';
import type { ConfigIssue, ConfigValidation, EffectiveFeedState } from './config.js';

export type { CalendarCoverage } from '../feeds/calendar/calendar.js';

/**
 * The collation scheduler state as carried on the health surface
 * (§10.5): the account's current pull window, when the next pull
 * is due, its manual-hold flag, the notification markers (the
 * earliest pending arrival, the most recent arrival, the most
 * recent pull — the probe interval's anchor), and the most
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

/**
 * The account's config-coherence state as carried on the health
 * surface (§10.5): the verdict the account Object's sync gate
 * acts on, served from the Object's cached config-state record.
 * `cachedFingerprint` is the fingerprint the standing verdict
 * was stored under (null when the probe found the cache cold);
 * `currentFingerprint` is what the effective config hashes to
 * now; `changed` is true when the probe itself found the two
 * apart and refreshed the cache — a var change or a deploy made
 * visible, and the signal the deploy verification checks key
 * on. Invariant names and relational details only, never
 * values, like everything on this surface.
 */
export interface AccountConfigHealth {
  cachedFingerprint: string | null;
  currentFingerprint: string;
  changed: boolean;
  hardFailures: ConfigIssue[];
  warnings: ConfigIssue[];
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
   * The account's hard-class pause (§10.7) — present only while
   * a pause stands: the failure class, the code that engaged
   * it, and the incident start. While it stands, no pull runs
   * for the account; resume is the operator's manual action
   * only. This is the state the publisher's alert leg fires on.
   */
  pause?: SyncPauseState;
  /**
   * The account's self-counted Firestore usage for the current
   * UTC day (§10.7) — present when the probe reports it: the
   * day's reads and writes against the configured budget, with
   * the headroom warning once reads cross 80% of the budget.
   * Counts only, like everything on this surface.
   */
  usage?: UsageView;
  /**
   * The account's buffer hit/miss counters (§11.3) — present
   * when the probe reports them: per feed, today's requests
   * served entirely from the recent-events buffer, requests
   * that fell through to a durable read, and fills triggered.
   * The served-vs-fall-through ratio beside the usage section
   * is the buffer's justification, readable at a glance.
   */
  bufferStats?: BufferStatsView;
  /**
   * The mirror section (§11.4) — present when the probe reports
   * it: per feed, what the Durable Object mirror holds (item
   * count, coverage start, last write-through, last rebuild,
   * the verification verdict, backfill signals) plus the
   * rebuild record. Read from Object state only.
   */
  mirror?: MirrorView;
  /**
   * The account's per-feed pull-gate records (Dec 15, 2026) —
   * present when the probe reports them: per feed, the last
   * attempt / success / failure timestamps, the failure marker
   * (class/code only), the consecutive-failure count, and the
   * next-retry time the probe cadence enforces. Read from the
   * account Object's own state — the same record the gate
   * consults — so the discipline and its evidence are one thing.
   */
  pulls?: PullGateView;
  /**
   * The account's config-coherence state (§10.5) — present when
   * the probe reports it: the cached verdict's fingerprint, the
   * effective config's current fingerprint, whether the probe
   * found them apart (and refreshed the cache), and the
   * verdict's hard failures and warnings.
   */
  config?: AccountConfigHealth;
  /**
   * The account's EFFECTIVE per-feed states (§19, Dec 15,
   * 2026) — present when the probe reports them: for each feed
   * the state this account's sync paths actually run under
   * (the global var composed with the account's CM_ACCOUNT_FEEDS
   * entry and, for calendar, its scope grant), with the layer
   * that set it when it is not an unimpeded 'on' — 'global',
   * 'account', or 'scope'. This is the per-account companion to
   * the deployment-wide states on the config section: an
   * account whose calendar is off says WHICH layer turned it
   * off, so a config-off feed is never misread as a failure.
   */
  feeds?: { mail: EffectiveFeedState; calendar: EffectiveFeedState };
  /**
   * The account's calendar coverage (Dec 15, 2026) — present
   * when the probe reports it: every calendar the account can
   * see — name, Google calendar ID, accessRole, primary flag,
   * and its effective status under the live configuration
   * (mirrored / excluded / not-collecting / disabled-by-config),
   * its richer disposition (collected / real-but-empty /
   * skipped-by-class attribution / push status / cached-event
   * count), and the account-level listState that separates a
   * genuinely empty list from a scope refusal or a config
   * disablement — computed at read time from the live calendar
   * list, plus the selection warnings from the same
   * computation. No event content. This is the published
   * derived calendar list for fleet consumers (travel logic,
   * the tracker, status pages read it rather than re-deriving
   * the selection), and the per-calendar signal whose absence
   * let the Family/Logistics coverage hole sit behind green
   * account freshness (board item 833, first form).
   */
  calendars?: CalendarCoverage;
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
  /**
   * The effective per-feed states (§19) the deployment is
   * running under — the same values the sync gates consult.
   * Present when the host wires them in. A feed that is not
   * 'on' collects nothing; until this field existed, a
   * switched-off (or unparseable) calendar feed was invisible
   * here while the coverage below still claimed every
   * calendar mirrored (Dec 15, 2026).
   */
  feeds?: { mail: FeedState; calendar: FeedState };
}

/**
 * One isolate's summary line on the health surface (Step 3,
 * Dec 31, 2026): the per-isolate reporting the isolates
 * programme adds to /health. Counts only — the requesting
 * isolate's full per-account health stays the payload's main
 * body; every other isolate is summarized from its registry
 * alone (no Durable Object probes), so reporting on N isolates
 * costs N registry listings, never N health builds.
 */
export interface IsolateHealth {
  tenantId: TenantId;
  /** Registry label (e.g. 'private' for the owner's rows), when one is recorded. */
  label: string | null;
  /** Provisioning state; the configured tenant is provisioned by deployment. */
  status: 'provisioned';
  /** Accounts on this isolate's registry (bound + pending). */
  authorizedUserCount: number;
  /** Bound accounts on this isolate's registry. */
  boundAccountCount: number;
}

export interface CollectorHealth {
  tenantId: TenantId;
  /** Ingestion epoch (§13.4): false = the cache is closed. */
  ingestionEnabled: boolean;
  /**
   * Per-isolate reporting (Step 3): one summary per isolate the
   * deployment serves, configured tenant first. Present when
   * the host wires the isolate directory in.
   */
  isolates?: IsolateHealth[];
  /** Config coherence — present when the host wires the validation in. */
  config?: ConfigHealth;
  /**
   * Tenant-wide self-counted Firestore usage (§10.7): the sum
   * of the per-account counters (every account's Object counts
   * its own traffic against the one project pool, so the sum
   * is the pool's draw), against the configured budget, with
   * the headroom warning on the sum. Present when at least one
   * account's probe reported usage.
   */
  usage?: UsageView;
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
  /**
   * Per-isolate summaries (Step 3), computed by the host via
   * buildIsolateSummaries and carried verbatim when present.
   */
  isolates?: IsolateHealth[];
  /**
   * The effective per-feed states (§19) from the host's
   * config, surfaced on the health payload's config section
   * so a switched-off feed is visible at a glance.
   */
  feedStates?: { mail: FeedState; calendar: FeedState };
  /** Per-account DO health probe. */
  probe: (tenantId: TenantId, accountId: AccountId) => Promise<{
    freshness: FreshnessVerdict;
    lastSuccessfulSyncAt: number | null;
    lastFailedSyncAt: number | null;
    consecutiveFailures: number;
    lastSyncError?: LastSyncError | null;
    pause?: SyncPauseState | null;
    usage?: UsageView;
    bufferStats?: BufferStatsView;
    mirror?: MirrorView;
    pulls?: PullGateView;
    config?: AccountConfigHealth;
    feeds?: { mail: EffectiveFeedState; calendar: EffectiveFeedState };
    calendars?: CalendarCoverage;
    collation?: AccountCollationHealth;
    streams?: AccountStreamStats;
    recentTombstones?: TombstoneRecord[];
    debug?: string;
    debugAuto?: boolean;
  }>;
}

/**
 * Build the per-isolate summary lines for /health (Step 3):
 * one entry per tenant in `tenantIds` (configured first, as the
 * host passes them), labeled from the isolate records when a
 * record exists for the tenant. Registry counts only — see
 * IsolateHealth. A tenant whose registry listing fails reports
 * zero counts rather than failing the whole health surface: the
 * summary is reporting, and the requesting isolate's own build
 * below remains the surface that must answer truthfully.
 */
export async function buildIsolateSummaries(deps: {
  registry: AccountRegistry;
  tenantIds: readonly TenantId[];
  labels: ReadonlyMap<string, string | null>;
}): Promise<IsolateHealth[]> {
  const out: IsolateHealth[] = [];
  for (const tenantId of deps.tenantIds) {
    let accounts: Awaited<ReturnType<AccountRegistry['listAccounts']>> = [];
    try {
      accounts = await deps.registry.listAccounts(tenantId);
    } catch {
      accounts = [];
    }
    out.push({
      tenantId,
      label: deps.labels.get(tenantId) ?? null,
      status: 'provisioned',
      authorizedUserCount: accounts.filter(
        (a) => a.status === 'bound' || a.status === 'pending',
      ).length,
      boundAccountCount: accounts.filter((a) => a.status === 'bound').length,
    });
  }
  return out;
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
        ...(probeResult.pause ? { pause: probeResult.pause } : {}),
        ...(probeResult.usage !== undefined ? { usage: probeResult.usage } : {}),
        ...(probeResult.bufferStats !== undefined ? { bufferStats: probeResult.bufferStats } : {}),
        ...(probeResult.mirror !== undefined ? { mirror: probeResult.mirror } : {}),
        ...(probeResult.pulls !== undefined ? { pulls: probeResult.pulls } : {}),
        ...(probeResult.config !== undefined ? { config: probeResult.config } : {}),
        ...(probeResult.feeds !== undefined ? { feeds: probeResult.feeds } : {}),
        ...(probeResult.calendars !== undefined ? { calendars: probeResult.calendars } : {}),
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

  // The tenant usage aggregate (§10.7): every account's Object
  // counts its own Firestore traffic against the one project
  // pool, so the pool's draw is the sum. The budget and the
  // headroom threshold are tenant-wide config — read them off
  // the first reporting account and recompute the warning on
  // the sum (a per-account warning is not the pool's warning).
  const reporting = out.filter((a) => a.usage !== undefined);
  const tenantUsage: UsageView | undefined =
    reporting.length > 0
      ? (() => {
          const first = reporting[0]!.usage!;
          const reads = reporting.reduce((sum, a) => sum + a.usage!.reads, 0);
          const writes = reporting.reduce((sum, a) => sum + a.usage!.writes, 0);
          return {
            day: first.day,
            reads,
            writes,
            readBudget: first.readBudget,
            writeBudget: first.writeBudget,
            headroomWarning: reads >= Math.ceil(first.readBudget * 0.8),
          };
        })()
      : undefined;

  return {
    tenantId: deps.tenantId,
    ingestionEnabled: deps.ingestionEnabled,
    ...(deps.isolates ? { isolates: deps.isolates } : {}),
    ...(tenantUsage ? { usage: tenantUsage } : {}),
    ...(deps.configValidation
      ? {
          config: {
            fingerprint: deps.configValidation.fingerprint,
            hardFailures: deps.configValidation.hard,
            warnings: deps.configValidation.soft,
            ...(deps.feedStates ? { feeds: deps.feedStates } : {}),
          },
        }
      : {}),
    accounts: out,
    authorizedUserCount,
    unknownIdentities,
  };
}
