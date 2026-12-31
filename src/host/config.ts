/**
 * Collector configuration (Phase 1 wiring).
 *
 * Everything operator-specific is configuration, never a literal
 * scattered through code: the GCP project, the OAuth client, the
 * Pub/Sub topic, the service accounts, the Firestore location. The
 * defaults below are fail-loud placeholders, not any real
 * deployment's values; a deployment's real values are supplied by
 * Worker vars of the same CM_* name and are kept with the operator,
 * outside this repo. Secrets are NOT configuration —
 * they arrive only through the secret slots in CollectorSecrets and
 * are never defaulted, logged, or written anywhere.
 *
 * The Worker HOSTNAME is set as CM_HOSTNAME in the deployment's
 * Worker vars (see wrangler.toml). It is a single config value —
 * the OAuth redirect URI and the Pub/Sub push endpoint derive from
 * it — and the placeholder below is only the fail-loud fallback for
 * a deployment that leaves CM_HOSTNAME unset. Do not treat the
 * placeholder as a real address.
 */

import { FEED_IDS, type FeedId, type FeedState, type TenantId } from '../core/types.js';

export type { FeedState } from '../core/types.js';
import { DEFAULT_COLLATION_POLICY, type CollationPolicy } from '../core/collation.js';
import {
  DEFAULT_DEBUG_AUTO_POLICY,
  DEFAULT_RECENT_BUFFER_POLICY,
  type DebugAutoPolicy,
  type RecentBufferPolicy,
  type UsageBudget,
} from '../core/coordinator.js';
import {
  DEFAULT_LOG_LEVEL,
  isLogLevel,
  parseLogLevel,
  type LogLevel,
} from '../core/log-level.js';

export type { LogLevel } from '../core/log-level.js';
import {
  DAY_MS,
  MAIL_RETENTION_DEFAULT_MS,
  RETENTION_CEILINGS_MS,
  RETENTION_DEFAULTS_MS,
} from '../core/retention.js';
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';
import { DEFAULT_PULL_DEADLINE_MS } from '../core/watchdog.js';
import { MAX_PULL_WINDOW_MS } from '../feeds/mail/mail.js';
import {
  CALENDAR_FILL_PAGE_BUDGET_DEFAULT,
  CALENDAR_PASS_MAX_CALENDARS_DEFAULT,
  CALENDAR_WINDOW_EDGE_DEFAULT_MS,
} from '../feeds/calendar/calendar.js';
import {
  DEFAULT_PULL_BATCH_SIZE,
  DEFAULT_PULL_MAX_RECORDS,
  DEFAULT_PULL_SUBBATCH_PAUSE_MS,
} from '../google/gmail-rest.js';

/**
 * Fallback placeholder for the Worker hostname (the hostname itself
 * is configured via CM_HOSTNAME in the deployment's Worker vars). The `.invalid` TLD is reserved (RFC 2606) and can
 * never resolve, so a deployment that forgets to set CM_HOSTNAME
 * fails loudly instead of silently pointing OAuth or Pub/Sub at a
 * real-but-wrong host.
 */
export const HOSTNAME_PLACEHOLDER = 'collector.invalid';

export interface CollectorConfig {
  /**
   * The deployment's configured tenant (the owner isolate).
   * Since Step 3 this is no longer the ONLY tenant served: the
   * host also serves every provisioned isolate record
   * (src/host/isolates.ts) through exactly the same tenant-scoped
   * machinery. This value remains the fallback tenant for
   * resolutions that name no record, and the first entry of the
   * active set.
   */
  tenantId: TenantId;
  /** GCP project NUMBER of the dedicated collector project. */
  projectNumber: string;
  /**
   * GCP project ID (string form), supplied by CM_PROJECT_ID.
   * Placeholder until the deployment sets it.
   */
  projectId: string;
  /** OAuth client ID (Web application client). Not a secret. */
  oauthClientId: string;
  /** Pub/Sub topic ID (the resource name derives from projectId). */
  topicId: string;
  /** Firestore location of the (default) database. Permanent choice. */
  firestoreLocation: string;
  /** Worker hostname (configured via CM_HOSTNAME). */
  hostname: string;
  /** Service-account emails, split by function (spec §14.2). */
  serviceAccounts: {
    /** Ingestion writer: roles/datastore.user. */
    ingestWriter: string;
    /** Reader path: roles/datastore.viewer. */
    reader: string;
    /** Pub/Sub push OIDC identity: no project roles. */
    pubsubPush: string;
  };
  /**
   * Ingestion epoch switch (spec §13.4): when false, the cache marks
   * itself closed and readers refuse it rather than reading frozen
   * data as live. Decommission flips this off before teardown.
   */
  ingestionEnabled: boolean;
  /**
   * The fleet intake route's epoch switch (§11.5, isolates
   * Step 2): when false, POST/GET /intake refuse with
   * INTAKE_DISABLED. Unlike the ingestion switch this one is
   * fail-closed by default — CM_INTAKE_ENABLED must be exactly
   * 'true' — because the route's credential boundary is the
   * Cloudflare Access application in front of the path, and a
   * deployment flips this on only once that coverage exists.
   */
  intakeEnabled: boolean;
  /**
   * The Access witness configuration for the intake route
   * (§11.5): the Access team domain whose certs endpoint signs
   * the JWTs, and the intake Access application's AUD tag an
   * intake JWT's aud must name. Either null (the var unset or
   * blank) leaves the witness unconfigured, and an unconfigured
   * witness refuses every intake request — the route never runs
   * on an unwitnessed path.
   */
  accessTeamDomain: string | null;
  intakeAccessAud: string | null;
  /**
   * The per-feed run states (Dec 12, 2026, §19): the operative
   * switch for each feed's sync, pull, and renewal legs, set by
   * the operator through the CM_MAIL_STATE / CM_CALENDAR_STATE
   * Worker vars — the operator's own surface, no operator-key
   * call involved. 'on' runs the feed normally; 'hold' stops new
   * pulls but keeps the feed's state warm (mail keeps collating
   * change notifications and its watch stays renewed; calendar
   * push channels stay renewed), so returning to 'on' resumes
   * with no re-sync; 'off' stops the feed fully — no pulls, no
   * renewals — and reads serve whatever the cache already holds.
   * The ingestion switch above stays the master over both. The
   * registry record's feeds list is informational only: it no
   * longer gates anything. Defaults preserve the behavior that
   * predates the vars: mail 'on', calendar 'off'. The engine
   * persists the last-applied state per account (mail: the
   * account Object's state; calendar: the calendar-state store)
   * and, on any cycle where the two differ, runs the
   * difference's transition actions once before updating the
   * record — a dashboard var flip is seen on the next cycle,
   * exactly like a deploy-carried one.
   */
  mailState: FeedState;
  calendarState: FeedState;
  /**
   * The operator's own account emails (CM_KNOWN_EMAILS,
   * comma-separated, lowercased at parse): the deployment's
   * account universe — the §5.2 health monitor's known set,
   * and the list the per-account feed map below is validated
   * against (an entry naming an account outside it is a hard
   * config failure: a typo must fail loudly, never silently
   * widen or narrow collection).
   */
  knownEmails: readonly string[];
  /**
   * The per-account feed map (Dec 15, 2026, §19): for each
   * named account, the feeds whose state the operator
   * overrides for that account alone, from CM_ACCOUNT_FEEDS.
   * Keyed by lowercased account email. The map can only
   * NARROW: the effective state of an account's feed is the
   * more restrictive of the global feed state above and the
   * account's entry, and a feed the map does not mention for
   * an account — and every feed of an account the map does
   * not name at all — follows the global state, so adding an
   * account never silently disables anything for it. The
   * calendar scope gate (§14.4) still applies on top: the map
   * is config intent, the grant is capability, and the
   * effective state is the two (and the global switch)
   * composed — see effectiveFeedState.
   */
  accountFeeds: ReadonlyMap<string, Partial<Record<FeedId, FeedState>>>;
  /**
   * Relational descriptions of any malformed CM_ACCOUNT_FEEDS
   * entries (entry positions only — like every config issue,
   * never a config value). Parsing never throws: the issues
   * land here and validateConfig turns each into a HARD
   * failure, so a typo'd map refuses sync at the gate
   * (config-invalid) and names itself on /health until fixed.
   */
  accountFeedsIssues: readonly string[];
  /**
   * The per-account calendar include lists (Dec 27, 2026):
   * for each named account, the ONLY calendar IDs its
   * calendar collection selects, from
   * CM_ACCOUNT_CALENDAR_INCLUDES. Keyed by lowercased account
   * email, like the feed map above. An account the map names
   * is governed by its list entirely: a calendar on the
   * account's live calendar list is collected exactly when
   * its ID is on the list — the name exclusions and the
   * primary-always-selected guard of the sweep derivation do
   * not apply to a governed account, and an explicitly empty
   * list collects no calendars at all. An account the map
   * does not name keeps the sweep derivation (every visible
   * calendar minus the name exclusions), so the map governs
   * exactly the accounts the operator lists in it — the same
   * shape as the feed map: config says which accounts, and
   * adding an account to the map is the deliberate act that
   * puts it under list governance.
   */
  accountCalendarIncludes: ReadonlyMap<string, readonly string[]>;
  /**
   * Relational descriptions of any malformed
   * CM_ACCOUNT_CALENDAR_INCLUDES entries (entry positions
   * only, never a config value). Parsing never throws: the
   * issues land here and validateConfig turns each into a
   * HARD failure, for the same reason as the feed map's —
   * this map decides what is collected per account, and a
   * typo must fail loudly rather than silently widen or
   * narrow collection.
   */
  accountCalendarIncludesIssues: readonly string[];
  /**
   * The collation scheduler policy (spec §10.5): how long change
   * notifications collect before a pull, how the window adapts to
   * failures and successes, the max window that caps it (the
   * capped window is the pause), the probe interval that bounds
   * how old the cursor may grow before a pull runs regardless
   * of notifications, and the per-fire jitter. From the
   * CM_COLLATE_* vars; each var falls back to the designed
   * default when absent or unparseable.
   */
  collation: CollationPolicy;
  /**
   * The auto-debug policy (Dec 14, 2026): the consecutive-failure
   * threshold at which the sync diagnostic (src/host/debug-error.ts)
   * turns itself on for an account, and the minimum on-window once
   * triggered. From CM_DEBUG_AUTO_THRESHOLD / CM_DEBUG_AUTO_MINUTES;
   * each var falls back to the designed default when absent or
   * unparseable. The operator's manual CM_DEBUG_SYNC_ERRORS switch
   * still wins over this — the auto rule only adds capture when the
   * manual switch is off.
   */
  debugAuto: DebugAutoPolicy;
  /**
   * The recent-events buffer bounds (Dec 14, 2026, §11.3):
   * how much recent history the per-account coordinator
   * retains in its own storage in front of the durable store —
   * the time window (from CM_BUFFER_WINDOW_DAYS, whole days;
   * an item is retained for that long after the coordinator
   * last applied it) and the per-feed count cap (from
   * CM_BUFFER_PER_FEED_LIMIT).
   * The serialized byte ceiling is NOT configuration: it is
   * the platform safety bound in the coordinator
   * (RECENT_WINDOW_MAX_BYTES), carried here so the effective
   * policy the coordinator runs is one value. Defaults: 4 days
   * (a day past the widest routine consumer lookback) and 200
   * items per feed.
   */
  recentBuffer: RecentBufferPolicy;
  /**
   * The minimum log level (§10.8, Dec 14, 2026): the floor of
   * the standard ladder (trace < debug < info < warn < error)
   * at or above which gated logging and debug-capture calls
   * run; below the floor they return immediately. From
   * CM_LOG_LEVEL; absent or unrecognized falls back to the
   * designed default (info). The old boolean "debug on" state
   * is a floor of `debug`. Per-surface raises sit on top of
   * this floor and can only widen capture: the legacy
   * CM_DEBUG_SYNC_ERRORS=1 switch reads as a debug floor for
   * the sync surface (the transition mapping, §10.8), and an
   * active auto-debug window (§10.7) raises the sync surface's
   * effective floor to debug for its duration.
   */
  logLevel: LogLevel;
  /**
   * The daily Firestore budget (§10.7, Dec 14, 2026): the
   * reference line the Worker's self-counted usage is measured
   * against on the health surface — the old Spark free-tier
   * pool (50,000 reads/day), kept as a spend guard now that the
   * project is on Blaze. From CM_DAILY_READ_BUDGET /
   * CM_DAILY_WRITE_BUDGET; each falls back to its designed
   * default when absent or unparseable. The budget gates
   * nothing by itself: crossing 80% of the read budget raises
   * the headroom warning on health, and the publisher alerts
   * on it — the Worker never refuses work on its own counts.
   */
  usageBudget: UsageBudget;
  /**
   * The one-hour pull cap (spec §3.1) in milliseconds: no pull
   * ever reaches back further than this. From
   * CM_CURSOR_MAX_AGE_HOURS; fractional hours are honored
   * (0.5 = 30 minutes, Dec 11, 2026).
   */
  cursorMaxAgeMs: number;
  /**
   * The pull shape (Dec 11, 2026): every pull — history.list and
   * the re-anchor messages.list alike — pages in sub-batches of
   * pullBatchSize records per request, pauses pullSubBatchPauseMs
   * between sub-batches, and returns at most pullMaxRecords total
   * (a ceiling, not a target). From the CM_PULL_* vars.
   */
  pullBatchSize: number;
  pullMaxRecords: number;
  pullSubBatchPauseMs: number;
  /**
   * The per-call timeout (spec §7) in milliseconds for every
   * external fetch the collector makes — Gmail, Firestore
   * (documents and the service-account token exchange), and the
   * OAuth transport. From CM_HTTP_TIMEOUT_SECONDS; the signal
   * covers the fetch only, never pacer or backoff waits.
   */
  httpTimeoutMs: number;
  /**
   * The whole-pull deadline (Dec 15, 2026, §10.4) in
   * milliseconds: the watchdog bound on one pull-shaped leg —
   * the collation alarm's sync legs, the /sync route's engine
   * legs, and the reader read-fills (src/core/watchdog.ts). The
   * per-call timeout above bounds each call; this bounds the
   * leg as a whole, so a never-settling step anywhere in a pull
   * surfaces as a recorded TimeoutError failure instead of
   * freezing the account's Object. From
   * CM_PULL_DEADLINE_SECONDS; falls back to the designed
   * 10-minute default when absent or unparseable.
   */
  pullDeadlineMs: number;
  /**
   * Mail retention (spec §13.2) in milliseconds: cached mail is
   * trimmed once it is this old. From CM_MAIL_RETENTION_DAYS
   * (whole days); falls back to the ruled 30-day module default
   * (MAIL_RETENTION_DEFAULT_MS) when absent or unparseable.
   * Ruled by Andrew, Dec 11, 2026 — supersedes the Nov 30, 2026
   * 3-day ruling.
   */
  mailRetentionMs: number;
  /**
   * Calendar retention (spec §13.2) in milliseconds: cached
   * calendar events — tombstones included — are trimmed once they
   * are this far past their end. From CM_CALENDAR_RETENTION_DAYS
   * (whole days); falls back to the §13.2 module default (7 days).
   * There is no system-max ceiling for calendar (ruled Dec 12,
   * 2026 — see retention.ts); the ruled 30 days is host
   * configuration, and validateConfig below checks the value
   * against the ceilings table like any other.
   */
  calendarRetentionMs: number;
  /**
   * The calendar window sync's edges (spec §3.2, Dec 12, 2026)
   * in milliseconds: the initial baseline and the re-sync after
   * a 410 list events from windowBackMs before now to
   * windowForwardMs after now. From CM_CALENDAR_WINDOW_BACK_DAYS
   * / CM_CALENDAR_WINDOW_FORWARD_DAYS (whole days); each falls
   * back to the module's 30-day default edge when absent or
   * unparseable. Independent of calendarRetentionMs: the window
   * bounds what a window sync fetches, while retention trims
   * what the cache keeps, by event end — a wide forward window
   * with a short retention is coherent, because retention never
   * trims an event whose end is still ahead.
   */
  calendarWindowBackMs: number;
  calendarWindowForwardMs: number;
  /**
   * Calendar NAMES to leave out of the cache (Dec 15, 2026):
   * collection is a full sweep — every calendar the account
   * can see is mirrored minus this list, resolved against the
   * live calendar list on every pass; the primary is never
   * excluded. From CM_CALENDAR_EXCLUDE_NAMES (comma-separated).
   * This supersedes CM_CALENDAR_IDS — retired the same day:
   * the old list named IDs to ADD to a primary-only selection,
   * and it never carried usable values live, so only the
   * primary ever synced. (Dec 27, 2026: an account named in
   * accountCalendarIncludes is governed by its include list
   * instead — this sweep derivation remains the rule for the
   * accounts the include map does not name.)
   */
  /**
   * The calendar sync pass bounds (Dec 15, 2026, §3.2): the
   * per-pass calendar cap and the per-calendar fill page
   * budget. From CM_CALENDAR_PASS_MAX_CALENDARS /
   * CM_CALENDAR_FILL_PAGE_BUDGET (whole counts); each falls
   * back to the module's designed default
   * (CALENDAR_PASS_MAX_CALENDARS_DEFAULT /
   * CALENDAR_FILL_PAGE_BUDGET_DEFAULT) when absent or
   * unparseable. The bounds are the fairness rule's shape:
   * bounded work in every pass, baseline included, with the
   * rotation cursor sharing the slices across calendars.
   */
  calendarPassMaxCalendars: number;
  calendarFillPageBudget: number;
  calendarExcludeNames: readonly string[];
  /**
   * Calendar NAMES the host pre-marks as push-unsupported
   * (Dec 15, 2026): no watch is attempted for them and they
   * report pull-only. An override only — the default
   * mechanism is learning (a refused watch persists a
   * per-calendar marker in the account's sync state), so
   * this list is normally empty and never needs maintaining.
   * From CM_CALENDAR_NO_PUSH_NAMES (comma-separated).
   */
  calendarNoPushNames: readonly string[];
  /**
   * The client-token lifetime (spec §11.2) in milliseconds: a
   * token issued by POST /authenticate expires this long after
   * issuance, and every data route refuses it from that instant —
   * a follow stream ends at the earlier of its own bound and the
   * token's expiry. From CM_CLIENT_TOKEN_TTL_MINUTES (whole
   * minutes); falls back to the designed 60-minute default when
   * absent or unparseable.
   */
  clientTokenTtlMs: number;
}

/** Secret slots (names only — values are deposited at deploy time). */
export interface CollectorSecrets {
  /** CM_OAUTH_CLIENT_SECRET — the Web client's secret. */
  oauthClientSecret?: string;
  /** CM_TOKEN_KEK — base64 key-encryption key for the token vault. */
  tokenKek?: string;
  /** CM_INGEST_SA_KEY — cm-ingest-writer service-account JSON. */
  ingestSaKeyJson?: string;
  /** CM_READER_SA_KEY — cm-reader service-account JSON. */
  readerSaKeyJson?: string;
  /**
   * CM_OPERATOR_KEY — the operator credential for destructive
   * endpoints (/revoke). Deliberately NOT a reader key: reader keys
   * are read-only and must never authorize destruction (Security S2).
   */
  operatorKey?: string;
  /**
   * CM_STREAM_PRIVATE_KEY / CM_STREAM_PUBLIC_KEY — the read API's
   * stored encryption pair (§11.2): base64url PKCS#8 DER
   * (private) and base64url raw uncompressed P-256 point
   * (public). The private half is a SECRET binding: set once by
   * the operator, omitted from deploy PATCH bodies so it survives
   * deploys, and never returned by any read-back. The public half
   * is a plain variable — it is public, and POST /authenticate
   * serves it to authenticated callers. Either binding absent or
   * malformed means "no pair": plain reads are unaffected and
   * encrypted requests are refused (fail closed).
   */
  streamPrivateKey?: string;
  streamPublicKey?: string;
}

/** The Worker env: bindings + vars + secret slots. */
export interface CollectorEnv extends Record<string, unknown> {
  ACCOUNT_SYNC?: DurableObjectNamespace;
  CM_TENANT_ID?: string;
  CM_PROJECT_NUMBER?: string;
  CM_PROJECT_ID?: string;
  CM_OAUTH_CLIENT_ID?: string;
  CM_TOPIC_ID?: string;
  CM_FIRESTORE_LOCATION?: string;
  CM_HOSTNAME?: string;
  /** Operator's own account emails for the §5.2 health monitor (comma-separated). */
  CM_KNOWN_EMAILS?: string;
  CM_INGEST_WRITER_SA?: string;
  CM_READER_SA?: string;
  CM_PUBSUB_PUSH_SA?: string;
  CM_INGESTION_ENABLED?: string;
  /**
   * The fleet intake route's switch (§11.5) — a plain var, never
   * a secret: exactly 'true' enables POST/GET /intake; anything
   * else (including absent) leaves the route refusing. Flip it
   * only once the path's Cloudflare Access coverage exists.
   */
  CM_INTAKE_ENABLED?: string;
  /**
   * The Cloudflare Access team domain (e.g.
   * 'wandering-dust-4a62.cloudflareaccess.com') whose certs
   * endpoint signs the intake route's Access JWTs (§11.5) — a
   * plain var, never a secret. Absent or blank leaves the intake
   * witness unconfigured, and the route refuses (fail closed).
   */
  CM_ACCESS_TEAM_DOMAIN?: string;
  /**
   * The intake Access application's AUD tag (§11.5) — a plain
   * var, never a secret: an intake JWT is witnessed only when
   * its aud names this application (a token minted for any other
   * Access application on the same team domain does not pass).
   * Absent or blank leaves the witness unconfigured, and the
   * route refuses (fail closed).
   */
  CM_INTAKE_ACCESS_AUD?: string;
  /**
   * Per-feed run states (Dec 12, 2026, §19) — plain vars, never
   * secrets: 'on' | 'hold' | 'off' (case-insensitive). Absent or
   * unrecognized falls back to the pre-var behavior — mail 'on',
   * calendar 'off' — and parsing never throws.
   */
  CM_MAIL_STATE?: string;
  CM_CALENDAR_STATE?: string;
  /**
   * Per-account feed overrides (Dec 15, 2026, §19) — a plain
   * var, never a secret. The form is operator-readable:
   * entries separated by ';', each entry
   * `email:feed=state,feed=state` — for example
   * `a@example.com:calendar=off;b@example.com:mail=hold,calendar=off`.
   * States are the feed-state vocabulary (on | hold | off).
   * The map can only narrow the global feed states; absent
   * means no per-account overrides. Unlike the scalar knobs,
   * a malformed value does NOT degrade silently: the parse
   * issues become hard failures in validateConfig, because a
   * typo here would otherwise silently change what is
   * collected for an account.
   */
  CM_ACCOUNT_FEEDS?: string;
  /**
   * Per-account calendar include lists (Dec 27, 2026) — a
   * plain var, never a secret: entries separated by ';', each
   * entry `email:id,id,...` naming the Google calendar IDs
   * that account's calendar collection selects — for example
   * `a@example.com:cal-1,cal-2;b@example.com:` (an entry with
   * no IDs is an explicit empty list: the account collects no
   * calendars). An account the value does not name keeps the
   * sweep derivation (CM_CALENDAR_EXCLUDE_NAMES). Like
   * CM_ACCOUNT_FEEDS, a malformed value does NOT degrade
   * silently: the parse issues become hard failures in
   * validateConfig, because a typo here would otherwise
   * silently change what is collected for an account.
   */
  CM_ACCOUNT_CALENDAR_INCLUDES?: string;
  /**
   * Collation scheduler knobs (spec §10.5) — plain vars, never
   * secrets. Each knob's unit follows its scale: seconds for the
   * sub-minute values, hours for the hour-scale ones. Each falls
   * back to its designed default when absent or unparseable;
   * parsing never throws.
   */
  CM_COLLATE_FLOOR_SECONDS?: string;
  CM_COLLATE_ERROR_STEP_SECONDS?: string;
  /** Dimensionless (may be fractional); below 1 → the default. */
  CM_COLLATE_ERROR_GROWTH_RATIO?: string;
  CM_COLLATE_RECOVERY_GROWTH_RATIO?: string;
  CM_COLLATE_RECOVERY_STEP_SECONDS?: string;
  CM_COLLATE_MAX_WINDOW_HOURS?: string;
  CM_COLLATE_PROBE_AFTER_HOURS?: string;
  CM_COLLATE_JITTER_MAX_SECONDS?: string;
  /** The one-hour pull cap (spec §3.1), in hours; fractions honored (0.5 = 30 min). */
  CM_CURSOR_MAX_AGE_HOURS?: string;
  /**
   * Pull-shape knobs (Dec 11, 2026) — plain vars, never secrets.
   * Counts for the batch knobs; the sub-batch pause is in
   * seconds (each value's unit follows its scale). Same
   * fallback rule: absent or unparseable → the designed
   * default, never a throw.
   */
  CM_PULL_BATCH_SIZE?: string;
  CM_PULL_MAX_RECORDS?: string;
  CM_PULL_SUBBATCH_PAUSE_SECONDS?: string;
  /**
   * Per-call HTTP timeout in SECONDS (spec §7) — a plain var,
   * never a secret. Falls back to the designed 10-second
   * default when absent or unparseable; parsing never throws.
   */
  CM_HTTP_TIMEOUT_SECONDS?: string;
  /**
   * Whole-pull deadline in SECONDS (Dec 15, 2026, §10.4) — a
   * plain var, never a secret. The watchdog bound on one
   * pull-shaped leg; falls back to the designed 10-minute
   * default when absent or unparseable; parsing never throws.
   */
  CM_PULL_DEADLINE_SECONDS?: string;
  /**
   * Mail retention in whole DAYS (spec §13.2) — a plain var, never
   * a secret. Falls back to the ruled 30-day default when absent
   * or unparseable; parsing never throws.
   */
  CM_MAIL_RETENTION_DAYS?: string;
  /**
   * Calendar retention in whole DAYS (spec §13.2) — a plain var,
   * never a secret. Falls back to the §13.2 default (7 days)
   * when absent or unparseable; parsing never throws.
   */
  CM_CALENDAR_RETENTION_DAYS?: string;
  /**
   * Calendar window-sync edges in whole DAYS (spec §3.2) —
   * plain vars, never secrets. Each falls back to the module's
   * 30-day default edge when absent or unparseable; parsing
   * never throws.
   */
  CM_CALENDAR_WINDOW_BACK_DAYS?: string;
  CM_CALENDAR_WINDOW_FORWARD_DAYS?: string;
  /**
   * Calendar names to exclude from the cache (Dec 15, 2026) —
   * a comma-separated plain var, never a secret. Collection
   * mirrors every visible calendar minus these names; absent
   * means no exclusions. (Supersedes CM_CALENDAR_IDS, retired.)
   */
  CM_CALENDAR_EXCLUDE_NAMES?: string;
  /**
   * Calendar names to pre-mark push-unsupported (Dec 15,
   * 2026) — a comma-separated plain var, never a secret.
   * Absent means no pre-marks; refusals are learned instead.
   */
  CM_CALENDAR_NO_PUSH_NAMES?: string;
  /**
   * The calendar sync pass bounds (Dec 15, 2026, §3.2) — plain
   * vars, never secrets. CM_CALENDAR_PASS_MAX_CALENDARS caps
   * how many calendars one account pass works;
   * CM_CALENDAR_FILL_PAGE_BUDGET caps how many window-listing
   * pages one pass applies to a single calendar's fill. Each
   * falls back to the module's designed default when absent
   * or unparseable; parsing never throws, and the bounds hold
   * at the defaults even when the vars are never set — no
   * pass is unbounded, baseline included.
   */
  CM_CALENDAR_PASS_MAX_CALENDARS?: string;
  CM_CALENDAR_FILL_PAGE_BUDGET?: string;
  /**
   * Client-token lifetime in whole MINUTES (§11.2) — a plain var,
   * never a secret. Falls back to the designed 60-minute default
   * when absent or unparseable; parsing never throws.
   */
  CM_CLIENT_TOKEN_TTL_MINUTES?: string;
  CM_OAUTH_CLIENT_SECRET?: string;
  CM_TOKEN_KEK?: string;
  CM_INGEST_SA_KEY?: string;
  CM_READER_SA_KEY?: string;
  /** Operator credential for destructive endpoints (Security S2). */
  CM_OPERATOR_KEY?: string;
  /** The read API's stored encryption pair (§11.2) — secret slots, deposited at deploy time. */
  CM_STREAM_PRIVATE_KEY?: string;
  CM_STREAM_PUBLIC_KEY?: string;
  /**
   * TEMPORARY diagnostic gate (Nov 30, 2026): exactly "1" surfaces
   * sanitized sync errors on the DO /sync + /read path
   * (src/host/debug-error.ts). Removed with the diagnostic. A live
   * setting since Dec 14, 2026: flipped via the Worker's settings,
   * never by a code deploy, and deploys preserve the live value.
   * Under the log-level model (§10.8) this var is the legacy
   * spelling of a debug floor for the sync surface: exactly "1"
   * reads as CM_LOG_LEVEL=debug for that surface, layered over
   * the configured floor — the transition mapping that keeps the
   * live setting's meaning across the model change.
   */
  CM_DEBUG_SYNC_ERRORS?: string;
  /**
   * Auto-debug knobs (Dec 14, 2026) — plain vars, never secrets.
   * CM_DEBUG_AUTO_THRESHOLD: the consecutive sync failures at
   * which the sync diagnostic turns itself on for that account
   * (default 5). CM_DEBUG_AUTO_MINUTES: the minimum on-window
   * once triggered, in whole minutes (default 120). Same fallback
   * rule as every knob in this file: absent or unparseable yields
   * the designed default; parsing never throws.
   */
  CM_DEBUG_AUTO_THRESHOLD?: string;
  CM_DEBUG_AUTO_MINUTES?: string;
  /**
   * Recent-events buffer bounds (Dec 14, 2026, §11.3) — plain
   * vars, never secrets. CM_BUFFER_WINDOW_DAYS: the buffer's
   * time bound in whole DAYS (default 4). CM_BUFFER_PER_FEED_LIMIT:
   * the per-feed count bound (default 200). Same fallback rule
   * as every knob in this file: absent or unparseable yields
   * the designed default; parsing never throws.
   */
  CM_BUFFER_WINDOW_DAYS?: string;
  CM_BUFFER_PER_FEED_LIMIT?: string;
  /**
   * Minimum log level (§10.8) — a plain var, never a secret:
   * one of trace | debug | info | warn | error (case-insensitive).
   * Absent or unrecognized falls back to the designed default
   * (info); parsing never throws.
   */
  CM_LOG_LEVEL?: string;
  /**
   * Daily Firestore budgets (§10.7) — plain vars, never
   * secrets. Counts of operations per UTC day. Each falls back
   * to its designed default (50000 reads — the old Spark pool;
   * 20000 writes) when absent or unparseable; parsing never
   * throws.
   */
  CM_DAILY_READ_BUDGET?: string;
  CM_DAILY_WRITE_BUDGET?: string;
}

const DEFAULT_PROJECT_ID_PLACEHOLDER = 'PROJECT_ID_UNSET';

/**
 * Parse one integer config var. The rule for every knob in this
 * file: a var that is absent, not a plain integer literal, or
 * below its floor yields the designed default — parsing NEVER
 * throws, so a typo'd var degrades to the designed behavior
 * instead of taking the collector down at startup.
 */
function parseBoundedInt(raw: string | undefined, fallback: number, min: number): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return fallback;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min) return fallback;
  return value;
}

/**
 * Parse a plain string var that names a configuration value
 * (not a knob with a designed default): the trimmed value, or
 * null when the var is absent or blank after trimming. Null is
 * the unconfigured state — callers fail closed on it. Parsing
 * never throws.
 */
function nonBlankVar(raw: string | undefined): string | null {
  if (raw === undefined) return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/** Parse a seconds-valued var into milliseconds, with fallback. */
function secondsVar(raw: string | undefined, fallbackMs: number, minSeconds = 0): number {
  return parseBoundedInt(raw, fallbackMs / 1000, minSeconds) * 1000;
}

/** Parse a minutes-valued var into milliseconds, with fallback. */
function minutesVar(raw: string | undefined, fallbackMs: number, minMinutes = 0): number {
  return parseBoundedInt(raw, fallbackMs / 60_000, minMinutes) * 60_000;
}

/**
 * Parse an hours-valued var into milliseconds, with fallback.
 * Each knob's unit follows its scale (Dec 11, 2026): sub-minute
 * values are configured in seconds, hour-scale values in
 * hours — so the number an operator reads is the number they
 * mean, with no mental conversion at the upload surface.
 */
function hoursVar(raw: string | undefined, fallbackMs: number, minHours = 0): number {
  return parseBoundedInt(raw, fallbackMs / 3_600_000, minHours) * 3_600_000;
}

/**
 * Parse an hours-valued var that honors FRACTIONS into
 * milliseconds, with fallback. The cursor cap is the one knob
 * where a fraction is the natural way to say it (Andrew,
 * Dec 11, 2026): 0.5 is 30 minutes, 1.5 is 90. Same
 * never-throws rule as every knob in this file: absent,
 * unparseable, non-finite, zero, negative, or below the
 * one-minute floor yields the designed default.
 */
function fractionalHoursVar(raw: string | undefined, fallbackMs: number): number {
  if (raw === undefined) return fallbackMs;
  const value = Number(raw.trim());
  if (!Number.isFinite(value) || value <= 0) return fallbackMs;
  const ms = Math.round(value * 3_600_000);
  return ms >= 60_000 ? ms : fallbackMs;
}

/**
 * Parse a dimensionless ratio var (the collation error growth
 * ratio). Same never-throws rule as every knob in this file:
 * absent, unparseable, non-finite, or below 1 yields the
 * designed default. Fractional values are honored — a ratio
 * is not a count.
 */
function ratioVar(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const value = Number(raw.trim());
  if (!Number.isFinite(value) || value < 1) return fallback;
  return value;
}

/**
 * Parse a feed-state var (CM_MAIL_STATE / CM_CALENDAR_STATE).
 * Same never-throws rule as every knob in this file: absent or
 * unrecognized yields the designed default for that feed, so a
 * typo'd var degrades to the designed behavior instead of
 * stopping — or starting — a feed by accident.
 */
function feedStateVar(raw: string | undefined, fallback: FeedState): FeedState {
  if (raw === undefined) return fallback;
  const value = raw.trim().toLowerCase();
  return value === 'on' || value === 'hold' || value === 'off' ? value : fallback;
}

const FEED_STATE_VALUES: readonly FeedState[] = ['on', 'hold', 'off'];

/** The operator's known-account list (CM_KNOWN_EMAILS): trimmed, lowercased, empties dropped. */
function parseKnownEmails(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(',')
    .map((email) => email.trim().toLowerCase())
    .filter((email) => email.length > 0);
}

/**
 * Parse CM_ACCOUNT_FEEDS (Dec 15, 2026, §19). The form:
 * entries separated by ';', each `email:feed=state,feed=state`.
 * Parsing never throws — the house rule — but unlike the
 * scalar knobs, a malformed entry does not degrade to a
 * default: each problem is recorded as a relational issue
 * (entry position only, never the value) and validateConfig
 * makes it a hard failure, because this map decides what is
 * collected per account and a silent misread would widen or
 * narrow collection without anyone seeing it. Well-formed
 * entries land in the map even when a sibling entry is
 * malformed; the hard failure refuses sync until the whole
 * value is clean, so the partial map is never acted on.
 */
export function parseAccountFeeds(raw: string | undefined): {
  map: Map<string, Partial<Record<FeedId, FeedState>>>;
  issues: string[];
} {
  const map = new Map<string, Partial<Record<FeedId, FeedState>>>();
  const issues: string[] = [];
  if (raw === undefined) return { map, issues };
  const entries = raw.split(';');
  entries.forEach((rawEntry, index) => {
    const entry = rawEntry.trim();
    if (entry.length === 0) return;
    const n = index + 1;
    const colon = entry.indexOf(':');
    if (colon < 0 || colon !== entry.lastIndexOf(':')) {
      issues.push(`entry ${n} of CM_ACCOUNT_FEEDS is not in the form email:feed=state`);
      return;
    }
    const email = entry.slice(0, colon).trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+$/.test(email)) {
      issues.push(`entry ${n} of CM_ACCOUNT_FEEDS does not start with an account email`);
      return;
    }
    if (map.has(email)) {
      issues.push(`entry ${n} of CM_ACCOUNT_FEEDS names an account an earlier entry already named`);
      return;
    }
    const record: Partial<Record<FeedId, FeedState>> = {};
    let malformed = false;
    for (const pair of entry.slice(colon + 1).split(',')) {
      const eq = pair.indexOf('=');
      if (eq < 0) {
        issues.push(`entry ${n} of CM_ACCOUNT_FEEDS has an assignment that is not feed=state`);
        malformed = true;
        break;
      }
      const feed = pair.slice(0, eq).trim().toLowerCase();
      const state = pair.slice(eq + 1).trim().toLowerCase();
      if (!(FEED_IDS as readonly string[]).includes(feed)) {
        issues.push(`entry ${n} of CM_ACCOUNT_FEEDS names a feed the collector does not have`);
        malformed = true;
        break;
      }
      if (!(FEED_STATE_VALUES as readonly string[]).includes(state)) {
        issues.push(`entry ${n} of CM_ACCOUNT_FEEDS gives a feed a state that is not on, hold, or off`);
        malformed = true;
        break;
      }
      if (record[feed as FeedId] !== undefined) {
        issues.push(`entry ${n} of CM_ACCOUNT_FEEDS sets the same feed twice`);
        malformed = true;
        break;
      }
      record[feed as FeedId] = state as FeedState;
    }
    if (!malformed) map.set(email, record);
  });
  return { map, issues };
}

/**
 * Parse CM_ACCOUNT_CALENDAR_INCLUDES (Dec 27, 2026). The
 * form: entries separated by ';', each `email:id,id,...` —
 * the Google calendar IDs that account's calendar collection
 * selects. An entry with nothing after the colon is an
 * explicit empty list (the account collects no calendars);
 * it is well-formed, not a typo shape — the accounts that
 * hold no calendars of their own are named with empty lists
 * so their governance is explicit rather than inherited.
 * The discipline is the feed map's: parsing never throws,
 * but a malformed entry does not degrade to a default — each
 * problem is recorded as a relational issue (entry position
 * only, never the value) and validateConfig makes it a hard
 * failure, because this map decides what is collected per
 * account and a silent misread would widen or narrow
 * collection without anyone seeing it. IDs are matched
 * exactly (trimmed, case-sensitive): a calendar ID is an
 * identifier Google minted, not operator prose, so unlike
 * the name exclusions there is no case folding to forgive —
 * a mistyped ID matches nothing and reports itself through
 * the selection's include-unmatched warning instead.
 */
export function parseAccountCalendarIncludes(raw: string | undefined): {
  map: Map<string, readonly string[]>;
  issues: string[];
} {
  const map = new Map<string, readonly string[]>();
  const issues: string[] = [];
  if (raw === undefined) return { map, issues };
  const entries = raw.split(';');
  entries.forEach((rawEntry, index) => {
    const entry = rawEntry.trim();
    if (entry.length === 0) return;
    const n = index + 1;
    const colon = entry.indexOf(':');
    if (colon < 0 || colon !== entry.lastIndexOf(':')) {
      issues.push(`entry ${n} of CM_ACCOUNT_CALENDAR_INCLUDES is not in the form email:id,id,...`);
      return;
    }
    const email = entry.slice(0, colon).trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+$/.test(email)) {
      issues.push(`entry ${n} of CM_ACCOUNT_CALENDAR_INCLUDES does not start with an account email`);
      return;
    }
    if (map.has(email)) {
      issues.push(
        `entry ${n} of CM_ACCOUNT_CALENDAR_INCLUDES names an account an earlier entry already named`,
      );
      return;
    }
    const ids: string[] = [];
    let malformed = false;
    for (const token of entry.slice(colon + 1).split(',')) {
      const id = token.trim();
      if (id.length === 0) continue;
      if (ids.includes(id)) {
        issues.push(`entry ${n} of CM_ACCOUNT_CALENDAR_INCLUDES lists the same calendar ID twice`);
        malformed = true;
        break;
      }
      ids.push(id);
    }
    if (!malformed) map.set(email, ids);
  });
  return { map, issues };
}

/**
 * The calendar include list governing an account, or
 * undefined when the map does not name the account (the
 * account keeps the sweep derivation). The lookup normalizes
 * the email the same way effectiveFeedState's does.
 */
export function accountCalendarIncludeList(
  cfg: CollectorConfig,
  accountEmail: string | undefined,
): readonly string[] | undefined {
  if (accountEmail === undefined) return undefined;
  return cfg.accountCalendarIncludes.get(accountEmail.trim().toLowerCase());
}

/** Restrictiveness order over feed states: 'off' restricts most, 'on' least. */
const FEED_STATE_RESTRICTIVENESS: Record<FeedState, number> = { on: 0, hold: 1, off: 2 };

/** The global (deployment-wide) state of a feed: the CM_*_STATE vars; feeds without one are 'on'. */
export function globalFeedState(cfg: CollectorConfig, feed: FeedId): FeedState {
  if (feed === 'mail') return cfg.mailState;
  if (feed === 'calendar') return cfg.calendarState;
  return 'on';
}

/** The config-or-capability layer that set an account feed's effective state. */
export type FeedLimitLayer = 'global' | 'account' | 'scope';

export interface EffectiveFeedState {
  state: FeedState;
  /**
   * The layer responsible for the state when it is more
   * restrictive than an unimpeded 'on': 'global' (the
   * deployment-wide feed var), 'account' (the CM_ACCOUNT_FEEDS
   * entry for this account), or 'scope' (the account's grant
   * lacks the feed's scope, §14.4). Null when nothing limits
   * the feed. When two layers restrict equally, the global
   * layer is named — it is the master switch.
   */
  limitedBy: FeedLimitLayer | null;
}

/**
 * The effective state of one account's feed (Dec 15, 2026,
 * §19): the composition the engine gates on and /health
 * reports. The global feed state is the master; the
 * per-account map can only narrow it; an unlisted feed or
 * account defaults to the global state. The scope layer
 * applies only when the caller passes scopeGranted — the
 * calendar feed's §14.4 gate: a missing grant turns an
 * otherwise-'on' feed off with the scope named as the reason,
 * and never masks a config layer that already restricts it.
 */
export function effectiveFeedState(
  cfg: CollectorConfig,
  feed: FeedId,
  accountEmail: string | undefined,
  opts?: { scopeGranted?: boolean },
): EffectiveFeedState {
  const global = globalFeedState(cfg, feed);
  const account =
    accountEmail !== undefined
      ? cfg.accountFeeds.get(accountEmail.trim().toLowerCase())?.[feed]
      : undefined;
  let state = global;
  let limitedBy: FeedLimitLayer | null = global !== 'on' ? 'global' : null;
  if (
    account !== undefined &&
    FEED_STATE_RESTRICTIVENESS[account] > FEED_STATE_RESTRICTIVENESS[global]
  ) {
    state = account;
    limitedBy = 'account';
  }
  if (opts?.scopeGranted === false && state === 'on') {
    return { state: 'off', limitedBy: 'scope' };
  }
  return { state, limitedBy };
}

/** The collation policy from the CM_COLLATE_* vars (§10.5). */
function collationFromEnv(env: CollectorEnv): CollationPolicy {
  const d = DEFAULT_COLLATION_POLICY;
  return {
    floorMs: secondsVar(env.CM_COLLATE_FLOOR_SECONDS, d.floorMs),
    errorStepMs: secondsVar(env.CM_COLLATE_ERROR_STEP_SECONDS, d.errorStepMs),
    errorGrowthRatio: ratioVar(env.CM_COLLATE_ERROR_GROWTH_RATIO, d.errorGrowthRatio),
    recoveryStepMs: secondsVar(env.CM_COLLATE_RECOVERY_STEP_SECONDS, d.recoveryStepMs),
    recoveryGrowthRatio: ratioVar(env.CM_COLLATE_RECOVERY_GROWTH_RATIO, d.recoveryGrowthRatio),
    maxWindowMs: hoursVar(env.CM_COLLATE_MAX_WINDOW_HOURS, d.maxWindowMs, 1),
    probeAfterMs: hoursVar(env.CM_COLLATE_PROBE_AFTER_HOURS, d.probeAfterMs, 1),
    jitterMaxMs: secondsVar(env.CM_COLLATE_JITTER_MAX_SECONDS, d.jitterMaxMs),
  };
}

export function configFromEnv(env: CollectorEnv): CollectorConfig {
  const accountFeeds = parseAccountFeeds(env.CM_ACCOUNT_FEEDS);
  const accountCalendarIncludes = parseAccountCalendarIncludes(env.CM_ACCOUNT_CALENDAR_INCLUDES);
  const projectId = env.CM_PROJECT_ID ?? DEFAULT_PROJECT_ID_PLACEHOLDER;
  const sa = (local: string) =>
    projectId === DEFAULT_PROJECT_ID_PLACEHOLDER
      ? `${local}@${DEFAULT_PROJECT_ID_PLACEHOLDER}.iam.gserviceaccount.com`
      : `${local}@${projectId}.iam.gserviceaccount.com`;
  return {
    tenantId: (env.CM_TENANT_ID ?? 'default') as TenantId,
    projectNumber: env.CM_PROJECT_NUMBER ?? 'PROJECT_NUMBER_UNSET',
    projectId,
    oauthClientId: env.CM_OAUTH_CLIENT_ID ?? 'OAUTH_CLIENT_ID_UNSET',
    topicId: env.CM_TOPIC_ID ?? 'cm-gmail-events',
    firestoreLocation: env.CM_FIRESTORE_LOCATION ?? 'nam5',
    hostname: env.CM_HOSTNAME ?? HOSTNAME_PLACEHOLDER,
    serviceAccounts: {
      ingestWriter: env.CM_INGEST_WRITER_SA ?? sa('cm-ingest-writer'),
      reader: env.CM_READER_SA ?? sa('cm-reader'),
      pubsubPush: env.CM_PUBSUB_PUSH_SA ?? sa('cm-pubsub-push'),
    },
    ingestionEnabled: env.CM_INGESTION_ENABLED !== 'false',
    intakeEnabled: env.CM_INTAKE_ENABLED === 'true',
    accessTeamDomain: nonBlankVar(env.CM_ACCESS_TEAM_DOMAIN),
    intakeAccessAud: nonBlankVar(env.CM_INTAKE_ACCESS_AUD),
    mailState: feedStateVar(env.CM_MAIL_STATE, 'on'),
    calendarState: feedStateVar(env.CM_CALENDAR_STATE, 'off'),
    knownEmails: parseKnownEmails(env.CM_KNOWN_EMAILS),
    accountFeeds: accountFeeds.map,
    accountFeedsIssues: accountFeeds.issues,
    accountCalendarIncludes: accountCalendarIncludes.map,
    accountCalendarIncludesIssues: accountCalendarIncludes.issues,
    collation: collationFromEnv(env),
    debugAuto: {
      threshold: parseBoundedInt(
        env.CM_DEBUG_AUTO_THRESHOLD,
        DEFAULT_DEBUG_AUTO_POLICY.threshold,
        1,
      ),
      minWindowMs: minutesVar(
        env.CM_DEBUG_AUTO_MINUTES,
        DEFAULT_DEBUG_AUTO_POLICY.minWindowMs,
        1,
      ),
    },
    recentBuffer: {
      windowMs:
        parseBoundedInt(
          env.CM_BUFFER_WINDOW_DAYS,
          DEFAULT_RECENT_BUFFER_POLICY.windowMs / DAY_MS,
          1,
        ) * DAY_MS,
      perFeedLimit: parseBoundedInt(
        env.CM_BUFFER_PER_FEED_LIMIT,
        DEFAULT_RECENT_BUFFER_POLICY.perFeedLimit,
        1,
      ),
      maxBytes: DEFAULT_RECENT_BUFFER_POLICY.maxBytes,
    },
    logLevel: parseLogLevel(env.CM_LOG_LEVEL, DEFAULT_LOG_LEVEL),
    usageBudget: {
      dailyReads: parseBoundedInt(env.CM_DAILY_READ_BUDGET, 50_000, 1),
      dailyWrites: parseBoundedInt(env.CM_DAILY_WRITE_BUDGET, 20_000, 1),
    },
    cursorMaxAgeMs: fractionalHoursVar(env.CM_CURSOR_MAX_AGE_HOURS, MAX_PULL_WINDOW_MS),
    pullBatchSize: parseBoundedInt(env.CM_PULL_BATCH_SIZE, DEFAULT_PULL_BATCH_SIZE, 1),
    pullMaxRecords: parseBoundedInt(env.CM_PULL_MAX_RECORDS, DEFAULT_PULL_MAX_RECORDS, 1),
    pullSubBatchPauseMs: secondsVar(env.CM_PULL_SUBBATCH_PAUSE_SECONDS, DEFAULT_PULL_SUBBATCH_PAUSE_MS),
    httpTimeoutMs: secondsVar(env.CM_HTTP_TIMEOUT_SECONDS, DEFAULT_HTTP_TIMEOUT_MS, 1),
    pullDeadlineMs: secondsVar(env.CM_PULL_DEADLINE_SECONDS, DEFAULT_PULL_DEADLINE_MS, 1),
    mailRetentionMs:
      parseBoundedInt(env.CM_MAIL_RETENTION_DAYS, MAIL_RETENTION_DEFAULT_MS / DAY_MS, 1) * DAY_MS,
    calendarRetentionMs:
      parseBoundedInt(env.CM_CALENDAR_RETENTION_DAYS, RETENTION_DEFAULTS_MS.calendar / DAY_MS, 1) *
      DAY_MS,
    calendarWindowBackMs:
      parseBoundedInt(env.CM_CALENDAR_WINDOW_BACK_DAYS, CALENDAR_WINDOW_EDGE_DEFAULT_MS / DAY_MS, 1) *
      DAY_MS,
    calendarWindowForwardMs:
      parseBoundedInt(
        env.CM_CALENDAR_WINDOW_FORWARD_DAYS,
        CALENDAR_WINDOW_EDGE_DEFAULT_MS / DAY_MS,
        1,
      ) * DAY_MS,
    calendarPassMaxCalendars: parseBoundedInt(
      env.CM_CALENDAR_PASS_MAX_CALENDARS,
      CALENDAR_PASS_MAX_CALENDARS_DEFAULT,
      1,
    ),
    calendarFillPageBudget: parseBoundedInt(
      env.CM_CALENDAR_FILL_PAGE_BUDGET,
      CALENDAR_FILL_PAGE_BUDGET_DEFAULT,
      1,
    ),
    calendarExcludeNames: (env.CM_CALENDAR_EXCLUDE_NAMES ?? '')
      .split(',')
      .map((name) => name.trim())
      .filter((name) => name.length > 0),
    calendarNoPushNames: (env.CM_CALENDAR_NO_PUSH_NAMES ?? '')
      .split(',')
      .map((name) => name.trim())
      .filter((name) => name.length > 0),
    clientTokenTtlMs: parseBoundedInt(env.CM_CLIENT_TOKEN_TTL_MINUTES, 60, 1) * 60_000,
  };
}

/**
 * Config coherence — layer 2 (Dec 14, 2026).
 *
 * Layer 1 is the parsing above: every var is sanitized on its
 * own — absent or unparseable yields the designed default, and
 * parsing never throws. That guarantees each field is
 * individually sane; it cannot see fields in combination. This
 * pass is the cross-field layer: named invariants over the
 * EFFECTIVE config, each with a severity.
 *
 *   HARD — the combination is incoherent: serving sync on it
 *   would break a promise the config itself makes (trimming
 *   history a pull can still reach back into, a collation floor
 *   above the max window that caps it). The Durable Object's
 *   sync gate refuses every sync while a hard failure stands
 *   (reason 'config-invalid') — fail closed — and /health names
 *   the failures. Reads still serve whatever the cache holds,
 *   and /health itself always answers: the failure must be
 *   visible to be fixable.
 *
 *   SOFT — the combination is coherent but degraded or lossy:
 *   sync runs, and /health carries the warning by invariant
 *   name so the operator can see the trade they configured.
 *
 * Severities are chosen conservatively: an invariant is hard
 * only where no legitimate configuration violates it. Where
 * the system's own designed defaults embody a combination
 * (calendar: the 7-day retention default beside the 30-day
 * window default — the two are documented independent in this
 * file, retention trimming by event end), the check is soft.
 *
 * The fingerprint is a short non-cryptographic hash (FNV-1a)
 * of the effective config's canonical serialization: it names
 * WHICH config is live — so an operator or a reader can tell
 * two deploys' configs apart and notice a drift — without
 * carrying any value. Config holds no secrets (secrets live in
 * CollectorSecrets), but the fingerprint would be safe to
 * print even if it did: it is a hash, not a copy.
 */
export interface ConfigIssue {
  /** The invariant's stable name (the families agreed Dec 14, 2026). */
  invariant: string;
  /** What is wrong, stated relationally — never a config value. */
  detail: string;
}

export interface ConfigValidation {
  /** Fingerprint of the effective config (see configFingerprint). */
  fingerprint: string;
  /** Hard failures: sync refuses to serve while any stand. */
  hard: ConfigIssue[];
  /** Soft warnings: sync serves; the trade is health-visible. */
  soft: ConfigIssue[];
}

/**
 * A stable fingerprint of the effective config: FNV-1a over a
 * canonical serialization (fixed field order, primitives only).
 * The same effective config always yields the same fingerprint,
 * whatever order the vars arrived in; any effective change
 * yields a different one. Change detection only — never a
 * credential, never reversible to values.
 */
export function configFingerprint(cfg: CollectorConfig): string {
  const canonical = JSON.stringify([
    cfg.tenantId,
    cfg.projectNumber,
    cfg.projectId,
    cfg.oauthClientId,
    cfg.topicId,
    cfg.firestoreLocation,
    cfg.hostname,
    cfg.serviceAccounts.ingestWriter,
    cfg.serviceAccounts.reader,
    cfg.serviceAccounts.pubsubPush,
    cfg.ingestionEnabled,
    cfg.mailState,
    cfg.calendarState,
    cfg.knownEmails.join(','),
    [...cfg.accountFeeds.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(
        ([email, feeds]) =>
          `${email}:${FEED_IDS.filter((feed) => feeds[feed] !== undefined)
            .map((feed) => `${feed}=${feeds[feed]}`)
            .join(',')}`,
      )
      .join(';'),
    cfg.accountFeedsIssues.join(';'),
    [...cfg.accountCalendarIncludes.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([email, ids]) => `${email}:${ids.join(',')}`)
      .join(';'),
    cfg.accountCalendarIncludesIssues.join(';'),
    cfg.collation.floorMs,
    cfg.collation.errorStepMs,
    cfg.collation.errorGrowthRatio,
    cfg.collation.recoveryStepMs,
    cfg.collation.recoveryGrowthRatio,
    cfg.collation.maxWindowMs,
    cfg.collation.probeAfterMs,
    cfg.collation.jitterMaxMs,
    cfg.debugAuto.threshold,
    cfg.debugAuto.minWindowMs,
    cfg.recentBuffer.windowMs,
    cfg.recentBuffer.perFeedLimit,
    cfg.recentBuffer.maxBytes,
    cfg.cursorMaxAgeMs,
    cfg.pullBatchSize,
    cfg.pullMaxRecords,
    cfg.pullSubBatchPauseMs,
    cfg.httpTimeoutMs,
    cfg.pullDeadlineMs,
    cfg.mailRetentionMs,
    cfg.calendarRetentionMs,
    cfg.calendarWindowBackMs,
    cfg.calendarWindowForwardMs,
    cfg.calendarExcludeNames.join(','),
    cfg.calendarNoPushNames.join(','),
    cfg.clientTokenTtlMs,
    cfg.logLevel,
    cfg.usageBudget.dailyReads,
    cfg.usageBudget.dailyWrites,
  ]);
  let hash = 0x811c9dc5;
  for (let i = 0; i < canonical.length; i++) {
    hash ^= canonical.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

/**
 * Validate the effective config's cross-field coherence.
 * Pure and total: any CollectorConfig — parsed from env or
 * built by hand — gets a verdict, never a throw. `opts`
 * carries the one coherence input that is not part of
 * CollectorConfig: whether a debug floor is in effect for the
 * sync surface (CM_LOG_LEVEL at debug or below, or the legacy
 * CM_DEBUG_SYNC_ERRORS=1 mapping, §10.8), which the debug
 * coherence family reads.
 */
export function validateConfig(
  cfg: CollectorConfig,
  opts?: {
    debugSyncErrors?: boolean;
    /**
     * Test seam: the ceilings the retention_within_ceiling
     * invariant reads. Production callers never pass it — the
     * real §13.2 table (RETENTION_CEILINGS_MS) applies. It
     * exists so the invariant's logic is testable while the
     * real ceilings for the configured feeds are unbounded.
     */
    ceilings?: { mail: number; calendar: number };
  },
): ConfigValidation {
  const hard: ConfigIssue[] = [];
  const soft: ConfigIssue[] = [];
  const ceilings = opts?.ceilings ?? RETENTION_CEILINGS_MS;

  // retention_within_ceiling: the configured retentions stay
  // under the system-max ceilings (§13.2) — the config-level
  // mirror of validateHostPolicy, checked before any engine is
  // built and visible on /health instead of only at engine
  // construction. Mail and calendar are the feeds this config
  // carries; their ceilings are unbounded today (see
  // retention.ts), so this bites the day a ceiling is ruled.
  if (cfg.mailRetentionMs > ceilings.mail) {
    hard.push({
      invariant: 'retention_within_ceiling',
      detail: 'mail retention exceeds the system-max ceiling for the mail feed',
    });
  }
  if (cfg.calendarRetentionMs > ceilings.calendar) {
    hard.push({
      invariant: 'retention_within_ceiling',
      detail: 'calendar retention exceeds the system-max ceiling for the calendar feed',
    });
  }

  // retention_covers_window: retention must reach at least as
  // far back as the furthest reach a sync can make, or the
  // cache trims history a pull still promises to cover. For
  // mail the reach is the pull cap (§3.1) — hard, because a
  // re-anchor into trimmed history can never be satisfied.
  // For calendar the reach is the window sync's back edge
  // (§3.2) — soft, because calendar retention trims by event
  // END and the two are documented independent above: a short
  // retention beside a wide window is lossy (the oldest part
  // of the window is trimmed about as fast as it is fetched),
  // not incoherent, and the designed defaults embody it.
  if (cfg.mailRetentionMs < cfg.cursorMaxAgeMs) {
    hard.push({
      invariant: 'retention_covers_window',
      detail:
        'mail retention is shorter than the pull cap: a re-anchor can reach back into already-trimmed history',
    });
  }
  if (cfg.calendarState !== 'off' && cfg.calendarRetentionMs < cfg.calendarWindowBackMs) {
    soft.push({
      invariant: 'retention_covers_window',
      detail:
        'calendar retention is shorter than the calendar window back edge: the oldest part of the sync window is trimmed about as fast as it is fetched',
    });
  }

  // window_ordered: the ordered shapes agree with each other.
  // A collation floor above the max window leaves no legal
  // window at all; a record ceiling below one batch makes
  // every pull unsatisfiable. Jitter wider than the floor is
  // merely noisy pacing — soft.
  if (cfg.collation.floorMs > cfg.collation.maxWindowMs) {
    hard.push({
      invariant: 'window_ordered',
      detail: 'the collation floor exceeds the max collation window: no legal window exists',
    });
  }
  if (cfg.pullMaxRecords < cfg.pullBatchSize) {
    hard.push({
      invariant: 'window_ordered',
      detail: 'the pull record ceiling is below one pull batch: no pull can complete a batch',
    });
  }
  if (cfg.collation.jitterMaxMs > cfg.collation.floorMs) {
    soft.push({
      invariant: 'window_ordered',
      detail: 'the collation jitter exceeds the collation floor: fire times spread wider than the minimum window',
    });
  }

  // feature_has_prerequisites: a feature that is switched on
  // carries the minimums its machinery divides by, waits on,
  // or expires by. The env parser's floors guarantee these for
  // parsed configs; the invariant guards the config object
  // itself, the same way validateHostPolicy guards a
  // hand-built retention policy.
  if (
    cfg.calendarState !== 'off' &&
    (cfg.calendarWindowBackMs <= 0 || cfg.calendarWindowForwardMs <= 0)
  ) {
    hard.push({
      invariant: 'feature_has_prerequisites',
      detail: 'the calendar feed is on but a calendar window edge is not positive',
    });
  }
  if (cfg.debugAuto.threshold < 1 || cfg.debugAuto.minWindowMs <= 0) {
    hard.push({
      invariant: 'feature_has_prerequisites',
      detail: 'the auto-debug policy is not sane: its threshold or minimum window is not positive',
    });
  }
  if (cfg.clientTokenTtlMs <= 0) {
    hard.push({
      invariant: 'feature_has_prerequisites',
      detail: 'the client-token lifetime is not positive: every issued token would be born expired',
    });
  }
  if (cfg.httpTimeoutMs <= 0) {
    hard.push({
      invariant: 'feature_has_prerequisites',
      detail: 'the per-call HTTP timeout is not positive: no external call could ever run',
    });
  }
  if (cfg.pullDeadlineMs <= 0) {
    hard.push({
      invariant: 'feature_has_prerequisites',
      detail: 'the whole-pull deadline is not positive: every pull would expire before it could run',
    });
  }

  // debug_manual_vs_auto: the two debug lanes cohere. The
  // manual switch wins by design (no issue either way); the
  // auto lane's minimum window should span at least one
  // collated retry at the worst spacing — the max collation
  // window — or an account pinned at the cap can pass the
  // whole capture window with no retry inside it and the real
  // error never lands. Degraded capture, not broken sync:
  // soft.
  if (!opts?.debugSyncErrors && cfg.debugAuto.minWindowMs < cfg.collation.maxWindowMs) {
    soft.push({
      invariant: 'debug_manual_vs_auto',
      detail:
        'the auto-debug minimum window is shorter than the max collation window: an account pinned at the cap may run no retry inside the capture window',
    });
  }

  // usage_budget_positive (§10.7): the headroom computation is
  // a ratio against the daily budgets — a non-positive budget
  // makes the ratio meaningless and the warning state a lie in
  // one direction or the other. The env parser's floors
  // guarantee positivity for parsed configs; the invariant
  // guards the config object itself.
  if (cfg.usageBudget.dailyReads <= 0 || cfg.usageBudget.dailyWrites <= 0) {
    hard.push({
      invariant: 'usage_budget_positive',
      detail: 'a daily Firestore budget is not positive: the headroom ratio has no denominator',
    });
  }

  // account_feeds_valid (Dec 15, 2026, §19): the per-account
  // feed map parsed clean. A malformed entry is HARD, unlike
  // the scalar knobs' degrade-to-default: this map decides
  // what is collected for each account, so a typo silently
  // degrading would widen or narrow collection invisibly.
  // The parse issues are relational (entry positions), never
  // values, like every issue on this surface.
  for (const issue of cfg.accountFeedsIssues) {
    hard.push({ invariant: 'account_feeds_valid', detail: issue });
  }

  // account_feeds_known_accounts (Dec 15, 2026, §19): every
  // account the map names is on the operator's known-accounts
  // list (CM_KNOWN_EMAILS) — the deployment's account
  // universe, the same list the §5.2 monitor checks binds
  // against. A name outside it is a typo or a stranger; with
  // no known list configured at all, every named account is
  // unknown. Hard for the same reason as above.
  if (cfg.accountFeeds.size > 0) {
    const known = new Set(cfg.knownEmails.map((email) => email.toLowerCase()));
    for (const email of cfg.accountFeeds.keys()) {
      if (!known.has(email)) {
        hard.push({
          invariant: 'account_feeds_known_accounts',
          detail:
            'the per-account feed map names an account that is not on the known-accounts list (CM_KNOWN_EMAILS)',
        });
      }
    }
  }

  // account_calendar_includes_valid (Dec 27, 2026): the
  // per-account calendar include lists parsed clean. Hard for
  // the same reason as account_feeds_valid: the lists decide
  // what is collected for each account, so a typo silently
  // degrading would widen or narrow collection invisibly.
  // The parse issues are relational (entry positions), never
  // values, like every issue on this surface.
  for (const issue of cfg.accountCalendarIncludesIssues) {
    hard.push({ invariant: 'account_calendar_includes_valid', detail: issue });
  }

  // account_calendar_includes_known_accounts (Dec 27, 2026):
  // every account the include lists name is on the operator's
  // known-accounts list (CM_KNOWN_EMAILS) — the same universe
  // the feed map is validated against. A name outside it is a
  // typo or a stranger; with no known list configured at all,
  // every named account is unknown. Hard for the same reason
  // as above.
  if (cfg.accountCalendarIncludes.size > 0) {
    const known = new Set(cfg.knownEmails.map((email) => email.toLowerCase()));
    for (const email of cfg.accountCalendarIncludes.keys()) {
      if (!known.has(email)) {
        hard.push({
          invariant: 'account_calendar_includes_known_accounts',
          detail:
            'the per-account calendar include lists name an account that is not on the known-accounts list (CM_KNOWN_EMAILS)',
        });
      }
    }
  }

  // log_level_valid (§10.8): the floor must be a rung of the
  // ladder — an off-ladder floor would silently enable or
  // suppress capture depending on how comparisons fell out.
  // The env parser falls back to the default for unrecognized
  // values; the invariant guards hand-built configs.
  if (!isLogLevel(cfg.logLevel)) {
    hard.push({
      invariant: 'log_level_valid',
      detail: 'the minimum log level is not a rung of the trace/debug/info/warn/error ladder',
    });
  }

  return { fingerprint: configFingerprint(cfg), hard, soft };
}

export function secretsFromEnv(env: CollectorEnv): CollectorSecrets {
  return {
    ...(env.CM_OAUTH_CLIENT_SECRET ? { oauthClientSecret: env.CM_OAUTH_CLIENT_SECRET } : {}),
    ...(env.CM_TOKEN_KEK ? { tokenKek: env.CM_TOKEN_KEK } : {}),
    ...(env.CM_INGEST_SA_KEY ? { ingestSaKeyJson: env.CM_INGEST_SA_KEY } : {}),
    ...(env.CM_READER_SA_KEY ? { readerSaKeyJson: env.CM_READER_SA_KEY } : {}),
    ...(env.CM_OPERATOR_KEY ? { operatorKey: env.CM_OPERATOR_KEY } : {}),
    ...(env.CM_STREAM_PRIVATE_KEY ? { streamPrivateKey: env.CM_STREAM_PRIVATE_KEY } : {}),
    ...(env.CM_STREAM_PUBLIC_KEY ? { streamPublicKey: env.CM_STREAM_PUBLIC_KEY } : {}),
  };
}

/** Full Pub/Sub topic resource name the Gmail watch publishes to. */
export function topicName(cfg: CollectorConfig): string {
  return `projects/${cfg.projectId}/topics/${cfg.topicId}`;
}

/** OAuth redirect URI (derived from the configured hostname, never stored). */
export function redirectUri(cfg: CollectorConfig): string {
  return `https://${cfg.hostname}/oauth/callback`;
}

/** Pub/Sub push endpoint URL (derived from the configured hostname). */
export function pushEndpoint(cfg: CollectorConfig): string {
  return `https://${cfg.hostname}/pubsub/push`;
}

/** Calendar channel webhook address (derived from the configured hostname, never stored). */
export function calendarWebhookAddress(cfg: CollectorConfig): string {
  return `https://${cfg.hostname}/calendar/notify`;
}

/** True while the hostname is still the fallback placeholder (CM_HOSTNAME unset). */
export function hostnameIsPlaceholder(cfg: CollectorConfig): boolean {
  return cfg.hostname === HOSTNAME_PLACEHOLDER;
}
