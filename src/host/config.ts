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

import type { FeedState, TenantId } from '../core/types.js';

export type { FeedState } from '../core/types.js';
import { DEFAULT_COLLATION_POLICY, type CollationPolicy } from '../core/collation.js';
import { DEFAULT_DEBUG_AUTO_POLICY, type DebugAutoPolicy } from '../core/coordinator.js';
import { DAY_MS, MAIL_RETENTION_DEFAULT_MS, RETENTION_DEFAULTS_MS } from '../core/retention.js';
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';
import { MAX_PULL_WINDOW_MS } from '../feeds/mail/mail.js';
import { CALENDAR_WINDOW_EDGE_DEFAULT_MS } from '../feeds/calendar/calendar.js';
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
  /** Tenant this deployment serves. */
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
   * The collation scheduler policy (spec §10.5): how long change
   * notifications collect before a pull, how the window adapts to
   * failures and successes, the max window that caps it (the
   * capped window is the pause), the probe interval that bounds
   * notification silence, and the per-fire jitter. From the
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
   * (whole days); falls back to the §13.2 default (7 days, which
   * is also the system-max ceiling: a host may configure lower,
   * never higher, and an over-ceiling value fails loudly at
   * engine construction like any invalid policy, §13.1).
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
   * Additional calendar IDs to cache beyond each account's
   * primary calendar (Phase 2): the calendar selection is the
   * primary plus this list, never a sweep of every calendar the
   * account can see. From CM_CALENDAR_IDS (comma-separated).
   */
  calendarIds: readonly string[];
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
   * Per-feed run states (Dec 12, 2026, §19) — plain vars, never
   * secrets: 'on' | 'hold' | 'off' (case-insensitive). Absent or
   * unrecognized falls back to the pre-var behavior — mail 'on',
   * calendar 'off' — and parsing never throws.
   */
  CM_MAIL_STATE?: string;
  CM_CALENDAR_STATE?: string;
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
   * Additional calendar IDs to cache beyond each account's
   * primary calendar (Phase 2) — a comma-separated plain var,
   * never a secret. Absent means primary only.
   */
  CM_CALENDAR_IDS?: string;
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
    mailState: feedStateVar(env.CM_MAIL_STATE, 'on'),
    calendarState: feedStateVar(env.CM_CALENDAR_STATE, 'off'),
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
    cursorMaxAgeMs: fractionalHoursVar(env.CM_CURSOR_MAX_AGE_HOURS, MAX_PULL_WINDOW_MS),
    pullBatchSize: parseBoundedInt(env.CM_PULL_BATCH_SIZE, DEFAULT_PULL_BATCH_SIZE, 1),
    pullMaxRecords: parseBoundedInt(env.CM_PULL_MAX_RECORDS, DEFAULT_PULL_MAX_RECORDS, 1),
    pullSubBatchPauseMs: secondsVar(env.CM_PULL_SUBBATCH_PAUSE_SECONDS, DEFAULT_PULL_SUBBATCH_PAUSE_MS),
    httpTimeoutMs: secondsVar(env.CM_HTTP_TIMEOUT_SECONDS, DEFAULT_HTTP_TIMEOUT_MS, 1),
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
    calendarIds: (env.CM_CALENDAR_IDS ?? '')
      .split(',')
      .map((id) => id.trim())
      .filter((id) => id.length > 0),
    clientTokenTtlMs: parseBoundedInt(env.CM_CLIENT_TOKEN_TTL_MINUTES, 60, 1) * 60_000,
  };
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
