/**
 * The last-sync-error record (spec §10.6).
 *
 * When a sync fails, the coordinator's failure recording keeps one
 * bounded record of WHAT failed — a class marker, never a message:
 * the error's class name, a machine code when the error carries
 * one (a provider reason slug, e.g. Gmail's `rateLimitExceeded`,
 * or an HTTP status), and the failure time. The record rides the
 * health surface as `lastSyncError`, so "what's the error?" is
 * answerable from the reader side.
 *
 * Why not the message: error messages in this system can embed
 * provider payloads, identifiers, and request detail. A class and
 * a code name the failing step without carrying any of that — the
 * same discipline as the collation log's reason codes and the
 * health surface's standing "codes, counts, and timestamps only"
 * rule. The full sanitized message remains available on the
 * operator-gated temporary diagnostic (src/host/debug-error.ts);
 * this record is the always-on, reader-visible half.
 */

/** Error names are class identifiers; anything else is not recorded. */
const SAFE_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/;

/**
 * Machine-code slugs: a provider reason (`rateLimitExceeded`,
 * `invalid_grant`) is a single slug-shaped token from a fixed
 * vocabulary. Anything longer or with other characters is not a
 * code and is discarded.
 */
const SAFE_CODE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

/**
 * One account's most recent sync failure, as recorded by
 * AccountCoordinator.recordSyncFailure and carried on health.
 */
export interface LastSyncError {
  /** The error's class name (e.g. `GmailApiError`), or `Error`. */
  class: string;
  /**
   * The machine code, when the error carries one: a provider
   * reason slug in preference to the numeric HTTP status (the
   * reason names the failure more precisely). Never a message.
   */
  code?: string;
  /**
   * The failure class (§10.7): 'quota' and 'auth' are the HARD
   * classes that pause the account's sync on first occurrence;
   * 'transient' is everything else and keeps the ordinary
   * collation discipline. Absent on records written before the
   * taxonomy existed.
   */
  failureClass?: SyncFailureClass;
  /** Epoch ms of the failure. */
  at: number;
}

/**
 * The failure taxonomy (§10.7). A failure is HARD when retrying
 * on any collation timescale cannot heal it: the provider says
 * the resource pool is exhausted (quota), or the credential is
 * dead (auth). Everything else is transient — per-minute rate
 * throttles included: Gmail's rateLimitExceeded /
 * userRateLimitExceeded clear on their own and must never pause
 * an account.
 */
export type SyncFailureClass = 'quota' | 'auth' | 'transient';

/** Provider reason slugs that mean the resource pool is gone. */
const QUOTA_REASONS: ReadonlySet<string> = new Set(['RESOURCE_EXHAUSTED', 'quotaExceeded']);

/** Provider reason slugs that mean the credential is dead. */
const AUTH_REASONS: ReadonlySet<string> = new Set(['invalid_grant', 'UNAUTHENTICATED']);

/**
 * Classify a failure into the §10.7 taxonomy from the sanitized
 * class marker alone — the same inputs classifySyncError already
 * sanitizes (class name, reason slug, HTTP status; never the
 * message). TokenDeadError is the vault's dead-refresh-token
 * signal: an auth failure whose code is invalid_grant by
 * construction. An HTTP 401 from any Google surface is an auth
 * failure; a quota-named reason is a quota failure (a bare 429
 * with no reason is a throttle — transient).
 */
export function classifyFailureClass(marker: { class: string; code?: string }): SyncFailureClass {
  if (marker.class === 'TokenDeadError') return 'auth';
  const code = marker.code;
  if (code !== undefined) {
    if (QUOTA_REASONS.has(code)) return 'quota';
    if (AUTH_REASONS.has(code)) return 'auth';
    if (code === '401') return 'auth';
  }
  return 'transient';
}

/**
 * The code recorded for a failure: the marker's own code, with
 * the one synthesized case — a dead token IS invalid_grant, so
 * the record names the code even though TokenDeadError carries
 * no reason property of its own.
 */
export function failureCode(marker: { class: string; code?: string }): string | undefined {
  if (marker.code !== undefined) return marker.code;
  if (marker.class === 'TokenDeadError') return 'invalid_grant';
  return undefined;
}

/**
 * Emit a recorded failure at ERROR level (§10.9, Dec 15, 2026) —
 * the alert leg of the resilience wave (fleet item #837).
 *
 * Workers Issues detects error-level logs, failed invocations,
 * and 5xx responses; a failure the code catches and records
 * itself reaches none of those unless it is also EMITTED. The
 * Dec 14, 2026 Firestore quota exhaustion sat in the recorded
 * state, unalerted, for exactly that reason. So every handled
 * sync failure is logged here as well as recorded: the log line
 * is built ONLY from the already-sanitized record (class name,
 * machine code, failure class — each from a closed vocabulary or
 * a slug/status shape enforced by classifySyncError), never from
 * the error's message, a token, or any payload data. The
 * account-level real-time-issue notification policy turns this
 * emission into an email.
 */
export function logSyncFailure(record: LastSyncError): void {
  console.error(
    `sync failure: class=${record.class} code=${record.code ?? 'none'} ` +
      `failureClass=${record.failureClass ?? 'transient'}`,
  );
}

/**
 * The failure recorded when a later contact settles an
 * admitted pull whose outcome was never recorded (Dec 26,
 * 2026): the pull's invocation died — timeout abort, isolate
 * kill — before its own recording could run, so no original
 * error object exists to classify. The class name IS the
 * record's class (`unsettled-pull`, slug-shaped by design so
 * it passes the SAFE_NAME discipline unchanged); it carries
 * no code, so the taxonomy prices it transient — the window
 * steps, the cadence backs off, nothing pauses.
 */
export class UnsettledPullError extends Error {
  constructor() {
    super('admitted pull never recorded an outcome');
    this.name = 'unsettled-pull';
  }
}

/**
 * Reduce a thrown value to its class marker. Only the error's
 * NAME and a slug/status code are read — the message is never
 * consulted, so nothing in it can leak into the record.
 */
export function classifySyncError(err: unknown): { class: string; code?: string } {
  const rawName = err instanceof Error ? err.name : '';
  const cls = SAFE_NAME.test(rawName) ? rawName : 'Error';
  if (typeof err === 'object' && err !== null) {
    const reason = (err as { reason?: unknown }).reason;
    if (typeof reason === 'string' && SAFE_CODE.test(reason)) {
      return { class: cls, code: reason };
    }
    const status = (err as { status?: unknown }).status;
    if (typeof status === 'number' && Number.isFinite(status)) {
      return { class: cls, code: String(status) };
    }
  }
  return { class: cls };
}
