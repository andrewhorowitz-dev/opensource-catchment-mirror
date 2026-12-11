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
 * same discipline as the circuit breaker's reason codes and the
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
  /** Epoch ms of the failure. */
  at: number;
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
