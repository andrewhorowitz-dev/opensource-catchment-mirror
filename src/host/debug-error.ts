/**
 * TEMPORARY diagnostic surface (Andrew, Nov 30, 2026) — remove after
 * the sync-engine failure is diagnosed. Same pattern as the earlier
 * connect-flow diagnostic (PR #10, reverted by PR #12 once it had
 * done its job).
 *
 * The same surface was briefly RE-ARMED for the connect routes on
 * Dec 1, 2026 (CM_DEBUG_CONNECT_ERRORS) to diagnose the first
 * re-consent failure ([already-bound]: the flow had no re-consent
 * path); the fix landed the same day (PR #26), the operator's live
 * re-consent proof passed, and the connect gate was removed again
 * in the PR #12-pattern close-out. Only the sync gate below
 * remains.
 *
 * The sync paths' failure responses are deliberately minimal (§8.2):
 * a failing sync becomes a bare 500 "request failed" at the Durable
 * Object and a SOMETHING_WORSE at the reader API, with nothing
 * logged. That posture is correct in steady state, but it made the
 * Nov 30, 2026 sync fault (every account bound, never synced, every
 * fill throwing on its first external step) undiagnosable from
 * outside. When the operator sets CM_DEBUG_SYNC_ERRORS=1, failures
 * on the DO /sync route and the DO /read fill carry a sanitized
 * "debug" field — "<ErrorName>: <sanitized message>" — alongside the
 * unchanged status and code, so the operator can read the failing
 * step off the response.
 *
 * Two additions (Dec 14, 2026):
 *   - The switch is a LIVE setting: it is flipped via the Worker's
 *     settings in place, never by a code deploy, and deploys
 *     preserve the live value (the operator's deploy tooling
 *     carries it through; --debug-sync / --no-debug-sync there
 *     are the deliberate overrides).
 *   - An AUTO lane: per account, when consecutive sync failures
 *     reach CM_DEBUG_AUTO_THRESHOLD the coordinator opens a
 *     capture window of at least CM_DEBUG_AUTO_MINUTES for that
 *     account (src/core/coordinator.ts, debugAutoActive), so an
 *     outage that starts while the manual switch is off still
 *     captures its own error text. Surfaces opened by the auto
 *     lane are marked `debugAuto`, which is what lets the Worker
 *     layer pass them through its manual-gate checks.
 *   - The gate itself is now the log-level model (§10.8): the
 *     surface's effective floor is CM_LOG_LEVEL, lowered to
 *     debug by the legacy switch above (the transition mapping)
 *     or by an active auto window — the auto lane's hard-class
 *     trigger (§10.7) included. debugSyncErrorsEnabled below is
 *     the configured half of that floor; the Durable Object
 *     composes it with the per-account auto state.
 *
 * Sanitization is the safety-critical part. Only the error's NAME
 * and a scrubbed message are surfaced:
 *   - no authorization codes, tokens, secrets, or key material
 *     (sensitive key=value / key: value pairs are replaced — in
 *     plain AND JSON-quoted shapes, since the Firestore store
 *     embeds raw JSON error bodies in its messages — and any long
 *     base64-ish run is replaced wholesale);
 *   - no identifiers: email addresses, dotted token shapes
 *     (ya29.* / JWT segments), and long numeric IDs (a Google
 *     `sub` is ~21 digits) are replaced;
 *   - no URLs (a URL can carry a query string full of codes);
 *   - no stack traces (name + message only, never err.stack);
 *   - the message is whitespace-collapsed and truncated to 200
 *     characters.
 * Google's own error codes (invalid_client, invalid_grant, …) and
 * Firestore/gRPC status text survive scrubbing by design — naming
 * the failing step is the entire point. With the var absent or set
 * to anything other than exactly "1", responses are byte-identical
 * to the minimal surface.
 */

import { configFromEnv, type CollectorEnv } from './config.js';
import { legacyDebugFloor, levelEnabled, moreVerboseFloor, type LogLevel } from '../core/log-level.js';

/**
 * The sync surface's CONFIGURED log floor (§10.8): the
 * CM_LOG_LEVEL floor, lowered to debug when the legacy switch
 * is set — the transition mapping (CM_DEBUG_SYNC_ERRORS=1
 * reads as a debug floor for this surface). The auto-debug
 * window's raise is per-account state and layers on top of
 * this at the coordinator call site; this function is the
 * deployment-wide half only.
 */
export function syncLogFloor(env: CollectorEnv): LogLevel {
  const configured = configFromEnv(env).logLevel;
  const legacy = legacyDebugFloor(env.CM_DEBUG_SYNC_ERRORS);
  return legacy === null ? configured : moreVerboseFloor(configured, legacy);
}

/**
 * Whether debug-level capture calls pass the sync surface's
 * configured floor (§10.8). Under the pre-level boolean model
 * this was exactly CM_DEBUG_SYNC_ERRORS === '1'; the mapping
 * keeps that setting's meaning (a set switch still enables the
 * surface) and adds the model's own spelling: CM_LOG_LEVEL at
 * debug or trace enables it too. Fail closed otherwise.
 */
export function debugSyncErrorsEnabled(env: CollectorEnv): boolean {
  return levelEnabled('debug', syncLogFloor(env));
}

const MAX_MESSAGE_CHARS = 200;

/** Error names are class identifiers; anything else is not surfaced. */
const SAFE_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/;

/** ConnectError reasons and similar slugs: lowercase words + hyphens. */
const SAFE_REASON = /^[a-z0-9][a-z0-9-]{0,63}$/;

const URL_PATTERN = /https?:\/\/[^\s]+/gi;
const BEARER_PATTERN = /\bBearer\s+[^\s,;]+/gi;
const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
/**
 * Sensitive key/value pairs, plain (`code=…`, `secret: …`) and
 * JSON-shaped (`"client_secret": "…"` — note the optional closing
 * quote between key and separator). Security review S-D1 (PR #10).
 */
const SENSITIVE_PAIR_PATTERN =
  /\b(access_token|refresh_token|id_token|client_secret|private_key|confirm_token|api[_-]?key|authorization|password|secret|token|state|invite|code|key)["']?(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)/gi;
/** Dotted token shapes (ya29.*, JWTs): dot-joined segments defeat per-segment length rules. */
const DOTTED_TOKEN_PATTERN = /\b[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]{2,})+\b/g;
/** Long numeric identifiers (Google `sub` ≈ 21 digits; timestamps are 13 and survive). */
const LONG_NUMBER_PATTERN = /\b\d{15,}\b/g;
const LONG_RUN_PATTERN = /[A-Za-z0-9+/=_-]{24,}/g;

/** Scrub a raw error message down to a value-free diagnostic line. */
export function sanitizeErrorMessage(message: string): string {
  const scrubbed = message
    .replace(URL_PATTERN, '[url]')
    .replace(BEARER_PATTERN, 'Bearer [redacted]')
    .replace(EMAIL_PATTERN, '[email]')
    .replace(SENSITIVE_PAIR_PATTERN, '$1$2[redacted]')
    .replace(DOTTED_TOKEN_PATTERN, '[redacted]')
    .replace(LONG_NUMBER_PATTERN, '[id]')
    .replace(LONG_RUN_PATTERN, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim();
  return scrubbed.length > MAX_MESSAGE_CHARS ? scrubbed.slice(0, MAX_MESSAGE_CHARS) : scrubbed;
}

/**
 * "<ErrorName>: <sanitized message>" for a thrown value. A
 * ConnectError reason slug (invalid-state, email-mismatch, …) is
 * prefixed to the message when present — it names the failing step
 * most precisely.
 */
export function describeErrorForDebug(err: unknown): string {
  const rawName = err instanceof Error ? err.name : '';
  const name = SAFE_NAME.test(rawName) ? rawName : 'Error';
  const rawMessage = err instanceof Error ? err.message : String(err ?? '');
  const reason =
    typeof err === 'object' && err !== null && 'reason' in err
      ? (err as { reason: unknown }).reason
      : undefined;
  const message = sanitizeErrorMessage(rawMessage);
  return typeof reason === 'string' && SAFE_REASON.test(reason)
    ? `${name}: [${reason}] ${message}`
    : `${name}: ${message}`;
}
