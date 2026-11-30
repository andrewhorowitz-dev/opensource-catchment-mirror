/**
 * TEMPORARY diagnostic surface (Andrew, Nov 30, 2026) — remove after
 * the connect-flow failure is diagnosed.
 *
 * The connect flow's failure responses are deliberately minimal
 * (§8.2): every throw in the route switch becomes the identical
 * plain-text 500 "request failed", with nothing logged. That posture
 * is correct in steady state, but it makes a deterministic callback
 * failure undiagnosable from outside. When the operator sets
 * CM_DEBUG_CONNECT_ERRORS=1, failures on the three connect-flow
 * routes (/connect/start, /oauth/callback, /connect/confirm) return
 * "request failed: <ErrorName>: <sanitized message>" instead, so the
 * operator can read the failing step off the failure page.
 *
 * Sanitization is the safety-critical part. Only the error's NAME
 * and a scrubbed message are surfaced:
 *   - no authorization codes, tokens, secrets, or key material
 *     (key=value / key: value pairs for sensitive keys are replaced,
 *     and any long base64-ish run is replaced wholesale);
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

import type { CollectorEnv } from './config.js';

/** The gate: exactly "1", nothing else (fail closed, like the rest). */
export function debugConnectErrorsEnabled(env: CollectorEnv): boolean {
  return env.CM_DEBUG_CONNECT_ERRORS === '1';
}

const MAX_MESSAGE_CHARS = 200;

/** Error names are class identifiers; anything else is not surfaced. */
const SAFE_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/;

/** ConnectError reasons and similar slugs: lowercase words + hyphens. */
const SAFE_REASON = /^[a-z0-9][a-z0-9-]{0,63}$/;

const URL_PATTERN = /https?:\/\/[^\s]+/gi;
const BEARER_PATTERN = /\bBearer\s+[^\s,;]+/gi;
const SENSITIVE_PAIR_PATTERN =
  /\b(access_token|refresh_token|id_token|client_secret|api[_-]?key|authorization|password|secret|token|code|key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)/gi;
const LONG_RUN_PATTERN = /[A-Za-z0-9+/=_-]{24,}/g;

/** Scrub a raw error message down to a value-free diagnostic line. */
export function sanitizeErrorMessage(message: string): string {
  const scrubbed = message
    .replace(URL_PATTERN, '[url]')
    .replace(BEARER_PATTERN, 'Bearer [redacted]')
    .replace(SENSITIVE_PAIR_PATTERN, '$1$2[redacted]')
    .replace(LONG_RUN_PATTERN, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim();
  return scrubbed.length > MAX_MESSAGE_CHARS ? scrubbed.slice(0, MAX_MESSAGE_CHARS) : scrubbed;
}

/**
 * "<ErrorName>: <sanitized message>" for a thrown value. A ConnectError
 * reason slug (invalid-state, email-mismatch, …) is prefixed to the
 * message when present — it names the failing step most precisely.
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
