/**
 * Shared HTTP transport bounds.
 *
 * Every external call the collector makes is bounded by a
 * per-call timeout (spec §7): a stalled upstream must surface as
 * an ordinary recorded failure (class TimeoutError), never as a
 * silent hang. The bound is configured in seconds via
 * CM_HTTP_TIMEOUT_SECONDS (src/host/config.ts) and wired into
 * the three transport chokepoints — the Gmail REST client, the
 * Firestore REST client (document calls and its service-account
 * token fetch), and the Google OAuth transport. Signals are
 * created per call inside the transports, never hoisted: a
 * shared signal would fire once and abort everything after it.
 */
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;
