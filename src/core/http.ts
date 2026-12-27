/**
 * Shared HTTP transport bounds.
 *
 * Every external call the collector makes is bounded by a
 * per-call timeout (spec §7): a stalled upstream must surface as
 * an ordinary recorded failure (class TimeoutError), never as a
 * silent hang. The bound is configured in seconds via
 * CM_HTTP_TIMEOUT_SECONDS (src/host/config.ts) and wired into
 * the transport chokepoints — the Gmail and Calendar REST
 * clients, the Firestore REST client (document calls and its
 * service-account token fetch), the Google OAuth transport, and
 * the reader-API client — through the bounded ky instance built
 * by boundedHttp() below: the timeout is an option on the call,
 * never a hoisted shared signal (a shared signal would fire once
 * and abort everything after it).
 */
export const DEFAULT_HTTP_TIMEOUT_MS = 10_000;

import ky, { type KyInstance } from 'ky';

export type { KyInstance } from 'ky';

/**
 * A ky instance that reproduces this module's hand-rolled
 * discipline exactly:
 *  - the per-call timeout comes from the caller's configured
 *    bound (CM_HTTP_TIMEOUT_SECONDS via the transports' timeoutMs
 *    deps), replacing the hand-stamped AbortSignal.timeout;
 *  - ky's own TimeoutError carries name 'TimeoutError', so the
 *    failure recording (classifySyncError reads err.name) sees
 *    the identical class marker;
 *  - retries are DISABLED (limit 0): ky retries by default, and
 *    this system adds no retries at the transport layer — the
 *    collation discipline owns retry timing;
 *  - throwHttpErrors is false: the transports classify non-2xx
 *    responses themselves from the status + body, so ky must hand
 *    the Response back untouched instead of throwing HTTPError.
 */
/**
 * One signal that aborts when ANY of the given signals aborts
 * (the manual AbortSignal.any): used to compose a per-call
 * timeout signal with a coarser leg-level abort (the whole-pull
 * watchdog's, Dec 26, 2026) at the fetch boundary, so either
 * bound can end the call. An already-aborted input aborts the
 * result immediately, carrying its reason.
 */
export function combineAbortSignals(signals: readonly AbortSignal[]): AbortSignal {
  const controller = new AbortController();
  for (const signal of signals) {
    if (signal.aborted) {
      controller.abort(signal.reason);
      break;
    }
    signal.addEventListener('abort', () => controller.abort(signal.reason), { once: true });
  }
  return controller.signal;
}

export function boundedHttp(fetchFn: typeof fetch, timeoutMs: number): KyInstance {
  return ky.create({
    fetch: adaptFetch(fetchFn),
    timeout: timeoutMs,
    throwHttpErrors: false,
    retry: { limit: 0 },
  });
}

/**
 * ky dispatches fetch as fetch(Request) — the signal rides the
 * Request, headers are a Headers object, the body is a stream.
 * This codebase's transports (and every injected test fake) are
 * written against the (input, init) convention, with the signal
 * on init. The adapter translates ky's Request back to that
 * shape, buffering the (small, string) request body as text.
 * Responses pass through untouched.
 */
function adaptFetch(fetchFn: typeof fetch): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (input instanceof Request) {
      const headers: Record<string, string> = {};
      input.headers.forEach((value, key) => {
        headers[key] = value;
      });
      const hasBody = input.method !== 'GET' && input.method !== 'HEAD';
      const body = hasBody ? await input.text() : undefined;
      return fetchFn(input.url, {
        method: input.method,
        headers,
        ...(body !== undefined && body !== '' ? { body } : {}),
        signal: input.signal,
      });
    }
    return fetchFn(input, init);
  }) as typeof fetch;
}
