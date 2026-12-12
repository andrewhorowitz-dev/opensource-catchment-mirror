/**
 * The live Google OAuth HTTP transport (token + userinfo endpoints).
 * Kept separate from GoogleOAuthClient so tests inject fakes.
 *
 * Error hygiene: a failed token request throws an Error naming only
 * Google's error CODE (e.g. invalid_grant) — never the request body,
 * which contains credential material.
 *
 * Per-call timeout (spec §7): every fetch carries an
 * AbortSignal.timeout signal created per call. A timeout throws
 * before any response body exists, so it can never be read as an
 * invalid_grant response — the dead-token classification in
 * oauth.ts keys on a received error body (and, for thrown errors,
 * on the message naming the code; a TimeoutError's message does
 * not), so a stalled token endpoint records an ordinary failure,
 * never a revocation.
 */

import type { GoogleOAuthHttp } from '../auth/oauth.js';
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';

export function fetchGoogleOAuthHttp(
  fetchFn: typeof fetch = fetch,
  timeoutMs: number = DEFAULT_HTTP_TIMEOUT_MS,
): GoogleOAuthHttp {
  return {
    async tokenRequest(params) {
      const res = await fetchFn('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(params).toString(),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(`token endpoint error: ${String(body.error ?? res.status)}`);
      }
      return body;
    },
    async userinfo(accessToken) {
      const res = await fetchFn('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { authorization: `Bearer ${accessToken}` },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) throw new Error(`userinfo endpoint error: ${res.status}`);
      return (await res.json()) as Record<string, unknown>;
    },
  };
}
