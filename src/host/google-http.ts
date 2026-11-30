/**
 * The live Google OAuth HTTP transport (token + userinfo endpoints).
 * Kept separate from GoogleOAuthClient so tests inject fakes.
 *
 * Error hygiene: a failed token request throws an Error naming only
 * Google's error CODE (e.g. invalid_grant) — never the request body,
 * which contains credential material.
 */

import type { GoogleOAuthHttp } from '../auth/oauth.js';

export function fetchGoogleOAuthHttp(fetchFn: typeof fetch = fetch): GoogleOAuthHttp {
  return {
    async tokenRequest(params) {
      const res = await fetchFn('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(params).toString(),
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
      });
      if (!res.ok) throw new Error(`userinfo endpoint error: ${res.status}`);
      return (await res.json()) as Record<string, unknown>;
    },
  };
}
