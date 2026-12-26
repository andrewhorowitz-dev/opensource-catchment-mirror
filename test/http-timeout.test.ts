/**
 * Per-call HTTP timeouts (spec §7; reuse survey Appendix A1–A3,
 * Dec 11, 2026). Every external fetch the collector makes carries
 * an AbortSignal.timeout signal, created per call at the three
 * transport chokepoints, bounded by CM_HTTP_TIMEOUT_SECONDS
 * (default 10). These tests pin:
 *  - the config knob: default 10s, a non-default value honored,
 *    unparseable/below-floor values fall back without throwing;
 *  - each transport passes an AbortSignal to fetch, and a fetch
 *    that never resolves fails with class TimeoutError once the
 *    configured period elapses;
 *  - a timeout is NOT a token-death signal: it propagates raw out
 *    of the Gmail client (never wrapped as GmailApiError), and an
 *    OAuth refresh that times out does NOT become TokenDeadError
 *    (no response body exists for invalid_grant to be read from);
 *  - no retries are added: one hanging call, exactly one fetch.
 *
 * The Calendar transport (the fourth chokepoint, same signal
 * discipline) and the reader-API client (HttpReaderApi — the
 * last unbounded fetch site in the tree) are pinned by the two
 * sections at the end: each passes a per-call signal, and a
 * never-resolving fetch fails with TimeoutError once the bound
 * elapses.
 */
import { describe, expect, it } from 'vitest';
import { configFromEnv, type CollectorEnv } from '../src/host/config.js';
import { GmailApiError, RestGmailClient } from '../src/google/gmail-rest.js';
import { RestCalendarClient } from '../src/google/calendar-rest.js';
import { FirestoreClient } from '../src/store/firestore-rest.js';
import { fetchGoogleOAuthHttp } from '../src/host/google-http.js';
import { GoogleOAuthClient } from '../src/auth/oauth.js';
import { TokenDeadError } from '../src/auth/token-vault.js';
import { HttpReaderApi } from '../src/readers/daily-digest.js';

/** A fetch that never resolves on its own; it rejects with the signal's abort reason. */
function hangingFetch(counter?: { calls: number }): typeof fetch {
  return ((_input: unknown, init?: RequestInit) => {
    if (counter) counter.calls += 1;
    return new Promise((_resolve, reject) => {
      const signal = init?.signal;
      if (!signal) {
        reject(new Error('fetch called without an AbortSignal'));
        return;
      }
      if (signal.aborted) {
        reject(signal.reason);
        return;
      }
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  }) as unknown as typeof fetch;
}

/** A fetch that records the signals it receives and answers immediately. */
function recordingFetch(signals: (AbortSignal | null | undefined)[]): typeof fetch {
  return (async (_input: unknown, init?: RequestInit) => {
    signals.push(init?.signal);
    return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600, historyId: '99' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as unknown as typeof fetch;
}

async function makeSaJson(): Promise<string> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
  let bin = '';
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin);
  const lines = b64.match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN PRIVATE KEY-----\n${lines.join('\n')}\n-----END PRIVATE KEY-----\n`; // gitleaks:allow — test-only fixture: the key is generated in-test by WebCrypto above; no real key material exists in source
  return JSON.stringify({
    client_email: 'svc@test-project.iam.gserviceaccount.com',
    private_key: pem,
    project_id: 'test-project',
  });
}

describe('CM_HTTP_TIMEOUT_SECONDS (config)', () => {
  it('defaults to 10 seconds when the var is absent', () => {
    expect(configFromEnv({} as CollectorEnv).httpTimeoutMs).toBe(10_000);
  });

  it('honors a non-default value (configurability)', () => {
    expect(configFromEnv({ CM_HTTP_TIMEOUT_SECONDS: '3' } as CollectorEnv).httpTimeoutMs).toBe(3_000);
    expect(configFromEnv({ CM_HTTP_TIMEOUT_SECONDS: '25' } as CollectorEnv).httpTimeoutMs).toBe(25_000);
  });

  it('falls back to the default for unparseable or below-floor values, never throwing', () => {
    expect(configFromEnv({ CM_HTTP_TIMEOUT_SECONDS: 'abc' } as CollectorEnv).httpTimeoutMs).toBe(10_000);
    expect(configFromEnv({ CM_HTTP_TIMEOUT_SECONDS: '0' } as CollectorEnv).httpTimeoutMs).toBe(10_000);
    expect(configFromEnv({ CM_HTTP_TIMEOUT_SECONDS: '-5' } as CollectorEnv).httpTimeoutMs).toBe(10_000);
  });
});

describe('Gmail transport timeout (A1)', () => {
  it('passes an AbortSignal to fetch', async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    const client = new RestGmailClient({
      accessToken: async () => 'test-token',
      fetchFn: recordingFetch(signals),
      timeoutMs: 5_000,
    });
    await client.profileHistoryId();
    expect(signals).toHaveLength(1);
    expect(signals[0]).toBeInstanceOf(AbortSignal);
  });

  it('a never-resolving fetch fails with TimeoutError, unwrapped, after exactly one attempt', async () => {
    const counter = { calls: 0 };
    const client = new RestGmailClient({
      accessToken: async () => 'test-token',
      fetchFn: hangingFetch(counter),
      timeoutMs: 25,
    });
    const err = await client.profileHistoryId().then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('TimeoutError');
    expect(err).not.toBeInstanceOf(GmailApiError);
    expect(counter.calls).toBe(1); // no retries added
  });
});

describe('Firestore transport timeouts (A2)', () => {
  it('passes an AbortSignal to fetch on the document call and the token exchange', async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    const client = new FirestoreClient({
      projectId: 'test-project',
      saKeyJson: await makeSaJson(),
      fetchFn: recordingFetch(signals),
      timeoutMs: 5_000,
    });
    await client.getDoc('tenants/t/accounts/a');
    // token exchange first, then the document call — both signaled.
    expect(signals.length).toBeGreaterThanOrEqual(2);
    for (const s of signals) expect(s).toBeInstanceOf(AbortSignal);
  });

  it('a never-resolving service-account token fetch fails with TimeoutError', async () => {
    const client = new FirestoreClient({
      projectId: 'test-project',
      saKeyJson: await makeSaJson(),
      fetchFn: hangingFetch(),
      timeoutMs: 25,
    });
    const err = await client.getAccessToken().then(
      () => null,
      (e: unknown) => e,
    );
    expect((err as Error).name).toBe('TimeoutError');
  });

  it('a never-resolving document fetch fails with TimeoutError (token served, doc hangs)', async () => {
    const saKeyJson = await makeSaJson();
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      if (String(input).includes('oauth2.googleapis.com')) {
        return new Response(JSON.stringify({ access_token: 'tok', expires_in: 3600 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return hangingFetch()(input as string, init);
    }) as unknown as typeof fetch;
    const client = new FirestoreClient({ projectId: 'test-project', saKeyJson, fetchFn, timeoutMs: 25 });
    const err = await client.getDoc('tenants/t/accounts/a').then(
      () => null,
      (e: unknown) => e,
    );
    expect((err as Error).name).toBe('TimeoutError');
  });
});

describe('OAuth transport timeout (A3)', () => {
  it('passes an AbortSignal to fetch on token and userinfo calls', async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    const http = fetchGoogleOAuthHttp(recordingFetch(signals), 5_000);
    await http.tokenRequest({ grant_type: 'refresh_token', refresh_token: 'rt' });
    await http.userinfo('tok');
    expect(signals).toHaveLength(2);
    for (const s of signals) expect(s).toBeInstanceOf(AbortSignal);
  });

  it('a never-resolving token fetch fails with TimeoutError', async () => {
    const http = fetchGoogleOAuthHttp(hangingFetch(), 25);
    const err = await http.tokenRequest({ grant_type: 'refresh_token', refresh_token: 'rt' }).then(
      () => null,
      (e: unknown) => e,
    );
    expect((err as Error).name).toBe('TimeoutError');
  });

  it('a refresh that times out is NOT classified as token death (no TokenDeadError)', async () => {
    const oauth = new GoogleOAuthClient({
      clientId: 'client-id',
      clientSecret: 'secret',
      redirectUri: 'https://collector.invalid/auth/callback',
      http: fetchGoogleOAuthHttp(hangingFetch(), 25),
    });
    const err = await oauth.refresh('refresh-token').then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('TimeoutError');
    expect(err).not.toBeInstanceOf(TokenDeadError);
  });
});

describe('Calendar transport timeout', () => {
  it('a never-resolving fetch fails with TimeoutError after exactly one attempt', async () => {
    const counter = { calls: 0 };
    const client = new RestCalendarClient({
      accessToken: async () => 'test-token',
      fetchFn: hangingFetch(counter),
      timeoutMs: 25,
    });
    const err = await client.calendarList().then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('TimeoutError');
    expect(counter.calls).toBe(1); // no retries added
  });
});

describe('Reader API client timeout (HttpReaderApi)', () => {
  it('passes an AbortSignal to fetch on the authenticate and read calls', async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      signals.push(init?.signal);
      const payload = String(input).includes('/authenticate')
        ? {
            kind: 'authenticated',
            clientId: 'client-1',
            clientToken: 'cmc_test-token',
            expiresAt: Date.now() + 60 * 60 * 1000,
            sessionId: 'cms_test-session',
          }
        : { kind: 'answer', items: [] };
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as unknown as typeof fetch;
    const api = new HttpReaderApi('https://collector.example.com', 'reader-key', fetchFn, 5_000);
    await api.readMail('sub-1' as never, 10);
    expect(signals).toHaveLength(2);
    for (const s of signals) expect(s).toBeInstanceOf(AbortSignal);
  });

  it('a never-resolving authenticate fetch fails with TimeoutError', async () => {
    const api = new HttpReaderApi('https://collector.example.com', 'reader-key', hangingFetch(), 25);
    const err = await api.readMail('sub-1' as never, 10).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('TimeoutError');
  });

  it('a never-resolving read fetch fails with TimeoutError (session minted, read hangs)', async () => {
    const fetchFn = (async (input: unknown, init?: RequestInit) => {
      if (String(input).includes('/authenticate')) {
        return new Response(
          JSON.stringify({
            kind: 'authenticated',
            clientId: 'client-1',
            clientToken: 'cmc_test-token',
            expiresAt: Date.now() + 60 * 60 * 1000,
            sessionId: 'cms_test-session',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return hangingFetch()(input as string, init);
    }) as unknown as typeof fetch;
    const api = new HttpReaderApi('https://collector.example.com', 'reader-key', fetchFn, 25);
    const err = await api.readMail('sub-1' as never, 10).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe('TimeoutError');
  });
});
