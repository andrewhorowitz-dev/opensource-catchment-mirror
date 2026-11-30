/**
 * TEMPORARY diagnostic surface tests (Nov 30, 2026) — these tests are
 * removed together with src/host/debug-error.ts after diagnosis.
 *
 * The three guarantees that make the diagnostic safe to deploy:
 *   1. Debug OFF (var absent/other): connect-flow failures are the
 *      byte-identical §8.2 minimal surface — body exactly
 *      "request failed".
 *   2. Debug ON: the body names the error (class + ConnectError
 *      reason), so the failing step can be read off the page.
 *   3. The sanitizer strips planted code/token/secret-looking
 *      values, URLs, and long base64-ish runs — even when an
 *      upstream error message carries them.
 * Plus: the surface is connect-routes only — a failure on any other
 * route stays minimal even with debug on.
 */

import { describe, expect, it } from 'vitest';
import { ConnectError, InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import type { CollectorEnv } from '../src/host/config.js';
import {
  debugConnectErrorsEnabled,
  describeErrorForDebug,
  sanitizeErrorMessage,
} from '../src/host/debug-error.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const EMAIL = 'fourpshot@gmail.com';
const SUB = 'sub-1';

const okHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: SUB, email: EMAIL, email_verified: true };
  },
};

function makeEnv(extra: Partial<CollectorEnv> = {}): CollectorEnv {
  return {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_OPERATOR_KEY: 'operator-secret',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    ...extra,
  };
}

function makeHandlers(stores: MemoryStores, oauthHttp: GoogleOAuthHttp = okHttp) {
  return createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
}

describe('debug gate', () => {
  it('is on only for exactly "1"', () => {
    expect(debugConnectErrorsEnabled(makeEnv({ CM_DEBUG_CONNECT_ERRORS: '1' }))).toBe(true);
    expect(debugConnectErrorsEnabled(makeEnv())).toBe(false);
    expect(debugConnectErrorsEnabled(makeEnv({ CM_DEBUG_CONNECT_ERRORS: 'true' }))).toBe(false);
    expect(debugConnectErrorsEnabled(makeEnv({ CM_DEBUG_CONNECT_ERRORS: '0' }))).toBe(false);
  });
});

describe('sanitizeErrorMessage', () => {
  it('strips a planted authorization code and token/secret values', () => {
    const out = sanitizeErrorMessage(
      'token endpoint failed for code=4/0AX4XfWh-plantedcode and access_token=ya29.plantedtokenvalue with client_secret: hunter2hunter2',
    );
    expect(out).not.toContain('0AX4XfWh');
    expect(out).not.toContain('plantedcode');
    expect(out).not.toContain('ya29');
    expect(out).not.toContain('plantedtokenvalue');
    expect(out).not.toContain('hunter2');
    expect(out).toContain('[redacted]');
  });

  it('strips URLs and long base64-ish runs but keeps Google error codes', () => {
    const longRun = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcA';
    const out = sanitizeErrorMessage(
      `firestore call to https://firestore.googleapis.com/v1/projects/x/documents/y?access_token=zzz failed with ${longRun} — token endpoint error: invalid_client`,
    );
    expect(out).not.toContain('firestore.googleapis.com');
    expect(out).not.toContain(longRun);
    expect(out).not.toContain('zzz');
    expect(out).toContain('invalid_client');
  });

  it('strips JSON-shaped secret pairs (quoted keys and values)', () => {
    const out = sanitizeErrorMessage(
      '{"client_secret": "GOCSPX-plantedsecretvalue", "access_token": "ya29.planted-token-value", "error": "invalid_client"}',
    );
    expect(out).not.toContain('GOCSPX');
    expect(out).not.toContain('plantedsecretvalue');
    expect(out).not.toContain('ya29');
    expect(out).not.toContain('planted-token-value');
    expect(out).toContain('invalid_client');
  });

  it('strips identifiers from a Firestore-style error body but keeps the status', () => {
    const out = sanitizeErrorMessage(
      'firestore getDoc failed: 403 {"error":{"code":403,"message":"Missing or insufficient permissions at projects/catchment-mirror/databases/(default)/documents/tenants/andrew/accounts/123456789012345678901 for cm-ingest-writer@catchment-mirror.iam.gserviceaccount.com","status":"PERMISSION_DENIED"}}',
    );
    expect(out).not.toContain('123456789012345678901');
    expect(out).not.toContain('cm-ingest-writer@');
    expect(out).toContain('PERMISSION_DENIED');
    expect(out).toContain('403');
  });

  it('strips dotted token values whose segments are each short', () => {
    const out = sanitizeErrorMessage('exchange failed for ya29.ab12.cd34 today');
    expect(out).not.toContain('ab12');
    expect(out).not.toContain('cd34');
    expect(out).toContain('[redacted]');
  });

  it('collapses whitespace and truncates to 200 characters', () => {
    const out = sanitizeErrorMessage(`state   is\nunknown ${'word '.repeat(120)}`);
    expect(out.length).toBeLessThanOrEqual(200);
    expect(out).not.toContain('  ');
    expect(out.startsWith('state is unknown')).toBe(true);
  });
});

describe('describeErrorForDebug', () => {
  it('names the error and prefixes a ConnectError reason slug', () => {
    const out = describeErrorForDebug(
      new ConnectError('invalid-state', 'state is unknown, expired, or already used'),
    );
    expect(out).toBe('ConnectError: [invalid-state] state is unknown, expired, or already used');
  });

  it('falls back to a plain name for non-Error throws', () => {
    expect(describeErrorForDebug('boom')).toBe('Error: boom');
  });
});

describe('collector worker — temporary connect diagnostic', () => {
  it('debug off: callback failure body is exactly "request failed"', async () => {
    const stores = createMemoryStores();
    const handlers = makeHandlers(stores);
    const res = await handlers.fetch(
      new Request('https://collector.example.com/oauth/callback?code=code-1&state=bogus-state'),
      makeEnv(),
    );
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('request failed');
  });

  it('debug on: callback failure body carries the error name and reason', async () => {
    const stores = createMemoryStores();
    const handlers = makeHandlers(stores);
    const res = await handlers.fetch(
      new Request('https://collector.example.com/oauth/callback?code=code-1&state=bogus-state'),
      makeEnv({ CM_DEBUG_CONNECT_ERRORS: '1' }),
    );
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body.startsWith('request failed: ConnectError')).toBe(true);
    expect(body).toContain('[invalid-state]');
    expect(body).not.toContain('bogus-state');
  });

  it('debug on: garbage invite names invalid-invite; debug off stays bare', async () => {
    const stores = createMemoryStores();
    const handlers = makeHandlers(stores);
    const url = 'https://collector.example.com/connect/start?invite=garbage-invite';
    const on = await handlers.fetch(new Request(url), makeEnv({ CM_DEBUG_CONNECT_ERRORS: '1' }));
    expect(on.status).toBe(500);
    const onBody = await on.text();
    expect(onBody.startsWith('request failed: ConnectError')).toBe(true);
    expect(onBody).toContain('[invalid-invite]');
    const off = await handlers.fetch(new Request(url), makeEnv());
    expect(off.status).toBe(500);
    expect(await off.text()).toBe('request failed');
  });

  it('debug on: a token-endpoint throw carrying planted values is sanitized', async () => {
    const stores = createMemoryStores();
    const explodingHttp: GoogleOAuthHttp = {
      async tokenRequest() {
        throw new Error(
          'token endpoint exploded code=4/0PLANTEDCODE1234567890abcdef refresh_token=PLANTEDSECRETVALUE',
        );
      },
      async userinfo() {
        return { sub: SUB, email: EMAIL, email_verified: true };
      },
    };
    const handlers = makeHandlers(stores, explodingHttp);
    const invite = await new InviteCodec(KEK).issue(EMAIL, TENANT);
    const env = makeEnv({ CM_DEBUG_CONNECT_ERRORS: '1' });
    const start = await handlers.fetch(
      new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
      env,
    );
    expect(start.status).toBe(302);
    const state = new URL(start.headers.get('location') as string).searchParams.get('state') as string;
    const res = await handlers.fetch(
      new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
      env,
    );
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body.startsWith('request failed: Error')).toBe(true);
    expect(body).not.toContain('PLANTEDCODE');
    expect(body).not.toContain('PLANTEDSECRETVALUE');
    expect(body).toContain('[redacted]');
  });

  it('debug on: a failure on a non-connect route stays exactly "request failed"', async () => {
    const stores = createMemoryStores();
    stores.readerKeyStore.findReaderKeyByHash = async () => {
      throw new Error('store exploded code=PLANTEDNONCONNECT');
    };
    const handlers = makeHandlers(stores);
    const res = await handlers.fetch(
      new Request('https://collector.example.com/health', {
        headers: { authorization: 'Bearer cmr_0123456789abcdef0123456789' },
      }),
      makeEnv({ CM_DEBUG_CONNECT_ERRORS: '1' }),
    );
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).toBe('request failed');
    expect(body).not.toContain('PLANTEDNONCONNECT');
  });
});
