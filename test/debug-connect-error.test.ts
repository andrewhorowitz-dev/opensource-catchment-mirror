import { describe, expect, it } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import type { CollectorEnv } from '../src/host/config.js';
import { debugConnectErrorsEnabled } from '../src/host/debug-error.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';

/**
 * The TEMPORARY connect diagnostic (PR #10 pattern, re-armed Dec 1,
 * 2026 for the re-consent callback failure): gated on
 * CM_DEBUG_CONNECT_ERRORS === "1" exactly, sanitized, and confined
 * to the connect-flow routes. These tests pin the gate, the on/off
 * response shapes, and — end to end through the Worker — the
 * re-consent of an already-bound account, which died at the
 * callback with [already-bound] until the Dec 1 re-consent fix and
 * now succeeds. They are removed with the diagnostic.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const EMAIL = 'fourpshot@gmail.com';
const SUB = 'sub-1';

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest(params) {
    if (params.grant_type === 'refresh_token') return { access_token: 'at-2', expires_in: 3600 };
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: SUB, email: EMAIL, email_verified: true };
  },
};

function setup(opts: { debugConnect?: string; http?: GoogleOAuthHttp } = {}) {
  const stores: MemoryStores = createMemoryStores();
  const env: CollectorEnv = {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'client-secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    ...(opts.debugConnect !== undefined ? { CM_DEBUG_CONNECT_ERRORS: opts.debugConnect } : {}),
  };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    oauthHttp: opts.http ?? oauthHttp,
  });
  return { stores, env, handlers };
}

/** Drive start → callback for a fresh invite; returns the callback response. */
async function runCallback(ctx: ReturnType<typeof setup>) {
  const invite = await new InviteCodec(KEK).issue(EMAIL, TENANT);
  const start = await ctx.handlers.fetch(
    new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
    ctx.env,
  );
  expect(start.status).toBe(302);
  const state = new URL(start.headers.get('location') as string).searchParams.get('state') as string;
  return ctx.handlers.fetch(
    new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
    ctx.env,
  );
}

describe('debugConnectErrorsEnabled — the gate fails closed', () => {
  it('is on only for exactly "1"', () => {
    expect(debugConnectErrorsEnabled({ CM_DEBUG_CONNECT_ERRORS: '1' })).toBe(true);
    expect(debugConnectErrorsEnabled({})).toBe(false);
    expect(debugConnectErrorsEnabled({ CM_DEBUG_CONNECT_ERRORS: 'true' })).toBe(false);
    expect(debugConnectErrorsEnabled({ CM_DEBUG_CONNECT_ERRORS: '0' })).toBe(false);
    expect(debugConnectErrorsEnabled({ CM_DEBUG_CONNECT_ERRORS: 'yes' })).toBe(false);
    expect(debugConnectErrorsEnabled({ CM_DEBUG_CONNECT_ERRORS: ' 1' })).toBe(false);
  });
});

describe('connect diagnostic — response shapes', () => {
  it('gate off (default): a failing connect route returns the bare minimal surface', async () => {
    const ctx = setup();
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/connect/start?invite=bogus'),
      ctx.env,
    );
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('request failed');
  });

  it('gate on: a failing connect route names the sanitized error', async () => {
    const ctx = setup({ debugConnect: '1' });
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/connect/start?invite=bogus'),
      ctx.env,
    );
    expect(res.status).toBe(500);
    expect(await res.text()).toContain('request failed: ConnectError: [invalid-invite]');
  });

  it('gate on: a re-consent of a bound account succeeds at the callback (the Dec 1 fix)', async () => {
    const ctx = setup({ debugConnect: '1' });
    await ctx.stores.registry.putAccount({
      tenantId: TENANT,
      accountId: SUB,
      email: EMAIL,
      status: 'bound',
      feeds: ['mail'],
    });
    const res = await runCallback(ctx);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('Account re-connected');
    expect(body).toContain('was already connected');
    // The grant refresh was recorded on the bind.
    const record = await ctx.stores.registry.getAccount(TENANT, SUB);
    expect(record?.reconsentedAt).toBeTypeOf('number');
    expect(record?.feeds).toEqual(['mail']);
  });

  it('gate off: the same re-consent succeeds identically (no error surface involved)', async () => {
    const ctx = setup();
    await ctx.stores.registry.putAccount({
      tenantId: TENANT,
      accountId: SUB,
      email: EMAIL,
      status: 'bound',
      feeds: ['mail'],
    });
    const res = await runCallback(ctx);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('Account re-connected');
  });

  it('gate on: secrets inside an underlying error never reach the page', async () => {
    const leakyHttp: GoogleOAuthHttp = {
      async tokenRequest() {
        throw new Error('token endpoint failed client_secret=<redacted> code=4/0AfJohndoe');
      },
      async userinfo() {
        return { sub: SUB, email: EMAIL, email_verified: true };
      },
    };
    const ctx = setup({ debugConnect: '1', http: leakyHttp });
    const res = await runCallback(ctx);
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).toContain('request failed:');
    expect(body).not.toContain('GOCSPX-LEAK');
    expect(body).not.toContain('4/0AfJohndoe');
  });
});
