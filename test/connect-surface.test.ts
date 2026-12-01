import { describe, expect, it } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import type { CollectorEnv } from '../src/host/config.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';

/**
 * The connect-flow routes' §8.2 minimal surface, and — end to end
 * through the Worker — the re-consent of an already-bound account
 * (the Dec 1, 2026 fix: the callback died with [already-bound]
 * until the flow gained a re-consent path). These tests began as
 * the temporary connect diagnostic's pins (PR #25); when the
 * diagnostic was removed in the PR #12-pattern close-out, the
 * gate-specific tests went with it and the surface/re-consent
 * pins stayed here, reframed without the gate.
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

function setup(opts: { http?: GoogleOAuthHttp } = {}) {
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

describe('connect routes — the §8.2 minimal surface', () => {
  it('a failing connect route returns the bare minimal surface', async () => {
    const ctx = setup();
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/connect/start?invite=bogus'),
      ctx.env,
    );
    expect(res.status).toBe(500);
    expect(await res.text()).toBe('request failed');
  });

  it('secrets inside an underlying error never reach the page', async () => {
    const leakyHttp: GoogleOAuthHttp = {
      async tokenRequest() {
        throw new Error('token endpoint failed client_secret=<redacted> code=4/0AfJohndoe');
      },
      async userinfo() {
        return { sub: SUB, email: EMAIL, email_verified: true };
      },
    };
    const ctx = setup({ http: leakyHttp });
    const res = await runCallback(ctx);
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).toBe('request failed');
    expect(body).not.toContain('GOCSPX-LEAK');
    expect(body).not.toContain('4/0AfJohndoe');
  });
});

describe('re-consent through the Worker (the Dec 1 fix)', () => {
  it('a re-consent of a bound account succeeds at the callback', async () => {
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
    const body = await res.text();
    expect(body).toContain('Account re-connected');
    expect(body).toContain('was already connected');
    // The grant refresh was recorded on the bind.
    const record = await ctx.stores.registry.getAccount(TENANT, SUB);
    expect(record?.reconsentedAt).toBeTypeOf('number');
    expect(record?.feeds).toEqual(['mail']);
  });
});
