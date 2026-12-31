/**
 * Isolates Step 3 (Dec 31, 2026): one isolate per user.
 *
 * The deployment's configured tenant ('andrew', the owner
 * isolate) and a second, synthetic isolate ('u-222', bound to
 * one synthetic account) are served by the same Worker surface.
 * The proofs that matter, by name:
 *
 * - the active set is the configured tenant + PROVISIONED
 *   isolate records only — a 'pending' record serves nothing;
 * - /health resolves the reader key to ITS isolate and builds
 *   that isolate's health, with per-isolate summaries for all;
 * - cross-isolate reads fail closed in BOTH directions: a client
 *   token's tenant comes from its issuing reader record, so an
 *   owner token naming the synthetic account is routed to the
 *   OWNER's Object for that account (which cannot serve it),
 *   never to the synthetic isolate's Object — and vice versa;
 * - a Pub/Sub push for the synthetic mailbox stamps the
 *   synthetic isolate's Object, from the registry record;
 * - the scheduled sweep provisions Step 2's 'pending' records
 *   and renews every active isolate's bound accounts;
 * - a connect/confirm for an isolate-named invite binds the
 *   account under the ISOLATE's tenant, not the configured one.
 */
import { describe, expect, it } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import type { CollectorEnv } from '../src/host/config.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import {
  activeTenantIds,
  provisionPendingIsolates,
} from '../src/host/isolates.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import type { PendingIsolate } from '../src/store/pending-isolates.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OWNER = 'andrew';
const SYNTH = 'u-222';
const PENDING = 'u-333';
const OWNER_SUB = 'sub-owner';
const SYNTH_SUB = 'sub-synth';
const OWNER_EMAIL = 'fourpshot@gmail.com';
const SYNTH_EMAIL = 'synth@example.com';

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return {
      access_token: 'at-1',
      refresh_token: 'rt-1',
      expires_in: 3600,
      scope: 'openid email https://www.googleapis.com/auth/gmail.readonly',
    };
  },
  async userinfo() {
    return { sub: SYNTH_SUB, email: SYNTH_EMAIL, email_verified: true };
  },
};

interface StubCall {
  name: string;
  url: string;
}

/** A fake ACCOUNT_SYNC namespace: only real tenant:account pairs can serve reads. */
function makeNamespace(calls: StubCall[]) {
  const servable = new Set([`${OWNER}:${OWNER_SUB}`, `${SYNTH}:${SYNTH_SUB}`]);
  return {
    idFromName(name: string) {
      return { name };
    },
    get(id: { name: string }) {
      return {
        async fetch(input: string): Promise<Response> {
          const url = String(input);
          calls.push({ name: id.name, url });
          if (url.endsWith('/health')) {
            return Response.json({
              freshness: {
                state: 'fresh',
                reasons: [],
                lastSuccessAgeMs: 0,
                generatedAt: Date.now(),
              },
              lastSuccessfulSyncAt: Date.now(),
              lastFailedSyncAt: null,
              consecutiveFailures: 0,
            });
          }
          if (url.endsWith('/read')) {
            if (!servable.has(id.name)) {
              return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' });
            }
            return Response.json({ kind: 'answer', items: [{ id: `item:${id.name}` }] });
          }
          return Response.json({});
        },
      };
    },
  };
}

function isolateRecord(overrides: Partial<PendingIsolate>): PendingIsolate {
  return {
    tenantId: SYNTH,
    userSub: '222',
    email: SYNTH_EMAIL,
    streams: ['mail'],
    label: 'synthetic',
    status: 'provisioned',
    firstNotifiedAt: 100,
    lastNotifiedAt: 100,
    notifyCount: 1,
    provisionedAt: 100,
    ...overrides,
  };
}

async function setup() {
  const stores: MemoryStores = createMemoryStores();
  const calls: StubCall[] = [];
  const env: CollectorEnv = {
    CM_TENANT_ID: OWNER,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    ACCOUNT_SYNC: makeNamespace(calls) as never,
  };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    oauthHttp,
    knownEmails: [OWNER_EMAIL],
    verifier: {
      async verify(authorization) {
        if (!authorization) throw new Error('missing');
        return { email: 'cm-pubsub-push@catchment-mirror-test.iam.gserviceaccount.com' };
      },
    },
  });
  await stores.pendingIsolateStore.putPendingIsolate(isolateRecord({}));
  await stores.pendingIsolateStore.putPendingIsolate(
    isolateRecord({
      tenantId: PENDING,
      userSub: '333',
      email: null,
      label: null,
      status: 'pending',
      provisionedAt: undefined,
    }),
  );
  await stores.registry.putAccount({
    tenantId: OWNER,
    accountId: OWNER_SUB,
    email: OWNER_EMAIL,
    status: 'bound',
    feeds: ['mail'],
  });
  await stores.registry.putAccount({
    tenantId: SYNTH,
    accountId: SYNTH_SUB,
    email: SYNTH_EMAIL,
    status: 'bound',
    feeds: ['mail'],
  });
  const { key: ownerKey } = await issueReaderKey(stores.readerKeyStore, OWNER, 'owner-reader');
  const { key: synthKey } = await issueReaderKey(stores.readerKeyStore, SYNTH, 'synth-reader');
  const { key: pendingKey } = await issueReaderKey(stores.readerKeyStore, PENDING, 'pending-reader');
  return { stores, env, handlers, calls, ownerKey, synthKey, pendingKey };
}

function get(handlers: Awaited<ReturnType<typeof setup>>['handlers'], env: CollectorEnv, path: string, key: string) {
  return handlers.fetch(
    new Request(`https://collector.example.com${path}`, {
      headers: { authorization: `Bearer ${key}` },
    }),
    env,
  );
}

async function authenticate(
  handlers: Awaited<ReturnType<typeof setup>>['handlers'],
  env: CollectorEnv,
  key: string,
): Promise<{ clientId: string; clientToken: string }> {
  const res = await handlers.fetch(
    new Request('https://collector.example.com/authenticate', {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
      body: '{}',
    }),
    env,
  );
  expect(res.status).toBe(200);
  const body = (await res.json()) as { clientId: string; clientToken: string };
  return { clientId: body.clientId, clientToken: body.clientToken };
}

async function read(
  handlers: Awaited<ReturnType<typeof setup>>['handlers'],
  env: CollectorEnv,
  auth: { clientId: string; clientToken: string },
  accountId: string,
) {
  return handlers.fetch(
    new Request('https://collector.example.com/read', {
      method: 'POST',
      headers: { authorization: `Bearer ${auth.clientToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ accountId, feed: 'mail', clientId: auth.clientId }),
    }),
    env,
  );
}

describe('isolate directory', () => {
  it('the active set is the configured tenant plus provisioned isolates only', async () => {
    const { stores } = await setup();
    expect(await activeTenantIds(stores.pendingIsolateStore, OWNER)).toEqual([OWNER, SYNTH]);
  });

  it('the provisioning pass provisions pending records once, and is idempotent', async () => {
    const { stores } = await setup();
    const first = await provisionPendingIsolates(stores.pendingIsolateStore, 500);
    expect(first.provisioned).toEqual([PENDING]);
    const record = await stores.pendingIsolateStore.getPendingIsolate(PENDING);
    expect(record?.status).toBe('provisioned');
    expect(record?.provisionedAt).toBe(500);
    const second = await provisionPendingIsolates(stores.pendingIsolateStore, 900);
    expect(second.provisioned).toEqual([]);
    expect((await stores.pendingIsolateStore.getPendingIsolate(PENDING))?.provisionedAt).toBe(500);
  });
});

describe('per-isolate health', () => {
  it('the owner key gets the owner isolate’s health plus per-isolate summaries', async () => {
    const { handlers, env, ownerKey } = await setup();
    const res = await get(handlers, env, '/health', ownerKey);
    expect(res.status).toBe(200);
    const health = (await res.json()) as {
      tenantId: string;
      accounts: { accountId: string }[];
      isolates: { tenantId: string; label: string | null; authorizedUserCount: number; boundAccountCount: number }[];
    };
    expect(health.tenantId).toBe(OWNER);
    expect(health.accounts.map((a) => a.accountId)).toEqual([OWNER_SUB]);
    expect(health.isolates).toEqual([
      { tenantId: OWNER, label: null, status: 'provisioned', authorizedUserCount: 1, boundAccountCount: 1 },
      { tenantId: SYNTH, label: 'synthetic', status: 'provisioned', authorizedUserCount: 1, boundAccountCount: 1 },
    ]);
  });

  it('the synthetic key gets the synthetic isolate’s own health, no owner accounts', async () => {
    const { handlers, env, synthKey } = await setup();
    const res = await get(handlers, env, '/health', synthKey);
    expect(res.status).toBe(200);
    const health = (await res.json()) as {
      tenantId: string;
      accounts: { accountId: string }[];
      unknownIdentities: string[];
    };
    expect(health.tenantId).toBe(SYNTH);
    expect(health.accounts.map((a) => a.accountId)).toEqual([SYNTH_SUB]);
    expect(health.unknownIdentities).toEqual([]);
  });

  it('a key for an unprovisioned tenant resolves nothing (401)', async () => {
    const { handlers, env, pendingKey } = await setup();
    const res = await get(handlers, env, '/health', pendingKey);
    expect(res.status).toBe(401);
  });
});

describe('cross-isolate reads fail closed, both directions', () => {
  it('each isolate reads its own account', async () => {
    const { handlers, env, ownerKey, synthKey } = await setup();
    const ownerAuth = await authenticate(handlers, env, ownerKey);
    const ownerRead = await read(handlers, env, ownerAuth, OWNER_SUB);
    expect(ownerRead.status).toBe(200);
    expect(((await ownerRead.json()) as { items: { id: string }[] }).items[0]?.id).toBe(
      `item:${OWNER}:${OWNER_SUB}`,
    );
    const synthAuth = await authenticate(handlers, env, synthKey);
    const synthRead = await read(handlers, env, synthAuth, SYNTH_SUB);
    expect(synthRead.status).toBe(200);
    expect(((await synthRead.json()) as { items: { id: string }[] }).items[0]?.id).toBe(
      `item:${SYNTH}:${SYNTH_SUB}`,
    );
  });

  it('the owner token naming the synthetic account never reaches the synthetic Object', async () => {
    const { handlers, env, calls, ownerKey } = await setup();
    const ownerAuth = await authenticate(handlers, env, ownerKey);
    const res = await read(handlers, env, ownerAuth, SYNTH_SUB);
    expect(res.status).toBe(503);
    expect(((await res.json()) as { code?: string }).code).toBe('SOMETHING_WORSE');
    // The read was routed under the OWNER's tenant (from the
    // token's record) — the synthetic isolate's Object was never
    // addressed.
    expect(calls.some((c) => c.name === `${SYNTH}:${SYNTH_SUB}` && c.url.endsWith('/read'))).toBe(false);
    expect(calls.some((c) => c.name === `${OWNER}:${SYNTH_SUB}` && c.url.endsWith('/read'))).toBe(true);
  });

  it('the synthetic token naming the owner account never reaches the owner Object', async () => {
    const { handlers, env, calls, synthKey } = await setup();
    const synthAuth = await authenticate(handlers, env, synthKey);
    const res = await read(handlers, env, synthAuth, OWNER_SUB);
    expect(res.status).toBe(503);
    expect(((await res.json()) as { code?: string }).code).toBe('SOMETHING_WORSE');
    expect(calls.some((c) => c.name === `${OWNER}:${OWNER_SUB}` && c.url.endsWith('/read'))).toBe(false);
    expect(calls.some((c) => c.name === `${SYNTH}:${OWNER_SUB}` && c.url.endsWith('/read'))).toBe(true);
  });
});

describe('per-isolate collection routing', () => {
  it('a Pub/Sub push for the synthetic mailbox stamps the synthetic isolate’s Object', async () => {
    const { handlers, env, calls } = await setup();
    const data = btoa(JSON.stringify({ emailAddress: SYNTH_EMAIL, historyId: '9' }));
    const res = await handlers.fetch(
      new Request('https://collector.example.com/pubsub/push', {
        method: 'POST',
        headers: { authorization: 'Bearer push-token', 'content-type': 'application/json' },
        body: JSON.stringify({ message: { data, messageId: 'm-1' }, subscription: 'sub' }),
      }),
      env,
    );
    expect(res.status).toBe(200);
    expect(calls).toContainEqual({ name: `${SYNTH}:${SYNTH_SUB}`, url: 'https://do/notify' });
    expect(calls.some((c) => c.name.startsWith(`${OWNER}:`))).toBe(false);
  });

  it('the scheduled sweep provisions pending isolates and renews every active isolate', async () => {
    const { stores, handlers, env, calls } = await setup();
    await handlers.scheduled({} as never, env);
    expect((await stores.pendingIsolateStore.getPendingIsolate(PENDING))?.status).toBe('provisioned');
    const syncNames = calls.filter((c) => c.url.endsWith('/sync')).map((c) => c.name);
    expect(syncNames).toContain(`${OWNER}:${OWNER_SUB}`);
    expect(syncNames).toContain(`${SYNTH}:${SYNTH_SUB}`);
  });

  it('a connect/confirm under an isolate invite binds under the isolate’s tenant', async () => {
    const { stores, handlers, env, calls } = await setup();
    // Remove the pre-bound synthetic account so the bind is fresh.
    await stores.registry.putAccount({
      tenantId: SYNTH,
      accountId: SYNTH_SUB,
      email: SYNTH_EMAIL,
      status: 'revoked',
      feeds: ['mail'],
    });
    const invite = await new InviteCodec(KEK).issue(SYNTH_EMAIL, SYNTH);
    const start = await handlers.fetch(
      new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
      env,
    );
    expect(start.status).toBe(302);
    const state = new URL(start.headers.get('location') as string).searchParams.get('state') as string;
    const callback = await handlers.fetch(
      new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
      env,
    );
    expect(callback.status).toBe(200);
    const page = await callback.text();
    const confirmToken = /name="confirmToken" value="([^"]+)"/.exec(page)?.[1] as string;
    expect(confirmToken).toBeTruthy();
    const confirm = await handlers.fetch(
      new Request('https://collector.example.com/connect/confirm', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ accountId: SYNTH_SUB, confirmToken, sharedAccount: 'no' }).toString(),
      }),
      env,
    );
    expect(confirm.status).toBe(200);
    const bound = await stores.registry.getAccount(SYNTH, SYNTH_SUB);
    expect(bound?.status).toBe('bound');
    expect(await stores.registry.getAccount(OWNER, SYNTH_SUB)).toBeUndefined();
    // The account was armed on the ISOLATE's Object.
    expect(calls).toContainEqual({
      name: `${SYNTH}:${SYNTH_SUB}`,
      url: 'https://do/schedule-reconciliation',
    });
  });
});
