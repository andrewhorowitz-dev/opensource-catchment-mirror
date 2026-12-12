import { describe, expect, it } from 'vitest';
import type { AccountRecord, GoogleOAuthHttp } from '../src/auth/oauth.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import type { CollectorEnv } from '../src/host/config.js';
import { MAIL_SCOPES } from '../src/feeds/mail/mail.js';
import { CALENDAR_SCOPES } from '../src/feeds/calendar/calendar.js';
import { NOW } from './helpers.js';

/**
 * Operator feed enablement (Phase 2 deployment step, §19): the
 * route that adds a feed to a bound account's registry record —
 * the switch the engine's calendar gate reads. The properties
 * pinned here: operator-key discipline identical to /collation/hold,
 * enable-only (no disable path, no feed without a built module),
 * bound accounts only, a fail-closed grant check against the bind's
 * recorded grantedScopes (§14.4 — enablement never outruns the
 * consent), every other record field preserved by the write,
 * idempotent re-enable, and a feed-enable audit event per change.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OPERATOR_KEY = 'operator-secret';
const CALENDAR_SCOPE = CALENDAR_SCOPES[0];
const GMAIL_SCOPE = MAIL_SCOPES[0];

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at', expires_in: 3600, scope: '' };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
  },
};

function makeWorkerEnv(operatorKey?: string) {
  const stores = createMemoryStores();
  const env: CollectorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'oauth-secret',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_INGESTION_ENABLED: 'false',
    ...(operatorKey ? { CM_OPERATOR_KEY: operatorKey } : {}),
  };
  const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
  return { stores, env, handlers };
}

function enableRequest(key?: string, body?: Record<string, unknown>) {
  return new Request('https://collector.example.com/feeds/enable', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(key ? { authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify(body ?? {}),
  });
}

/** A bound account as the Dec 1, 2026 re-consent left it: mail on, calendar granted. */
async function seedAccount(stores: MemoryStores, overrides: Partial<AccountRecord> = {}) {
  const record: AccountRecord = {
    tenantId: 'andrew',
    accountId: 'sub-1',
    email: 'user@example.com',
    status: 'bound',
    feeds: ['mail'],
    sharedAccount: false,
    boundAt: NOW,
    grantedScopes: ['openid', 'email', GMAIL_SCOPE, CALENDAR_SCOPE],
    reconsentedAt: NOW + 1000,
    ...overrides,
  };
  await stores.registry.putAccount(record);
  return record;
}

describe('worker /feeds/enable route', () => {
  it('fails closed with 503 when the operator key is not deposited', async () => {
    const { env, handlers } = makeWorkerEnv(undefined);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: 'OPERATOR_KEY_NOT_SET' });
  });

  it('rejects a missing operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(enableRequest(undefined, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(401);
  });

  it('rejects a wrong operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(enableRequest('not-the-key', { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(401);
  });

  it('rejects a reader key with 401 — a read-only key never authorizes a feed change', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const { key } = await issueReaderKey(stores.readerKeyStore, 'andrew', 'test-reader');
    const res = await handlers.fetch(enableRequest(key, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(401);
  });

  it('rejects a non-POST method with 405', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(
      new Request('https://collector.example.com/feeds/enable', {
        method: 'GET',
        headers: { authorization: `Bearer ${OPERATOR_KEY}` },
      }),
      env,
    );
    expect(res.status).toBe(405);
  });

  it('returns 400 when accountId is missing', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { feed: 'calendar' }), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'BAD_REQUEST' });
  });

  it('returns 400 when feed is missing', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1' }), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'BAD_REQUEST' });
  });

  it('returns 400 for a feed with no built module (tasks)', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'tasks' }), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'UNSUPPORTED_FEED' });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail']);
  });

  it('unknown account: 404 and no record is created', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-unknown', feed: 'calendar' }), env);
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ code: 'ACCOUNT_NOT_FOUND' });
    expect(await stores.registry.getAccount('andrew', 'sub-unknown')).toBeUndefined();
  });

  it('pending account: 409 and feeds unchanged', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores, { status: 'pending', confirmTokenHash: 'hash', pendingExpiresAt: NOW + 60_000 });
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: 'ACCOUNT_NOT_BOUND' });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail']);
  });

  it('revoked account: 409 and feeds unchanged', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores, { status: 'revoked' });
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(409);
    expect(await res.json()).toMatchObject({ code: 'ACCOUNT_NOT_BOUND' });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail']);
  });

  it('bound account without the calendar scope recorded: 403, feeds unchanged, no audit event', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores, { grantedScopes: ['openid', 'email', GMAIL_SCOPE] });
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: 'SCOPE_NOT_GRANTED' });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail']);
    expect(await stores.auditLog.list('andrew')).toEqual([]);
  });

  it('bound account with no grantedScopes recorded at all: 403 (fail closed)', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores, { grantedScopes: undefined });
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: 'SCOPE_NOT_GRANTED' });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail']);
  });

  it('happy path: flips feeds to include calendar and preserves every other record field', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const before = await seedAccount(stores);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      kind: 'feed-enabled',
      accountId: 'sub-1',
      feed: 'calendar',
      feeds: ['mail', 'calendar'],
    });
    const after = await stores.registry.getAccount('andrew', 'sub-1');
    expect(after).toEqual({ ...before, feeds: ['mail', 'calendar'] });
  });

  it('writes a feed-enable audit event naming the account, feed, and operator', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores);
    const res = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(res.status).toBe(200);
    const events = await stores.auditLog.list('andrew');
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      type: 'feed-enable',
      tenantId: 'andrew',
      accountId: 'sub-1',
      detail: { feed: 'calendar', via: 'operator' },
    });
  });

  it('idempotent: re-enabling an enabled feed succeeds and writes no second audit event', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    await seedAccount(stores);
    const first = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(first.status).toBe(200);
    const second = await handlers.fetch(enableRequest(OPERATOR_KEY, { accountId: 'sub-1', feed: 'calendar' }), env);
    expect(second.status).toBe(200);
    expect(await second.json()).toMatchObject({ kind: 'feed-enabled', feeds: ['mail', 'calendar'] });
    const record = await stores.registry.getAccount('andrew', 'sub-1');
    expect(record?.feeds).toEqual(['mail', 'calendar']);
    expect(await stores.auditLog.list('andrew')).toHaveLength(1);
  });
});
