import { describe, expect, it, vi } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import type { CollectorEnv } from '../src/host/config.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import type { ClientTokenStore } from '../src/host/client-tokens.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';
const EMAIL = 'fourpshot@gmail.com';
const SUB = 'sub-1';
const NOW = Date.now();

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest(params) {
    if (params.grant_type === 'refresh_token') return { access_token: 'at-live', expires_in: 3600 };
    // The grant as the Dec 1, 2026 re-consent left it: both data
    // scopes on the bind's recorded grantedScopes (§14.4).
    return {
      access_token: 'at-1',
      refresh_token: 'rt-1',
      expires_in: 3600,
      scope:
        'openid email https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly',
    };
  },
  async userinfo() {
    return { sub: SUB, email: EMAIL, email_verified: true };
  },
};

function gmailMessage(id: string, subject: string, at: number, historyId: string) {
  return {
    id,
    historyId,
    internalDate: String(at),
    labelIds: ['INBOX', 'UNREAD'],
    payload: {
      headers: [
        { name: 'Subject', value: subject },
        { name: 'From', value: 'Sender <s@example.com>' },
      ],
    },
  };
}

/** Fake Gmail transport: one baseline message, then one history add. */
function makeGmailFetch() {  let historyServed = false;
  const calls: string[] = [];
  const fetchFn = (async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (url.endsWith('/users/me/watch')) return json({ historyId: '100', expiration: String(NOW + 7 * 86400_000) });
    if (url.endsWith('/users/me/stop')) return json({});
    if (url.includes('/users/me/history')) {
      // Position-aware, like real Gmail: the window from the
      // one-hour anchor (99 = msg-1's position 100 minus one)
      // contains msg-1's arrival; the window from 100 contains
      // the pushed msg-2, once.
      const start = new URL(url).searchParams.get('startHistoryId');
      if (start === '99') {
        return json({ history: [{ id: '100', messagesAdded: [{ message: { id: 'msg-1' } }] }], historyId: '100' });
      }
      if (!historyServed) {
        historyServed = true;
        return json({ history: [{ id: '101', messagesAdded: [{ message: { id: 'msg-2' } }] }], historyId: '101' });
      }
      return json({ history: [], historyId: '101' });
    }
    if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'msg-1' }] });
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 1 });
    if (url.includes('/users/me/messages/msg-1')) return json(gmailMessage('msg-1', 'Baseline', NOW - 1000, '100'));
    if (url.includes('/users/me/messages/msg-2')) return json(gmailMessage('msg-2', 'Pushed', NOW, '101'));
    void init;
    return json({ error: 'not found' }, 404);
  }) as typeof fetch;
  return { fetchFn, calls };
}

/** Fake Calendar transport: one primary calendar with one upcoming event. */
function makeCalendarFetch() {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    calls.push(url);
    const json = (body: unknown, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    if (url.includes('/channels/stop')) return new Response(null, { status: 204 });
    if (url.includes('/events/watch')) {
      return json({ resourceId: 'res-cal', expiration: String(NOW + 30 * 86400_000) });
    }
    if (url.includes('/calendarList')) {
      return json({ items: [{ id: 'cal-primary', primary: true, summary: 'Main' }] });
    }
    if (url.includes('/calendars/cal-primary/events')) {
      if (url.includes('syncToken=')) return json({ items: [], nextSyncToken: 'ctok-2' });
      return json({
        items: [
          {
            id: 'ev-1',
            status: 'confirmed',
            summary: 'Team standup',
            created: new Date(NOW - 1000).toISOString(),
            updated: new Date(NOW - 1000).toISOString(),
            start: { dateTime: new Date(NOW + 3600_000).toISOString() },
            end: { dateTime: new Date(NOW + 2 * 3600_000).toISOString() },
          },
        ],
        nextSyncToken: 'ctok-1',
      });
    }
    void init;
    return json({ items: [] });
  }) as typeof fetch;
  return { fetchFn, calls };
}

class FakeStorage {
  private readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string | Record<string, unknown>, value?: unknown): Promise<void> {
    // Both storage.put forms: a single key, or the atomic
    // multi-key record form the failure recording writes through.
    if (typeof key === 'object') {
      for (const [k, v] of Object.entries(key)) this.map.set(k, v);
      return;
    }
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(): Promise<void> {}
  async list(options?: { prefix?: string }): Promise<Map<string, unknown>> {
    const out = new Map<string, unknown>();
    for (const [k, v] of this.map) {
      if (!options?.prefix || k.startsWith(options.prefix)) out.set(k, v);
    }
    return out;
  }
  async getAlarm(): Promise<number | null> {
    return null;
  }
}

function makeNamespace(env: CoordinatorEnv) {
  const instances = new Map<string, AccountSyncDO>();
  const namespace = {
    idFromName(name: string) {
      return { name };
    },
    get(id: { name: string }) {
      let instance = instances.get(id.name);
      if (!instance) {
        const state = { id, storage: new FakeStorage() } as never;
        instance = new AccountSyncDO(state, env);
        instances.set(id.name, instance);
      }
      const bound = instance;
      return {
        async fetch(input: string, init?: RequestInit): Promise<Response> {
          return bound.fetch(new Request(input, init));
        },
      };
    },
  };
  /** Fire the collation timer of the named account's Object. */
  const fireAlarm = async (name: string) => {
    const instance = instances.get(name);
    if (!instance) throw new Error(`no DO instance for ${name}`);
    await instance.alarm();
  };
  return { namespace, fireAlarm };
}

const OPERATOR_KEY = 'operator-secret';

async function setup(extraEnv: Partial<CoordinatorEnv> = {}) {
  const stores: MemoryStores = createMemoryStores();
  const gmail = makeGmailFetch();
  const calendar = makeCalendarFetch();
  const doEnv: CoordinatorEnv = {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_OPERATOR_KEY: OPERATOR_KEY,
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    // The e2e exercises the pipeline, not the pacing: a zero
    // collation floor lets the push-triggered pull follow the
    // bind reconcile immediately. Pacing itself is covered by
    // test/collation.test.ts.
    CM_COLLATE_FLOOR_SECONDS: '0',
    ...extraEnv,
    __test: { stores, oauthHttp, gmailFetch: gmail.fetchFn, calendarFetch: calendar.fetchFn },
  };
  const { namespace, fireAlarm } = makeNamespace(doEnv);
  const env: CollectorEnv = {
    ...doEnv,
    ACCOUNT_SYNC: namespace as never,
  };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    oauthHttp,
    knownEmails: [EMAIL],
    verifier: {
      async verify(authorization) {
        if (!authorization) throw new Error('missing');
        return { email: 'cm-pubsub-push@catchment-mirror-test.iam.gserviceaccount.com' };
      },
    },
  });
  /** Fire the account Object's collation timer (the pull trigger). */
  const runAlarm = () => fireAlarm(`${TENANT}:${SUB}`);
  const { key: readerKey } = await issueReaderKey(stores.readerKeyStore, TENANT, 'test-reader');
  return { stores, env, handlers, runAlarm, readerKey, gmailCalls: gmail.calls, calendarCalls: calendar.calls };
}

/**
 * A client-token store that reads through but refuses every
 * write — the shape of the production READER bundle, whose
 * Firestore client (CM_READER_SA_KEY) cannot write. Token
 * issuance writes, so any route wired to this bundle for its
 * clientTokenStore fails the way production failed on
 * Dec 12, 2026 (POST /authenticate → 500).
 */
function readOnlyClientTokenStore(inner: ClientTokenStore): ClientTokenStore {
  const refuse = () => {
    throw new Error('reader bundle is read-only: client-token writes are refused');
  };
  return {
    putClientToken: refuse,
    putClientSession: refuse,
    revokeClientToken: refuse,
    findClientToken: (t, id) => inner.findClientToken(t, id),
    findClientSession: (t, id) => inner.findClientSession(t, id),
  };
}

/**
 * setup() with DISTINGUISHABLE store bundles, as production
 * wires them: the account Object and the worker's writer bundle
 * share the writable (ingest) stores; the reader bundle is a
 * separate store set whose clientTokenStore refuses writes.
 * The reader key is issued into the READER bundle (reader-key
 * resolution reads it there).
 */
async function setupSplitBundles() {
  const writerStores: MemoryStores = createMemoryStores();
  const readerStores: MemoryStores = createMemoryStores();
  const readerBundle: MemoryStores = {
    ...readerStores,
    clientTokenStore: readOnlyClientTokenStore(readerStores.clientTokenStore),
  };
  const gmail = makeGmailFetch();
  const calendar = makeCalendarFetch();
  const doEnv: CoordinatorEnv = {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_OPERATOR_KEY: OPERATOR_KEY,
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    CM_COLLATE_FLOOR_SECONDS: '0',
    __test: { stores: writerStores, oauthHttp, gmailFetch: gmail.fetchFn, calendarFetch: calendar.fetchFn },
  };
  const { namespace, fireAlarm } = makeNamespace(doEnv);
  const env: CollectorEnv = {
    ...doEnv,
    ACCOUNT_SYNC: namespace as never,
  };
  const handlers = createCollectorWorker({
    stores: { writer: writerStores, reader: readerBundle },
    oauthHttp,
    knownEmails: [EMAIL],
    verifier: {
      async verify(authorization) {
        if (!authorization) throw new Error('missing');
        return { email: 'cm-pubsub-push@catchment-mirror-test.iam.gserviceaccount.com' };
      },
    },
  });
  const runAlarm = () => fireAlarm(`${TENANT}:${SUB}`);
  const { key: readerKey } = await issueReaderKey(readerStores.readerKeyStore, TENANT, 'test-reader');
  return {
    stores: writerStores,
    env,
    handlers,
    runAlarm,
    readerKey,
    gmailCalls: gmail.calls,
    calendarCalls: calendar.calls,
  };
}

async function bindAccount(ctx: Awaited<ReturnType<typeof setup>>) {
  const invite = await new InviteCodec(KEK).issue(EMAIL, TENANT);
  const start = await ctx.handlers.fetch(
    new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
    ctx.env,
  );
  expect(start.status).toBe(302);
  const authorizeUrl = start.headers.get('location') as string;
  const state = new URL(authorizeUrl).searchParams.get('state') as string;
  const callback = await ctx.handlers.fetch(
    new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
    ctx.env,
  );
  expect(callback.status).toBe(200);
  const page = await callback.text();
  expect(page).toContain(EMAIL);
  expect(page).toContain('INBOX');
  const confirmToken = /name="confirmToken" value="([^"]+)"/.exec(page)?.[1] as string;
  expect(confirmToken.length).toBeGreaterThan(16);
  const form = new FormData();
  form.set('accountId', SUB);
  form.set('confirmToken', confirmToken);
  form.set('sharedAccount', 'no');
  const confirm = await ctx.handlers.fetch(
    new Request('https://collector.example.com/connect/confirm', { method: 'POST', body: form }),
    ctx.env,
  );
  expect(confirm.status).toBe(200);
  expect((await ctx.stores.registry.getAccount(TENANT, SUB))?.status).toBe('bound');
}

describe('collector worker — end to end (fakes at every boundary)', () => {
  /** Token-first step 1 (§11.2): the reader key exchanges for a client token at /authenticate. */
  /**
 * Establish the account's mirror through the operator route
 * (§11.4): POST /mirror/rebuild with the operator key until
 * the rebuild reports done — the one-time establishment after
 * which write-through keeps the mirror exact.
 */
async function rebuildMirror(ctx: Awaited<ReturnType<typeof setup>>) {
  for (let i = 0; i < 10; i++) {
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/mirror/rebuild', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${OPERATOR_KEY}` },
        body: JSON.stringify({ accountId: SUB }),
      }),
      ctx.env,
    );
    expect(res.status).toBe(200);
    const payload = (await res.json()) as { done?: boolean };
    if (payload.done) return;
  }
  throw new Error('rebuild did not complete in 10 passes');
}

async function authenticate(ctx: Awaited<ReturnType<typeof setup>>) {
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/authenticate', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${ctx.readerKey}` },
        body: JSON.stringify({}),
      }),
      ctx.env,
    );
    expect(res.status).toBe(200);
    return (await res.json()) as { clientId: string; clientToken: string };
  }

  it('bind → reconcile backfill → read answer → push sync → health → revoke purge', async () => {
    const ctx = await setup();
    await bindAccount(ctx);

    // The bind armed the collation timer; its first fire runs the
    // reconciliation legs and the initial backfill pull (a fresh
    // account is probe-due immediately).
    await ctx.runAlarm();
    await rebuildMirror(ctx);
    const auth = await authenticate(ctx);
    const read = () =>
      ctx.handlers.fetch(
        new Request('https://collector.example.com/read', {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.clientToken}` },
          body: JSON.stringify({ feed: 'mail', accountId: SUB, clientId: auth.clientId }),
        }),
        ctx.env,
      );
    const first = await read();
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as { kind: string; items: { id: string }[] };
    expect(firstBody.kind).toBe('answer');
    expect(firstBody.items.map((i) => i.id)).toEqual(['msg-1']);

    // A verified push stamps a notification on the Object; the
    // next timer fire pulls the history delta.
    const data = btoa(JSON.stringify({ emailAddress: EMAIL, historyId: '101' }));
    const push = await ctx.handlers.fetch(
      new Request('https://collector.example.com/pubsub/push', {
        method: 'POST',
        headers: { authorization: 'Bearer jwt', 'content-type': 'application/json' },
        body: JSON.stringify({ message: { data, messageId: 'pm-1' } }),
      }),
      ctx.env,
    );
    expect(push.status).toBe(200);
    await ctx.runAlarm();
    const second = await read();
    const secondBody = (await second.json()) as { items: { id: string }[] };
    expect(secondBody.items.map((i) => i.id).sort()).toEqual(['msg-1', 'msg-2']);

    // Health: reader-key gated, freshness present, NO timing fields.
    const health = await ctx.handlers.fetch(
      new Request('https://collector.example.com/health', {
        headers: { authorization: `Bearer ${ctx.readerKey}` },
      }),
      ctx.env,
    );
    expect(health.status).toBe(200);
    const healthText = await health.text();
    expect(healthText).not.toMatch(/duration|latency|elapsed/i);
    const healthBody = JSON.parse(healthText) as { authorizedUserCount: number; unknownIdentities: string[] };
    expect(healthBody.authorizedUserCount).toBe(1);
    expect(healthBody.unknownIdentities).toEqual([]);

    // Revoke (operator key): watch stopped, freeze + token destroyed
    // + the purge runs directly inside the revoke — the cache is
    // already empty when the response returns.
    const revoke = await ctx.handlers.fetch(
      new Request('https://collector.example.com/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${OPERATOR_KEY}` },
        body: JSON.stringify({ accountId: SUB }),
      }),
      ctx.env,
    );
    expect(revoke.status).toBe(200);
    expect(ctx.gmailCalls.some((u) => u.endsWith('/users/me/stop'))).toBe(true);
    expect((await ctx.stores.registry.getAccount(TENANT, SUB))?.status).toBe('revoked');
    expect(await ctx.stores.tokenStore.getTokenRecord(TENANT, SUB)).toBeUndefined();
    expect(await ctx.stores.tenantStore.listByAccount(TENANT, SUB, 'mail')).toEqual([]);
    const auditTypes = (await ctx.stores.auditLog.list(TENANT)).map((e) => e.type);
    expect(auditTypes).toContain('revocation-freeze');
    expect(auditTypes).toContain('purge-complete');
  });

  it('calendar: a verified channel notification drives a gated pull and the reader serves the cached events', async () => {
    const ctx = await setup({ CM_CALENDAR_STATE: 'on' });
    await bindAccount(ctx);

    // Feed control is the operator's CM_CALENDAR_STATE var (§19):
    // this run sets it 'on', and the bind's recorded grant carries
    // the calendar scope, so the account's calendar legs run. The
    // registry record's feeds list plays no part — it still says
    // mail only, exactly as the bind left it. The test registers
    // the channel the webhook will present (as ensureChannels
    // would have stored it).
    const record = await ctx.stores.registry.getAccount(TENANT, SUB);
    expect(record).toBeDefined();
    expect(record!.feeds).toEqual(['mail']);
    expect(record!.grantedScopes).toContain('https://www.googleapis.com/auth/calendar.readonly');
    await ctx.stores.calendarStateStore.putCalendarState({
      tenantId: TENANT,
      accountId: SUB,
      calendarId: 'cal-primary',
      channel: {
        channelId: 'chan-e2e',
        resourceId: 'res-cal',
        calendarId: 'cal-primary',
        expiration: NOW + 30 * 86400_000,
      },
    });

    // A forged channel is answered identically and stamps nothing:
    // no calendar call follows from it.
    const forged = await ctx.handlers.fetch(
      new Request('https://collector.example.com/calendar/notify', {
        method: 'POST',
        headers: {
          'x-goog-channel-id': 'chan-forged',
          'x-goog-resource-id': 'res-cal',
          'x-goog-resource-state': 'exists',
        },
      }),
      ctx.env,
    );
    expect(forged.status).toBe(200);
    const probeAudits = (await ctx.stores.auditLog.list(TENANT)).filter((e) => e.type === 'calendar-probe');
    expect(probeAudits).toHaveLength(1);
    // The audit record carries a hash of the channel ID, never the ID.
    expect(JSON.stringify(probeAudits[0]?.detail)).not.toContain('chan-forged');

    // The verified notification stamps the account; the timer fire
    // pulls through the collation gate and caches the event.
    const notify = await ctx.handlers.fetch(
      new Request('https://collector.example.com/calendar/notify', {
        method: 'POST',
        headers: {
          'x-goog-channel-id': 'chan-e2e',
          'x-goog-resource-id': 'res-cal',
          'x-goog-resource-state': 'exists',
        },
      }),
      ctx.env,
    );
    expect(notify.status).toBe(200);
    await ctx.runAlarm();
    expect(ctx.calendarCalls.some((u) => u.includes('/calendars/cal-primary/events'))).toBe(true);

    await rebuildMirror(ctx);
    const auth = await authenticate(ctx);
    const read = await ctx.handlers.fetch(
      new Request('https://collector.example.com/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.clientToken}` },
        body: JSON.stringify({ feed: 'calendar', accountId: SUB, clientId: auth.clientId }),
      }),
      ctx.env,
    );
    expect(read.status).toBe(200);
    const body = (await read.json()) as { kind: string; items: { id: string }[] };
    expect(body.kind).toBe('answer');
    expect(body.items.map((i) => i.id)).toEqual(['cal-primary:ev-1']);
  });

  it('health renders as a readable page (with the calendar table) when a browser asks for HTML', async () => {
    const ctx = await setup({ CM_CALENDAR_STATE: 'on' });
    await bindAccount(ctx);
    const page = await ctx.handlers.fetch(
      new Request('https://collector.example.com/health', {
        headers: { authorization: `Bearer ${ctx.readerKey}`, accept: 'text/html' },
      }),
      ctx.env,
    );
    expect(page.status).toBe(200);
    expect(page.headers.get('content-type')).toContain('text/html');
    const html = await page.text();
    expect(html).toContain(EMAIL);
    expect(html).toContain('<table>');
    expect(html).toContain('cal-primary');
    expect(html).toContain('mirrored');
    // The same request without the browser Accept stays JSON.
    const json = await ctx.handlers.fetch(
      new Request('https://collector.example.com/health', {
        headers: { authorization: `Bearer ${ctx.readerKey}` },
      }),
      ctx.env,
    );
    expect(json.headers.get('content-type')).toContain('application/json');
    const body = (await json.json()) as { accounts: { calendars?: { calendars: unknown[] } }[] };
    expect(body.accounts[0]!.calendars?.calendars).toHaveLength(1);
  });

  it('a reader key can NOT revoke: destruction requires the operator key (Security S2)', async () => {
    const ctx = await setup();
    await bindAccount(ctx);
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${ctx.readerKey}` },
        body: JSON.stringify({ accountId: SUB }),
      }),
      ctx.env,
    );
    expect(res.status).toBe(401);
    expect((await ctx.stores.registry.getAccount(TENANT, SUB))?.status).toBe('bound');
    expect(await ctx.stores.tokenStore.getTokenRecord(TENANT, SUB)).toBeDefined();
  });

  it('read without a client token is an identical 401', async () => {
    const ctx = await setup();
    const res = await ctx.handlers.fetch(
      new Request('https://collector.example.com/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail', accountId: SUB }),
      }),
      ctx.env,
    );
    expect(res.status).toBe(401);
  });

  it('regression (Dec 12, 2026): authenticate + read succeed with a read-only reader bundle — client-token records are written through the writer bundle', async () => {
    const ctx = await setupSplitBundles();
    await bindAccount(ctx);
    await ctx.runAlarm();
    await rebuildMirror(ctx);

    // With the reader bundle wired as the token store (the bug),
    // issuance's first write throws and this returns 500.
    const auth = await authenticate(ctx);
    const read = await ctx.handlers.fetch(
      new Request('https://collector.example.com/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.clientToken}` },
        body: JSON.stringify({ feed: 'mail', accountId: SUB, clientId: auth.clientId }),
      }),
      ctx.env,
    );
    expect(read.status).toBe(200);
    const body = (await read.json()) as { kind: string; items: { id: string }[] };
    expect(body.kind).toBe('answer');
    expect(body.items.map((i) => i.id)).toEqual(['msg-1']);
  });

  it('regression (Dec 12, 2026): mail sync + read succeed with CM_CALENDAR_RETENTION_DAYS=30 — the calendar retention no longer poisons the account engine', async () => {
    // Andrew's Dec 12, 2026 ruling set calendar retention to 30
    // days (CM_CALENDAR_RETENTION_DAYS=30). While the retention
    // table carried a 7-day system-max entry for calendar, policy
    // validation threw at engine construction inside the account
    // Object — the bind backfill failed and every mail read fill
    // failed with it (live: /read → 503 SOMETHING_WORSE, syncs
    // recording RetentionPolicyError).
    const ctx = await setup({ CM_CALENDAR_RETENTION_DAYS: '30' });
    await bindAccount(ctx);
    await ctx.runAlarm();
    await rebuildMirror(ctx);

    const auth = await authenticate(ctx);
    const read = await ctx.handlers.fetch(
      new Request('https://collector.example.com/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.clientToken}` },
        body: JSON.stringify({ feed: 'mail', accountId: SUB, clientId: auth.clientId }),
      }),
      ctx.env,
    );
    expect(read.status).toBe(200);
    const body = (await read.json()) as { kind: string; items: { id: string }[] };
    expect(body.kind).toBe('answer');
    expect(body.items.map((i) => i.id)).toEqual(['msg-1']);
  });

  it('a handler failure returns the bare 500 and emits the sanitized class at error level (§10.9)', async () => {
    const ctx = await setup();
    // A store failure inside the health build reaches the fetch
    // handler's top-level catch. Its message carries detail that
    // must reach neither the response nor the log line.
    (ctx.stores.registry as { listAccounts: unknown }).listAccounts = async () => {
      throw new Error('firestore is down: SECRET-DETAIL');
    };
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const res = await ctx.handlers.fetch(
        new Request('https://collector.example.com/health', {
          headers: { authorization: `Bearer ${ctx.readerKey}` },
        }),
        ctx.env,
      );
      expect(res.status).toBe(500);
      expect(await res.text()).toBe('request failed');
      const emitted = spy.mock.calls.map((c) => c.join(' '));
      expect(emitted).toContain('request failed: class=Error code=none');
      expect(emitted.join('\n')).not.toContain('SECRET-DETAIL');
    } finally {
      spy.mockRestore();
    }
  });

  it('connect start without an invite is a 400; unknown route is a 404', async () => {
    const ctx = await setup();
    const noInvite = await ctx.handlers.fetch(new Request('https://collector.example.com/connect/start'), ctx.env);
    expect(noInvite.status).toBe(400);
    const missing = await ctx.handlers.fetch(new Request('https://collector.example.com/nope'), ctx.env);
    expect(missing.status).toBe(404);
  });
});
