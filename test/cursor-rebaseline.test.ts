import { describe, expect, it } from 'vitest';
import { TokenVault } from '../src/auth/token-vault.js';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import { MailModule } from '../src/feeds/mail/mail.js';
import type {
  GetMessagesResult,
  GmailClient,
  HistoryRecord,
  WatchState,
} from '../src/feeds/mail/gmail-client.js';
import { RestGmailClient } from '../src/google/gmail-rest.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import type { CollectorEnv } from '../src/host/config.js';
import { NOW } from './helpers.js';

/**
 * Operator cursor re-baseline (fresh-start resume): the route that
 * adopts the mailbox's CURRENT profile historyId as the sync cursor
 * so a post-pause sync requests only what arrives afterwards. The
 * properties pinned here: operator-key discipline identical to
 * /revoke, exactly one Gmail call (the profile read), no
 * listing / history / message fetch anywhere on the path, the
 * cursor moves through the §8.3 re-baseline path (a lower profile
 * value is adopted, not rejected), and every re-baseline leaves the
 * engine's audit record.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OPERATOR_KEY = 'operator-secret';
const PROFILE_HISTORY_ID = '4242';

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
  },
};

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

/** Fake Gmail transport: serves ONLY the profile read; records every call. */
function makeProfileOnlyGmail() {
  const calls: string[] = [];
  const fetchFn = (async (input: unknown) => {
    const url = String(input);
    calls.push(url);
    if (url.endsWith('/users/me/profile')) {
      return new Response(JSON.stringify({ historyId: PROFILE_HISTORY_ID, messagesTotal: 0 }), { status: 200 });
    }
    return new Response(JSON.stringify({ error: 'unexpected call' }), { status: 404 });
  }) as typeof fetch;
  return { fetchFn, calls };
}

async function seedToken(stores: MemoryStores, accountId: string) {
  const vault = new TokenVault({
    store: stores.tokenStore,
    kekBase64: KEK,
    exchanger: {
      async refresh() {
        throw new Error('seeding exchanger must never be called');
      },
    },
  });
  await vault.putRefreshToken('andrew', accountId, 'rt-seed');
}

// --- Mail module (unit) ---

class CountingGmail implements GmailClient {
  profileHistoryIdCalls = 0;
  historyListCalls = 0;
  messagesListCalls = 0;
  getMessagesCalls = 0;
  watchCalls = 0;
  profileHistoryIdResult = '7777';

  async watch(): Promise<WatchState> {
    this.watchCalls++;
    return { historyId: '1000', expiration: NOW + 7 * 24 * 60 * 60 * 1000 };
  }
  async stopWatch(): Promise<void> {}
  async historyList(): Promise<{ records: HistoryRecord[]; historyId: string }> {
    this.historyListCalls++;
    return { records: [], historyId: '1001' };
  }
  async messagesList(): Promise<{ messages: { id: string }[]; historyId: string }> {
    this.messagesListCalls++;
    return { messages: [], historyId: '2000' };
  }
  async getMessages(): Promise<GetMessagesResult> {
    this.getMessagesCalls++;
    return { messages: [], notFoundIds: [] };
  }
  async profileHistoryId(): Promise<string> {
    this.profileHistoryIdCalls++;
    return this.profileHistoryIdResult;
  }
}

describe('mail module — operator cursor re-baseline', () => {
  function setup() {
    const client = new CountingGmail();
    const coordinator = new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
    const mail = new MailModule({
      client,
      store: new InMemoryTenantStore(),
      coordinator,
      topicName: 'projects/x/topics/mail',
      now: () => NOW,
    });
    return { client, coordinator, mail };
  }

  it('adopts the current profile historyId as the sync cursor', async () => {
    const { coordinator, mail } = setup();
    const result = await mail.rebaselineCursorToNow();
    expect(result).toEqual({ historyId: '7777' });
    expect((await coordinator.getCursors()).historyId).toBe('7777');
  });

  it('performs no listing, history, watch, or message fetch — only the profile read', async () => {
    const { client, mail } = setup();
    await mail.rebaselineCursorToNow();
    expect(client.profileHistoryIdCalls).toBe(1);
    expect(client.historyListCalls).toBe(0);
    expect(client.messagesListCalls).toBe(0);
    expect(client.getMessagesCalls).toBe(0);
    expect(client.watchCalls).toBe(0);
  });

  it('adopts a lower profile value through the re-baseline path (never a plain advance)', async () => {
    const { client, coordinator, mail } = setup();
    await coordinator.advanceCursors('mail', { historyId: '9999' });
    client.profileHistoryIdResult = '7777';
    await mail.rebaselineCursorToNow();
    expect((await coordinator.getCursors()).historyId).toBe('7777');
  });
});

// --- REST client profile read ---

describe('RestGmailClient.profileHistoryId', () => {
  it('returns the profile historyId from a single profile call', async () => {
    const urls: string[] = [];
    const fetchFn = (async (input: unknown) => {
      const url = String(input);
      urls.push(url);
      return new Response(JSON.stringify({ historyId: '31337', messagesTotal: 3 }), { status: 200 });
    }) as typeof fetch;
    const client = new RestGmailClient({ accessToken: async () => 'test-token', fetchFn });
    await expect(client.profileHistoryId()).resolves.toBe('31337');
    expect(urls).toHaveLength(1);
    expect(urls[0]).toContain('/gmail/v1/users/me/profile');
  });
});

// --- Durable Object route ---

describe('DO /cursor-rebaseline route', () => {
  function makeDO() {
    const stores = createMemoryStores();
    const gmail = makeProfileOnlyGmail();
    const storage = new FakeStorage();
    const env: CoordinatorEnv = {
      CM_TENANT_ID: 'andrew',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_OAUTH_CLIENT_SECRET: 'secret-1',
      CM_TOKEN_KEK: KEK,
      CM_HOSTNAME: 'collector.example.com',
      // The resume condition: ingestion is OFF while the operator
      // re-baselines — the route must work anyway.
      CM_INGESTION_ENABLED: 'false',
      __test: { stores, oauthHttp, gmailFetch: gmail.fetchFn },
    };
    const state = { id: { name: 'andrew:sub-1' }, storage } as never;
    return { instance: new AccountSyncDO(state, env), stores, storage, gmailCalls: gmail.calls };
  }

  it('advances the cursor to the profile value and writes the rebaseline audit event', async () => {
    const { instance, stores, storage, gmailCalls } = makeDO();
    await seedToken(stores, 'sub-1');
    await storage.put('cursors', { historyId: '100' });
    const res = await instance.fetch(new Request('https://do/cursor-rebaseline', { method: 'POST' }));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ kind: 'cursor-rebaseline', historyId: PROFILE_HISTORY_ID });
    expect(await storage.get('cursors')).toEqual({ historyId: PROFILE_HISTORY_ID });
    // Exactly one Gmail call, and it is the profile read.
    expect(gmailCalls).toHaveLength(1);
    expect(gmailCalls[0]).toContain('/users/me/profile');
    const audit = await stores.auditLog.list('andrew' as never);
    expect(audit).toContainEqual(
      expect.objectContaining({
        type: 'rebaseline',
        accountId: 'sub-1',
        detail: { feed: 'mail', via: 'operator' },
      }),
    );
  });

  it('is POST-only', async () => {
    const { instance } = makeDO();
    const res = await instance.fetch(new Request('https://do/cursor-rebaseline', { method: 'GET' }));
    expect(res.status).toBe(405);
  });
});

// --- Worker surface ---

describe('worker /cursors/rebaseline route', () => {
  function makeWorkerEnv(operatorKey?: string) {
    const stores = createMemoryStores();
    const gmail = makeProfileOnlyGmail();
    const storages = new Map<string, FakeStorage>();
    const namespace = {
      idFromName(name: string) {
        return { name };
      },
      get(id: { name: string }) {
        let storage = storages.get(id.name);
        if (!storage) {
          storage = new FakeStorage();
          storages.set(id.name, storage);
        }
        const doEnv: CoordinatorEnv = {
          CM_TENANT_ID: 'andrew',
          CM_PROJECT_ID: 'catchment-mirror-test',
          CM_OAUTH_CLIENT_ID: 'client-1',
          CM_OAUTH_CLIENT_SECRET: 'secret-1',
          CM_TOKEN_KEK: KEK,
          CM_HOSTNAME: 'collector.example.com',
          CM_INGESTION_ENABLED: 'false',
          __test: { stores, oauthHttp, gmailFetch: gmail.fetchFn },
        };
        const instance = new AccountSyncDO({ id, storage } as never, doEnv);
        return {
          async fetch(input: string, init?: RequestInit): Promise<Response> {
            return instance.fetch(new Request(input, init));
          },
        };
      },
    };
    const env: CollectorEnv = {
      CM_TENANT_ID: 'andrew',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_TOKEN_KEK: KEK,
      CM_HOSTNAME: 'collector.example.com',
      CM_INGESTION_ENABLED: 'false',
      ...(operatorKey ? { CM_OPERATOR_KEY: operatorKey } : {}),
      ACCOUNT_SYNC: namespace as never,
    };
    const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores }, oauthHttp });
    return { stores, env, handlers, storages, gmailCalls: gmail.calls };
  }

  function rebaselineRequest(key?: string, accountId?: string) {
    return new Request('https://collector.example.com/cursors/rebaseline', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(key ? { authorization: `Bearer ${key}` } : {}),
      },
      body: JSON.stringify(accountId ? { accountId } : {}),
    });
  }

  it('fails closed with 503 when the operator key is not deposited', async () => {
    const { env, handlers } = makeWorkerEnv(undefined);
    const res = await handlers.fetch(rebaselineRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: 'OPERATOR_KEY_NOT_SET' });
  });

  it('rejects a missing operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(rebaselineRequest(undefined, 'sub-1'), env);
    expect(res.status).toBe(401);
  });

  it('rejects a wrong operator key with 401', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(rebaselineRequest('not-the-key', 'sub-1'), env);
    expect(res.status).toBe(401);
  });

  it('rejects a reader key with 401 — a read-only key never authorizes a cursor move', async () => {
    const { stores, env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const { key } = await issueReaderKey(stores.readerKeyStore, 'andrew', 'test-reader');
    const res = await handlers.fetch(rebaselineRequest(key, 'sub-1'), env);
    expect(res.status).toBe(401);
  });

  it('returns 400 when accountId is missing', async () => {
    const { env, handlers } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(rebaselineRequest(OPERATOR_KEY), env);
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: 'BAD_REQUEST' });
  });

  it('unknown account: fails with 502 and writes no cursor', async () => {
    const { env, handlers, storages } = makeWorkerEnv(OPERATOR_KEY);
    const res = await handlers.fetch(rebaselineRequest(OPERATOR_KEY, 'sub-unknown'), env);
    expect(res.status).toBe(502);
    expect(await res.json()).toMatchObject({ code: 'REBASELINE_FAILED' });
    const storage = storages.get('andrew:sub-unknown');
    expect(storage).toBeDefined();
    expect(await storage!.get('cursors')).toBeUndefined();
  });

  it('advances the account cursor to the profile historyId with the operator key', async () => {
    const { stores, env, handlers, storages, gmailCalls } = makeWorkerEnv(OPERATOR_KEY);
    await seedToken(stores, 'sub-1');
    const storage = new FakeStorage();
    storages.set('andrew:sub-1', storage);
    await storage.put('cursors', { historyId: '100' });
    const res = await handlers.fetch(rebaselineRequest(OPERATOR_KEY, 'sub-1'), env);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      kind: 'cursor-rebaseline',
      accountId: 'sub-1',
      historyId: PROFILE_HISTORY_ID,
    });
    expect(await storage.get('cursors')).toEqual({ historyId: PROFILE_HISTORY_ID });
    // One Gmail call total across the whole route: the profile read.
    expect(gmailCalls).toHaveLength(1);
    expect(gmailCalls[0]).toContain('/users/me/profile');
    const audit = await stores.auditLog.list('andrew' as never);
    expect(audit.some((e) => e.type === 'rebaseline' && e.accountId === 'sub-1')).toBe(true);
  });
});
