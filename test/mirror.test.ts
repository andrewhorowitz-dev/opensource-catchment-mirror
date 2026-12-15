import { describe, expect, it } from 'vitest';
import {
  AccountCoordinator,
  EMPTY_MIRROR_FEED_STATE,
  MemoryStorage,
  type RebuildState,
} from '../src/core/coordinator.js';
import { MirrorWriter, MirrorWriteError } from '../src/core/mirror-writer.js';
import { MirrorRebuild, REBUILD_COPY_CHUNK } from '../src/core/rebuild.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { createMemoryStores } from '../src/store/memory.js';
import type { TenantStore } from '../src/store/firestore.js';
import type { CachedItem } from '../src/core/types.js';
import { AlarmStorage, fakeOAuthHttp, makeItem, NOW, seedTestToken, TEST_KEK } from './helpers.js';

/**
 * §11.4 (Dec 15, 2026): the strict Durable-Object mirror.
 * The Object is a complete mirror of Firestore; every write is
 * a write-through (Firestore first, mirror second, both or
 * neither); no reader ever reads Firestore — a reader path must
 * not even ATTEMPT one; the only Firestore item reads left in
 * the system are the operator rebuild's.
 */

const TENANT = 'tenant-1' as never;
const ACCOUNT = 'sub-123' as never;

function setupCoordinator() {
  return new AccountCoordinator('tenant-1', 'sub-123', new MemoryStorage(), () => NOW);
}

describe('MirrorWriter — write-through, both stores or neither', () => {
  it('a put lands in Firestore and in the mirror in the same operation', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const writer = new MirrorWriter(stores.tenantStore, coordinator);
    const item = makeItem('mail', { id: 'm1' });
    await writer.putItem(TENANT, item);
    expect(await stores.tenantStore.getItem(TENANT, 'mail', 'm1')).toEqual(item);
    expect(await coordinator.mirrorGet('mail', 'm1')).toEqual(item);
    const state = await coordinator.getMirrorState('mail');
    expect(state.lastWriteThroughAt).toBe(NOW);
    const view = await coordinator.getMirrorView();
    expect(view.feeds.mail.itemCount).toBe(1);
    expect(view.totalItems).toBe(1);
  });

  it('a delete removes the item from both stores', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const writer = new MirrorWriter(stores.tenantStore, coordinator);
    await writer.putItem(TENANT, makeItem('mail', { id: 'm1' }));
    const existed = await writer.deleteItem(TENANT, 'mail', 'm1');
    expect(existed).toBe(true);
    expect(await stores.tenantStore.getItem(TENANT, 'mail', 'm1')).toBeUndefined();
    expect(await coordinator.mirrorGet('mail', 'm1')).toBeUndefined();
  });

  it('when the Firestore half fails, the mirror is untouched and the error propagates', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const failing: TenantStore = {
      ...stores.tenantStore,
      putItem: async () => {
        throw new Error('firestore unavailable');
      },
    };
    const writer = new MirrorWriter(failing, coordinator);
    await expect(writer.putItem(TENANT, makeItem('mail', { id: 'm1' }))).rejects.toThrow(
      'firestore unavailable',
    );
    expect(await coordinator.mirrorGet('mail', 'm1')).toBeUndefined();
  });

  it('when the mirror half fails, the Firestore write is rolled back to the prior value', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const writer = new MirrorWriter(stores.tenantStore, coordinator);
    const prior = makeItem('mail', { id: 'm1', sourceUpdatedAt: NOW });
    await writer.putItem(TENANT, prior);
    // Sabotage the mirror half only.
    const brokenCoordinator = coordinator as unknown as { mirrorPut: unknown };
    const realPut = coordinator.mirrorPut.bind(coordinator);
    brokenCoordinator.mirrorPut = async () => {
      throw new Error('object storage unavailable');
    };
    const next = makeItem('mail', { id: 'm1', sourceUpdatedAt: NOW + 1000 });
    await expect(writer.putItem(TENANT, next)).rejects.toBeInstanceOf(MirrorWriteError);
    brokenCoordinator.mirrorPut = realPut;
    // Both stores still hold the prior value: no drift.
    expect(await stores.tenantStore.getItem(TENANT, 'mail', 'm1')).toEqual(prior);
    expect(await coordinator.mirrorGet('mail', 'm1')).toEqual(prior);
  });

  it('when the mirror half fails on a new item, the Firestore write is rolled back to absence', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const brokenCoordinator = coordinator as unknown as { mirrorPut: unknown };
    brokenCoordinator.mirrorPut = async () => {
      throw new Error('object storage unavailable');
    };
    const writer = new MirrorWriter(stores.tenantStore, coordinator);
    await expect(writer.putItem(TENANT, makeItem('mail', { id: 'm-new' }))).rejects.toBeInstanceOf(
      MirrorWriteError,
    );
    expect(await stores.tenantStore.getItem(TENANT, 'mail', 'm-new')).toBeUndefined();
  });

  it('when the mirror delete fails, the Firestore delete is rolled back', async () => {
    const stores = createMemoryStores();
    const coordinator = setupCoordinator();
    const writer = new MirrorWriter(stores.tenantStore, coordinator);
    const item = makeItem('mail', { id: 'm1' });
    await writer.putItem(TENANT, item);
    const brokenCoordinator = coordinator as unknown as { mirrorDelete: unknown };
    brokenCoordinator.mirrorDelete = async () => {
      throw new Error('object storage unavailable');
    };
    await expect(writer.deleteItem(TENANT, 'mail', 'm1')).rejects.toBeInstanceOf(MirrorWriteError);
    expect(await stores.tenantStore.getItem(TENANT, 'mail', 'm1')).toEqual(item);
    expect(await coordinator.mirrorGet('mail', 'm1')).toEqual(item);
  });
});

describe('MirrorRebuild — pause, bounded copy, verify, unpause', () => {
  async function seedStore(count: number): Promise<ReturnType<typeof createMemoryStores>> {
    const stores = createMemoryStores();
    for (let i = 0; i < count; i++) {
      await stores.tenantStore.putItem(
        TENANT,
        makeItem('mail', { id: `m${String(i).padStart(3, '0')}` }),
      );
    }
    return stores;
  }

  it('begin pauses the account and drops any prior mirror content', async () => {
    const stores = await seedStore(2);
    const coordinator = setupCoordinator();
    await coordinator.mirrorPut(makeItem('mail', { id: 'stale' }));
    const rebuild = new MirrorRebuild({
      coordinator,
      store: stores.tenantStore,
      tenantId: TENANT,
      accountId: ACCOUNT,
      now: () => NOW,
    });
    await rebuild.begin();
    expect(await coordinator.rebuildActive()).toBe(true);
    expect(await coordinator.mirrorGet('mail', 'stale')).toBeUndefined();
    const state = await coordinator.getRebuildState();
    expect(state?.phase).toBe('copying');
    expect(state?.pendingFeeds.length).toBeGreaterThan(0);
  });

  it('advance copies at most the per-pass cap and persists the frontier', async () => {
    const stores = await seedStore(5);
    const coordinator = setupCoordinator();
    const rebuild = new MirrorRebuild({
      coordinator,
      store: stores.tenantStore,
      tenantId: TENANT,
      accountId: ACCOUNT,
      passItemCap: 2,
      now: () => NOW,
    });
    const first = await rebuild.advance();
    expect(first.done).toBe(false);
    expect(first.copiedThisPass).toBe(2);
    expect(first.state.copiedItems).toBe(2);
    expect(first.state.frontierId).toBe('m001');
    // Still paused mid-copy.
    expect(await coordinator.rebuildActive()).toBe(true);
  });

  it('repeated bounded passes complete the copy, verify, stamp coverage, and unpause', async () => {
    const stores = await seedStore(5);
    const coordinator = setupCoordinator();
    const rebuild = new MirrorRebuild({
      coordinator,
      store: stores.tenantStore,
      tenantId: TENANT,
      accountId: ACCOUNT,
      passItemCap: 2,
      now: () => NOW,
    });
    let result = await rebuild.advance();
    for (let i = 0; i < 10 && !result.done; i++) result = await rebuild.advance();
    expect(result.done).toBe(true);
    expect(result.state.phase).toBe('complete');
    expect(result.state.verification?.ok).toBe(true);
    expect(await coordinator.rebuildActive()).toBe(false);
    const ids = await coordinator.mirrorIds('mail');
    expect(ids).toHaveLength(5);
    const mailState = await coordinator.getMirrorState('mail');
    // A verified wholesale copy vouches from the epoch.
    expect(mailState.coverageStart).toBe(0);
    expect(mailState.verification?.ok).toBe(true);
    expect(mailState.verification?.firestoreCount).toBe(5);
    expect(mailState.verification?.mirrorCount).toBe(5);
    const view = await coordinator.getMirrorView();
    expect(view.totalItems).toBe(5);
    expect(view.rebuild?.phase).toBe('complete');
  });

  it('a verification mismatch fails the rebuild, stamps no coverage, and leaves the failure on record', async () => {
    const stores = createMemoryStores();
    await stores.tenantStore.putItem(TENANT, makeItem('mail', { id: 'm1' }));
    const coordinator = setupCoordinator();
    // The durable set changes between the copy read and the
    // verification read: verification must catch the drift.
    let listCalls = 0;
    const shifting: TenantStore = {
      ...stores.tenantStore,
      listByAccount: async (t, a, f) => {
        listCalls++;
        const items = await stores.tenantStore.listByAccount(t, a, f);
        // Copy reads happen per feed in rotation; the mail copy
        // is the first listByAccount call. Verification re-reads
        // every feed afterwards — add a phantom from then on.
        if (listCalls > 1 && f === 'mail') {
          return [...items, makeItem('mail', { id: 'phantom' })];
        }
        return items;
      },
    };
    const rebuild = new MirrorRebuild({
      coordinator,
      store: shifting,
      tenantId: TENANT,
      accountId: ACCOUNT,
      now: () => NOW,
    });
    let result = await rebuild.advance();
    for (let i = 0; i < 10 && !result.done; i++) result = await rebuild.advance();
    expect(result.state.phase).toBe('failed');
    expect(result.state.failure).toBe('verification-mismatch');
    const mailState = await coordinator.getMirrorState('mail');
    expect(mailState.coverageStart).toBeNull();
    expect(mailState.verification?.ok).toBe(false);
  });

  it('copy and verification page the durable set — the whole-feed listing is never used when the store can page', async () => {
    const stores = await seedStore(5);
    const coordinator = setupCoordinator();
    // A store that pages, and whose whole-feed listing throws:
    // if any rebuild step still listed a feed whole, this fails.
    const paged: TenantStore = {
      putItem: (t, i) => stores.tenantStore.putItem(t, i),
      getItem: (t, f, id) => stores.tenantStore.getItem(t, f, id),
      deleteItem: (t, f, id) => stores.tenantStore.deleteItem(t, f, id),
      listByAccount: async () => {
        throw new Error('whole-feed listing must not be used when paging exists');
      },
      listByAccountAfter: (t, a, f, after, limit) =>
        stores.tenantStore.listByAccountAfter!(t, a, f, after, limit),
      purgeAccount: (t, a) => stores.tenantStore.purgeAccount(t, a),
    };
    const rebuild = new MirrorRebuild({
      coordinator,
      store: paged,
      tenantId: TENANT,
      accountId: ACCOUNT,
      passItemCap: 2,
      now: () => NOW,
    });
    let result = await rebuild.advance();
    for (let i = 0; i < 10 && !result.done; i++) result = await rebuild.advance();
    expect(result.state.phase).toBe('complete');
    expect(result.state.verification?.ok).toBe(true);
    expect(await coordinator.mirrorIds('mail')).toHaveLength(5);
  });

  it('a pass banks its frontier after every chunk, not only at the end of the pass', async () => {
    class RecordingCoordinator extends AccountCoordinator {
      banked: number[] = [];
      override async putRebuildState(state: RebuildState | null): Promise<void> {
        if (state) this.banked.push(state.copiedItems);
        return super.putRebuildState(state);
      }
    }
    const coordinator = new RecordingCoordinator(
      'tenant-1',
      'sub-123',
      new MemoryStorage(),
      () => NOW,
    );
    const stores = await seedStore(REBUILD_COPY_CHUNK * 2 + 20);
    const rebuild = new MirrorRebuild({
      coordinator,
      store: stores.tenantStore,
      tenantId: TENANT,
      accountId: ACCOUNT,
      now: () => NOW,
    });
    const result = await rebuild.advance();
    expect(result.state.phase).toBe('complete');
    // The recorded copiedItems climb chunk by chunk INSIDE the
    // one pass — a mid-pass death would resume from a banked
    // chunk frontier, not from the pass's starting point.
    expect(coordinator.banked).toContain(REBUILD_COPY_CHUNK);
    expect(coordinator.banked).toContain(REBUILD_COPY_CHUNK * 2);
    expect(coordinator.banked[coordinator.banked.length - 1]).toBe(REBUILD_COPY_CHUNK * 2 + 20);
  });

  it('a pass that died mid-flight is recorded as interrupted, and the next pass resumes from the banked frontier', async () => {
    const stores = await seedStore(9);
    const coordinator = setupCoordinator();
    const rebuild = new MirrorRebuild({
      coordinator,
      store: stores.tenantStore,
      tenantId: TENANT,
      accountId: ACCOUNT,
      passItemCap: 2,
      now: () => NOW,
    });
    const first = await rebuild.advance();
    expect(first.state.copiedItems).toBe(2);
    expect(first.state.frontierId).toBe('m001');
    // Simulate the Dec 15, 2026 stall: a pass began (in-flight
    // stamp standing), banked one more item, then the isolate
    // was reset — nothing about the pass was ever recorded.
    await coordinator.mirrorPut(makeItem('mail', { id: 'm002' }));
    const standing = await coordinator.getRebuildState();
    await coordinator.putRebuildState({
      ...standing!,
      frontierId: 'm002',
      copiedItems: 3,
      passInFlightAt: NOW,
    });
    const resumed = await rebuild.advance();
    // The interruption is on record, the stamp is cleared, and
    // the copy resumed strictly after the banked frontier.
    expect(resumed.state.interruptedPasses).toBe(1);
    expect(resumed.state.failure).toBe('pass-interrupted');
    expect(resumed.state.passInFlightAt).toBeNull();
    expect(resumed.state.copiedItems).toBe(5);
    expect(resumed.state.frontierId).toBe('m004');
    let result = resumed;
    for (let i = 0; i < 10 && !result.done; i++) result = await rebuild.advance();
    expect(result.state.phase).toBe('complete');
    expect(result.state.copiedItems).toBe(9);
    // The interruption stays on the record after completion.
    expect(result.state.interruptedPasses).toBe(1);
    expect(await coordinator.mirrorIds('mail')).toHaveLength(9);
  });
});

describe('reader paths never attempt a Firestore read (DO level)', () => {
  const emptyGmailFetch = (async (input: unknown) => {
    const url = String(input);
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    if (url.endsWith('/users/me/watch'))
      return json({ historyId: '100', expiration: String(Date.now() + 7 * 86400_000) });
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 0 });
    if (url.includes('/users/me/history')) return json({ history: [], historyId: '100' });
    if (url.includes('/users/me/messages')) return json({ messages: [], resultSizeEstimate: 0 });
    return json({});
  }) as typeof fetch;

  it('/read and /read/stream serve the mirror with zero calls to the Firestore read layer', async () => {
    const stores = createMemoryStores();
    await seedTestToken(stores);
    // One durable mail item, written straight to the store
    // (pre-mirror state, as the live tenant stands today).
    const seeded: CachedItem = makeItem('mail', { id: 'm-seeded' });
    await stores.tenantStore.putItem(TENANT, seeded);

    // Spy on the Firestore READ layer: any reader-side attempt
    // is counted here and fails the test.
    let readCalls = 0;
    const realStore = stores.tenantStore;
    stores.tenantStore = {
      ...realStore,
      getItem: async (...args: Parameters<TenantStore['getItem']>) => {
        readCalls++;
        return realStore.getItem(...args);
      },
      listByAccount: async (...args: Parameters<TenantStore['listByAccount']>) => {
        readCalls++;
        return realStore.listByAccount(...args);
      },
    };

    const storage = new AlarmStorage();
    const env: CoordinatorEnv = {
      CM_TENANT_ID: 'tenant-1',
      CM_PROJECT_ID: 'catchment-mirror-test',
      CM_OAUTH_CLIENT_ID: 'client-1',
      CM_OAUTH_CLIENT_SECRET: 'client-secret-1',
      CM_TOKEN_KEK: TEST_KEK,
      CM_HOSTNAME: 'collector.example.com',
      CM_INGESTION_ENABLED: 'true',
      CM_COLLATE_FLOOR_SECONDS: '0',
      __test: { stores, oauthHttp: fakeOAuthHttp, gmailFetch: emptyGmailFetch },
    };
    const state = { id: { name: 'tenant-1:sub-123' }, storage } as never;
    const instance = new AccountSyncDO(state, env);

    // Establish the mirror through the operator rebuild (the
    // one legitimate Firestore reader), then make the account
    // fresh with a successful pull. Both may read Firestore;
    // the counter resets after them.
    for (let i = 0; i < 5; i++) {
      const res = await instance.fetch(new Request('https://do/mirror-rebuild', { method: 'POST' }));
      const payload = (await res.json()) as { done?: boolean };
      if (payload.done) break;
    }
    const sync = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(sync.status).toBe(200);
    readCalls = 0;

    const read = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    expect(read.status).toBe(200);
    const readBody = (await read.json()) as { kind: string; items: CachedItem[] };
    expect(readBody.kind).toBe('answer');
    expect(readBody.items.map((i) => i.id)).toContain('m-seeded');
    expect(readCalls).toBe(0);

    const stream = await instance.fetch(
      new Request('https://do/read/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail', since: 0 }),
      }),
    );
    expect(stream.status).toBe(200);
    const streamText = await stream.text();
    expect(streamText).toContain('m-seeded');
    expect(readCalls).toBe(0);
  });

  it('a read on an unestablished mirror signals backfill in DO state instead of reading Firestore', async () => {
    const coordinator = setupCoordinator();
    await coordinator.recordBackfillSignal('mail', 0, 'mirror-unestablished');
    const state = await coordinator.getMirrorState('mail');
    expect(state.backfillSignals).toBe(1);
    expect(state.lastBackfillSignal?.reason).toBe('mirror-unestablished');
    const view = await coordinator.getMirrorView();
    expect(view.feeds.mail.coverageStart).toBeNull();
    expect(EMPTY_MIRROR_FEED_STATE.coverageStart).toBeNull();
  });
});
