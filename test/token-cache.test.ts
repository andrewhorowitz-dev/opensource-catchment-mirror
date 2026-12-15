import { describe, expect, it } from 'vitest';
import {
  issueClientToken,
  resolveClientToken,
  MemoryClientTokenStore,
  type ClientTokenStore,
} from '../src/host/client-tokens.js';
import {
  issueReaderKey,
  resolveReaderKey,
  MemoryReaderKeyStore,
  type ReaderKeyStore,
} from '../src/host/reader-keys.js';
import { TokenResolutionCache } from '../src/host/token-cache.js';
import type { TenantId } from '../src/core/types.js';

const TENANT = 'andrew' as TenantId;

/** Wrap a store with read counters, to prove the cache served a resolution. */
function countingReaderStore(inner: MemoryReaderKeyStore) {
  const counts = { byHash: 0, byId: 0 };
  const store: ReaderKeyStore = {
    putReaderKey: (t, r) => inner.putReaderKey(t, r),
    findReaderKeyByHash: async (t, h) => {
      counts.byHash++;
      return inner.findReaderKeyByHash(t, h);
    },
    findReaderKeyById: async (t, id) => {
      counts.byId++;
      return inner.findReaderKeyById(t, id);
    },
    listReaderKeys: (t) => inner.listReaderKeys(t),
  };
  return { store, counts };
}

function countingClientStore(inner: MemoryClientTokenStore) {
  const counts = { find: 0 };
  const store: ClientTokenStore = {
    putClientToken: (t, r) => inner.putClientToken(t, r),
    findClientToken: async (t, id) => {
      counts.find++;
      return inner.findClientToken(t, id);
    },
    putClientSession: (t, r) => inner.putClientSession(t, r),
    findClientSession: (t, id) => inner.findClientSession(t, id),
    revokeClientToken: (t, id) => inner.revokeClientToken(t, id),
  };
  return { store, counts };
}

describe('token-resolution cache (#846)', () => {
  it('serves a repeat reader-key resolution without a second store read', async () => {
    const inner = new MemoryReaderKeyStore();
    const { store, counts } = countingReaderStore(inner);
    const { key } = await issueReaderKey(inner, TENANT, 'job');
    const cache = new TokenResolutionCache(30_000, () => 1_000);

    const first = await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    const second = await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    expect(first?.record.label).toBe('job');
    expect(second?.record.keyId).toBe(first?.record.keyId);
    expect(counts.byHash).toBe(1);
  });

  it('serves a repeat client-token resolution without further store reads', async () => {
    const readerInner = new MemoryReaderKeyStore();
    const clientInner = new MemoryClientTokenStore();
    const readers = countingReaderStore(readerInner);
    const clients = countingClientStore(clientInner);
    const { record: readerRecord } = await issueReaderKey(readerInner, TENANT, 'job');
    const { clientToken, record } = await issueClientToken(
      clientInner,
      TENANT,
      readerRecord,
      60 * 60_000,
      'session-1',
      1_000,
    );
    const cache = new TokenResolutionCache(30_000, () => 2_000);

    const first = await resolveClientToken(
      clients.store, readers.store, [TENANT], `Bearer ${clientToken}`, record.clientId, 2_000, cache,
    );
    const second = await resolveClientToken(
      clients.store, readers.store, [TENANT], `Bearer ${clientToken}`, record.clientId, 2_000, cache,
    );
    expect(first?.record.clientId).toBe(record.clientId);
    expect(second?.record.clientId).toBe(record.clientId);
    expect(clients.counts.find).toBe(1);
    expect(readers.counts.byId).toBe(1);
  });

  it('bounds revocation latency to the TTL: a key revoked in the store resolves from cache only until the entry ages out', async () => {
    const inner = new MemoryReaderKeyStore();
    const { store, counts } = countingReaderStore(inner);
    const { key, record } = await issueReaderKey(inner, TENANT, 'job');
    let now = 1_000;
    const cache = new TokenResolutionCache(30_000, () => now);

    await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    // The operator revokes the key in the store (another process in
    // production; here, a direct record flip).
    record.revoked = true;
    await inner.putReaderKey(TENANT, record);

    now = 1_000 + 29_999; // still within the TTL — the stated tradeoff
    const within = await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    expect(within).toBeDefined();
    expect(counts.byHash).toBe(1);

    now = 1_000 + 30_000; // entry aged out — the store is re-read and refuses
    const after = await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    expect(after).toBeUndefined();
    expect(counts.byHash).toBe(2);
  });

  it('never extends a client token past its own expiry, even from a warm cache entry', async () => {
    const readerInner = new MemoryReaderKeyStore();
    const clientInner = new MemoryClientTokenStore();
    const { record: readerRecord } = await issueReaderKey(readerInner, TENANT, 'job');
    // Token issued at t=1000 with a 60s lifetime: expires at 61_000.
    const { clientToken, record } = await issueClientToken(
      clientInner, TENANT, readerRecord, 60_000, 'session-1', 1_000,
    );
    // Cache TTL (120s) deliberately LONGER than the token lifetime,
    // so only the record's own expiry check can refuse this.
    const cache = new TokenResolutionCache(120_000, () => 2_000);
    const ok = await resolveClientToken(
      clientInner, readerInner, [TENANT], `Bearer ${clientToken}`, record.clientId, 2_000, cache,
    );
    expect(ok).toBeDefined();
    const expired = await resolveClientToken(
      clientInner, readerInner, [TENANT], `Bearer ${clientToken}`, record.clientId, 61_000, cache,
    );
    expect(expired).toBeUndefined();
  });

  it('never caches a negative: a key issued after a failed lookup resolves on first presentation', async () => {
    const inner = new MemoryReaderKeyStore();
    const { store, counts } = countingReaderStore(inner);
    const cache = new TokenResolutionCache(30_000, () => 1_000);
    const { key } = await issueReaderKey(new MemoryReaderKeyStore(), TENANT, 'other');

    const miss = await resolveReaderKey(store, [TENANT], `Bearer ${key}`, cache);
    expect(miss).toBeUndefined();

    // Issue THAT key's record into the real store; it must resolve
    // immediately, not after a cached negative ages out.
    const issued = await issueReaderKey(inner, TENANT, 'job');
    const hit = await resolveReaderKey(store, [TENANT], `Bearer ${issued.key}`, cache);
    expect(hit?.record.label).toBe('job');
    expect(counts.byHash).toBe(2);
  });

  it('hands out copies: mutating a resolved record does not poison the cached entry', async () => {
    const inner = new MemoryReaderKeyStore();
    const { key } = await issueReaderKey(inner, TENANT, 'job');
    const cache = new TokenResolutionCache(30_000, () => 1_000);
    const first = await resolveReaderKey(inner, [TENANT], `Bearer ${key}`, cache);
    first!.record.revoked = true; // caller-side mutation of the returned copy
    const second = await resolveReaderKey(inner, [TENANT], `Bearer ${key}`, cache);
    expect(second?.record.revoked).toBe(false);
  });
});
