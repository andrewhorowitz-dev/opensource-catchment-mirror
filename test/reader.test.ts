import { describe, expect, it } from 'vitest';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import type { CollectorConfig } from '../src/host/config.js';
import { handleRead } from '../src/host/reader.js';
import { issueReaderKey, MemoryReaderKeyStore, resolveReaderKey } from '../src/host/reader-keys.js';

const TENANT = 'andrew';

function cfg(ingestionEnabled = true): CollectorConfig {
  return {
    tenantId: TENANT,
    projectNumber: '433340300416',
    projectId: 'catchment-mirror-test',
    oauthClientId: 'client',
    topicId: 'cm-gmail-events',
    firestoreLocation: 'nam5',
    hostname: 'collector.invalid',
    serviceAccounts: {
      ingestWriter: 'cm-ingest-writer@x.iam.gserviceaccount.com',
      reader: 'cm-reader@x.iam.gserviceaccount.com',
      pubsubPush: 'cm-pubsub-push@x.iam.gserviceaccount.com',
    },
    ingestionEnabled,
    mailState: 'on',
    calendarState: 'off',
    collation: DEFAULT_COLLATION_POLICY,
    cursorMaxAgeMs: 60 * 60 * 1000,
    pullBatchSize: 50,
    pullMaxRecords: 150,
    pullSubBatchPauseMs: 1000,
    httpTimeoutMs: 10_000,
    mailRetentionMs: 30 * 24 * 60 * 60 * 1000,
    calendarRetentionMs: 7 * 24 * 60 * 60 * 1000,
    calendarWindowBackMs: 30 * 24 * 60 * 60 * 1000,
    calendarWindowForwardMs: 30 * 24 * 60 * 60 * 1000,
    calendarIds: [],
  };
}

function readRequest(key?: string): Request {
  return new Request('https://collector.invalid/read', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(key ? { authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify({ feed: 'mail', accountId: 'sub-1' }),
  });
}

function stubReturning(payload: unknown) {
  return () => ({
    async fetch() {
      return Response.json(payload);
    },
  });
}

describe('reader keys (§14.5)', () => {
  it('issued key resolves to its tenant; only the hash is stored', async () => {
    const store = new MemoryReaderKeyStore();
    const { key, record } = await issueReaderKey(store, TENANT, 'digest');
    expect(JSON.stringify(record)).not.toContain(key);
    const resolved = await resolveReaderKey(store, [TENANT], `Bearer ${key}`);
    expect(resolved?.tenantId).toBe(TENANT);
  });

  it('unknown, malformed, and revoked keys all fail identically (undefined)', async () => {
    const store = new MemoryReaderKeyStore();
    const { key, record } = await issueReaderKey(store, TENANT, 'digest');
    expect(await resolveReaderKey(store, [TENANT], 'Bearer cmr_nope-nope-nope')).toBeUndefined();
    expect(await resolveReaderKey(store, [TENANT], 'Basic abc')).toBeUndefined();
    expect(await resolveReaderKey(store, [TENANT], null)).toBeUndefined();
    await store.putReaderKey(TENANT, { ...record, revoked: true });
    expect(await resolveReaderKey(store, [TENANT], `Bearer ${key}`)).toBeUndefined();
  });

  it('a key issued for another tenant does not resolve under this deployment', async () => {
    const store = new MemoryReaderKeyStore();
    const { key } = await issueReaderKey(store, 'someone-else', 'x');
    expect(await resolveReaderKey(store, [TENANT], `Bearer ${key}`)).toBeUndefined();
  });
});

describe('handleRead (§11 mapping)', () => {
  async function setup(payload: unknown, ingestionEnabled = true) {
    const store = new MemoryReaderKeyStore();
    const { key } = await issueReaderKey(store, TENANT, 'digest');
    return {
      key,
      deps: {
        cfg: cfg(ingestionEnabled),
        readerKeyStore: store,
        tenantIds: [TENANT],
        accountStub: stubReturning(payload),
      },
    };
  }

  it('answer → 200 with items', async () => {
    const { key, deps } = await setup({ kind: 'answer', items: [{ id: '1' }] });
    const res = await handleRead(readRequest(key), deps as never);
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ kind: 'answer', items: [{ id: '1' }] });
  });

  it('WORK_IN_PROGRESS → 503 with Retry-After, code preserved', async () => {
    const { key, deps } = await setup({ kind: 'error', code: 'WORK_IN_PROGRESS' });
    const res = await handleRead(readRequest(key), deps as never);
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toBe('5');
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'WORK_IN_PROGRESS' });
  });

  it('SOMETHING_WORSE stays distinguishable from WORK_IN_PROGRESS', async () => {
    const { key, deps } = await setup({ kind: 'error', code: 'SOMETHING_WORSE' });
    const res = await handleRead(readRequest(key), deps as never);
    expect(res.status).toBe(503);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });

  it('no key → identical 401', async () => {
    const { deps } = await setup({ kind: 'answer', items: [] });
    const res = await handleRead(readRequest(), deps as never);
    expect(res.status).toBe(401);
  });

  it('closed cache (ingestion off) refuses as SOMETHING_WORSE, never serves frozen data', async () => {
    const { key, deps } = await setup({ kind: 'answer', items: [{ id: '1' }] }, false);
    const res = await handleRead(readRequest(key), deps as never);
    expect(res.status).toBe(503);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });
});
