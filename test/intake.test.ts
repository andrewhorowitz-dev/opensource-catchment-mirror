/**
 * The fleet intake route (§11.5, isolates Step 2): POST /intake
 * records a pending isolate per prospective tenant, GET /intake
 * reads it back. Covers the fail-closed gate, the Access-header
 * witness, the recorded/seen ack discipline, the stream-union
 * merge, and the validation rules — against the in-memory
 * stores, through the real Worker surface.
 */
import { describe, expect, it } from 'vitest';
import type { CollectorEnv } from '../src/host/config.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import {
  mergeIntakeNotify,
  tenantIdForSub,
} from '../src/store/pending-isolates.js';

const SUB = '101160831779494411941';
const TENANT_ID = `u-${SUB}`;
const ACCESS_HEADERS = { 'cf-access-client-id': 'caller-client-id' };

function setup(extraEnv: Partial<CollectorEnv> = {}) {
  const stores: MemoryStores = createMemoryStores();
  const env: CollectorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    ...extraEnv,
  };
  const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores } });
  return { stores, env, handlers };
}

function post(handlers: ReturnType<typeof setup>['handlers'], env: CollectorEnv, body: unknown, headers: Record<string, string> = ACCESS_HEADERS) {
  return handlers.fetch(
    new Request('https://collector.example.com/intake', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }),
    env,
  );
}

function get(handlers: ReturnType<typeof setup>['handlers'], env: CollectorEnv, query: string, headers: Record<string, string> = ACCESS_HEADERS) {
  return handlers.fetch(
    new Request(`https://collector.example.com/intake?${query}`, { method: 'GET', headers }),
    env,
  );
}

describe('intake route gates', () => {
  it('refuses while CM_INTAKE_ENABLED is not exactly true', async () => {
    const { handlers, env } = setup();
    const res = await post(handlers, env, { userSub: SUB, streams: ['calendar'] });
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ kind: 'error', code: 'INTAKE_DISABLED' });
  });

  it('refuses a request with no Access client-id header once enabled', async () => {
    const { handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await post(handlers, env, { userSub: SUB, streams: ['calendar'] }, {});
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses other methods', async () => {
    const { handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await handlers.fetch(
      new Request('https://collector.example.com/intake', { method: 'PUT', headers: ACCESS_HEADERS }),
      env,
    );
    expect(res.status).toBe(405);
  });
});

describe('intake notify', () => {
  it('records a first notify as a pending isolate', async () => {
    const { stores, handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await post(handlers, env, {
      userSub: SUB,
      email: 'person@example.com',
      streams: ['calendar'],
      label: 'private',
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'recorded', tenantId: TENANT_ID });
    const record = await stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record).toMatchObject({
      tenantId: TENANT_ID,
      userSub: SUB,
      email: 'person@example.com',
      streams: ['calendar'],
      label: 'private',
      status: 'pending',
      notifyCount: 1,
    });
    expect(record!.firstNotifiedAt).toBe(record!.lastNotifiedAt);
  });

  it('answers seen to a repeat notify and only moves the counters', async () => {
    const { stores, handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    await post(handlers, env, { userSub: SUB, streams: ['calendar'] });
    const first = await stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    const res = await post(handlers, env, { userSub: SUB, streams: ['calendar'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'seen', tenantId: TENANT_ID });
    const second = await stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(second!.notifyCount).toBe(2);
    expect(second!.firstNotifiedAt).toBe(first!.firstNotifiedAt);
    expect(second!.streams).toEqual(['calendar']);
  });

  it('records again when the stream set grows, as a union', async () => {
    const { stores, handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    await post(handlers, env, { userSub: SUB, streams: ['calendar'] });
    const res = await post(handlers, env, { userSub: SUB, streams: ['mail', 'calendar'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'recorded', tenantId: TENANT_ID });
    const record = await stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record!.streams).toEqual(['calendar', 'mail']);
  });

  it('never un-learns a stream from a narrower repeat', async () => {
    const { stores, handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    await post(handlers, env, { userSub: SUB, streams: ['calendar', 'mail'] });
    const res = await post(handlers, env, { userSub: SUB, streams: ['mail'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'seen', tenantId: TENANT_ID });
    const record = await stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record!.streams).toEqual(['calendar', 'mail']);
  });
});

describe('intake read-back', () => {
  it('reads the record back by tenantId and by userSub', async () => {
    const { handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    await post(handlers, env, { userSub: SUB, streams: ['calendar'] });
    for (const query of [`tenantId=${TENANT_ID}`, `userSub=${SUB}`]) {
      const res = await get(handlers, env, query);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { kind: string; record: { tenantId: string } };
      expect(body.kind).toBe('intake');
      expect(body.record.tenantId).toBe(TENANT_ID);
    }
  });

  it('answers NOT_FOUND for a tenant never notified', async () => {
    const { handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await get(handlers, env, 'tenantId=u-999');
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ kind: 'error', code: 'NOT_FOUND' });
  });
});

describe('intake validation', () => {
  it('rejects an email in the sub slot, empty streams, and a bad email', async () => {
    const { handlers, env } = setup({ CM_INTAKE_ENABLED: 'true' });
    for (const body of [
      { userSub: 'person@example.com', streams: ['calendar'] },
      { userSub: SUB, streams: [] },
      { userSub: SUB, streams: [''] },
      { userSub: SUB, streams: ['calendar'], email: 'not-an-email' },
      { streams: ['calendar'] },
    ]) {
      const res = await post(handlers, env, body);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ kind: 'error', code: 'BAD_REQUEST' });
    }
  });
});

describe('pending-isolate merge (unit)', () => {
  it('derives tenantId deterministically from the sub', () => {
    expect(tenantIdForSub('123')).toBe('u-123');
  });

  it('keeps firstNotifiedAt and COALESCEs email/label', () => {
    const first = mergeIntakeNotify(undefined, { userSub: '1', email: 'a@x.com', streams: ['mail'], label: 'private' }, 100);
    const second = mergeIntakeNotify(first.record, { userSub: '1', streams: ['mail'] }, 200);
    expect(second.outcome).toBe('seen');
    expect(second.record.firstNotifiedAt).toBe(100);
    expect(second.record.lastNotifiedAt).toBe(200);
    expect(second.record.email).toBe('a@x.com');
    expect(second.record.label).toBe('private');
    expect(second.record.notifyCount).toBe(2);
  });
});
