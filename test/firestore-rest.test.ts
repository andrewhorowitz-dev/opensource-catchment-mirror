import { describe, expect, it } from 'vitest';
import {
  FirestoreClient,
  createFirestoreStores,
  encodeValue,
  decodeValue,
  encodeFields,
  decodeFields,
  type FirestoreValue,
} from '../src/store/firestore-rest.js';
import { itemPath } from '../src/store/firestore.js';
import { MissingSecretError } from '../src/auth/token-vault.js';
import { makeItem, NOW } from './helpers.js';

// --- RSA SA key generation ---------------------------------------------------

async function makeSaJson(): Promise<string> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
  let bin = '';
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin);
  const lines = b64.match(/.{1,64}/g) ?? [];
  const pem = `-----BEGIN PRIVATE KEY-----\n${lines.join('\n')}\n-----END PRIVATE KEY-----\n`; // gitleaks:allow — armor for a key generated at runtime by this test, not a credential
  return JSON.stringify({
    client_email: 'svc@test-project.iam.gserviceaccount.com',
    private_key: pem,
    project_id: 'test-project',
  });
}

function b64UrlDecodeJson(part: string): Record<string, unknown> {
  const padded = part.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (part.length % 4)) % 4);
  return JSON.parse(atob(padded)) as Record<string, unknown>;
}

// --- Fake Firestore ------------------------------------------------------------

interface Captured {
  lastAssertion?: string;
  tokenCalls: number;
  lastQuery?: {
    orderBy?: unknown;
    startAt?: { values: { referenceValue: string }[]; before: boolean };
    limit?: number;
  };
}

function makeFakeFetch(docs: Map<string, Record<string, FirestoreValue>>, captured: Captured): typeof fetch {
  const jsonRes = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

  const docJson = (name: string) => ({ name, fields: docs.get(name) ?? {} });

  // Extract relative path after /documents, and full doc name
  const parseUrl = (url: string) => {
    const u = new URL(url);
    return u;
  };

  const fake = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : (input as Request).url;
    const method = (init?.method ?? 'GET').toUpperCase();
    const bodyText = typeof init?.body === 'string' ? init.body : '';

    if (url === 'https://oauth2.googleapis.com/token') {
      captured.tokenCalls++;
      const params = new URLSearchParams(bodyText);
      captured.lastAssertion = params.get('assertion') ?? undefined;
      return jsonRes({ access_token: 'fake-access-token', expires_in: 3600, token_type: 'Bearer' });
    }

    const u = parseUrl(url);
    const pathname = decodeURIComponent(u.pathname);
    // pathname: /v1/projects/test-project/databases/(default)/documents...
    const marker = '/documents';
    const idx = pathname.indexOf(marker);
    const rest = pathname.slice(idx + marker.length); // '' or '/...' possibly with :commit/:runQuery suffix on last segment

    if (rest === ':commit' || rest.endsWith('/documents:commit')) {
      const body = JSON.parse(bodyText) as { writes: { delete?: string }[] };
      for (const w of body.writes) if (w.delete) docs.delete(w.delete);
      return jsonRes({});
    }

    if (rest.endsWith(':runQuery')) {
      const parentRel = rest.slice(0, -':runQuery'.length).replace(/^\//, ''); // relative parent path or ''
      const body = JSON.parse(bodyText) as {
        structuredQuery: {
          from: { collectionId: string }[];
          where?: unknown;
          orderBy?: unknown;
          startAt?: { values: { referenceValue: string }[]; before: boolean };
          limit?: number;
        };
      };
      captured.lastQuery = body.structuredQuery;
      const collectionId = body.structuredQuery.from[0]!.collectionId;
      // collect filters
      type FF = { fieldFilter: { field: { fieldPath: string }; op: string; value: FirestoreValue } };
      const filters: FF[] = [];
      const where = body.structuredQuery.where as Record<string, unknown> | undefined;
      if (where?.fieldFilter) filters.push(where as unknown as FF);
      if (where?.compositeFilter) {
        const cf = where.compositeFilter as { filters: FF[] };
        filters.push(...cf.filters);
      }
      const parentPrefix = parentRel
        ? `projects/test-project/databases/(default)/documents/${parentRel}/${collectionId}/`
        : `projects/test-project/databases/(default)/documents/${collectionId}/`;
      const out: unknown[] = [];
      for (const [name, fields] of [...docs.entries()].sort()) {
        if (!name.startsWith(parentPrefix)) continue;
        const remainder = name.slice(parentPrefix.length);
        if (remainder.includes('/')) continue; // direct children only
        let ok = true;
        for (const f of filters) {
          const actual = fields[f.fieldFilter.field.fieldPath];
          if (JSON.stringify(actual) !== JSON.stringify(f.fieldFilter.value)) { ok = false; break; }
        }
        if (!ok) continue;
        // Keyset cursor: strictly after the named document.
        const startAt = body.structuredQuery.startAt;
        if (startAt && name <= startAt.values[0]!.referenceValue) continue;
        out.push({ document: docJson(name) });
        if (body.structuredQuery.limit !== undefined && out.length >= body.structuredQuery.limit) break;
      }
      return jsonRes(out);
    }

    // :commit is actually at documents level: pathname ends with documents:commit
    if (pathname.endsWith('documents:commit')) {
      const body = JSON.parse(bodyText) as { writes: { delete?: string }[] };
      for (const w of body.writes) if (w.delete) docs.delete(w.delete);
      return jsonRes({});
    }

    const rel = rest.replace(/^\//, '');
    const fullName = `projects/test-project/databases/(default)/documents/${rel}`;

    if (method === 'GET') {
      const isList = u.searchParams.has('pageSize') || u.searchParams.has('pageToken');
      if (isList) {
        const prefix = `${fullName}/`;
        const direct: string[] = [];
        for (const name of docs.keys()) {
          if (!name.startsWith(prefix)) continue;
          const rem = name.slice(prefix.length);
          if (!rem.includes('/')) direct.push(name);
        }
        direct.sort();
        const pageSize = Number(u.searchParams.get('pageSize') ?? '300');
        const offset = u.searchParams.get('pageToken') ? Number(u.searchParams.get('pageToken')) : 0;
        const slice = direct.slice(offset, offset + pageSize);
        const resp: Record<string, unknown> = { documents: slice.map(docJson) };
        if (offset + pageSize < direct.length) resp.nextPageToken = String(offset + pageSize);
        return jsonRes(resp);
      }
      if (!docs.has(fullName)) return jsonRes({ error: { status: 'NOT_FOUND' } }, 404);
      return jsonRes(docJson(fullName));
    }
    if (method === 'PATCH') {
      const body = JSON.parse(bodyText) as { fields: Record<string, FirestoreValue> };
      const mask = u.searchParams.getAll('updateMask.fieldPaths');
      const existing = docs.get(fullName) ?? {};
      const next = { ...existing };
      if (mask.length > 0) {
        for (const k of mask) {
          const v = body.fields[k];
          if (v !== undefined) next[k] = v;
        }
      } else {
        Object.assign(next, body.fields);
      }
      docs.set(fullName, next);
      return jsonRes(docJson(fullName));
    }
    if (method === 'DELETE') {
      docs.delete(fullName);
      return jsonRes({});
    }
    return jsonRes({ error: 'unhandled' }, 400);
  };
  return fake as typeof fetch;
}

async function setup() {
  const docs = new Map<string, Record<string, FirestoreValue>>();
  const captured: Captured = { tokenCalls: 0 };
  const fetchFn = makeFakeFetch(docs, captured);
  const saKeyJson = await makeSaJson();
  const deps = { projectId: 'test-project', saKeyJson, fetchFn, now: () => NOW };
  const client = new FirestoreClient(deps);
  const stores = createFirestoreStores({ ...deps, client });
  return { docs, captured, fetchFn, saKeyJson, client, stores };
}

// --- Tests ---------------------------------------------------------------------

describe('firestore-rest', () => {
  it('JWT shape: assertion has iss/scope/aud claims', async () => {
    const { client, captured } = await setup();
    await client.getAccessToken();
    expect(captured.lastAssertion).toBeDefined();
    const parts = captured.lastAssertion!.split('.');
    expect(parts).toHaveLength(3);
    const header = b64UrlDecodeJson(parts[0]!);
    expect(header.alg).toBe('RS256');
    const claims = b64UrlDecodeJson(parts[1]!);
    expect(claims.iss).toBe('svc@test-project.iam.gserviceaccount.com');
    expect(claims.scope).toBe('https://www.googleapis.com/auth/datastore');
    expect(claims.aud).toBe('https://oauth2.googleapis.com/token');
    expect((claims.exp as number) - (claims.iat as number)).toBe(3600);
  });

  it('codec round-trip for nested payload', () => {
    const payload = {
      s: 'hello',
      i: 42,
      f: 3.14,
      b: true,
      n: null,
      arr: [1, 'x', false, null, 2.5],
      obj: { nested: 'y', count: 7, inner: { deep: [1, 2] } },
    };
    const encoded = encodeValue(payload);
    expect(decodeValue(encoded)).toEqual(payload);
    const fields = decodeFields(encodeFields({ payload, plain: 'a', num: 5 }));
    expect(fields).toEqual({ payload, plain: 'a', num: 5 });
    // integer vs double encoding
    expect(encodeValue(42)).toEqual({ integerValue: '42' });
    expect(encodeValue(1.5)).toEqual({ doubleValue: 1.5 });
    // bytes round-trip
    const bytes = new Uint8Array([1, 2, 3, 250]);
    expect(decodeValue(encodeValue(bytes))).toEqual(bytes);
    // undefined omitted at field level
    expect(encodeFields({ a: undefined, b: 1 })).toEqual({ b: { integerValue: '1' } });
  });

  it('TenantStore round-trip: put/get/list/delete and exact itemPath', async () => {
    const { stores, docs } = await setup();
    const item = makeItem('mail', { id: 'M1', payload: { subject: 'hi', count: 3 } });
    await stores.tenantStore.putItem('tenant-1', item);
    const fullName = `projects/test-project/databases/(default)/documents/${itemPath('tenant-1', 'mail', 'M1')}`;
    expect(docs.has(fullName)).toBe(true);
    const got = await stores.tenantStore.getItem('tenant-1', 'mail', 'M1');
    expect(got?.id).toBe('M1');
    expect(got?.payload).toEqual({ subject: 'hi', count: 3 });
    const list = await stores.tenantStore.listByAccount('tenant-1', 'sub-123', 'mail');
    expect(list.map((i) => i.id)).toEqual(['M1']);
    expect(await stores.tenantStore.deleteItem('tenant-1', 'mail', 'M1')).toBe(true);
    expect(await stores.tenantStore.getItem('tenant-1', 'mail', 'M1')).toBeUndefined();
    expect(await stores.tenantStore.deleteItem('tenant-1', 'mail', 'M1')).toBe(false);
  });

  it('listByAccountAfter pages by keyset: ordered, exclusive, capped, resumable', async () => {
    const { stores, captured } = await setup();
    for (const id of ['M1', 'M2', 'M3', 'M4', 'M5']) {
      await stores.tenantStore.putItem('tenant-1', makeItem('mail', { id }));
    }
    const page1 = await stores.tenantStore.listByAccountAfter!('tenant-1', 'sub-123', 'mail', null, 2);
    expect(page1.map((i) => i.id)).toEqual(['M1', 'M2']);
    // The query itself carries the keyset shape: name order + cap.
    expect(captured.lastQuery?.limit).toBe(2);
    expect(captured.lastQuery?.orderBy).toEqual([
      { field: { fieldPath: '__name__' }, direction: 'ASCENDING' },
    ]);
    expect(captured.lastQuery?.startAt).toBeUndefined();
    const page2 = await stores.tenantStore.listByAccountAfter!('tenant-1', 'sub-123', 'mail', 'M2', 2);
    expect(page2.map((i) => i.id)).toEqual(['M3', 'M4']);
    // The cursor is the frontier document's full resource name.
    expect(captured.lastQuery?.startAt?.values[0]?.referenceValue).toBe(
      `projects/test-project/databases/(default)/documents/${itemPath('tenant-1', 'mail', 'M2')}`,
    );
    expect(captured.lastQuery?.startAt?.before).toBe(false);
    const page3 = await stores.tenantStore.listByAccountAfter!('tenant-1', 'sub-123', 'mail', 'M4', 2);
    expect(page3.map((i) => i.id)).toEqual(['M5']);
    const page4 = await stores.tenantStore.listByAccountAfter!('tenant-1', 'sub-123', 'mail', 'M5', 2);
    expect(page4).toEqual([]);
  });

  it('cross-tenant isolation: tenant B cannot see or purge tenant A items', async () => {
    const { stores } = await setup();
    await stores.tenantStore.putItem('tenant-A', makeItem('mail', { id: 'M1', tenantId: 'tenant-A' }));
    expect(await stores.tenantStore.getItem('tenant-B', 'mail', 'M1')).toBeUndefined();
    expect(await stores.tenantStore.listByAccount('tenant-B', 'sub-123')).toEqual([]);
    const purgedB = await stores.tenantStore.purgeAccount('tenant-B', 'sub-123');
    expect(purgedB).toBe(0);
    // A's item still present
    expect(await stores.tenantStore.getItem('tenant-A', 'mail', 'M1')).toBeDefined();
  });

  it('purgeAccount returns count and removes only that account', async () => {
    const { stores } = await setup();
    await stores.tenantStore.putItem('tenant-1', makeItem('mail', { id: 'a', accountId: 'sub-1' }));
    await stores.tenantStore.putItem('tenant-1', makeItem('tasks', { id: 'b', accountId: 'sub-1' }));
    await stores.tenantStore.putItem('tenant-1', makeItem('mail', { id: 'c', accountId: 'sub-2' }));
    const n = await stores.tenantStore.purgeAccount('tenant-1', 'sub-1');
    expect(n).toBe(2);
    expect(await stores.tenantStore.listByAccount('tenant-1', 'sub-1')).toEqual([]);
    expect((await stores.tenantStore.listByAccount('tenant-1', 'sub-2')).map((i) => i.id)).toEqual(['c']);
  });

  it('TokenRecordStore + wrapped DEK round-trip', async () => {
    const { stores } = await setup();
    await stores.tokenStore.putTokenRecord('tenant-1', 'sub-1', { ciphertext: 'ct', iv: 'iv', updatedAt: NOW });
    expect(await stores.tokenStore.getTokenRecord('tenant-1', 'sub-1')).toEqual({ ciphertext: 'ct', iv: 'iv', updatedAt: NOW });
    expect(await stores.tokenStore.getTokenRecord('tenant-2', 'sub-1')).toBeUndefined();
    await stores.tokenStore.putWrappedDek('tenant-1', 'wrapped-dek-value');
    expect(await stores.tokenStore.getWrappedDek('tenant-1')).toBe('wrapped-dek-value');
    expect(await stores.tokenStore.getWrappedDek('tenant-2')).toBeUndefined();
    await stores.tokenStore.deleteWrappedDek('tenant-1');
    expect(await stores.tokenStore.getWrappedDek('tenant-1')).toBeUndefined();
    await stores.tokenStore.deleteTokenRecord('tenant-1', 'sub-1');
    expect(await stores.tokenStore.getTokenRecord('tenant-1', 'sub-1')).toBeUndefined();
  });

  it('StateStore take is one-time', async () => {
    const { stores } = await setup();
    await stores.stateStore.putState({ state: 'tenant-1.state-abc', tenantId: 'tenant-1', inviteEmail: 'a@example.com', createdAt: NOW, expiresAt: NOW + 600000 });
    const taken = await stores.stateStore.takeState('tenant-1.state-abc');
    expect(taken?.tenantId).toBe('tenant-1');
    expect(taken?.inviteEmail).toBe('a@example.com');
    expect(await stores.stateStore.takeState('tenant-1.state-abc')).toBeUndefined();
  });

  it('StateStore take scoped to another tenant returns nothing and does not consume', async () => {
    const { stores } = await setup();
    await stores.stateStore.putState({ state: 'tenant-1.state-xyz', tenantId: 'tenant-1', inviteEmail: 'a@example.com', createdAt: NOW, expiresAt: NOW + 600000 });
    // Same random part, wrong tenant scope: a miss, not a cross-tenant read.
    expect(await stores.stateStore.takeState('tenant-2.state-xyz')).toBeUndefined();
    // An unscoped token (no tenant prefix) resolves nothing either.
    expect(await stores.stateStore.takeState('state-xyz')).toBeUndefined();
    // The real record is untouched and still takeable by its own scope.
    expect((await stores.stateStore.takeState('tenant-1.state-xyz'))?.inviteEmail).toBe('a@example.com');
  });

  it('StateStore take works from a fresh store instance (separate invocation)', async () => {
    const { stores, fetchFn, saKeyJson } = await setup();
    await stores.stateStore.putState({ state: 'tenant-1.state-xyz', tenantId: 'tenant-1', inviteEmail: 'a@example.com', createdAt: NOW, expiresAt: NOW + 600000 });
    // The OAuth callback is a separate Worker invocation: worker.ts
    // rebuilds the store bundle per request, so the taking instance
    // shares nothing with the putting instance but Firestore itself.
    const deps2 = { projectId: 'test-project', saKeyJson, fetchFn, now: () => NOW };
    const stores2 = createFirestoreStores({ ...deps2, client: new FirestoreClient(deps2) });
    const taken = await stores2.stateStore.takeState('tenant-1.state-xyz');
    expect(taken?.tenantId).toBe('tenant-1');
    expect(taken?.inviteEmail).toBe('a@example.com');
    expect(await stores2.stateStore.takeState('tenant-1.state-xyz')).toBeUndefined();
  });

  it('StateStore take rejects tokens carrying path-significant characters', async () => {
    const { stores } = await setup();
    await stores.stateStore.putState({ state: 'tenant-1.state-xyz', tenantId: 'tenant-1', inviteEmail: 'a@example.com', createdAt: NOW, expiresAt: NOW + 600000 });
    // The callback's state parameter is attacker-controlled and the
    // tenant segment lands in a Firestore URL by raw interpolation:
    // '/', '%' and friends must fail closed before any Firestore call.
    expect(await stores.stateStore.takeState('tenant-1/x.state-xyz')).toBeUndefined();
    expect(await stores.stateStore.takeState('tenant%2F1.state-xyz')).toBeUndefined();
    expect(await stores.stateStore.takeState('..state-xyz')).toBeUndefined();
    // None of the probes touched the real record.
    expect((await stores.stateStore.takeState('tenant-1.state-xyz'))?.inviteEmail).toBe('a@example.com');
  });

  it('StateStore take refuses a record whose stored tenantId disagrees with the path', async () => {
    const { stores, client } = await setup();
    // Plant a doc under tenant-1's authStates whose record claims
    // tenant-2: the stored record is the authority, so the take must
    // return nothing AND must not delete the doc.
    await client.patchDoc('tenants/tenant-1/authStates/tenant-1.state-bad', {
      state: 'tenant-1.state-bad', tenantId: 'tenant-2', inviteEmail: 'a@example.com', createdAt: NOW, expiresAt: NOW + 600000,
    });
    expect(await stores.stateStore.takeState('tenant-1.state-bad')).toBeUndefined();
    expect(await client.getDoc('tenants/tenant-1/authStates/tenant-1.state-bad')).toBeDefined();
  });

  it('Registry findByEmail is case-insensitive; listAccounts is tenant-scoped', async () => {
    const { stores } = await setup();
    await stores.registry.putAccount({ tenantId: 'tenant-1', accountId: 'sub-1', email: 'Alice@Example.com', status: 'bound', feeds: ['mail'] });
    await stores.registry.putAccount({ tenantId: 'tenant-2', accountId: 'sub-9', email: 'bob@example.com', status: 'bound', feeds: ['mail'] });
    const found = await stores.registry.findByEmail('tenant-1', 'alice@example.COM');
    expect(found?.accountId).toBe('sub-1');
    expect(found?.email).toBe('Alice@Example.com');
    expect(await stores.registry.findByEmail('tenant-1', 'bob@example.com')).toBeUndefined();
    const list = await stores.registry.listAccounts('tenant-1');
    expect(list.map((a) => a.accountId)).toEqual(['sub-1']);
    expect((await stores.registry.getAccount('tenant-1', 'sub-1'))?.email).toBe('Alice@Example.com');
  });

  it('AuditLog append/list tenant-scoped and ordered', async () => {
    const { stores } = await setup();
    await stores.auditLog.append({ type: 'bind', tenantId: 'tenant-1', accountId: 'sub-1', at: NOW + 2000 });
    await stores.auditLog.append({ type: 'bind-pending', tenantId: 'tenant-1', accountId: 'sub-1', at: NOW + 1000 });
    await stores.auditLog.append({ type: 'bind', tenantId: 'tenant-2', accountId: 'sub-2', at: NOW });
    const list = await stores.auditLog.list('tenant-1');
    expect(list.map((e) => e.at)).toEqual([NOW + 1000, NOW + 2000]);
    expect(list.map((e) => e.type)).toEqual(['bind-pending', 'bind']);
  });

  it('ReaderKeyStore find by hash; unknown hash returns undefined', async () => {
    const { stores } = await setup();
    await stores.readerKeyStore.putReaderKey('tenant-1', { keyId: 'k1', keyHash: 'hash-abc', label: 'phone', revoked: false, createdAt: NOW });
    expect((await stores.readerKeyStore.findReaderKeyByHash('tenant-1', 'hash-abc'))?.keyId).toBe('k1');
    expect(await stores.readerKeyStore.findReaderKeyByHash('tenant-1', 'nope')).toBeUndefined();
    expect(await stores.readerKeyStore.findReaderKeyByHash('tenant-2', 'hash-abc')).toBeUndefined();
    expect((await stores.readerKeyStore.listReaderKeys('tenant-1')).map((r) => r.keyId)).toEqual(['k1']);
  });

  it('missing SA key throws MissingSecretError on first use', async () => {
    const docs = new Map<string, Record<string, FirestoreValue>>();
    const captured: Captured = { tokenCalls: 0 };
    const client = new FirestoreClient({ projectId: 'test-project', fetchFn: makeFakeFetch(docs, captured) });
    await expect(client.getDoc('tenants/T1/feeds/mail/items/M1')).rejects.toBeInstanceOf(MissingSecretError);
    await expect(client.getDoc('tenants/T1/feeds/mail/items/M1')).rejects.toThrow(/CM_INGEST_SA_KEY/);
  });
});
