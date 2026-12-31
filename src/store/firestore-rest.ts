/**
 * Firestore REST implementation of the durable stores (spec §7, §14.2).
 *
 * Firestore is accessed via its REST API with a service-account JWT
 * (fleet practice): an RS256 JWT is minted with jose (the JOSE
 * reference implementation, on WebCrypto), exchanged at Google's
 * token endpoint, and the access token is cached until 60s before
 * expiry.
 *
 * Tenant isolation is mechanical: every store method addresses only
 * paths under `tenants/{tenantId}/...`, and FirestoreTenantStore
 * additionally verifies each queried doc's tenantId field.
 */

import { MissingSecretError, type TokenRecord, type TokenRecordStore } from '../auth/token-vault.js';
import { stateTenantId, type AccountRegistry, type AccountRecord, type StateRecord, type StateStore } from '../auth/oauth.js';
import type { AuditEvent, AuditLog } from '../auth/audit.js';
import type { ReaderKeyRecord, ReaderKeyStore } from '../host/reader-keys.js';
import type {
  ClientSessionRecord,
  ClientTokenRecord,
  ClientTokenStore,
} from '../host/client-tokens.js';
import { FEED_IDS, type CachedItem, type FeedId, type FeedState, type TenantId, type AccountId } from '../core/types.js';
import { boundedHttp, DEFAULT_HTTP_TIMEOUT_MS, type KyInstance } from '../core/http.js';
import { itemPath, type TenantStore } from './firestore.js';
import {
  calendarFeedStatePath,
  calendarStatePath,
  type CalendarStateStore,
  type CalendarSyncRotation,
  type CalendarSyncState,
  type CalendarWindowEdges,
} from './calendar-state.js';
import { pushDeliveriesPath, type PushDeliveryStore } from './push-deliveries.js';
import {
  pendingIsolatePath,
  type PendingIsolate,
  type PendingIsolateStore,
} from './pending-isolates.js';
import { importPKCS8, SignJWT } from 'jose';

const webCrypto = (globalThis as unknown as { crypto: Crypto }).crypto;

// --- Value codec -----------------------------------------------------------

export type FirestoreValue =
  | { stringValue: string }
  | { integerValue: string }
  | { doubleValue: number }
  | { booleanValue: boolean }
  | { nullValue: null }
  | { arrayValue: { values: FirestoreValue[] } }
  | { mapValue: { fields: Record<string, FirestoreValue> } }
  | { bytesValue: string };

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64ToBytes(text: string): Uint8Array {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null) return false;
  const proto = Object.getPrototypeOf(v) as unknown;
  return proto === Object.prototype || proto === null;
}

export function encodeValue(v: unknown): FirestoreValue {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'string') return { stringValue: v };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') {
    if (Number.isInteger(v)) return { integerValue: String(v) };
    return { doubleValue: v };
  }
  if (v instanceof Uint8Array) return { bytesValue: bytesToBase64(v) };
  if (Array.isArray(v)) {
    return { arrayValue: { values: v.map((e) => encodeValue(e === undefined ? null : e)) } };
  }
  if (isPlainObject(v)) {
    return { mapValue: { fields: encodeFields(v) } };
  }
  // Fallback for other object shapes: treat enumerable props as a map.
  if (typeof v === 'object') {
    return { mapValue: { fields: encodeFields(v as Record<string, unknown>) } };
  }
  return { stringValue: String(v) };
}

export function decodeValue(fv: FirestoreValue): unknown {
  if ('stringValue' in fv) return fv.stringValue;
  if ('integerValue' in fv) return Number(fv.integerValue);
  if ('doubleValue' in fv) return fv.doubleValue;
  if ('booleanValue' in fv) return fv.booleanValue;
  if ('nullValue' in fv) return null;
  if ('arrayValue' in fv) return (fv.arrayValue.values ?? []).map((e) => decodeValue(e));
  if ('mapValue' in fv) return decodeFields(fv.mapValue.fields ?? {});
  if ('bytesValue' in fv) return base64ToBytes(fv.bytesValue);
  return null;
}

export function encodeFields(obj: Record<string, unknown>): Record<string, FirestoreValue> {
  const out: Record<string, FirestoreValue> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    out[k] = encodeValue(v);
  }
  return out;
}

export function decodeFields(fields: Record<string, FirestoreValue>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) {
    out[k] = decodeValue(v);
  }
  return out;
}

// --- Firestore client --------------------------------------------------------

export interface FirestoreClientDeps {
  projectId: string;
  saKeyJson?: string;
  fetchFn?: typeof fetch;
  now?: () => number;
  /**
   * Per-call fetch timeout in ms (spec §7) — applies to the
   * document calls AND the service-account token exchange;
   * defaults to DEFAULT_HTTP_TIMEOUT_MS.
   */
  timeoutMs?: number;
  /** Secret slot name reported in MissingSecretError. */
  slotName?: string;
  /** Pre-built client (used by createFirestoreStores overload). */
  client?: FirestoreClient;
  /**
   * Self-counted usage sink (§10.7): called with the operation
   * counts this client bills against Firestore — reads counted
   * as documents read (a query that returns nothing still bills
   * one read), writes as documents written or deleted. The sink
   * is observation only: a throwing sink never breaks the call
   * it observes. Optional — an unmetered client behaves exactly
   * as before this counter existed.
   */
  onUsage?: (kind: 'read' | 'write', count: number) => void;
}

/**
 * A failed Firestore call (§10.7): carries the HTTP status and,
 * when the error body names one, the provider's canonical code
 * (the body's `error.status` slug, e.g. RESOURCE_EXHAUSTED, or
 * the first `error.errors[].reason`) as a machine `reason` — the
 * shape the sync-error classifier (§10.6) already reads, so a
 * quota failure records its CODE on health instead of the bare
 * class "Error" it recorded when these throws were plain Errors
 * with the body buried in the message. The message keeps the
 * historical format (status + raw body) for the operator-gated
 * debug surface; nothing on the always-on surfaces reads it.
 */
export class FirestoreApiError extends Error {
  readonly status: number;
  readonly reason?: string;

  constructor(message: string, status: number, reason?: string) {
    super(message);
    this.name = 'FirestoreApiError';
    this.status = status;
    if (reason !== undefined) this.reason = reason;
  }
}

/** Extract the provider's canonical code from a Firestore error body, if it names one. */
function firestoreErrorReason(bodyText: string): string | undefined {
  try {
    const parsed = JSON.parse(bodyText) as {
      error?: { status?: unknown; errors?: { reason?: unknown }[] };
    };
    const err = parsed.error;
    if (!err || typeof err !== 'object') return undefined;
    const listed = Array.isArray(err.errors) ? err.errors[0]?.reason : undefined;
    if (typeof listed === 'string' && listed.length > 0 && listed.length <= 64) return listed;
    if (typeof err.status === 'string' && err.status.length > 0 && err.status.length <= 64) {
      return err.status;
    }
  } catch {
    // Not JSON — no code to extract; the status alone still classifies.
  }
  return undefined;
}

interface SaKey {
  client_email: string;
  private_key: string;
  project_id?: string;
}

export interface FirestoreDoc {
  name: string;
  fields: Record<string, unknown>;
}

export class FirestoreClient {
  private tokenCache: { accessToken: string; expiresAt: number } | null = null;
  private saKey: SaKey | null = null;

  constructor(private readonly deps: FirestoreClientDeps) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private httpInstance: KyInstance | null = null;

  /** The bounded ky transport (§7), built once from the deps. */
  private http(): KyInstance {
    if (!this.httpInstance) {
      this.httpInstance = boundedHttp(
        this.deps.fetchFn ?? fetch,
        this.deps.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS,
      );
    }
    return this.httpInstance;
  }

  docName(path: string): string {
    return `projects/${this.deps.projectId}/databases/(default)/documents/${path}`;
  }

  private baseUrl(): string {
    return `https://firestore.googleapis.com/v1/projects/${this.deps.projectId}/databases/(default)/documents`;
  }

  private parseSaKey(): SaKey {
    if (!this.deps.saKeyJson) {
      throw new MissingSecretError(this.deps.slotName ?? 'CM_INGEST_SA_KEY');
    }
    if (!this.saKey) {
      this.saKey = JSON.parse(this.deps.saKeyJson) as SaKey;
    }
    return this.saKey;
  }

  async getAccessToken(): Promise<string> {
    const now = this.now();
    if (this.tokenCache && this.tokenCache.expiresAt - now > 60_000) {
      return this.tokenCache.accessToken;
    }
    const sa = this.parseSaKey();
    const iat = Math.floor(now / 1000);
    const exp = iat + 3600;
    // Minting via jose (importPKCS8 + SignJWT): the algorithm is
    // pinned to RS256 at both the key import and the protected
    // header — nothing is negotiated from token contents.
    const key = await importPKCS8(sa.private_key, 'RS256');
    const assertion = await new SignJWT({
      scope: 'https://www.googleapis.com/auth/datastore',
    })
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT' })
      .setIssuer(sa.client_email)
      .setAudience('https://oauth2.googleapis.com/token')
      .setIssuedAt(iat)
      .setExpirationTime(exp)
      .sign(key);
    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion,
    });
    // Per-call timeout (spec §7): the ky instance's timeout option.
    const res = await this.http()('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (!res.ok) {
      const text = await res.text();
      // The token endpoint's body is {error: <slug>} — name the
      // slug as the reason (§10.7) so a dead service-account
      // credential classifies as what it is, not a bare Error.
      let slug: string | undefined;
      try {
        const parsed = JSON.parse(text) as { error?: unknown };
        if (typeof parsed.error === 'string' && parsed.error.length <= 64) slug = parsed.error;
      } catch {
        // Not JSON — the status alone still classifies.
      }
      throw new FirestoreApiError(`token endpoint failed: ${res.status} ${text}`, res.status, slug);
    }
    const json = (await res.json()) as Record<string, unknown>;
    if (typeof json.access_token !== 'string') {
      throw new Error('token endpoint did not return an access token');
    }
    const expiresIn = typeof json.expires_in === 'number' ? json.expires_in : 3600;
    this.tokenCache = {
      accessToken: json.access_token,
      expiresAt: now + expiresIn * 1000,
    };
    return this.tokenCache.accessToken;
  }

  private async request(
    url: string,
    init: RequestInit,
  ): Promise<Response> {
    const token = await this.getAccessToken();
    // Per-call timeout (spec §7): the ky instance's timeout option;
    // the token fetch above is bounded separately, so this budget
    // measures the document call only.
    const res = await this.http()(url, {
      method: init.method ?? 'GET',
      ...(typeof init.body === 'string' ? { body: init.body } : {}),
      headers: {
        ...(init.headers as Record<string, string> | undefined),
        Authorization: `Bearer ${token}`,
        ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      },
    });
    return res;
  }

  /** Report billed operations to the usage sink (§10.7); metering never breaks a call. */
  private countUsage(kind: 'read' | 'write', count: number): void {
    if (count <= 0 || !this.deps.onUsage) return;
    try {
      this.deps.onUsage(kind, count);
    } catch {
      // Observation only — a broken sink is not a failed call.
    }
  }

  private docFromJson(json: Record<string, unknown>): FirestoreDoc {
    const fieldsRaw = (json.fields ?? {}) as Record<string, FirestoreValue>;
    return {
      name: typeof json.name === 'string' ? json.name : '',
      fields: decodeFields(fieldsRaw),
    };
  }

  async getDoc(path: string): Promise<Record<string, unknown> | undefined> {
    const res = await this.request(`${this.baseUrl()}/${path}`, { method: 'GET' });
    if (res.status === 404) {
      // A miss still bills as one read.
      this.countUsage('read', 1);
      return undefined;
    }
    if (!res.ok) {
      const text = await res.text();
      throw new FirestoreApiError(
        `firestore getDoc failed: ${res.status} ${text}`,
        res.status,
        firestoreErrorReason(text),
      );
    }
    this.countUsage('read', 1);
    const json = (await res.json()) as Record<string, unknown>;
    return this.docFromJson(json).fields;
  }

  async patchDoc(path: string, fields: Record<string, unknown>): Promise<void> {
    const encoded = encodeFields(fields);
    const params = new URLSearchParams();
    for (const k of Object.keys(encoded)) params.append('updateMask.fieldPaths', k);
    const qs = params.toString();
    const url = `${this.baseUrl()}/${path}${qs ? `?${qs}` : ''}`;
    const res = await this.request(url, {
      method: 'PATCH',
      body: JSON.stringify({ fields: encoded }),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new FirestoreApiError(
        `firestore patchDoc failed: ${res.status} ${text}`,
        res.status,
        firestoreErrorReason(text),
      );
    }
    this.countUsage('write', 1);
    // Consume body if any
    await res.text().catch(() => '');
  }

  async deleteDoc(path: string): Promise<void> {
    const res = await this.request(`${this.baseUrl()}/${path}`, { method: 'DELETE' });
    if (!res.ok && res.status !== 404) {
      const text = await res.text();
      throw new FirestoreApiError(
        `firestore deleteDoc failed: ${res.status} ${text}`,
        res.status,
        firestoreErrorReason(text),
      );
    }
    if (res.ok) this.countUsage('write', 1);
    await res.text().catch(() => '');
  }

  async listCollection(path: string, pageSize = 300): Promise<FirestoreDoc[]> {
    const out: FirestoreDoc[] = [];
    let pageToken: string | undefined;
    for (;;) {
      const params = new URLSearchParams();
      params.set('pageSize', String(pageSize));
      if (pageToken) params.set('pageToken', pageToken);
      const res = await this.request(`${this.baseUrl()}/${path}?${params.toString()}`, { method: 'GET' });
      if (res.status === 404) return out;
      if (!res.ok) {
        const text = await res.text();
        throw new FirestoreApiError(
          `firestore listCollection failed: ${res.status} ${text}`,
          res.status,
          firestoreErrorReason(text),
        );
      }
      const json = (await res.json()) as Record<string, unknown>;
      const docs = Array.isArray(json.documents) ? json.documents : [];
      // A page bills per document returned, one read minimum.
      this.countUsage('read', Math.max(1, docs.length));
      for (const d of docs) out.push(this.docFromJson(d as Record<string, unknown>));
      pageToken = typeof json.nextPageToken === 'string' && json.nextPageToken ? json.nextPageToken : undefined;
      if (!pageToken) break;
    }
    return out;
  }

  async runQuery(
    parentPath: string,
    collectionId: string,
    fieldFilters: { field: string; value: unknown }[],
    opts?: {
      /** Order by document name (the collection's intrinsic key order). */
      orderByDocumentName?: boolean;
      /** Keyset cursor: only documents strictly after this full resource name. */
      startAfterDocumentName?: string;
      /** Cap on documents returned. */
      limit?: number;
    },
  ): Promise<FirestoreDoc[]> {
    const mkFilter = (f: { field: string; value: unknown }) => ({
      fieldFilter: {
        field: { fieldPath: f.field },
        op: 'EQUAL',
        value: encodeValue(f.value),
      },
    });
    let where: unknown;
    if (fieldFilters.length === 1 && fieldFilters[0]) {
      where = mkFilter(fieldFilters[0]);
    } else if (fieldFilters.length > 1) {
      where = {
        compositeFilter: {
          op: 'AND',
          filters: fieldFilters.map(mkFilter),
        },
      };
    }
    const structuredQuery: Record<string, unknown> = {
      from: [{ collectionId }],
    };
    if (where) structuredQuery.where = where;
    if (opts?.orderByDocumentName) {
      structuredQuery.orderBy = [{ field: { fieldPath: '__name__' }, direction: 'ASCENDING' }];
    }
    if (opts?.startAfterDocumentName) {
      structuredQuery.startAt = {
        values: [{ referenceValue: opts.startAfterDocumentName }],
        before: false,
      };
    }
    if (opts?.limit !== undefined) structuredQuery.limit = opts.limit;
    const parent = parentPath ? `${this.baseUrl()}/${parentPath}` : this.baseUrl();
    const res = await this.request(`${parent}:runQuery`, {
      method: 'POST',
      body: JSON.stringify({ structuredQuery }),
    });
    if (!res.ok) {
      const text = await res.text();
      throw new FirestoreApiError(
        `firestore runQuery failed: ${res.status} ${text}`,
        res.status,
        firestoreErrorReason(text),
      );
    }
    const json = (await res.json()) as unknown;
    const rows = Array.isArray(json) ? json : [];
    const out: FirestoreDoc[] = [];
    for (const row of rows) {
      const r = row as Record<string, unknown>;
      if (r.document && typeof r.document === 'object') {
        out.push(this.docFromJson(r.document as Record<string, unknown>));
      }
    }
    // A query bills per document returned, one read minimum —
    // this is the call whose unbounded runs drained the pool
    // in the Dec 14, 2026 incident, so it is counted exactly.
    this.countUsage('read', Math.max(1, out.length));
    return out;
  }

  async commitDeletes(docNames: string[]): Promise<void> {
    for (let i = 0; i < docNames.length; i += 500) {
      const chunk = docNames.slice(i, i + 500);
      if (chunk.length === 0) continue;
      const url = `https://firestore.googleapis.com/v1/projects/${this.deps.projectId}/databases/(default)/documents:commit`;
      const res = await this.request(url, {
        method: 'POST',
        body: JSON.stringify({ writes: chunk.map((name) => ({ delete: name })) }),
      });
      if (!res.ok) {
        const text = await res.text();
        throw new FirestoreApiError(
          `firestore commit failed: ${res.status} ${text}`,
          res.status,
          firestoreErrorReason(text),
        );
      }
      this.countUsage('write', chunk.length);
      await res.text().catch(() => '');
    }
  }
}

// --- Tenant store ------------------------------------------------------------

function fieldsToItem(fields: Record<string, unknown>): CachedItem {
  return fields as unknown as CachedItem;
}

export class FirestoreTenantStore implements TenantStore {
  constructor(private readonly client: FirestoreClient) {}

  async putItem(tenantId: TenantId, item: CachedItem): Promise<void> {
    const full: CachedItem = { ...item, tenantId };
    await this.client.patchDoc(itemPath(tenantId, item.feed, item.id), {
      ...(full as unknown as Record<string, unknown>),
    });
  }

  async getItem(tenantId: TenantId, feed: FeedId, id: string): Promise<CachedItem | undefined> {
    const fields = await this.client.getDoc(itemPath(tenantId, feed, id));
    if (!fields) return undefined;
    return fieldsToItem(fields);
  }

  async deleteItem(tenantId: TenantId, feed: FeedId, id: string): Promise<boolean> {
    const existing = await this.client.getDoc(itemPath(tenantId, feed, id));
    if (!existing) return false;
    await this.client.deleteDoc(itemPath(tenantId, feed, id));
    return true;
  }

  async listByAccount(tenantId: TenantId, accountId: AccountId, feed?: FeedId): Promise<CachedItem[]> {
    const feeds: readonly FeedId[] = feed ? [feed] : FEED_IDS;
    const out: CachedItem[] = [];
    for (const f of feeds) {
      const docs = await this.client.runQuery(`tenants/${tenantId}/feeds/${f}`, 'items', [
        { field: 'accountId', value: accountId },
      ]);
      for (const doc of docs) {
        // Defense in depth: never trust the query scope alone.
        if (doc.fields.tenantId !== tenantId) continue;
        out.push(fieldsToItem(doc.fields));
      }
    }
    return out;
  }

  /**
   * One keyset page of an account's items in one feed (§11.4):
   * ordered by document name — the item ID is the document's
   * last path segment, so name order IS ID order — starting
   * strictly after the frontier document, capped at `limit`.
   * The response holds at most `limit` documents, so a rebuild
   * pass's memory is bounded by the page, never the feed.
   */
  async listByAccountAfter(
    tenantId: TenantId,
    accountId: AccountId,
    feed: FeedId,
    afterId: string | null,
    limit: number,
  ): Promise<CachedItem[]> {
    const docs = await this.client.runQuery(
      `tenants/${tenantId}/feeds/${feed}`,
      'items',
      [{ field: 'accountId', value: accountId }],
      {
        orderByDocumentName: true,
        ...(afterId !== null
          ? { startAfterDocumentName: this.client.docName(itemPath(tenantId, feed, afterId)) }
          : {}),
        limit,
      },
    );
    const out: CachedItem[] = [];
    for (const doc of docs) {
      // Defense in depth: never trust the query scope alone.
      if (doc.fields.tenantId !== tenantId) continue;
      if (doc.fields.accountId !== accountId) continue;
      out.push(fieldsToItem(doc.fields));
    }
    return out;
  }

  async purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number> {
    const items = await this.listByAccount(tenantId, accountId);
    const names = items.map((item) => this.client.docName(itemPath(tenantId, item.feed, item.id)));
    await this.client.commitDeletes(names);
    return items.length;
  }
}

// --- Token record store ------------------------------------------------------

export class FirestoreTokenRecordStore implements TokenRecordStore {
  constructor(private readonly client: FirestoreClient) {}

  private tokenPath(t: TenantId, a: AccountId): string {
    return `tenants/${t}/accounts/${a}/secrets/token`;
  }
  private keysPath(t: TenantId): string {
    return `tenants/${t}/meta/keys`;
  }

  async getTokenRecord(tenantId: TenantId, accountId: AccountId): Promise<TokenRecord | undefined> {
    const f = await this.client.getDoc(this.tokenPath(tenantId, accountId));
    if (!f) return undefined;
    return {
      ciphertext: f.ciphertext as string,
      iv: f.iv as string,
      updatedAt: f.updatedAt as number,
    };
  }
  async putTokenRecord(tenantId: TenantId, accountId: AccountId, record: TokenRecord): Promise<void> {
    await this.client.patchDoc(this.tokenPath(tenantId, accountId), {
      ciphertext: record.ciphertext,
      iv: record.iv,
      updatedAt: record.updatedAt,
    });
  }
  async deleteTokenRecord(tenantId: TenantId, accountId: AccountId): Promise<void> {
    await this.client.deleteDoc(this.tokenPath(tenantId, accountId));
  }
  async getWrappedDek(tenantId: TenantId): Promise<string | undefined> {
    const f = await this.client.getDoc(this.keysPath(tenantId));
    if (!f || typeof f.wrappedDek !== 'string') return undefined;
    return f.wrappedDek;
  }
  async putWrappedDek(tenantId: TenantId, wrappedDekB64Url: string): Promise<void> {
    await this.client.patchDoc(this.keysPath(tenantId), { wrappedDek: wrappedDekB64Url });
  }
  async deleteWrappedDek(tenantId: TenantId): Promise<void> {
    await this.client.deleteDoc(this.keysPath(tenantId));
  }
}

// --- State store ---------------------------------------------------------------

export class FirestoreStateStore implements StateStore {
  // Contract friction: StateStore.takeState(state) carries no tenantId,
  // while the doc lives under tenants/{t}/authStates/{state}. The
  // tenant scope therefore travels inside the state token itself
  // (`<tenantId>.<random>`, see stateTenantId in auth/oauth.ts), and
  // takeState resolves it from the token. An earlier version kept a
  // process-local state→tenant hint map instead — but begin and
  // callback are separate Worker invocations and the host rebuilds
  // the store bundle per request, so the hint was never there at
  // callback time and every real callback failed invalid-state.
  // The lookup stays a direct tenant-scoped doc get (§14.2): no
  // unscoped query is ever issued, and a token scoped to another
  // tenant simply misses.
  constructor(private readonly client: FirestoreClient) {}

  async putState(record: StateRecord): Promise<void> {
    await this.client.patchDoc(`tenants/${record.tenantId}/authStates/${record.state}`, {
      ...(record as unknown as Record<string, unknown>),
    });
  }

  async takeState(state: string): Promise<StateRecord | undefined> {
    const tenantId = stateTenantId(state);
    if (!tenantId) return undefined;
    return this.takeStateForTenant(tenantId, state);
  }

  async takeStateForTenant(tenantId: TenantId, state: string): Promise<StateRecord | undefined> {
    const path = `tenants/${tenantId}/authStates/${state}`;
    const f = await this.client.getDoc(path);
    if (!f) return undefined;
    const record = f as unknown as StateRecord;
    // The stored record is the authority, not the path (Security
    // review S-L2, matching the sibling stores' field checks): a doc
    // whose tenantId field disagrees with the path tenant is not
    // this tenant's state to consume — return nothing and, above
    // all, do not delete it.
    if (record.tenantId !== tenantId) return undefined;
    // GET+DELETE is acceptable here (not a transaction) because the
    // OAuth code this state guards is itself single-use at Google:
    // a replayed callback cannot exchange the same code twice, so a
    // race between the get and delete cannot create a second bind.
    await this.client.deleteDoc(path);
    return record;
  }
}

// --- Account registry ----------------------------------------------------------

export class FirestoreAccountRegistry implements AccountRegistry {
  constructor(private readonly client: FirestoreClient) {}

  private path(t: TenantId, a: AccountId): string {
    return `tenants/${t}/accounts/${a}`;
  }

  private fieldsToRecord(fields: Record<string, unknown>): AccountRecord {
    const { emailLower: _ignored, ...rest } = fields;
    return rest as unknown as AccountRecord;
  }

  async getAccount(tenantId: TenantId, accountId: AccountId): Promise<AccountRecord | undefined> {
    const f = await this.client.getDoc(this.path(tenantId, accountId));
    if (!f) return undefined;
    return this.fieldsToRecord(f);
  }

  async putAccount(record: AccountRecord): Promise<void> {
    await this.client.patchDoc(this.path(record.tenantId, record.accountId), {
      ...(record as unknown as Record<string, unknown>),
      emailLower: record.email.toLowerCase(),
    });
  }

  async listAccounts(tenantId: TenantId): Promise<AccountRecord[]> {
    const docs = await this.client.listCollection(`tenants/${tenantId}/accounts`);
    return docs.map((d) => this.fieldsToRecord(d.fields));
  }

  async findByEmail(tenantId: TenantId, email: string): Promise<AccountRecord | undefined> {
    const docs = await this.client.runQuery(`tenants/${tenantId}`, 'accounts', [
      { field: 'emailLower', value: email.toLowerCase() },
    ]);
    for (const d of docs) {
      if (d.fields.tenantId !== tenantId) continue;
      return this.fieldsToRecord(d.fields);
    }
    return undefined;
  }
}

// --- Audit log -----------------------------------------------------------------

export class FirestoreAuditLog implements AuditLog {
  constructor(private readonly client: FirestoreClient) {}

  async append(event: AuditEvent): Promise<void> {
    const id = webCrypto.randomUUID();
    const fields: Record<string, unknown> = {
      type: event.type,
      tenantId: event.tenantId,
      at: event.at,
    };
    if (event.accountId !== undefined) fields.accountId = event.accountId;
    if (event.detail !== undefined) fields.detail = event.detail;
    await this.client.patchDoc(`tenants/${event.tenantId}/audit/${id}`, fields);
  }

  async list(tenantId: TenantId): Promise<AuditEvent[]> {
    const docs = await this.client.listCollection(`tenants/${tenantId}/audit`);
    const events = docs.map((d) => d.fields as unknown as AuditEvent);
    events.sort((a, b) => a.at - b.at);
    return events;
  }
}

// --- Reader key store ------------------------------------------------------------

export class FirestoreReaderKeyStore implements ReaderKeyStore {
  constructor(private readonly client: FirestoreClient) {}

  async putReaderKey(tenantId: TenantId, record: ReaderKeyRecord): Promise<void> {
    await this.client.patchDoc(`tenants/${tenantId}/readerKeys/${record.keyId}`, {
      ...(record as unknown as Record<string, unknown>),
    });
  }

  async findReaderKeyByHash(tenantId: TenantId, keyHash: string): Promise<ReaderKeyRecord | undefined> {
    const docs = await this.client.runQuery(`tenants/${tenantId}`, 'readerKeys', [
      { field: 'keyHash', value: keyHash },
    ]);
    const first = docs[0];
    if (!first) return undefined;
    return first.fields as unknown as ReaderKeyRecord;
  }

  async findReaderKeyById(tenantId: TenantId, keyId: string): Promise<ReaderKeyRecord | undefined> {
    const f = await this.client.getDoc(`tenants/${tenantId}/readerKeys/${keyId}`);
    if (!f) return undefined;
    // Defense in depth, as in the sibling stores: a doc whose own
    // keyId field disagrees with its path is not this key's record.
    if (f.keyId !== keyId) return undefined;
    return f as unknown as ReaderKeyRecord;
  }

  async listReaderKeys(tenantId: TenantId): Promise<ReaderKeyRecord[]> {
    const docs = await this.client.listCollection(`tenants/${tenantId}/readerKeys`);
    return docs.map((d) => d.fields as unknown as ReaderKeyRecord);
  }
}

// --- Client token store ------------------------------------------------------------

export class FirestoreClientTokenStore implements ClientTokenStore {
  constructor(private readonly client: FirestoreClient) {}

  async putClientToken(tenantId: TenantId, record: ClientTokenRecord): Promise<void> {
    await this.client.patchDoc(`tenants/${tenantId}/clientTokens/${record.clientId}`, {
      ...(record as unknown as Record<string, unknown>),
    });
  }

  async findClientToken(
    tenantId: TenantId,
    clientId: string,
  ): Promise<ClientTokenRecord | undefined> {
    const f = await this.client.getDoc(`tenants/${tenantId}/clientTokens/${clientId}`);
    if (!f) return undefined;
    // Defense in depth, as in the sibling stores: a doc whose own
    // clientId field disagrees with its path is not this token's
    // record.
    if (f.clientId !== clientId) return undefined;
    return f as unknown as ClientTokenRecord;
  }

  async putClientSession(tenantId: TenantId, record: ClientSessionRecord): Promise<void> {
    await this.client.patchDoc(`tenants/${tenantId}/clientSessions/${record.sessionId}`, {
      ...(record as unknown as Record<string, unknown>),
    });
  }

  async findClientSession(
    tenantId: TenantId,
    sessionId: string,
  ): Promise<ClientSessionRecord | undefined> {
    const f = await this.client.getDoc(`tenants/${tenantId}/clientSessions/${sessionId}`);
    if (!f) return undefined;
    // Defense in depth, as in the sibling stores: a doc whose own
    // sessionId field disagrees with its path is not this session's
    // record.
    if (f.sessionId !== sessionId) return undefined;
    return f as unknown as ClientSessionRecord;
  }

  async revokeClientToken(tenantId: TenantId, clientId: string): Promise<void> {
    const record = await this.findClientToken(tenantId, clientId);
    if (!record) return;
    await this.putClientToken(tenantId, { ...record, revoked: true });
    // The session is revoked with its client: the chain cannot be
    // continued past the revocation (§11.2).
    const session = await this.findClientSession(tenantId, record.sessionId);
    if (session) {
      await this.putClientSession(tenantId, { ...session, revoked: true });
    }
  }
}

// --- Calendar state store ------------------------------------------------------

export class FirestoreCalendarStateStore implements CalendarStateStore {
  constructor(private readonly client: FirestoreClient) {}

  /**
   * Read one state doc, verifying the record's own tenant/account/
   * calendar fields against the addressed scope before trusting it
   * (the same defense-in-depth as the sibling stores): a doc whose
   * fields disagree with its path is not this scope's state.
   */
  private fieldsToState(
    fields: Record<string, unknown>,
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): CalendarSyncState | undefined {
    if (fields.tenantId !== tenantId || fields.accountId !== accountId || fields.calendarId !== calendarId) {
      return undefined;
    }
    return fields as unknown as CalendarSyncState;
  }

  async getCalendarState(
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): Promise<CalendarSyncState | undefined> {
    const f = await this.client.getDoc(calendarStatePath(tenantId, accountId, calendarId));
    if (!f) return undefined;
    return this.fieldsToState(f, tenantId, accountId, calendarId);
  }

  async putCalendarState(state: CalendarSyncState): Promise<void> {
    await this.client.patchDoc(calendarStatePath(state.tenantId, state.accountId, state.calendarId), {
      ...(state as unknown as Record<string, unknown>),
    });
  }

  async listCalendarStates(tenantId: TenantId, accountId: AccountId): Promise<CalendarSyncState[]> {
    const docs = await this.client.runQuery(`tenants/${tenantId}`, 'calendarStates', [
      { field: 'accountId', value: accountId },
    ]);
    const out: CalendarSyncState[] = [];
    for (const doc of docs) {
      // Defense in depth: never trust the query scope alone.
      if (doc.fields.tenantId !== tenantId || doc.fields.accountId !== accountId) continue;
      out.push(doc.fields as unknown as CalendarSyncState);
    }
    return out;
  }

  async findByChannelId(
    tenantId: TenantId,
    channelId: string,
  ): Promise<{ accountId: AccountId; state: CalendarSyncState } | undefined> {
    const docs = await this.client.runQuery(`tenants/${tenantId}`, 'calendarStates', [
      { field: 'channel.channelId', value: channelId },
    ]);
    for (const doc of docs) {
      if (doc.fields.tenantId !== tenantId) continue;
      const state = doc.fields as unknown as CalendarSyncState;
      // The query matched on a nested field path; re-verify the
      // resolved record carries exactly this channel before any
      // caller acts on it (§8.2: context is re-resolved against
      // stored registrations, never trusted from the lookup alone).
      if (state.channel?.channelId !== channelId) continue;
      return { accountId: state.accountId, state };
    }
    return undefined;
  }

  async deleteCalendarState(
    tenantId: TenantId,
    accountId: AccountId,
    calendarId: string,
  ): Promise<boolean> {
    const existing = await this.getCalendarState(tenantId, accountId, calendarId);
    if (!existing) return false;
    await this.client.deleteDoc(calendarStatePath(tenantId, accountId, calendarId));
    return true;
  }

  async purgeAccount(tenantId: TenantId, accountId: AccountId): Promise<number> {
    const states = await this.listCalendarStates(tenantId, accountId);
    const names = states.map((s) =>
      this.client.docName(calendarStatePath(tenantId, accountId, s.calendarId)),
    );
    // The applied feed-state record (§19) purges with the rest
    // of the account's calendar state: a rebind starts from the
    // default, exactly as an account that never had one.
    if ((await this.getAppliedFeedState(tenantId, accountId)) !== undefined) {
      names.push(this.client.docName(calendarFeedStatePath(tenantId, accountId)));
    }
    await this.client.commitDeletes(names);
    return states.length;
  }

  async getAppliedFeedState(tenantId: TenantId, accountId: AccountId): Promise<FeedState | undefined> {
    const f = await this.client.getDoc(calendarFeedStatePath(tenantId, accountId));
    if (!f) return undefined;
    // Same defense-in-depth as the sibling stores: a doc whose
    // fields disagree with its path is not this scope's record,
    // and a state outside the three known values is no state.
    if (f.tenantId !== tenantId || f.accountId !== accountId) return undefined;
    return f.state === 'on' || f.state === 'hold' || f.state === 'off' ? f.state : undefined;
  }

  async putAppliedFeedState(tenantId: TenantId, accountId: AccountId, state: FeedState): Promise<void> {
    await this.client.patchDoc(calendarFeedStatePath(tenantId, accountId), { tenantId, accountId, state });
  }

  async getAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
  ): Promise<CalendarWindowEdges | undefined> {
    const f = await this.client.getDoc(calendarFeedStatePath(tenantId, accountId));
    if (!f) return undefined;
    // Same defense-in-depth as the applied feed state on this
    // doc: a doc whose fields disagree with its path is not this
    // scope's record, and edges that are not both positive
    // numbers are no edges — the engine then reads the record as
    // absent and falls back to the default edges.
    if (f.tenantId !== tenantId || f.accountId !== accountId) return undefined;
    const backDays = f.windowBackDays;
    const forwardDays = f.windowForwardDays;
    if (
      typeof backDays !== 'number' ||
      typeof forwardDays !== 'number' ||
      !Number.isFinite(backDays) ||
      !Number.isFinite(forwardDays) ||
      backDays <= 0 ||
      forwardDays <= 0
    ) {
      return undefined;
    }
    return { backDays, forwardDays };
  }

  async putAppliedCalendarWindow(
    tenantId: TenantId,
    accountId: AccountId,
    edges: CalendarWindowEdges,
  ): Promise<void> {
    // Fields on the SAME calendarFeedStates doc as the applied
    // feed state: patchDoc's update mask touches only the named
    // fields, so the two records coexist without overwriting
    // each other.
    await this.client.patchDoc(calendarFeedStatePath(tenantId, accountId), {
      tenantId,
      accountId,
      windowBackDays: edges.backDays,
      windowForwardDays: edges.forwardDays,
    });
  }

  async getSyncRotation(
    tenantId: TenantId,
    accountId: AccountId,
  ): Promise<CalendarSyncRotation | undefined> {
    const f = await this.client.getDoc(calendarFeedStatePath(tenantId, accountId));
    if (!f) return undefined;
    // Same defense-in-depth as the other records on this doc:
    // a doc whose fields disagree with its path is not this
    // scope's record, and a non-string cursor is no cursor.
    if (f.tenantId !== tenantId || f.accountId !== accountId) return undefined;
    const last = f.syncRotationLastCalendarId;
    if (typeof last !== 'string' || last.length === 0) return undefined;
    return { lastWorkedCalendarId: last };
  }

  async putSyncRotation(
    tenantId: TenantId,
    accountId: AccountId,
    rotation: CalendarSyncRotation,
  ): Promise<void> {
    // A field on the SAME calendarFeedStates doc as the applied
    // feed state and window edges (see putAppliedCalendarWindow).
    // An absent cursor is written as null — patchDoc's mask
    // cannot delete a field, and null reads back as no cursor.
    await this.client.patchDoc(calendarFeedStatePath(tenantId, accountId), {
      tenantId,
      accountId,
      syncRotationLastCalendarId: rotation.lastWorkedCalendarId ?? null,
    });
  }
}

// --- Push delivery store ---------------------------------------------------------

export class FirestorePushDeliveryStore implements PushDeliveryStore {
  constructor(private readonly client: FirestoreClient) {}

  async getSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<string[]> {
    const f = await this.client.getDoc(pushDeliveriesPath(tenantId, accountId));
    if (!f) return [];
    // Defense in depth, as in the sibling stores: a doc whose
    // fields disagree with its path is not this scope's record,
    // and a non-string entry is no delivery ID.
    if (f.tenantId !== tenantId || f.accountId !== accountId) return [];
    const ids = f.messageIds;
    if (!Array.isArray(ids)) return [];
    return ids.filter((id): id is string => typeof id === 'string');
  }

  async putSeenMessageIds(tenantId: TenantId, accountId: AccountId, messageIds: string[]): Promise<void> {
    await this.client.patchDoc(pushDeliveriesPath(tenantId, accountId), {
      tenantId,
      accountId,
      messageIds,
    });
  }

  async deleteSeenMessageIds(tenantId: TenantId, accountId: AccountId): Promise<boolean> {
    const f = await this.client.getDoc(pushDeliveriesPath(tenantId, accountId));
    if (!f) return false;
    await this.client.deleteDoc(pushDeliveriesPath(tenantId, accountId));
    return true;
  }
}

// --- Pending isolate store ---------------------------------------------------------

export class FirestorePendingIsolateStore implements PendingIsolateStore {
  constructor(private readonly client: FirestoreClient) {}

  /**
   * Map one stored document to an isolate record, or undefined
   * when it is not the record its path names. Defense in depth,
   * as in the sibling stores: a doc whose identity fields
   * disagree with its path is not this key's record, and a
   * malformed field is no value. A document with no recognizable
   * status reads as 'pending' — Step 2's records predate the
   * Step 3 status, and 'pending' is the state that still needs
   * provisioning.
   */
  private fromFields(
    tenantId: string,
    f: Record<string, unknown>,
  ): PendingIsolate | undefined {
    if (f.tenantId !== tenantId || typeof f.userSub !== 'string') return undefined;
    const streams = Array.isArray(f.streams)
      ? f.streams.filter((s): s is string => typeof s === 'string')
      : [];
    const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
    const provisionedAt = num(f.provisionedAt);
    return {
      tenantId,
      userSub: f.userSub,
      email: typeof f.email === 'string' ? f.email : null,
      streams,
      label: typeof f.label === 'string' ? f.label : null,
      status: f.status === 'provisioned' ? 'provisioned' : 'pending',
      firstNotifiedAt: num(f.firstNotifiedAt),
      lastNotifiedAt: num(f.lastNotifiedAt),
      notifyCount: num(f.notifyCount),
      ...(provisionedAt > 0 ? { provisionedAt } : {}),
    };
  }

  async getPendingIsolate(tenantId: string): Promise<PendingIsolate | undefined> {
    const f = await this.client.getDoc(pendingIsolatePath(tenantId));
    if (!f) return undefined;
    return this.fromFields(tenantId, f);
  }

  async putPendingIsolate(record: PendingIsolate): Promise<void> {
    await this.client.patchDoc(pendingIsolatePath(record.tenantId), {
      tenantId: record.tenantId,
      userSub: record.userSub,
      email: record.email,
      streams: record.streams,
      label: record.label,
      status: record.status,
      firstNotifiedAt: record.firstNotifiedAt,
      lastNotifiedAt: record.lastNotifiedAt,
      notifyCount: record.notifyCount,
      provisionedAt: record.provisionedAt ?? null,
    });
  }

  async listPendingIsolates(): Promise<PendingIsolate[]> {
    const docs = await this.client.listCollection('pendingIsolates');
    const out: PendingIsolate[] = [];
    for (const doc of docs) {
      // The tenantId is the document's last path segment; a doc
      // whose fields disagree with it is skipped by fromFields.
      const tenantId = doc.name.split('/').pop() ?? '';
      const record = this.fromFields(tenantId, doc.fields);
      if (record) out.push(record);
    }
    return out;
  }
}

// --- Factory ---------------------------------------------------------------------

export function createFirestoreStores(deps: FirestoreClientDeps): {
  tenantStore: FirestoreTenantStore;
  tokenStore: FirestoreTokenRecordStore;
  stateStore: FirestoreStateStore;
  registry: FirestoreAccountRegistry;
  auditLog: FirestoreAuditLog;
  readerKeyStore: FirestoreReaderKeyStore;
  clientTokenStore: FirestoreClientTokenStore;
  calendarStateStore: FirestoreCalendarStateStore;
  pushDeliveryStore: FirestorePushDeliveryStore;
  pendingIsolateStore: FirestorePendingIsolateStore;
} {
  const client = deps.client ?? new FirestoreClient(deps);
  return {
    tenantStore: new FirestoreTenantStore(client),
    tokenStore: new FirestoreTokenRecordStore(client),
    stateStore: new FirestoreStateStore(client),
    registry: new FirestoreAccountRegistry(client),
    auditLog: new FirestoreAuditLog(client),
    readerKeyStore: new FirestoreReaderKeyStore(client),
    clientTokenStore: new FirestoreClientTokenStore(client),
    calendarStateStore: new FirestoreCalendarStateStore(client),
    pushDeliveryStore: new FirestorePushDeliveryStore(client),
    pendingIsolateStore: new FirestorePendingIsolateStore(client),
  };
}
