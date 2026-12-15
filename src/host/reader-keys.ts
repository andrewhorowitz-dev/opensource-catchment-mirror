/**
 * Reader API credentials (spec §14.5).
 *
 * Apps and reader jobs reach the cache only through the reader API,
 * with per-device, per-tenant, read-only, revocable credentials —
 * never through Firestore with a service account. The model follows
 * the fleet's It's Me owner-key pattern: the key itself is shown to
 * the device once; the store keeps only its SHA-256 hash, scoped to
 * one tenant, and revocation is a flag flip on the record.
 */

import type { TenantId } from '../core/types.js';
import { base64UrlEncode, randomBytes, sha256Hex } from '../auth/crypto.js';
import type { TokenResolutionCache } from './token-cache.js';

export interface ReaderKeyRecord {
  keyId: string;
  /** SHA-256 hex of the full key. The key itself is never stored. */
  keyHash: string;
  /** Operator label (which device/job this key belongs to). */
  label: string;
  revoked: boolean;
  createdAt: number;
}

export interface ReaderKeyStore {
  putReaderKey(tenantId: TenantId, record: ReaderKeyRecord): Promise<void>;
  findReaderKeyByHash(tenantId: TenantId, keyHash: string): Promise<ReaderKeyRecord | undefined>;
  findReaderKeyById(tenantId: TenantId, keyId: string): Promise<ReaderKeyRecord | undefined>;
  listReaderKeys(tenantId: TenantId): Promise<ReaderKeyRecord[]>;
}

/** In-memory ReaderKeyStore, for tests and local development. */
export class MemoryReaderKeyStore implements ReaderKeyStore {
  private readonly map = new Map<string, ReaderKeyRecord>();
  private key(t: TenantId, keyId: string): string {
    return `${t}/${keyId}`;
  }
  async putReaderKey(t: TenantId, record: ReaderKeyRecord) {
    this.map.set(this.key(t, record.keyId), record);
  }
  async findReaderKeyByHash(t: TenantId, keyHash: string) {
    for (const [k, r] of this.map) {
      if (k.startsWith(`${t}/`) && r.keyHash === keyHash) return r;
    }
    return undefined;
  }
  async findReaderKeyById(t: TenantId, keyId: string) {
    return this.map.get(this.key(t, keyId));
  }
  async listReaderKeys(t: TenantId) {
    return [...this.map.entries()]
      .filter(([k]) => k.startsWith(`${t}/`))
      .map(([, v]) => v);
  }
}

const KEY_PREFIX = 'cmr_';

/** Issue a new reader key. Returns the key ONCE; only its hash is stored. */
export async function issueReaderKey(
  store: ReaderKeyStore,
  tenantId: TenantId,
  label: string,
  now = Date.now(),
): Promise<{ key: string; record: ReaderKeyRecord }> {
  const key = KEY_PREFIX + base64UrlEncode(randomBytes(32));
  const record: ReaderKeyRecord = {
    keyId: base64UrlEncode(randomBytes(9)),
    keyHash: await sha256Hex(key),
    label,
    revoked: false,
    createdAt: now,
  };
  await store.putReaderKey(tenantId, record);
  return { key, record };
}

/**
 * Resolve an Authorization header to a tenant + key record. The
 * tenant comes from the key record, NEVER from the request — a caller
 * cannot name another tenant (§14.2/§14.5). Returns undefined for any
 * malformed, unknown, or revoked credential: one identical failure.
 */
export async function resolveReaderKey(
  store: ReaderKeyStore,
  tenantIds: readonly TenantId[],
  authorization: string | null,
  cache?: TokenResolutionCache,
): Promise<{ tenantId: TenantId; record: ReaderKeyRecord } | undefined> {
  if (!authorization?.startsWith('Bearer ')) return undefined;
  const key = authorization.slice('Bearer '.length).trim();
  if (!key.startsWith(KEY_PREFIX) || key.length < KEY_PREFIX.length + 16) return undefined;
  const hash = await sha256Hex(key);
  for (const tenantId of tenantIds) {
    // The resolution cache (#846): a warm positive entry answers
    // without a store read. Only live records are ever cached, and
    // a cached entry is trusted for at most the cache TTL — the
    // revocation bound stated in token-cache.ts.
    const cached = cache?.getReaderByHash(tenantId, hash);
    if (cached) {
      if (cached.revoked) return undefined;
      return { tenantId, record: cached };
    }
    const record = await store.findReaderKeyByHash(tenantId, hash);
    if (record) {
      if (record.revoked) return undefined;
      cache?.putReaderByHash(tenantId, record);
      return { tenantId, record };
    }
  }
  return undefined;
}
