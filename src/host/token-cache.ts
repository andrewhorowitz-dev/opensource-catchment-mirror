/**
 * Token-resolution cache (board item #846, Dec 15, 2026) — a
 * short-TTL, in-isolate cache in front of the Firestore-backed
 * token stores, so the hot auth paths stop paying Firestore reads
 * on every call.
 *
 * Before this cache, EVERY data request resolved its client token
 * through Firestore (a client-token record read plus a reader-key
 * record read), and /authenticate and /health each paid a
 * reader-key lookup per call — against the one shared Firestore
 * pool whose exhaustion on Dec 14, 2026 is what this resilience
 * wave exists to prevent. Resolution results are small, change
 * rarely, and are re-checked against their own expiry at use
 * time, so a brief cache is safe — with ONE deliberate tradeoff:
 *
 * REVOCATION LATENCY. Revocation is an operator action taken in
 * another process (the owner-run tools flip `revoked` in
 * Firestore); no signal reaches a running isolate, so a revoked
 * reader key or client token can keep resolving from a warm cache
 * entry for at most the TTL (30 seconds) after revocation. That
 * bound is the price of the read savings, and it is chosen small:
 * the consumers are Andrew's own reader jobs, and the operator
 * revoking a key is defending against a lost device, where a
 * ≤30-second tail is immaterial next to the token's own ≤60-minute
 * lifetime. Two things are NOT traded away:
 *
 *   - Expiry is never extended. A cached client-token record is
 *     still refused at its own expiresAt — resolveClientToken
 *     checks the record's expiry on every resolution, cached or
 *     not, so the cache can never resurrect or prolong a token.
 *   - Stream liveness stays uncached. isClientSessionLive (the
 *     check the account Object runs as it pushes, which cuts an
 *     open follow stream on revocation) does NOT consult this
 *     cache: a revocation still cuts an open stream at its next
 *     push, exactly as before. Only NEW resolutions ride the
 *     cache.
 *
 * Discipline: positive results only (an unknown credential is
 * never cached, so a just-issued key or token works on its first
 * presentation and a probing caller gains no timing oracle from
 * the cache); records are copied in and out so callers can never
 * mutate a cached entry; the cache lives in the Worker isolate
 * (module/closure scope) and dies with it — it is a read-through
 * optimization, never a store.
 */

import type { TenantId } from '../core/types.js';
import type { ClientTokenRecord } from './client-tokens.js';
import type { ReaderKeyRecord } from './reader-keys.js';

/** The revocation bound: a warm entry is trusted for at most this long. */
export const TOKEN_RESOLUTION_CACHE_TTL_MS = 30_000;

interface Entry<T> {
  record: T;
  /** Epoch ms at which this entry stops being served. */
  cachedUntil: number;
}

export class TokenResolutionCache {
  private readonly readerByHash = new Map<string, Entry<ReaderKeyRecord>>();
  private readonly readerById = new Map<string, Entry<ReaderKeyRecord>>();
  private readonly clientById = new Map<string, Entry<ClientTokenRecord>>();
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(ttlMs: number = TOKEN_RESOLUTION_CACHE_TTL_MS, now: () => number = Date.now) {
    this.ttlMs = ttlMs;
    this.now = now;
  }

  private get<T>(map: Map<string, Entry<T>>, key: string): T | undefined {
    const entry = map.get(key);
    if (!entry) return undefined;
    if (entry.cachedUntil <= this.now()) {
      map.delete(key);
      return undefined;
    }
    return { ...entry.record };
  }

  private put<T>(map: Map<string, Entry<T>>, key: string, record: T): void {
    map.set(key, { record: { ...record }, cachedUntil: this.now() + this.ttlMs });
  }

  getReaderByHash(tenantId: TenantId, keyHash: string): ReaderKeyRecord | undefined {
    return this.get(this.readerByHash, `${tenantId}/${keyHash}`);
  }
  putReaderByHash(tenantId: TenantId, record: ReaderKeyRecord): void {
    this.put(this.readerByHash, `${tenantId}/${record.keyHash}`, record);
  }
  getReaderById(tenantId: TenantId, keyId: string): ReaderKeyRecord | undefined {
    return this.get(this.readerById, `${tenantId}/${keyId}`);
  }
  putReaderById(tenantId: TenantId, record: ReaderKeyRecord): void {
    this.put(this.readerById, `${tenantId}/${record.keyId}`, record);
  }
  getClientToken(tenantId: TenantId, clientId: string): ClientTokenRecord | undefined {
    return this.get(this.clientById, `${tenantId}/${clientId}`);
  }
  putClientToken(tenantId: TenantId, record: ClientTokenRecord): void {
    this.put(this.clientById, `${tenantId}/${record.clientId}`, record);
  }
}
