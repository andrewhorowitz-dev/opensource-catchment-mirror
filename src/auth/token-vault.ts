/**
 * The token vault (spec §14.1, §14.3).
 *
 * Refresh tokens are the crown jewels: long-lived standing access to
 * every connected account. Custody rules implemented here:
 *
 *  - Envelope encryption: each refresh token is sealed under a
 *    per-tenant data-encryption key (DEK); the DEK is wrapped by the
 *    key-encryption key (KEK), which lives OUTSIDE the store as the
 *    operator-side Worker secret CM_TOKEN_KEK. The store only ever
 *    holds wrapped DEKs and ciphertext.
 *  - Tokens never appear in logs, error messages, health output, or
 *    queue payloads. Error messages name the failure, never the token.
 *  - The vault is the narrow interface of §14.3: callers outside the
 *    sync engine get short-lived ACCESS tokens via getAccessToken.
 *    getRefreshToken exists for the vault's own refresh path and the
 *    connect flow's initial store — host surfaces never call it.
 *  - Missing-secret failure mode: without CM_TOKEN_KEK the vault
 *    throws MissingSecretError with an explicit message. The connect
 *    flow and sync fail closed and legibly, never silently.
 *  - Tenant offboarding is crypto-shredding plus deletion: destroy
 *    the tenant's wrapped DEK and every token record (§14.1).
 */

import type { AccountId, TenantId } from '../core/types.js';
import {
  base64Decode,
  base64UrlDecode,
  base64UrlEncode,
  generateDek,
  importKek,
  openText,
  sealText,
  unwrapDek,
  wrapDek,
} from './crypto.js';

export class MissingSecretError extends Error {
  constructor(slot: string) {
    super(
      `${slot} is not set: token custody is unavailable. Deposit the secret through the operator's secure path to enable connect/sync.`,
    );
    this.name = 'MissingSecretError';
  }
}

/** A dead refresh token (revoked at Google, or the user disconnected). */
export class TokenDeadError extends Error {
  constructor() {
    super('refresh token is dead (invalid_grant): the account must be treated as revoked');
    this.name = 'TokenDeadError';
  }
}

/** What the store holds for one account: ciphertext only, ever. */
export interface TokenRecord {
  ciphertext: string;
  iv: string;
  updatedAt: number;
}

export interface TokenRecordStore {
  getTokenRecord(tenantId: TenantId, accountId: AccountId): Promise<TokenRecord | undefined>;
  putTokenRecord(tenantId: TenantId, accountId: AccountId, record: TokenRecord): Promise<void>;
  deleteTokenRecord(tenantId: TenantId, accountId: AccountId): Promise<void>;
  /** The tenant's wrapped DEK (base64url), or undefined if none yet. */
  getWrappedDek(tenantId: TenantId): Promise<string | undefined>;
  putWrappedDek(tenantId: TenantId, wrappedDekB64Url: string): Promise<void>;
  deleteWrappedDek(tenantId: TenantId): Promise<void>;
}

/** In-memory TokenRecordStore, for tests and local development. */
export class MemoryTokenRecordStore implements TokenRecordStore {
  private readonly records = new Map<string, TokenRecord>();
  private readonly deks = new Map<string, string>();
  private key(tenantId: TenantId, accountId: AccountId): string {
    return `${tenantId}/${accountId}`;
  }
  async getTokenRecord(t: TenantId, a: AccountId) {
    return this.records.get(this.key(t, a));
  }
  async putTokenRecord(t: TenantId, a: AccountId, record: TokenRecord) {
    this.records.set(this.key(t, a), record);
  }
  async deleteTokenRecord(t: TenantId, a: AccountId) {
    this.records.delete(this.key(t, a));
  }
  async getWrappedDek(t: TenantId) {
    return this.deks.get(t);
  }
  async putWrappedDek(t: TenantId, wrapped: string) {
    this.deks.set(t, wrapped);
  }
  async deleteWrappedDek(t: TenantId) {
    this.deks.delete(t);
  }
}

/** Exchanges a refresh token for a short-lived access token. */
export interface TokenExchanger {
  refresh(refreshToken: string): Promise<{ accessToken: string; expiresAt: number }>;
}

interface AccessTokenCacheEntry {
  accessToken: string;
  expiresAt: number;
}

/** Refresh an access token this long before its nominal expiry. */
const ACCESS_TOKEN_MARGIN_MS = 60 * 1000;

export class TokenVault {
  private kek: CryptoKey | null = null;
  private readonly dekCache = new Map<TenantId, Uint8Array>();
  private readonly accessCache = new Map<string, AccessTokenCacheEntry>();

  constructor(
    private readonly deps: {
      store: TokenRecordStore;
      /** Base64 KEK from the CM_TOKEN_KEK secret slot; undefined = not deposited. */
      kekBase64?: string;
      exchanger: TokenExchanger;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private async kekKey(): Promise<CryptoKey> {
    if (!this.deps.kekBase64) throw new MissingSecretError('CM_TOKEN_KEK');
    if (!this.kek) {
      const bytes = base64Decode(this.deps.kekBase64);
      if (bytes.length !== 32) {
        throw new Error('CM_TOKEN_KEK must decode to exactly 32 bytes (AES-256-KW); generate it per the deploy runbook');
      }
      this.kek = await importKek(bytes);
    }
    return this.kek;
  }

  /** The tenant's DEK, creating and wrapping a fresh one if needed. */
  private async dek(tenantId: TenantId): Promise<Uint8Array> {
    const cached = this.dekCache.get(tenantId);
    if (cached) return cached;
    const kek = await this.kekKey();
    const wrapped = await this.deps.store.getWrappedDek(tenantId);
    if (wrapped !== undefined) {
      const dek = await unwrapDek(kek, base64UrlDecode(wrapped));
      this.dekCache.set(tenantId, dek);
      return dek;
    }
    const dek = generateDek();
    await this.deps.store.putWrappedDek(tenantId, base64UrlEncode(await wrapDek(kek, dek)));
    this.dekCache.set(tenantId, dek);
    return dek;
  }

  /** Store a refresh token for an account, sealed under the tenant DEK. */
  async putRefreshToken(tenantId: TenantId, accountId: AccountId, refreshToken: string): Promise<void> {
    const dek = await this.dek(tenantId);
    const sealed = await sealText(dek, refreshToken);
    await this.deps.store.putTokenRecord(tenantId, accountId, {
      ciphertext: sealed.ciphertext,
      iv: sealed.iv,
      updatedAt: this.now(),
    });
    this.accessCache.delete(`${tenantId}/${accountId}`);
  }

  /**
   * Decrypt an account's refresh token. INTERNAL to the sync engine:
   * the connect flow and the vault's own refresh path are the only
   * callers; host surfaces use getAccessToken (§14.3).
   */
  async getRefreshToken(tenantId: TenantId, accountId: AccountId): Promise<string> {
    const record = await this.deps.store.getTokenRecord(tenantId, accountId);
    if (!record) throw new Error(`no token record for account ${accountId}`);
    const dek = await this.dek(tenantId);
    return openText(dek, { ciphertext: record.ciphertext, iv: record.iv });
  }

  /**
   * The §14.3 narrow interface: a short-lived access token for the
   * account, minted from the vault-held refresh token. The refresh
   * token itself never leaves the vault.
   */
  async getAccessToken(tenantId: TenantId, accountId: AccountId): Promise<string> {
    const cacheKey = `${tenantId}/${accountId}`;
    const cached = this.accessCache.get(cacheKey);
    if (cached && cached.expiresAt - this.now() > ACCESS_TOKEN_MARGIN_MS) {
      return cached.accessToken;
    }
    const refreshToken = await this.getRefreshToken(tenantId, accountId);
    const fresh = await this.deps.exchanger.refresh(refreshToken);
    this.accessCache.set(cacheKey, fresh);
    return fresh.accessToken;
  }

  /** Destroy one account's token record (unbind / revocation purge). */
  async destroyAccountToken(tenantId: TenantId, accountId: AccountId): Promise<void> {
    await this.deps.store.deleteTokenRecord(tenantId, accountId);
    this.accessCache.delete(`${tenantId}/${accountId}`);
  }

  /**
   * Tenant offboarding (§14.1): destroy the tenant's key material.
   * After this, any token ciphertext that survives anywhere (backups,
   * exports) is undecryptable. Callers also delete the token records
   * themselves via destroyAccountToken per account.
   */
  async destroyTenantKeys(tenantId: TenantId): Promise<void> {
    await this.deps.store.deleteWrappedDek(tenantId);
    this.dekCache.delete(tenantId);
  }
}
