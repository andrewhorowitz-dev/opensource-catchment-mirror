/**
 * Client tokens (spec §11.2, Dec 12, 2026) — the token-first read
 * model Andrew settled: the established reader credential (§14.5)
 * is presented exactly once, to POST /authenticate, and every data
 * route — the /read read-all and both stream shapes — works by a
 * short-lived client token only.
 *
 * A client token is a fresh random secret per issuance, bound to
 * the issuing reader key's record and to a clientId the caller
 * presents alongside it. The store keeps only the token's SHA-256
 * hash — the same discipline as reader keys (§14.5): the token
 * itself is shown to the caller once, in the authenticate response,
 * and never stored, logged, or carried anywhere else server-side.
 *
 * Lifetime: a token expires at its expiresAt (the deployment's
 * CM_CLIENT_TOKEN_TTL_MINUTES, default 60). Expiry and revocation
 * are enforced at resolution, on every data request: an expired
 * token, an unknown token, a token presented under the wrong
 * clientId, a token whose own record has been revoked, and a
 * token whose issuing reader key has since been revoked all fail
 * with the one identical refusal — no oracle distinguishes them.
 * Revoking a reader key therefore invalidates its outstanding
 * client tokens without touching this store.
 *
 * Revocation is per-client as well as per-reader: revoking one
 * issued client (revokeClientToken) refuses that client's new
 * requests immediately and — via the session-liveness check the
 * account Object runs as it pushes — ends that client's open
 * follow streams promptly with the terminal REVOKED error, never
 * a reconnect handover. Other clients of the same reader are
 * unaffected.
 *
 * SESSIONS: tokens rotate, the session endures. A session is a
 * chain of client tokens under one reader: a resubscribing
 * consumer presents its previous clientId at authenticate time,
 * and the new issuance joins the same session (same sessionId in
 * every authenticate response along the chain). The previous
 * clientId is a continuity CLAIM, never a credential —
 * authentication still rests entirely on the reader secret. A
 * claim naming another reader's client never links; a claim
 * naming a client of a REVOKED session never links (revoking a
 * client revokes its session); both start a fresh session and
 * are audit-logged by the caller. A token that merely expired
 * chains fine — expiry is the normal rotation, not a break.
 */

import type { TenantId } from '../core/types.js';
import { base64UrlEncode, randomBytes, sha256Hex } from '../auth/crypto.js';
import type { ReaderKeyRecord, ReaderKeyStore } from './reader-keys.js';
import type { TokenResolutionCache } from './token-cache.js';

export interface ClientTokenRecord {
  /** The public identifier the caller presents with the token. */
  clientId: string;
  /** SHA-256 hex of the full token. The token itself is never stored. */
  tokenHash: string;
  /** The reader key record (keyId) this token was issued under. */
  readerKeyId: string;
  /** The session this token belongs to; constant across its chain. */
  sessionId: string;
  issuedAt: number;
  /** Epoch ms; resolution refuses at or after this instant. */
  expiresAt: number;
  /** Set when this one client is revoked; absent/undefined = live. */
  revoked?: boolean;
}

/** A session: the chain of client tokens one consumer rotates through. */
export interface ClientSessionRecord {
  sessionId: string;
  /** The reader key record (keyId) the session belongs to. */
  readerKeyId: string;
  createdAt: number;
  /** Set when the session is revoked; its chain does not continue. */
  revoked?: boolean;
}

export interface ClientTokenStore {
  putClientToken(tenantId: TenantId, record: ClientTokenRecord): Promise<void>;
  findClientToken(tenantId: TenantId, clientId: string): Promise<ClientTokenRecord | undefined>;
  putClientSession(tenantId: TenantId, record: ClientSessionRecord): Promise<void>;
  findClientSession(tenantId: TenantId, sessionId: string): Promise<ClientSessionRecord | undefined>;
  /**
   * Mark one issued client revoked — and its session with it, so
   * the chain cannot be continued past the revocation. Unknown
   * clientIds are a no-op.
   */
  revokeClientToken(tenantId: TenantId, clientId: string): Promise<void>;
}

/** In-memory ClientTokenStore, for tests and local development. */
export class MemoryClientTokenStore implements ClientTokenStore {
  private readonly map = new Map<string, ClientTokenRecord>();
  private readonly sessions = new Map<string, ClientSessionRecord>();
  private key(t: TenantId, id: string): string {
    return `${t}/${id}`;
  }
  async putClientToken(t: TenantId, record: ClientTokenRecord) {
    this.map.set(this.key(t, record.clientId), { ...record });
  }
  async findClientToken(t: TenantId, clientId: string) {
    const record = this.map.get(this.key(t, clientId));
    return record ? { ...record } : undefined;
  }
  async putClientSession(t: TenantId, record: ClientSessionRecord) {
    this.sessions.set(this.key(t, record.sessionId), { ...record });
  }
  async findClientSession(t: TenantId, sessionId: string) {
    const record = this.sessions.get(this.key(t, sessionId));
    return record ? { ...record } : undefined;
  }
  async revokeClientToken(t: TenantId, clientId: string) {
    const record = this.map.get(this.key(t, clientId));
    if (!record) return;
    record.revoked = true;
    const session = this.sessions.get(this.key(t, record.sessionId));
    if (session) session.revoked = true;
  }
}

const TOKEN_PREFIX = 'cmc_';
const SESSION_PREFIX = 'cms_';

/** Start a fresh session for a reader; returns the new sessionId. */
export async function startClientSession(
  store: ClientTokenStore,
  tenantId: TenantId,
  readerRecord: ReaderKeyRecord,
  now = Date.now(),
): Promise<string> {
  const sessionId = SESSION_PREFIX + base64UrlEncode(randomBytes(12));
  await store.putClientSession(tenantId, {
    sessionId,
    readerKeyId: readerRecord.keyId,
    createdAt: now,
  });
  return sessionId;
}

/** Why a continuity claim was not honored. */
export type SessionClaimRejection = 'unknown' | 'different-reader' | 'revoked';

/**
 * Resolve a resubscribe continuity claim: the previous clientId a
 * consumer presents at authenticate time. Returns the sessionId to
 * continue, or the reason the claim does not link — another
 * reader's client NEVER links, and a revoked session's chain is
 * broken. The claim is never a credential: the caller has already
 * authenticated the reader secret before consulting this.
 */
export async function resolveSessionLink(
  store: ClientTokenStore,
  tenantId: TenantId,
  readerRecord: ReaderKeyRecord,
  previousClientId: string,
): Promise<{ sessionId: string } | { rejection: SessionClaimRejection }> {
  const previous = await store.findClientToken(tenantId, previousClientId);
  if (!previous) return { rejection: 'unknown' };
  if (previous.readerKeyId !== readerRecord.keyId) return { rejection: 'different-reader' };
  const session = await store.findClientSession(tenantId, previous.sessionId);
  if (!session || session.revoked || previous.revoked) return { rejection: 'revoked' };
  return { sessionId: previous.sessionId };
}

/**
 * Issue a client token under a resolved reader key record, in the
 * given session. Returns the token ONCE; only its hash is stored.
 * The TTL comes from the deployment config
 * (CM_CLIENT_TOKEN_TTL_MINUTES).
 */
export async function issueClientToken(
  store: ClientTokenStore,
  tenantId: TenantId,
  readerRecord: ReaderKeyRecord,
  ttlMs: number,
  sessionId: string,
  now = Date.now(),
): Promise<{ clientToken: string; record: ClientTokenRecord }> {
  const clientToken = TOKEN_PREFIX + base64UrlEncode(randomBytes(32));
  const record: ClientTokenRecord = {
    clientId: base64UrlEncode(randomBytes(12)),
    tokenHash: await sha256Hex(clientToken),
    readerKeyId: readerRecord.keyId,
    sessionId,
    issuedAt: now,
    expiresAt: now + ttlMs,
  };
  await store.putClientToken(tenantId, record);
  return { clientToken, record };
}

/**
 * Resolve a data-route credential — an Authorization Bearer client
 * token plus the clientId from the request — to the tenant, the
 * token record, and the issuing reader record. The tenant comes
 * from the stored records, never from the request. Returns
 * undefined for ANY failure — malformed, wrong prefix (a bare
 * reader key lands here: its only remaining use is /authenticate),
 * unknown clientId, hash mismatch, expired, or an issuing reader
 * key that is gone or revoked: one identical failure, no oracle.
 */
export async function resolveClientToken(
  clientTokenStore: ClientTokenStore,
  readerKeyStore: ReaderKeyStore,
  tenantIds: readonly TenantId[],
  authorization: string | null,
  clientId: string | undefined,
  now = Date.now(),
  cache?: TokenResolutionCache,
): Promise<
  { tenantId: TenantId; record: ClientTokenRecord; readerRecord: ReaderKeyRecord } | undefined
> {
  if (!authorization?.startsWith('Bearer ')) return undefined;
  const token = authorization.slice('Bearer '.length).trim();
  if (!token.startsWith(TOKEN_PREFIX) || token.length < TOKEN_PREFIX.length + 16) return undefined;
  if (!clientId) return undefined;
  const hash = await sha256Hex(token);
  for (const tenantId of tenantIds) {
    // The resolution cache (#846) fronts both store reads. Every
    // refusal check below still runs on the (possibly cached)
    // record on EVERY resolution — hash, revocation flag, and
    // above all expiry: the cache never extends a token past its
    // own expiresAt. What the cache bounds is revocation latency
    // for NEW resolutions (≤ the cache TTL); open streams are
    // unaffected — their liveness check stays uncached.
    const record =
      cache?.getClientToken(tenantId, clientId) ??
      (await clientTokenStore.findClientToken(tenantId, clientId));
    if (!record) continue;
    if (record.tokenHash !== hash) return undefined;
    if (record.revoked) return undefined;
    if (record.expiresAt <= now) return undefined;
    const readerRecord =
      cache?.getReaderById(tenantId, record.readerKeyId) ??
      (await readerKeyStore.findReaderKeyById(tenantId, record.readerKeyId));
    if (!readerRecord || readerRecord.revoked) return undefined;
    // Populate only on a fully successful resolution: a refused
    // resolution caches nothing, so no refusal state can stick.
    cache?.putClientToken(tenantId, record);
    cache?.putReaderById(tenantId, readerRecord);
    return { tenantId, record, readerRecord };
  }
  return undefined;
}

/**
 * Revoke one issued client: its new requests are refused at
 * resolution from this moment, and its open follow streams are
 * cut at their next push (the account Object checks liveness as
 * it pushes — see isClientSessionLive). The client's SESSION is
 * revoked with it — the chain cannot be continued by presenting
 * the revoked clientId at a later authenticate. Revoking an
 * unknown clientId is a no-op.
 */
export async function revokeClientToken(
  store: ClientTokenStore,
  tenantId: TenantId,
  clientId: string,
): Promise<void> {
  await store.revokeClientToken(tenantId, clientId);
}

/**
 * Session liveness for an already-open stream — a REVOCATION
 * check: the client record exists and is not revoked, its session
 * is not revoked, and its issuing reader is still live. The
 * account Object runs this as it pushes, so a revocation lands
 * promptly instead of at the follow bound. Expiry is deliberately
 * NOT part of liveness: a token expiring mid-follow is the follow
 * bound's business (the terminal reconnect handover with reason
 * 'token-expired'), never a REVOKED cut. The token secret is not
 * re-checked here either — the reader layer verified it when the
 * stream opened; this is a liveness check on the record the
 * stream was opened under.
 */
export async function isClientSessionLive(
  clientTokenStore: ClientTokenStore,
  readerKeyStore: ReaderKeyStore,
  tenantId: TenantId,
  clientId: string,
): Promise<boolean> {
  const record = await clientTokenStore.findClientToken(tenantId, clientId);
  if (!record || record.revoked) return false;
  const session = await clientTokenStore.findClientSession(tenantId, record.sessionId);
  if (!session || session.revoked) return false;
  const readerRecord = await readerKeyStore.findReaderKeyById(tenantId, record.readerKeyId);
  return !!readerRecord && !readerRecord.revoked;
}
