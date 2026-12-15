import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import { DEFAULT_DEBUG_AUTO_POLICY, DEFAULT_RECENT_BUFFER_POLICY } from '../src/core/coordinator.js';
import type { CollectorConfig } from '../src/host/config.js';
import { handleAuthenticate, handleRead, handleReadStream } from '../src/host/reader.js';
import {
  isClientSessionLive,
  issueClientToken,
  MemoryClientTokenStore,
  revokeClientToken,
  startClientSession,
} from '../src/host/client-tokens.js';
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
    knownEmails: [],
    accountFeeds: new Map(),
    accountFeedsIssues: [],
    collation: DEFAULT_COLLATION_POLICY,
    debugAuto: DEFAULT_DEBUG_AUTO_POLICY,
    recentBuffer: DEFAULT_RECENT_BUFFER_POLICY,
    cursorMaxAgeMs: 60 * 60 * 1000,
    pullBatchSize: 50,
    pullMaxRecords: 150,
    pullSubBatchPauseMs: 1000,
    httpTimeoutMs: 10_000,
    mailRetentionMs: 30 * 24 * 60 * 60 * 1000,
    calendarRetentionMs: 7 * 24 * 60 * 60 * 1000,
    calendarWindowBackMs: 30 * 24 * 60 * 60 * 1000,
    calendarPassMaxCalendars: 2,
    calendarFillPageBudget: 2,
    calendarWindowForwardMs: 30 * 24 * 60 * 60 * 1000,
    calendarExcludeNames: [],
    calendarNoPushNames: [],
    clientTokenTtlMs: 60 * 60 * 1000,
    logLevel: 'info',
    usageBudget: { dailyReads: 50_000, dailyWrites: 20_000 },
  };
}

function readRequest(cred?: { token: string; clientId: string }): Request {
  return new Request('https://collector.invalid/read', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(cred ? { authorization: `Bearer ${cred.token}` } : {}),
    },
    body: JSON.stringify({ feed: 'mail', accountId: 'sub-1', clientId: cred?.clientId }),
  });
}

function streamRequest(cred?: { token: string; clientId: string }): Request {
  return new Request('https://collector.invalid/read/stream', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(cred ? { authorization: `Bearer ${cred.token}` } : {}),
    },
    body: JSON.stringify({ feed: 'mail', accountId: 'sub-1', clientId: cred?.clientId }),
  });
}

function authenticateRequest(key?: string, previousClientId?: string): Request {
  return new Request('https://collector.invalid/authenticate', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(key ? { authorization: `Bearer ${key}` } : {}),
    },
    body: JSON.stringify(previousClientId ? { previousClientId } : {}),
  });
}

function stubReturning(payload: unknown) {
  return () => ({
    async fetch() {
      return Response.json(payload);
    },
  });
}

/**
 * A full token-first fixture: one reader key in the store and one
 * client token issued under it. `pair` is what the readKeyPair dep
 * resolves to (undefined = no pair deposited).
 */
async function tokenSetup(
  payload: unknown,
  opts: { ingestionEnabled?: boolean; pair?: { publicKeyB64: string } } = {},
) {
  const readerKeyStore = new MemoryReaderKeyStore();
  const clientTokenStore = new MemoryClientTokenStore();
  const auditLog = new MemoryAuditLog();
  const { key, record } = await issueReaderKey(readerKeyStore, TENANT, 'digest');
  const sessionId = await startClientSession(clientTokenStore, TENANT, record);
  const { clientToken, record: tokenRecord } = await issueClientToken(
    clientTokenStore,
    TENANT,
    record,
    60 * 60 * 1000,
    sessionId,
  );
  return {
    key,
    record,
    readerKeyStore,
    clientTokenStore,
    auditLog,
    sessionId,
    cred: { token: clientToken, clientId: tokenRecord.clientId },
    tokenRecord,
    deps: {
      cfg: cfg(opts.ingestionEnabled ?? true),
      readerKeyStore,
      clientTokenStore,
      auditLog,
      tenantIds: [TENANT],
      accountStub: stubReturning(payload),
      readKeyPair: async () => opts.pair,
    },
  };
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

describe('handleAuthenticate (§11.2)', () => {
  it('authenticate issues a clientId, client token, expiry, and the service public key for a valid reader', async () => {
    const { key, deps } = await tokenSetup(
      { kind: 'answer', items: [] },
      { pair: { publicKeyB64: 'c2VydmljZS1wdWJsaWMta2V5' } },
    );
    const before = Date.now();
    const res = await handleAuthenticate(authenticateRequest(key), deps as never);
    expect(res.status).toBe(200);
    const payload = (await res.json()) as {
      kind: string;
      clientId: string;
      clientToken: string;
      expiresAt: number;
      sessionId: string;
      serverPublicKey: string | null;
    };
    expect(payload.kind).toBe('authenticated');
    expect(payload.clientId).toBeTruthy();
    expect(payload.sessionId.startsWith('cms_')).toBe(true);
    expect(payload.clientToken.startsWith('cmc_')).toBe(true);
    expect(payload.expiresAt).toBeGreaterThan(before);
    expect(payload.expiresAt).toBeLessThanOrEqual(before + 60 * 60 * 1000 + 5000);
    expect(payload.serverPublicKey).toBe('c2VydmljZS1wdWJsaWMta2V5');
    // Only the hash is stored — the issued token appears nowhere in the record.
    const stored = await deps.clientTokenStore.findClientToken(TENANT, payload.clientId);
    expect(stored).toBeDefined();
    expect(JSON.stringify(stored)).not.toContain(payload.clientToken);
  });

  it('authenticate refuses unknown and revoked reader keys with the identical 401', async () => {
    const { key, record, deps, readerKeyStore } = await tokenSetup({ kind: 'answer', items: [] });
    const unknown = await handleAuthenticate(authenticateRequest('cmr_nope-nope-nope'), deps as never);
    expect(unknown.status).toBe(401);
    await expect(unknown.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    await readerKeyStore.putReaderKey(TENANT, { ...record, revoked: true });
    const revoked = await handleAuthenticate(authenticateRequest(key), deps as never);
    expect(revoked.status).toBe(401);
    await expect(revoked.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    const missing = await handleAuthenticate(authenticateRequest(), deps as never);
    expect(missing.status).toBe(401);
  });

  it('authenticate returns a null service public key when no pair is deposited, and issuance still works', async () => {
    const { key, deps } = await tokenSetup({ kind: 'answer', items: [] });
    const res = await handleAuthenticate(authenticateRequest(key), deps as never);
    expect(res.status).toBe(200);
    const payload = (await res.json()) as { serverPublicKey: string | null; clientToken: string };
    expect(payload.serverPublicKey).toBeNull();
    expect(payload.clientToken.startsWith('cmc_')).toBe(true);
  });
});

describe('handleRead (§11 mapping)', () => {
  it('answer → 200 with items', async () => {
    const { cred, deps } = await tokenSetup({ kind: 'answer', items: [{ id: '1' }] });
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ kind: 'answer', items: [{ id: '1' }] });
  });

  it('WORK_IN_PROGRESS → 503 with Retry-After, code preserved', async () => {
    const { cred, deps } = await tokenSetup({ kind: 'error', code: 'WORK_IN_PROGRESS' });
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toBe('5');
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'WORK_IN_PROGRESS' });
  });

  it('SOMETHING_WORSE stays distinguishable from WORK_IN_PROGRESS', async () => {
    const { cred, deps } = await tokenSetup({ kind: 'error', code: 'SOMETHING_WORSE' });
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(503);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });

  it('no key → identical 401', async () => {
    const { deps } = await tokenSetup({ kind: 'answer', items: [] });
    const res = await handleRead(readRequest(), deps as never);
    expect(res.status).toBe(401);
  });

  it('closed cache (ingestion off) refuses as SOMETHING_WORSE, never serves frozen data', async () => {
    const { cred, deps } = await tokenSetup(
      { kind: 'answer', items: [{ id: '1' }] },
      { ingestionEnabled: false },
    );
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(503);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });
});

describe('token-first data routes (§11.2)', () => {
  it('the bare reader credential is refused on the data routes with the same 401', async () => {
    const { key, deps } = await tokenSetup({ kind: 'answer', items: [] });
    const read = await handleRead(
      readRequest({ token: key, clientId: 'anything' }),
      deps as never,
    );
    expect(read.status).toBe(401);
    await expect(read.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    const stream = await handleReadStream(
      streamRequest({ token: key, clientId: 'anything' }),
      deps as never,
    );
    expect(stream.status).toBe(401);
  });

  it('an expired client token is refused with the same 401', async () => {
    const { cred, deps, clientTokenStore, tokenRecord } = await tokenSetup({
      kind: 'answer',
      items: [],
    });
    await clientTokenStore.putClientToken(TENANT, {
      ...tokenRecord,
      expiresAt: Date.now() - 1000,
    });
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(401);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it("a revoked reader's outstanding client tokens are refused with the same 401", async () => {
    const { cred, record, deps, readerKeyStore } = await tokenSetup({ kind: 'answer', items: [] });
    await readerKeyStore.putReaderKey(TENANT, { ...record, revoked: true });
    const res = await handleRead(readRequest(cred), deps as never);
    expect(res.status).toBe(401);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it("a revoked client's new requests are refused with the same 401", async () => {
    const { cred, deps, clientTokenStore } = await tokenSetup({ kind: 'answer', items: [] });
    await revokeClientToken(clientTokenStore, TENANT, cred.clientId);
    const read = await handleRead(readRequest(cred), deps as never);
    expect(read.status).toBe(401);
    await expect(read.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    const stream = await handleReadStream(streamRequest(cred), deps as never);
    expect(stream.status).toBe(401);
  });

  it('resubscribe with the previous client ID returns the same sessionId with a fresh clientId and token', async () => {
    const { key, deps } = await tokenSetup({ kind: 'answer', items: [] });
    const first = (await (
      await handleAuthenticate(authenticateRequest(key), deps as never)
    ).json()) as { clientId: string; clientToken: string; sessionId: string };
    const second = (await (
      await handleAuthenticate(authenticateRequest(key, first.clientId), deps as never)
    ).json()) as { clientId: string; clientToken: string; sessionId: string };
    expect(second.sessionId).toBe(first.sessionId);
    expect(second.clientId).not.toBe(first.clientId);
    expect(second.clientToken).not.toBe(first.clientToken);
    // The fresh token works on the data routes.
    const res = await handleRead(
      readRequest({ token: second.clientToken, clientId: second.clientId }),
      deps as never,
    );
    expect(res.status).toBe(200);
  });

  it('a first authenticate with no previous client ID starts a new session', async () => {
    const { key, deps } = await tokenSetup({ kind: 'answer', items: [] });
    const a = (await (
      await handleAuthenticate(authenticateRequest(key), deps as never)
    ).json()) as { sessionId: string };
    const b = (await (
      await handleAuthenticate(authenticateRequest(key), deps as never)
    ).json()) as { sessionId: string };
    expect(a.sessionId).toBeTruthy();
    expect(b.sessionId).toBeTruthy();
    expect(a.sessionId).not.toBe(b.sessionId);
  });

  it("another reader's previous client ID never links — fresh session, claim audit-logged", async () => {
    // Two reader keys in one deployment's stores; reader B claims
    // reader A's clientId at authenticate time.
    const storeA = new MemoryReaderKeyStore();
    const tokensA = new MemoryClientTokenStore();
    const audit = new MemoryAuditLog();
    const readerA = await issueReaderKey(storeA, TENANT, 'a');
    const readerB = await issueReaderKey(storeA, TENANT, 'b');
    const sessionA = await startClientSession(tokensA, TENANT, readerA.record);
    const issuedA = await issueClientToken(tokensA, TENANT, readerA.record, 60_000, sessionA);
    const depsB = {
      cfg: cfg(),
      readerKeyStore: storeA,
      clientTokenStore: tokensA,
      auditLog: audit,
      tenantIds: [TENANT],
      accountStub: stubReturning({ kind: 'answer', items: [] }),
      readKeyPair: async () => undefined,
    };
    const claimRes = await handleAuthenticate(
      authenticateRequest(readerB.key, issuedA.record.clientId),
      depsB as never,
    );
    expect(claimRes.status).toBe(200);
    const claimPayload = (await claimRes.json()) as { sessionId: string };
    expect(claimPayload.sessionId).not.toBe(sessionA);
    const events = await audit.list(TENANT);
    expect(events).toHaveLength(1);
    expect(events[0]?.type).toBe('client-session-claim');
    expect(events[0]?.detail?.reason).toBe('different-reader');
  });

  it("a revoked session's previous client ID does not continue the chain", async () => {
    const { key, deps, clientTokenStore, auditLog } = await tokenSetup({
      kind: 'answer',
      items: [],
    });
    const first = (await (
      await handleAuthenticate(authenticateRequest(key), deps as never)
    ).json()) as { clientId: string; sessionId: string };
    await revokeClientToken(clientTokenStore, TENANT, first.clientId);
    const second = (await (
      await handleAuthenticate(authenticateRequest(key, first.clientId), deps as never)
    ).json()) as { sessionId: string };
    expect(second.sessionId).not.toBe(first.sessionId);
    const events = await auditLog.list(TENANT);
    expect(events.some((e) => e.type === 'client-session-claim' && e.detail?.reason === 'revoked')).toBe(
      true,
    );
  });

  it('the previous client ID alone, without a valid reader credential, authenticates nothing', async () => {
    const { cred, deps } = await tokenSetup({ kind: 'answer', items: [] });
    const noCred = await handleAuthenticate(
      authenticateRequest(undefined, cred.clientId),
      deps as never,
    );
    expect(noCred.status).toBe(401);
    const badCred = await handleAuthenticate(
      authenticateRequest('cmr_nope-nope-nope', cred.clientId),
      deps as never,
    );
    expect(badCred.status).toBe(401);
  });

  it('reader ID changed behaves exactly like reader revoked for its tokens and streams', async () => {
    // Before the change: a reader, a session, a live token.
    const before = new MemoryReaderKeyStore();
    const tokens = new MemoryClientTokenStore();
    const issued = await issueReaderKey(before, TENANT, 'digest');
    const sessionId = await startClientSession(tokens, TENANT, issued.record);
    const tok = await issueClientToken(tokens, TENANT, issued.record, 60_000, sessionId);
    const cred = { token: tok.clientToken, clientId: tok.record.clientId };
    expect(await isClientSessionLive(tokens, before, TENANT, cred.clientId)).toBe(true);

    // The reader's ID changes: in the post-change store the reader
    // exists under a NEW keyId and the old record is simply gone —
    // nothing was "revoked", the ID the tokens bind to vanished.
    const after = new MemoryReaderKeyStore();
    await issueReaderKey(after, TENANT, 'digest');
    const depsAfter = {
      cfg: cfg(),
      readerKeyStore: after,
      clientTokenStore: tokens,
      tenantIds: [TENANT],
      accountStub: stubReturning({ kind: 'answer', items: [] }),
      readKeyPair: async () => undefined,
    };
    // New requests: refused with the same 401 a revocation gets.
    const res = await handleRead(readRequest(cred), depsAfter as never);
    expect(res.status).toBe(401);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
    // Open streams: the liveness probe reports the session dead,
    // so the stream ends done/'revoked' — the revocation ending.
    expect(await isClientSessionLive(tokens, after, TENANT, cred.clientId)).toBe(false);
  });

  it('revoking one client leaves other clients of the same reader unaffected', async () => {
    const { cred, record, deps, readerKeyStore, clientTokenStore } = await tokenSetup({
      kind: 'answer',
      items: [{ id: '1' }],
    });
    const otherSession = await startClientSession(clientTokenStore, TENANT, record);
    const other = await issueClientToken(
      clientTokenStore,
      TENANT,
      record,
      60 * 60 * 1000,
      otherSession,
    );
    void readerKeyStore;
    await revokeClientToken(clientTokenStore, TENANT, cred.clientId);
    const res = await handleRead(
      readRequest({ token: other.clientToken, clientId: other.record.clientId }),
      deps as never,
    );
    expect(res.status).toBe(200);
    await expect(res.json()).resolves.toEqual({ kind: 'answer', items: [{ id: '1' }] });
  });
});
