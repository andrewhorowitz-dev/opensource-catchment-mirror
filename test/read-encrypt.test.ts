import { describe, expect, it } from 'vitest';
import { InviteCodec, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import { base64UrlDecode, base64UrlEncode } from '../src/auth/crypto.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import { DEFAULT_DEBUG_AUTO_POLICY, DEFAULT_RECENT_BUFFER_POLICY } from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import {
  createReadEncryption,
  loadReadKeyPair,
  validateClientPublicKey,
  type ReadEncryption,
  type ReadKeyPair,
} from '../src/core/read-encrypt.js';
import { streamReadResponse } from '../src/core/stream-response.js';
import { projectThinItem } from '../src/core/thin.js';
import type { CachedItem } from '../src/core/types.js';
import type { CollectorConfig, CollectorEnv } from '../src/host/config.js';
import { handleRead, handleReadStream } from '../src/host/reader.js';
import {
  issueClientToken,
  MemoryClientTokenStore,
  startClientSession,
} from '../src/host/client-tokens.js';
import { issueReaderKey, MemoryReaderKeyStore } from '../src/host/reader-keys.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import { makeItem, NOW } from './helpers.js';

/**
 * The consumer side of the §11.2 key agreement, implemented here
 * from the documented construction alone (context string, HKDF
 * salt/info) — the tests prove a consumer that knows the spec and
 * holds the service public key from its /authenticate response can
 * open what the server seals, and nothing else can. There is no
 * handshake and no auth tag in this model: the authenticate
 * response is what vouches for the server public key.
 */
const subtle = crypto.subtle;
const ACCOUNT = 'sub-123';
const CLIENT_ID = 'client-under-test';

interface SseEvent {
  event: string;
  id?: string;
  data: Record<string, unknown>;
}

function parseSse(text: string): SseEvent[] {
  const events: SseEvent[] = [];
  for (const block of text.split('\n\n')) {
    if (!block.trim() || block.startsWith(':')) continue;
    const ev: SseEvent = { event: '', data: {} };
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) ev.event = line.slice('event:'.length).trim();
      else if (line.startsWith('id:')) ev.id = line.slice('id:'.length).trim();
      else if (line.startsWith('data:')) ev.data = JSON.parse(line.slice('data:'.length).trim());
    }
    events.push(ev);
  }
  return events;
}

async function makeClientKeyPair() {
  const pair = (await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const publicBytes = new Uint8Array((await subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer);
  return { pair, publicBytes, publicB64: base64UrlEncode(publicBytes) };
}

/**
 * A generated server pair in the deposit formats (§11.2): private
 * = base64url PKCS#8 DER, public = base64url raw uncompressed
 * point. Test material only — the real pair is the operator's
 * deploy-time deposit and never appears in this repo.
 */
async function makeServerKeyPair() {
  const pair = (await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const publicBytes = new Uint8Array((await subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer);
  const privateBytes = new Uint8Array(
    (await subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer,
  );
  return {
    publicB64: base64UrlEncode(publicBytes),
    privateB64: base64UrlEncode(privateBytes),
  };
}

/** The consumer's half of the agreement: ECDH + HKDF, from the spec text. */
async function clientContentKey(
  clientPrivate: CryptoKey,
  clientPublicBytes: Uint8Array,
  serverPublicB64: string,
  clientId: string,
  accountId: string,
  feed: string,
): Promise<CryptoKey> {
  const serverPublicBytes = base64UrlDecode(serverPublicB64);
  const serverKey = await subtle.importKey(
    'raw',
    serverPublicBytes as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const params = { name: 'ECDH', public: serverKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
  const shared = new Uint8Array(await subtle.deriveBits(params, clientPrivate, 256));
  const salt = new Uint8Array(
    await subtle.digest(
      'SHA-256',
      new Uint8Array([...clientPublicBytes, ...serverPublicBytes]),
    ),
  );
  const hkdfKey = await subtle.importKey('raw', shared as BufferSource, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: new TextEncoder().encode(`cm-read-encrypt/v1\n${clientId}\n${accountId}\n${feed}`),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}

async function openEnvelope(
  key: CryptoKey,
  envelope: { nonce: string; ciphertext: string },
): Promise<unknown> {
  const plaintext = await subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlDecode(envelope.nonce) as BufferSource },
    key,
    base64UrlDecode(envelope.ciphertext) as BufferSource,
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

/** Restore a wire item to its unencrypted form (the consumer's unseal). */
async function restoreItem(item: CachedItem, key: CryptoKey): Promise<CachedItem> {
  const payload = item.payload as Record<string, unknown>;
  if (payload.sealedBody) {
    const entries = (await openEnvelope(
      key,
      payload.sealedBody as { nonce: string; ciphertext: string },
    )) as { path: number[]; body: unknown }[];
    const root = payload.payload as Record<string, unknown>;
    for (const entry of entries) {
      let node = root;
      for (const index of entry.path) {
        node = (node.parts as Record<string, unknown>[])[index] as Record<string, unknown>;
      }
      node.body = entry.body;
    }
    delete payload.sealedBody;
  }
  if (payload.sealedContent) {
    const fields = (await openEnvelope(
      key,
      payload.sealedContent as { nonce: string; ciphertext: string },
    )) as Record<string, unknown>;
    Object.assign(payload, fields);
    delete payload.sealedContent;
  }
  return item;
}

/** A mail item in the shape the cache really holds, with two body parts carrying data. */
function sealedMailItem(): CachedItem {
  return makeItem('mail', {
    id: 'm1',
    sourceCreatedAt: NOW - 100,
    sourceUpdatedAt: NOW - 100,
    payload: {
      id: 'm1',
      threadId: 'thread-1',
      labelIds: ['INBOX', 'UNREAD'],
      snippet: 'Body preview…',
      historyId: '55',
      internalDate: String(NOW - 100),
      sizeEstimate: 999,
      payload: {
        partId: '',
        mimeType: 'multipart/mixed',
        filename: '',
        headers: [
          { name: 'From', value: 'Dana <dana@example.com>' },
          { name: 'Subject', value: 'Sealed hello' },
          { name: 'Date', value: 'Fri, 12 Dec 2026 08:00:00 -0500' },
          { name: 'To', value: 'fourpshot@gmail.com' },
        ],
        body: { size: 0 },
        parts: [
          {
            partId: '0',
            mimeType: 'text/plain',
            filename: '',
            headers: [{ name: 'Content-Type', value: 'text/plain; charset=utf-8' }],
            body: { size: 18, data: 'U2VjcmV0IGJvZHkgdGV4dA==' },
          },
          {
            partId: '1',
            mimeType: 'text/html',
            filename: '',
            headers: [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }],
            body: { size: 22, data: 'PHA+U2VjcmV0IGh0bWw8L3A+' },
          },
        ],
      },
    },
  });
}

function sealedCalendarItem(): CachedItem {
  return makeItem('calendar', {
    id: 'cal-primary:ev-1',
    sourceCreatedAt: NOW - 1000,
    sourceUpdatedAt: NOW - 100,
    sourceEndAt: NOW + 3_600_000,
    payload: {
      id: 'ev-1',
      calendarId: 'cal-primary',
      summary: 'Dentist',
      status: 'confirmed',
      location: '12 Main St',
      start: { dateTime: '2026-12-15T14:00:00-05:00' },
      end: { dateTime: '2026-12-15T15:00:00-05:00' },
      description: 'Bring the insurance card and the x-rays',
      attendees: [{ email: 'someone@example.com', displayName: 'Someone' }],
    },
  });
}

async function setupEncryption(feed: 'mail' | 'calendar') {
  const server = await makeServerKeyPair();
  const keyPair = (await loadReadKeyPair(server.privateB64, server.publicB64)) as ReadKeyPair;
  expect(keyPair).toBeDefined();
  const client = await makeClientKeyPair();
  const encryption: ReadEncryption = await createReadEncryption({
    keyPair,
    clientPublicKey: client.publicBytes,
    clientId: CLIENT_ID,
    accountId: ACCOUNT as never,
    feed,
  });
  return { server, keyPair, client, encryption };
}

describe('read encryption — stored pair (§11.2)', () => {
  it('read round-trip: headers stream in the clear, bodies stay sealed, and the consumer restores the exact original item', async () => {
    const { server, client, encryption } = await setupEncryption('mail');
    const original = sealedMailItem();
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(original);
        return { watermark: original.sourceUpdatedAt, outcome: 'done' as const, reason: 'complete' as const };
      },
      { encryption },
    );
    const text = await res.text();

    // No handshake crosses the stream in this model: the first
    // event is the item itself, and no key material appears.
    const events = parseSse(text);
    expect(events.map((e) => e.event)).toEqual(['item', 'done']);
    expect(text).not.toContain('key-exchange');

    // Envelope clear on the wire: headers, snippet, labels, metadata.
    expect(text).toContain('Sealed hello');
    expect(text).toContain('Dana <dana@example.com>');
    expect(text).toContain('Body preview…');
    expect(text).toContain('"labelIds":["INBOX","UNREAD"]');
    expect(text).toContain('"sealedBody"');
    expect(text).toContain('"sealed":true');
    // Body absent in clear: neither part's data appears anywhere.
    expect(text).not.toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    expect(text).not.toContain('PHA+U2VjcmV0IGh0bWw8L3A+');
    expect(text).not.toContain('"data":"U2VjcmV0');

    // The consumer derives from the authenticate-provided server
    // public key and restores — byte-identical to the original.
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'mail',
    );
    const wireItem = (events[0] as SseEvent).data as unknown as CachedItem;
    const restored = await restoreItem(wireItem, key);
    expect(JSON.stringify(restored)).toBe(JSON.stringify(original));
  });

  it('calendar: scheduling envelope in the clear, description and attendees sealed, restored exactly', async () => {
    const { server, client, encryption } = await setupEncryption('calendar');
    const original = sealedCalendarItem();
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(original);
        return { watermark: original.sourceUpdatedAt, outcome: 'done' as const, reason: 'complete' as const };
      },
      { encryption },
    );
    const text = await res.text();
    expect(text).toContain('"summary":"Dentist"');
    expect(text).toContain('"location":"12 Main St"');
    expect(text).toContain('"status":"confirmed"');
    expect(text).toContain('2026-12-15T14:00:00-05:00');
    expect(text).toContain('"sealedContent"');
    expect(text).not.toContain('insurance card');
    expect(text).not.toContain('someone@example.com');

    const events = parseSse(text);
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'calendar',
    );
    const restored = await restoreItem((events[0] as SseEvent).data as unknown as CachedItem, key);
    expect(JSON.stringify(restored)).toBe(JSON.stringify(original));
  });

  it('tampered body ciphertext fails GCM authentication — an error, never garbled plaintext', async () => {
    const { server, client, encryption } = await setupEncryption('mail');
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(sealedMailItem());
        return { watermark: NOW - 100, outcome: 'done' as const, reason: 'complete' as const };
      },
      { encryption },
    );
    const events = parseSse(await res.text());
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'mail',
    );
    const wireItem = (events[0] as SseEvent).data as unknown as CachedItem;
    const payload = wireItem.payload as Record<string, unknown>;
    const envelope = payload.sealedBody as { nonce: string; ciphertext: string };
    const flipped =
      (envelope.ciphertext[0] === 'A' ? 'B' : 'A') + envelope.ciphertext.slice(1);
    await expect(
      openEnvelope(key, { nonce: envelope.nonce, ciphertext: flipped }),
    ).rejects.toThrow();
    // A swapped nonce fails the same way.
    const otherNonce = base64UrlEncode(new Uint8Array(12).fill(9));
    await expect(
      openEnvelope(key, { nonce: otherNonce, ciphertext: envelope.ciphertext }),
    ).rejects.toThrow();
  });

  it("a different client key cannot open the bodies — the agreement binds the client's ephemeral key", async () => {
    const { server, client, encryption } = await setupEncryption('mail');
    const other = await makeClientKeyPair();
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(sealedMailItem());
        return { watermark: NOW - 100, outcome: 'done' as const, reason: 'complete' as const };
      },
      { encryption },
    );
    const events = parseSse(await res.text());
    const wireItem = (events[0] as SseEvent).data as unknown as CachedItem;
    const payload = wireItem.payload as Record<string, unknown>;
    const envelope = payload.sealedBody as { nonce: string; ciphertext: string };

    // Another consumer's ephemeral key derives a different content
    // key (different ECDH secret, different salt): GCM fails loudly.
    const wrongKey = await clientContentKey(
      other.pair.privateKey,
      other.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'mail',
    );
    await expect(openEnvelope(wrongKey, envelope)).rejects.toThrow();
    // The key the request was sealed for opens it.
    const rightKey = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'mail',
    );
    await expect(openEnvelope(rightKey, envelope)).resolves.toBeDefined();
  });

  it('encrypt + follow: an item pushed after caught-up is sealed too and restores', async () => {
    const { server, client, encryption } = await setupEncryption('mail');
    const first = sealedMailItem();
    const second = { ...sealedMailItem(), id: 'm2', sourceUpdatedAt: NOW - 50 };
    (second.payload as Record<string, unknown>).id = 'm2';
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(first);
        await sink.caughtUp?.(first.sourceUpdatedAt);
        await sink.item(second);
        await sink.reconnect?.(second.sourceUpdatedAt, 'bound');
        return { watermark: second.sourceUpdatedAt, outcome: 'reconnect' as const, reason: 'bound' as const };
      },
      { encryption },
    );
    const text = await res.text();
    expect(text).not.toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    const events = parseSse(text);
    expect(events.map((e) => e.event)).toEqual(['item', 'caught-up', 'item', 'reconnect']);
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      server.publicB64,
      CLIENT_ID,
      ACCOUNT,
      'mail',
    );
    const restoredSecond = await restoreItem(
      (events[2] as SseEvent).data as unknown as CachedItem,
      key,
    );
    expect(JSON.stringify(restoredSecond)).toBe(JSON.stringify(second));
  });

  it('encrypt + thin: a thin mail item carries no body — nothing further to seal, and it crosses unchanged', async () => {
    const { encryption } = await setupEncryption('mail');
    const thin = projectThinItem(sealedMailItem());
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(thin);
        return { watermark: thin.sourceUpdatedAt, outcome: 'done' as const, reason: 'complete' as const };
      },
      { encryption },
    );
    const text = await res.text();
    const events = parseSse(text);
    const wireItem = (events[0] as SseEvent).data as unknown as CachedItem;
    expect(wireItem).toEqual(thin);
    expect(text).not.toContain('sealedBody');
    expect((wireItem.payload as Record<string, unknown>).subject).toBe('Sealed hello');
  });

  it('validateClientPublicKey accepts a real P-256 point and rejects everything else', async () => {
    const client = await makeClientKeyPair();
    await expect(validateClientPublicKey(client.publicB64)).resolves.toEqual(client.publicBytes);
    await expect(validateClientPublicKey(undefined)).resolves.toBeUndefined();
    await expect(validateClientPublicKey('')).resolves.toBeUndefined();
    await expect(validateClientPublicKey('not base64url !!!')).resolves.toBeUndefined();
    // Right shape, wrong size.
    await expect(
      validateClientPublicKey(base64UrlEncode(new Uint8Array(32).fill(1))),
    ).resolves.toBeUndefined();
    // Right size and prefix, but not a point on the curve.
    const offCurve = new Uint8Array(65).fill(0xab);
    offCurve[0] = 0x04;
    await expect(
      validateClientPublicKey(base64UrlEncode(offCurve)),
    ).resolves.toBeUndefined();
  });

  it('loadReadKeyPair loads a deposited pair and fails closed on absent, mismatched, or malformed deposits', async () => {
    const server = await makeServerKeyPair();
    const loaded = await loadReadKeyPair(server.privateB64, server.publicB64);
    expect(loaded).toBeDefined();
    expect(loaded?.publicKeyB64).toBe(server.publicB64);
    // Absent halves.
    await expect(loadReadKeyPair(undefined, undefined)).resolves.toBeUndefined();
    await expect(loadReadKeyPair(server.privateB64, undefined)).resolves.toBeUndefined();
    await expect(loadReadKeyPair(undefined, server.publicB64)).resolves.toBeUndefined();
    // Mismatched halves: another pair's public key.
    const other = await makeServerKeyPair();
    await expect(loadReadKeyPair(server.privateB64, other.publicB64)).resolves.toBeUndefined();
    // Malformed values.
    await expect(loadReadKeyPair('not a key !!!', server.publicB64)).resolves.toBeUndefined();
    await expect(loadReadKeyPair(server.privateB64, 'AAAA')).resolves.toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// The reader layer: the 400 discipline, the no-pair refusal, and
// the forwarding shape.
// ---------------------------------------------------------------------------

const TENANT = 'andrew';

function cfg(): CollectorConfig {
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
    ingestionEnabled: true,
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

const SSE_BODY = 'event: done\ndata: {"kind":"done","watermark":5}\n\n';

function streamRequest(cred: { token: string; clientId: string }, body: Record<string, unknown>): Request {
  return new Request('https://collector.invalid/read/stream', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${cred.token}` },
    body: JSON.stringify({ ...body, clientId: cred.clientId }),
  });
}

describe('handleReadStream — encryption opt-in (§11.2)', () => {
  async function setup(accountStub: unknown, pair: ReadKeyPair | undefined) {
    const store = new MemoryReaderKeyStore();
    const clientTokenStore = new MemoryClientTokenStore();
    const { record } = await issueReaderKey(store, TENANT, 'digest');
    const sessionId = await startClientSession(clientTokenStore, TENANT, record);
    const { clientToken, record: tokenRecord } = await issueClientToken(
      clientTokenStore,
      TENANT,
      record,
      60 * 60 * 1000,
      sessionId,
    );
    return {
      cred: { token: clientToken, clientId: tokenRecord.clientId },
      tokenRecord,
      deps: {
        cfg: cfg(),
        readerKeyStore: store,
        clientTokenStore,
        readKeyPair: async () => pair,
        tenantIds: [TENANT],
        accountStub,
      },
    };
  }

  /** A stand-in pair: the reader layer only checks that one is deposited. */
  async function stubPair(): Promise<ReadKeyPair> {
    const server = await makeServerKeyPair();
    return (await loadReadKeyPair(server.privateB64, server.publicB64)) as ReadKeyPair;
  }

  it('encrypt: true with a missing public key is a plain 400 before any stream opens', async () => {
    let stubCalled = false;
    const { cred, deps } = await setup(
      () => ({
        async fetch() {
          stubCalled = true;
          return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
        },
      }),
      await stubPair(),
    );
    const res = await handleReadStream(
      streamRequest(cred, { feed: 'mail', accountId: 'sub-1', since: 0, encrypt: true }),
      deps as never,
    );
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'BAD_REQUEST' });
    expect(stubCalled).toBe(false);
  });

  it('encrypt: true with a malformed public key is a plain 400 before any stream opens', async () => {
    let stubCalled = false;
    const { cred, deps } = await setup(
      () => ({
        async fetch() {
          stubCalled = true;
          return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
        },
      }),
      await stubPair(),
    );
    for (const bad of ['garbage', base64UrlEncode(new Uint8Array(10).fill(3))]) {
      const res = await handleReadStream(
        streamRequest(cred, {
          feed: 'mail',
          accountId: 'sub-1',
          since: 0,
          encrypt: true,
          clientPublicKey: bad,
        }),
        deps as never,
      );
      expect(res.status).toBe(400);
      await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'BAD_REQUEST' });
    }
    expect(stubCalled).toBe(false);
  });

  it('forwards the encryption fields to the account Object only when encryption is asked for', async () => {
    const seen: { body: Record<string, unknown> }[] = [];
    const capturing = () => ({
      async fetch(_input: string, init?: RequestInit) {
        seen.push({ body: JSON.parse(String(init?.body ?? '{}')) });
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { cred, tokenRecord, deps } = await setup(capturing, await stubPair());
    const client = await makeClientKeyPair();

    const plain = await handleReadStream(
      streamRequest(cred, { feed: 'mail', accountId: 'sub-1', since: 5 }),
      deps as never,
    );
    expect(plain.status).toBe(200);
    await plain.text();
    expect(seen[0]?.body).toEqual({
      feed: 'mail',
      since: 5,
      clientId: cred.clientId,
      sessionExpiresAt: tokenRecord.expiresAt,
    });

    const sealed = await handleReadStream(
      streamRequest(cred, {
        feed: 'mail',
        accountId: 'sub-1',
        since: 5,
        encrypt: true,
        clientPublicKey: client.publicB64,
      }),
      deps as never,
    );
    expect(sealed.status).toBe(200);
    await sealed.text();
    expect(seen[1]?.body).toEqual({
      feed: 'mail',
      since: 5,
      encrypt: true,
      clientPublicKey: client.publicB64,
      clientId: cred.clientId,
      sessionExpiresAt: tokenRecord.expiresAt,
    });
  });

  it('an encrypted request when no pair is deposited is refused as SOMETHING_WORSE — plain requests are unaffected', async () => {
    let stubCalled = false;
    const counting = () => ({
      async fetch() {
        stubCalled = true;
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { cred, deps } = await setup(counting, undefined);
    const client = await makeClientKeyPair();

    const sealedStream = await handleReadStream(
      streamRequest(cred, {
        feed: 'mail',
        accountId: 'sub-1',
        since: 0,
        encrypt: true,
        clientPublicKey: client.publicB64,
      }),
      deps as never,
    );
    expect(sealedStream.status).toBe(503);
    await expect(sealedStream.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
    expect(stubCalled).toBe(false);

    const sealedRead = await handleRead(
      new Request('https://collector.invalid/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${cred.token}` },
        body: JSON.stringify({
          feed: 'mail',
          accountId: 'sub-1',
          clientId: cred.clientId,
          encrypt: true,
          clientPublicKey: client.publicB64,
        }),
      }),
      deps as never,
    );
    expect(sealedRead.status).toBe(503);
    await expect(sealedRead.json()).resolves.toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
    expect(stubCalled).toBe(false);

    const plain = await handleReadStream(
      streamRequest(cred, { feed: 'mail', accountId: 'sub-1', since: 0 }),
      deps as never,
    );
    expect(plain.status).toBe(200);
    await plain.text();
    expect(stubCalled).toBe(true);
  });

  it('without encrypt, the stream is byte-identical to the unencrypted framing', async () => {
    const res = streamReadResponse(async (sink) => {
      await sink.item(makeItem('mail', { id: 'm1', sourceUpdatedAt: 111 }));
      return { watermark: 111, outcome: 'done' as const, reason: 'complete' as const };
    });
    const text = await res.text();
    const item = makeItem('mail', { id: 'm1', sourceUpdatedAt: 111 });
    expect(text).toBe(
      `event: item\nid: 111\ndata: ${JSON.stringify(item)}\n\n` +
        'event: done\ndata: {"kind":"done","watermark":111,"reason":"complete"}\n\n',
    );
    expect(text).not.toContain('key-exchange');
  });
});

// ---------------------------------------------------------------------------
// End to end: the real Worker + the real account Object, the pair
// deposited through the CM_STREAM_* bindings (generated test
// material), fakes only at the Google boundary.
// ---------------------------------------------------------------------------

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const EMAIL = 'fourpshot@gmail.com';
const SUB = 'sub-1';
const E2E_NOW = Date.now();

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest(params) {
    if (params.grant_type === 'refresh_token') return { access_token: 'at-1', expires_in: 3600 };
    return {
      access_token: 'at-1',
      refresh_token: 'rt-1',
      expires_in: 3600,
      scope: 'openid email https://www.googleapis.com/auth/gmail.readonly',
    };
  },
  async userinfo() {
    return { sub: SUB, email: EMAIL, email_verified: true };
  },
};

function gmailFetchWithBody() {
  const message = {
    id: 'msg-1',
    historyId: '100',
    internalDate: String(E2E_NOW - 1000),
    labelIds: ['INBOX', 'UNREAD'],
    snippet: 'Body preview…',
    payload: {
      partId: '',
      mimeType: 'multipart/mixed',
      filename: '',
      headers: [
        { name: 'Subject', value: 'Sealed hello' },
        { name: 'From', value: 'Dana <dana@example.com>' },
      ],
      body: { size: 0 },
      parts: [
        {
          partId: '0',
          mimeType: 'text/plain',
          filename: '',
          headers: [{ name: 'Content-Type', value: 'text/plain; charset=utf-8' }],
          body: { size: 18, data: 'U2VjcmV0IGJvZHkgdGV4dA==' },
        },
      ],
    },
  };
  return (async (input: unknown) => {
    const url = String(input);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
    if (url.endsWith('/users/me/watch')) return json({ historyId: '100', expiration: String(E2E_NOW + 7 * 86400_000) });
    if (url.endsWith('/users/me/stop')) return json({});
    if (url.includes('/users/me/history')) {
      const start = new URL(url).searchParams.get('startHistoryId');
      if (start === '99') {
        return json({ history: [{ id: '100', messagesAdded: [{ message: { id: 'msg-1' } }] }], historyId: '100' });
      }
      return json({ history: [], historyId: '100' });
    }
    if (url.includes('/users/me/messages?')) return json({ messages: [{ id: 'msg-1' }] });
    if (url.endsWith('/users/me/profile')) return json({ historyId: '100', messagesTotal: 1 });
    if (url.includes('/users/me/messages/msg-1')) return json(message);
    return json({ error: 'not found' }, 404);
  }) as typeof fetch;
}

class FakeStorage {
  private readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    return this.map.get(key) as T | undefined;
  }
  async put(key: string, value: unknown): Promise<void> {
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(): Promise<void> {}
  async getAlarm(): Promise<number | null> {
    return null;
  }
}

async function encryptedE2eSetup() {
  const server = await makeServerKeyPair();
  const stores: MemoryStores = createMemoryStores();
  const doEnv: CoordinatorEnv = {
    CM_TENANT_ID: TENANT,
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_OPERATOR_KEY: 'operator-secret',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    CM_INGESTION_ENABLED: 'true',
    CM_COLLATE_FLOOR_SECONDS: '0',
    CM_STREAM_PRIVATE_KEY: server.privateB64,
    CM_STREAM_PUBLIC_KEY: server.publicB64,
    __test: { stores, oauthHttp, gmailFetch: gmailFetchWithBody() },
  };
  const instances = new Map<string, AccountSyncDO>();
  const namespace = {
    idFromName(name: string) {
      return { name };
    },
    get(id: { name: string }) {
      let instance = instances.get(id.name);
      if (!instance) {
        const state = { id, storage: new FakeStorage() } as never;
        instance = new AccountSyncDO(state, doEnv);
        instances.set(id.name, instance);
      }
      const bound = instance;
      return {
        async fetch(input: string, init?: RequestInit): Promise<Response> {
          return bound.fetch(new Request(input, init));
        },
      };
    },
  };
  const env: CollectorEnv = { ...doEnv, ACCOUNT_SYNC: namespace as never };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    oauthHttp,
    knownEmails: [EMAIL],
  });
  const { key: readerKey } = await issueReaderKey(stores.readerKeyStore, TENANT, 'test-reader');

  // Bind the account and run the initial pull into the cache.
  const invite = await new InviteCodec(KEK).issue(EMAIL, TENANT);
  const start = await handlers.fetch(
    new Request(`https://collector.example.com/connect/start?invite=${encodeURIComponent(invite)}`),
    env,
  );
  expect(start.status).toBe(302);
  const state = new URL(start.headers.get('location') as string).searchParams.get('state') as string;
  const callback = await handlers.fetch(
    new Request(`https://collector.example.com/oauth/callback?code=code-1&state=${encodeURIComponent(state)}`),
    env,
  );
  expect(callback.status).toBe(200);
  const page = await callback.text();
  const confirmToken = /name="confirmToken" value="([^"]+)"/.exec(page)?.[1] as string;
  const form = new FormData();
  form.set('accountId', SUB);
  form.set('confirmToken', confirmToken);
  form.set('sharedAccount', 'no');
  const confirm = await handlers.fetch(
    new Request('https://collector.example.com/connect/confirm', { method: 'POST', body: form }),
    env,
  );
  expect(confirm.status).toBe(200);
  const instance = instances.get(`${TENANT}:${SUB}`);
  if (!instance) throw new Error('account Object was not created by the bind');
  await instance.alarm();

  const authenticate = async () => {
    const res = await handlers.fetch(
      new Request('https://collector.example.com/authenticate', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${readerKey}` },
        body: JSON.stringify({}),
      }),
      env,
    );
    expect(res.status).toBe(200);
    return (await res.json()) as {
      clientId: string;
      clientToken: string;
      sessionId: string;
      serverPublicKey: string | null;
    };
  };
  const call = (path: string, auth: { clientId: string; clientToken: string }, body: unknown) =>
    handlers.fetch(
      new Request(`https://collector.example.com${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${auth.clientToken}` },
        body: JSON.stringify(body),
      }),
      env,
    );
  return { server, handlers, env, authenticate, call };
}

describe('encrypted reads end to end (§11.2)', () => {
  it('encrypted /read round-trips: envelope clear, body sealed, restore byte-identical to the plain answer', async () => {
    const ctx = await encryptedE2eSetup();
    const auth = await ctx.authenticate();
    // The authenticate response vouches for the deposited pair.
    expect(auth.serverPublicKey).toBe(ctx.server.publicB64);

    const plainRes = await ctx.call('/read', auth, { feed: 'mail', accountId: SUB, clientId: auth.clientId });
    expect(plainRes.status).toBe(200);
    const plain = (await plainRes.json()) as { kind: string; items: CachedItem[] };
    expect(plain.items).toHaveLength(1);
    expect(JSON.stringify(plain.items)).toContain('U2VjcmV0IGJvZHkgdGV4dA==');

    const client = await makeClientKeyPair();
    const sealedRes = await ctx.call('/read', auth, {
      feed: 'mail',
      accountId: SUB,
      clientId: auth.clientId,
      encrypt: true,
      clientPublicKey: client.publicB64,
    });
    expect(sealedRes.status).toBe(200);
    const sealedText = await sealedRes.text();
    // Envelope clear, body gone from the wire.
    expect(sealedText).toContain('Sealed hello');
    expect(sealedText).toContain('"sealedBody"');
    expect(sealedText).not.toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    const sealed = JSON.parse(sealedText) as { kind: string; items: CachedItem[] };
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      ctx.server.publicB64,
      auth.clientId,
      SUB,
      'mail',
    );
    const restored = await restoreItem(sealed.items[0] as CachedItem, key);
    expect(JSON.stringify(restored)).toBe(JSON.stringify(plain.items[0]));
  });

  it('encrypted stream round-trips on the stored pair: item bodies sealed, restore byte-identical', async () => {
    const ctx = await encryptedE2eSetup();
    const auth = await ctx.authenticate();
    const client = await makeClientKeyPair();
    const res = await ctx.call('/read/stream', auth, {
      feed: 'mail',
      accountId: SUB,
      since: 0,
      clientId: auth.clientId,
      encrypt: true,
      clientPublicKey: client.publicB64,
    });
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(text).not.toContain('key-exchange');
    expect(text).not.toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    const events = parseSse(text);
    const itemEvent = events.find((e) => e.event === 'item');
    expect(itemEvent).toBeDefined();
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      ctx.server.publicB64,
      auth.clientId,
      SUB,
      'mail',
    );
    const restored = await restoreItem(itemEvent!.data as unknown as CachedItem, key);
    expect(JSON.stringify(restored)).toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    expect(JSON.stringify(restored)).toContain('Sealed hello');
  });
});
