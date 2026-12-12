import { describe, expect, it } from 'vitest';
import { base64UrlDecode, base64UrlEncode, hmacSha256, sha256Hex } from '../src/auth/crypto.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import {
  createStreamEncryption,
  validateClientPublicKey,
  type StreamEncryption,
} from '../src/core/stream-encrypt.js';
import { streamReadResponse } from '../src/core/stream-response.js';
import { projectThinItem } from '../src/core/thin.js';
import type { CachedItem } from '../src/core/types.js';
import type { CollectorConfig } from '../src/host/config.js';
import { handleReadStream } from '../src/host/reader.js';
import { issueReaderKey, MemoryReaderKeyStore } from '../src/host/reader-keys.js';
import { makeItem, NOW } from './helpers.js';

/**
 * The consumer side of the §11.1 encryption handshake, implemented
 * here from the documented construction alone (context string,
 * HKDF salt/info, transcript) — the tests prove a consumer that
 * knows the spec and holds a reader token can verify and open what
 * the server seals, and nothing else can.
 */
const subtle = crypto.subtle;
const ACCOUNT = 'sub-123';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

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

/** The consumer's half of the agreement: ECDH + HKDF, from the spec text. */
async function clientContentKey(
  clientPrivate: CryptoKey,
  clientPublicBytes: Uint8Array,
  workerPublicB64: string,
  accountId: string,
  feed: string,
): Promise<CryptoKey> {
  const workerPublicBytes = base64UrlDecode(workerPublicB64);
  const workerKey = await subtle.importKey(
    'raw',
    workerPublicBytes as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const params = { name: 'ECDH', public: workerKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
  const shared = new Uint8Array(await subtle.deriveBits(params, clientPrivate, 256));
  const salt = new Uint8Array(
    await subtle.digest(
      'SHA-256',
      new Uint8Array([...clientPublicBytes, ...workerPublicBytes]),
    ),
  );
  const hkdfKey = await subtle.importKey('raw', shared as BufferSource, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: new TextEncoder().encode(`cm-stream-encrypt/v1\n${accountId}\n${feed}`),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}

/** Verify the key-exchange auth tag the way a token-holding consumer does. */
async function verifyAuthTag(
  token: string,
  keyExchange: Record<string, unknown>,
  clientPublicB64: string,
  accountId: string,
  feed: string,
): Promise<boolean> {
  const keyBytes = hexToBytes(await sha256Hex(token));
  const transcript = [
    'cm-stream-encrypt/v1',
    clientPublicB64,
    keyExchange.publicKey as string,
    accountId,
    feed,
  ].join('\n');
  const expected = await hmacSha256(keyBytes, transcript);
  return base64UrlEncode(expected) === keyExchange.authTag;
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
    let root = payload.payload as Record<string, unknown>;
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
  const store = new MemoryReaderKeyStore();
  const { key: token, record } = await issueReaderKey(store, 'andrew', 'stream-consumer');
  const client = await makeClientKeyPair();
  const encryption = await createStreamEncryption({
    clientPublicKey: client.publicBytes,
    accountId: ACCOUNT,
    feed,
    readerKeyHash: record.keyHash,
  });
  return { token, record, client, encryption };
}

describe('stream encryption — handshake (§11.1)', () => {
  it('handshake round-trip: headers stream in the clear, bodies stay sealed, and the consumer restores the exact original item', async () => {
    const { client, encryption } = await setupEncryption('mail');
    const original = sealedMailItem();
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(original);
        return { watermark: original.sourceUpdatedAt };
      },
      { encryption },
    );
    const text = await res.text();

    // The key-exchange event opens the stream.
    const events = parseSse(text);
    expect(events[0]?.event).toBe('key-exchange');
    expect(events[1]?.event).toBe('item');
    expect(events[2]?.event).toBe('done');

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

    // The consumer derives and restores — byte-identical to the original.
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'mail',
    );
    const wireItem = (events[1] as SseEvent).data as unknown as CachedItem;
    const restored = await restoreItem(wireItem, key);
    expect(JSON.stringify(restored)).toBe(JSON.stringify(original));
  });

  it('the key-exchange event carries only the public key and the auth tag — and the tag verifies against the reader token', async () => {
    const { token, client, encryption } = await setupEncryption('mail');
    const res = streamReadResponse(async () => ({ watermark: 0 }), { encryption });
    const events = parseSse(await res.text());
    const keyExchange = (events[0] as SseEvent).data;
    expect(Object.keys(keyExchange).sort()).toEqual(['authTag', 'kind', 'publicKey']);
    expect(keyExchange.kind).toBe('key-exchange');
    // The public key is a public value: a 65-byte uncompressed point.
    expect(base64UrlDecode(keyExchange.publicKey as string)).toHaveLength(65);
    // The tag verifies for the token the key was issued to…
    await expect(
      verifyAuthTag(token, keyExchange, client.publicB64, ACCOUNT, 'mail'),
    ).resolves.toBe(true);
    // …and not for any other token.
    const { key: otherToken } = await issueReaderKey(new MemoryReaderKeyStore(), 'andrew', 'other');
    await expect(
      verifyAuthTag(otherToken, keyExchange, client.publicB64, ACCOUNT, 'mail'),
    ).resolves.toBe(false);
  });

  it('calendar: scheduling envelope in the clear, description and attendees sealed, restored exactly', async () => {
    const { client, encryption } = await setupEncryption('calendar');
    const original = sealedCalendarItem();
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(original);
        return { watermark: original.sourceUpdatedAt };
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
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'calendar',
    );
    const restored = await restoreItem((events[1] as SseEvent).data as unknown as CachedItem, key);
    expect(JSON.stringify(restored)).toBe(JSON.stringify(original));
  });

  it('tampered body ciphertext fails GCM authentication — an error, never garbled plaintext', async () => {
    const { client, encryption } = await setupEncryption('mail');
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(sealedMailItem());
        return { watermark: NOW - 100 };
      },
      { encryption },
    );
    const events = parseSse(await res.text());
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'mail',
    );
    const wireItem = (events[1] as SseEvent).data as unknown as CachedItem;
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

  it('fresh stream, fresh keys: one stream’s bodies do not open under another stream’s key', async () => {
    const first = await setupEncryption('mail');
    const second = await setupEncryption('mail');
    expect(second.encryption.workerPublicKey).not.toBe(first.encryption.workerPublicKey);

    const res = streamReadResponse(
      async (sink) => {
        await sink.item(sealedMailItem());
        return { watermark: NOW - 100 };
      },
      { encryption: second.encryption },
    );
    const events = parseSse(await res.text());
    const wireItem = (events[1] as SseEvent).data as unknown as CachedItem;
    const payload = wireItem.payload as Record<string, unknown>;
    const envelope = payload.sealedBody as { nonce: string; ciphertext: string };

    // The FIRST stream's consumer key cannot open the second stream's body.
    const wrongKey = await clientContentKey(
      first.client.pair.privateKey,
      first.client.publicBytes,
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'mail',
    );
    await expect(openEnvelope(wrongKey, envelope)).rejects.toThrow();
    // Its own key can.
    const rightKey = await clientContentKey(
      second.client.pair.privateKey,
      second.client.publicBytes,
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'mail',
    );
    await expect(openEnvelope(rightKey, envelope)).resolves.toBeDefined();
  });

  it('encrypt + follow: an item pushed after caught-up is sealed too and restores', async () => {
    const { client, encryption } = await setupEncryption('mail');
    const first = sealedMailItem();
    const second = { ...sealedMailItem(), id: 'm2', sourceUpdatedAt: NOW - 50 };
    (second.payload as Record<string, unknown>).id = 'm2';
    const res = streamReadResponse(
      async (sink) => {
        await sink.item(first);
        await sink.caughtUp?.(first.sourceUpdatedAt);
        await sink.item(second);
        await sink.reconnect?.(second.sourceUpdatedAt);
        return { watermark: second.sourceUpdatedAt, outcome: 'reconnect' as const };
      },
      { encryption },
    );
    const text = await res.text();
    expect(text).not.toContain('U2VjcmV0IGJvZHkgdGV4dA==');
    const events = parseSse(text);
    expect(events.map((e) => e.event)).toEqual(['key-exchange', 'item', 'caught-up', 'item', 'reconnect']);
    const key = await clientContentKey(
      client.pair.privateKey,
      client.publicBytes,
      (events[0] as SseEvent).data.publicKey as string,
      ACCOUNT,
      'mail',
    );
    const restoredSecond = await restoreItem(
      (events[3] as SseEvent).data as unknown as CachedItem,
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
        return { watermark: thin.sourceUpdatedAt };
      },
      { encryption },
    );
    const text = await res.text();
    const events = parseSse(text);
    const wireItem = (events[1] as SseEvent).data as unknown as CachedItem;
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
});

// ---------------------------------------------------------------------------
// The reader layer: the 400 discipline and the forwarding shape.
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

const SSE_BODY = 'event: done\ndata: {"kind":"done","watermark":5}\n\n';

function streamRequest(key: string, body: unknown): Request {
  return new Request('https://collector.invalid/read/stream', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    body: JSON.stringify(body),
  });
}

describe('handleReadStream — encryption opt-in (§11.1)', () => {
  async function setup(accountStub: unknown) {
    const store = new MemoryReaderKeyStore();
    const { key, record } = await issueReaderKey(store, TENANT, 'digest');
    return {
      key,
      record,
      deps: { cfg: cfg(), readerKeyStore: store, tenantIds: [TENANT], accountStub },
    };
  }

  it('encrypt: true with a missing public key is a plain 400 before any stream opens', async () => {
    let stubCalled = false;
    const { key, deps } = await setup(() => ({
      async fetch() {
        stubCalled = true;
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    }));
    const res = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 0, encrypt: true }),
      deps as never,
    );
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toEqual({ kind: 'error', code: 'BAD_REQUEST' });
    expect(stubCalled).toBe(false);
  });

  it('encrypt: true with a malformed public key is a plain 400 before any stream opens', async () => {
    let stubCalled = false;
    const { key, deps } = await setup(() => ({
      async fetch() {
        stubCalled = true;
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    }));
    for (const bad of ['garbage', base64UrlEncode(new Uint8Array(10).fill(3))]) {
      const res = await handleReadStream(
        streamRequest(key, {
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

  it('forwards the handshake fields to the account Object only when encryption is asked for', async () => {
    const seen: { body: unknown }[] = [];
    const capturing = () => ({
      async fetch(_input: string, init?: RequestInit) {
        seen.push({ body: JSON.parse(String(init?.body ?? '{}')) });
        return new Response(SSE_BODY, { headers: { 'content-type': 'text/event-stream' } });
      },
    });
    const { key, record, deps } = await setup(capturing);
    const client = await makeClientKeyPair();

    const plain = await handleReadStream(
      streamRequest(key, { feed: 'mail', accountId: 'sub-1', since: 5 }),
      deps as never,
    );
    expect(plain.status).toBe(200);
    await plain.text();
    expect(seen[0]?.body).toEqual({ feed: 'mail', since: 5 });

    const sealed = await handleReadStream(
      streamRequest(key, {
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
      readerKeyHash: record.keyHash,
    });
  });

  it('without encrypt, the stream is byte-identical to the unencrypted framing', async () => {
    const res = streamReadResponse(async (sink) => {
      await sink.item(makeItem('mail', { id: 'm1', sourceUpdatedAt: 111 }));
      return { watermark: 111 };
    });
    const text = await res.text();
    const item = makeItem('mail', { id: 'm1', sourceUpdatedAt: 111 });
    expect(text).toBe(
      `event: item\nid: 111\ndata: ${JSON.stringify(item)}\n\n` +
        'event: done\ndata: {"kind":"done","watermark":111}\n\n',
    );
    expect(text).not.toContain('key-exchange');
  });
});
