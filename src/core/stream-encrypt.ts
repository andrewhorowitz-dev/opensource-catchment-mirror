/**
 * Opt-in payload encryption for the streaming read (§11.1, Dec 12,
 * 2026) — the handshake model Andrew chose: a consumer's only
 * long-lived secret stays its reader token. There is no pre-shared
 * content secret and no separate handshake endpoint; the key
 * agreement rides the stream connection itself.
 *
 * The shape:
 *
 *   - The request carries `encrypt: true` and the consumer's
 *     ephemeral ECDH (P-256) public key (base64url, uncompressed
 *     point). A missing or malformed key is a plain 400 before the
 *     stream opens — the option never degrades silently to cleartext.
 *   - The Worker generates its own ephemeral P-256 key pair per
 *     stream. Its first event is `key-exchange`, carrying the
 *     Worker's public key and an authentication tag (below) — public
 *     values only, plaintext by design.
 *   - Both sides derive the shared secret by ECDH, then the content
 *     key by HKDF-SHA256: the salt is SHA-256 over the two public
 *     keys concatenated (client first), the info binds the context
 *     string, the account, and the feed. The content key is
 *     AES-256-GCM.
 *   - ENVELOPE CLEAR, BODY SEALED (Andrew's refinement, Dec 12,
 *     2026). Only an item's body is sealed; its envelope streams in
 *     the clear, byte-identical to the unencrypted stream, so
 *     consumers can route, filter, and triage without decrypting —
 *     bodies stay sealed until a consumer actually needs content.
 *     For mail: the envelope is the item envelope plus, from the
 *     payload, the headers, snippet, labelIds, and message metadata;
 *     every MIME part's body object that carries `data` is lifted
 *     out and sealed as one JSON structure under a single
 *     { nonce, ciphertext } envelope (base64url) at
 *     payload.sealedBody, each lifted body replaced in place by a
 *     { size?, sealed: true } marker. For calendar: summary, start,
 *     end, location, and status stay clear; description and
 *     attendees are sealed the same way under
 *     payload.sealedContent, their values replaced in place by a
 *     { sealed: true } marker. Restoring is exact: decryption
 *     returns the item byte-identical to its unencrypted form. Thin
 *     projection runs first when both options are on — a thin mail
 *     item carries no body at all, so there is nothing further to
 *     seal and it crosses unchanged. Feeds without a defined body
 *     split (tasks, notes) stream as in plain mode under encrypt.
 *     Every sealed envelope gets a fresh random 96-bit nonce;
 *     nonces never repeat under a stream's key. Control events
 *     (key-exchange, caught-up, done, reconnect, closing, error,
 *     keepalives) stay plaintext: they carry no content, only
 *     positions and signals.
 *   - Follow mode: the key lives for that stream's lifetime. A
 *     reconnect runs a fresh handshake with fresh ephemeral keys on
 *     both sides — forward secrecy in the small: one stream's key
 *     reveals nothing about any other stream's.
 *
 * Authentication binding. Reader keys are stored only as SHA-256
 * hashes (§14.5) — the raw token is never available server-side, so
 * no binding keyed by the raw token exists to be built. The
 * strongest binding that storage allows is built instead: the
 * key-exchange event's `authTag` is HMAC-SHA256 over the handshake
 * transcript (context, both public keys, account, feed), keyed by
 * the raw bytes of the reader key's stored SHA-256 hash. A consumer
 * holding the token computes SHA-256(token) itself and verifies the
 * tag, proving the endpoint it is agreeing with holds that reader's
 * key record — a stranger who somehow obtained a stream could not
 * mint the tag, and a handshake substituted mid-flight would not
 * verify. (Consumers that reach the API through a credential
 * surrogate and never hold their token cannot verify the tag; the
 * content key agreement is unaffected.)
 *
 * Key hygiene: ephemeral private keys and derived content keys live
 * only as non-extractable WebCrypto keys in the stream's closure.
 * They are never logged, never persisted, and never appear in any
 * event or error. All primitives are WebCrypto (crypto.subtle) —
 * platform API, no dependencies.
 */

import { base64UrlDecode, base64UrlEncode, hmacSha256, randomBytes } from '../auth/crypto.js';
import type { AccountId, CachedItem, FeedId } from './types.js';

const subtle = crypto.subtle;

/** The handshake context string; versioned so the construction can evolve. */
export const STREAM_ENCRYPT_CONTEXT = 'cm-stream-encrypt/v1';

/** AES-GCM nonce size: 96 bits, fresh random per sealed event. */
export const STREAM_ENCRYPT_NONCE_BYTES = 12;

const P256_POINT_BYTES = 65; // uncompressed point: 0x04 || X(32) || Y(32)

/** Hex (the stored keyHash form) → raw bytes. Undefined on any other shape. */
function keyHashBytes(keyHash: string): Uint8Array | undefined {
  if (!/^[0-9a-f]{64}$/.test(keyHash)) return undefined;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(keyHash.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Validate a consumer-supplied ephemeral public key: base64url of an
 * uncompressed P-256 point that WebCrypto accepts as an ECDH key.
 * Returns the raw point bytes, or undefined for anything missing or
 * malformed — the caller refuses with a plain 400 before any stream
 * opens.
 */
export async function validateClientPublicKey(text: unknown): Promise<Uint8Array | undefined> {
  if (typeof text !== 'string' || text.length === 0) return undefined;
  let bytes: Uint8Array;
  try {
    bytes = base64UrlDecode(text);
  } catch {
    return undefined;
  }
  if (bytes.length !== P256_POINT_BYTES || bytes[0] !== 0x04) return undefined;
  try {
    await subtle.importKey('raw', bytes as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  } catch {
    return undefined;
  }
  return bytes;
}

/** The transcript the authentication tag covers, in order. */
function handshakeTranscript(args: {
  clientPublicKeyB64: string;
  workerPublicKeyB64: string;
  accountId: AccountId;
  feed: FeedId;
}): string {
  return [
    STREAM_ENCRYPT_CONTEXT,
    args.clientPublicKeyB64,
    args.workerPublicKeyB64,
    args.accountId,
    args.feed,
  ].join('\n');
}

/** The HKDF info binding: context, account, feed. */
function hkdfInfo(accountId: AccountId, feed: FeedId): Uint8Array {
  return new TextEncoder().encode([STREAM_ENCRYPT_CONTEXT, accountId, feed].join('\n'));
}

/** One stream's encryption state: the public handshake values + the sealer. */
export interface StreamEncryption {
  /** The Worker's ephemeral public key, base64url (uncompressed point). */
  workerPublicKey: string;
  /** HMAC-SHA256 over the handshake transcript, base64url (see header). */
  authTag: string;
  /**
   * Seal one item's body (already thin-projected when thin is on),
   * envelope clear: returns the item as it crosses the wire. An
   * item with no body content crosses unchanged.
   */
  sealItem(item: CachedItem): Promise<CachedItem>;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** A part's index path from the MIME root: [] is the root part itself. */
type PartPath = number[];

/**
 * Lift every MIME body that carries data out of a mail payload.
 * Returns the sealed-structure entries and mutates `mimeRoot`
 * (already a clone) to replace each lifted body in place with its
 * marker. The entries carry each body object whole, so restoring
 * them at their paths reproduces the payload exactly.
 */
function liftMailBodies(mimeRoot: Record<string, unknown>): { path: PartPath; body: unknown }[] {
  const entries: { path: PartPath; body: unknown }[] = [];
  const walk = (part: Record<string, unknown>, path: PartPath) => {
    const body = asRecord(part.body);
    if (body && typeof body.data === 'string') {
      entries.push({ path, body });
      const marker: Record<string, unknown> = {};
      if (typeof body.size === 'number') marker.size = body.size;
      marker.sealed = true;
      part.body = marker;
    }
    if (Array.isArray(part.parts)) {
      part.parts.forEach((child, i) => {
        const rec = asRecord(child);
        if (rec) walk(rec, [...path, i]);
      });
    }
  };
  walk(mimeRoot, []);
  return entries;
}

/**
 * Run the server side of the handshake for one stream: a fresh
 * ephemeral key pair, ECDH against the consumer's public key,
 * HKDF-SHA256 to the AES-256-GCM content key, and the authentication
 * tag keyed by the reader key's stored hash.
 *
 * `clientPublicKey` must already have passed validateClientPublicKey;
 * `readerKeyHash` is the resolved reader key record's stored hash.
 * Throws on any cryptographic failure — the caller turns that into
 * the plain pre-stream SOMETHING_WORSE refusal.
 */
export async function createStreamEncryption(args: {
  clientPublicKey: Uint8Array;
  accountId: AccountId;
  feed: FeedId;
  readerKeyHash: string;
}): Promise<StreamEncryption> {
  const hashBytes = keyHashBytes(args.readerKeyHash);
  if (!hashBytes) throw new Error('reader key hash unavailable for stream encryption');

  const pair = (await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const workerPublicKeyBytes = new Uint8Array(
    (await subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer,
  );
  const workerPublicKey = base64UrlEncode(workerPublicKeyBytes);
  const clientPublicKeyB64 = base64UrlEncode(args.clientPublicKey);

  const clientKey = await subtle.importKey(
    'raw',
    args.clientPublicKey as BufferSource,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  // The workers-types name the ECDH derive parameter `$public`
  // (their IDL reserves the word); the WebCrypto member every
  // runtime implements is `public`, so the params are built and
  // cast rather than written as a typed literal.
  const ecdhParams = { name: 'ECDH', public: clientKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
  const sharedSecret = new Uint8Array(await subtle.deriveBits(ecdhParams, pair.privateKey, 256));

  // HKDF-SHA256: salt binds both public keys (hashed), info binds
  // the context, the account, and the feed.
  const salt = new Uint8Array(
    await subtle.digest('SHA-256', new Uint8Array([...args.clientPublicKey, ...workerPublicKeyBytes])),
  );
  const hkdfKey = await subtle.importKey('raw', sharedSecret as BufferSource, 'HKDF', false, [
    'deriveKey',
  ]);
  const contentKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: hkdfInfo(args.accountId, args.feed) as BufferSource },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const authTag = base64UrlEncode(
    await hmacSha256(
      hashBytes,
      handshakeTranscript({
        clientPublicKeyB64,
        workerPublicKeyB64: workerPublicKey,
        accountId: args.accountId,
        feed: args.feed,
      }),
    ),
  );

  /** AES-256-GCM-seal one JSON structure into its {nonce, ciphertext} envelope. */
  const sealJson = async (value: unknown): Promise<{ nonce: string; ciphertext: string }> => {
    const nonce = randomBytes(STREAM_ENCRYPT_NONCE_BYTES);
    const ciphertext = await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce as BufferSource },
      contentKey,
      new TextEncoder().encode(JSON.stringify(value)),
    );
    return {
      nonce: base64UrlEncode(nonce),
      ciphertext: base64UrlEncode(new Uint8Array(ciphertext)),
    };
  };

  return {
    workerPublicKey,
    authTag,
    async sealItem(item: CachedItem) {
      const payload = asRecord(item.payload);
      if (!payload) return item;

      if (item.feed === 'mail') {
        const mimeRoot = asRecord(payload.payload);
        if (!mimeRoot) return item; // no MIME tree (thin) — nothing to seal
        const clone = structuredClone(payload);
        const entries = liftMailBodies(asRecord(clone.payload) as Record<string, unknown>);
        if (entries.length === 0) return item;
        clone.sealedBody = await sealJson(entries);
        return { ...item, payload: clone };
      }

      if (item.feed === 'calendar') {
        // A tombstone (§9.2) carries neither field — nothing to seal.
        const sealed: Record<string, unknown> = {};
        if ('description' in payload) sealed.description = payload.description;
        if ('attendees' in payload) sealed.attendees = payload.attendees;
        if (Object.keys(sealed).length === 0) return item;
        const clone = structuredClone(payload);
        if ('description' in sealed) clone.description = { sealed: true };
        if ('attendees' in sealed) clone.attendees = { sealed: true };
        clone.sealedContent = await sealJson(sealed);
        return { ...item, payload: clone };
      }

      // Tasks/notes have no defined body split yet: envelope only
      // exists, so the item crosses as in plain mode (see header).
      return item;
    },
  };
}
