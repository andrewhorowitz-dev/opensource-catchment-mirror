/**
 * Opt-in payload encryption for the read API (§11.2, Dec 12, 2026)
 * — the token-first model Andrew settled: a consumer's only
 * long-lived secret is its reader credential, and that credential
 * is presented exactly once, to POST /authenticate. The
 * authenticate response returns the service public key alongside
 * the short-lived client token; that authenticated response is
 * what vouches for the public key — there is no in-band handshake
 * and no authentication tag (the per-stream construction of the
 * first §11.1 build is replaced by this one).
 *
 * The shape:
 *
 *   - The service's key pair is STORED, not per-request: the
 *     private half lives in the CM_STREAM_PRIVATE_KEY secret slot,
 *     the public half in CM_STREAM_PUBLIC_KEY, deposited by the
 *     operator at deploy time. The public key is the raw
 *     uncompressed P-256 point (65 bytes), the private key its
 *     PKCS#8 DER — both base64url. loadReadKeyPair validates the
 *     deposit (both halves parse, and they correspond); a missing
 *     or malformed pair is simply "no pair": plain reads are
 *     unaffected, and an encrypted request is refused outright —
 *     never silently downgraded to cleartext.
 *   - Encryption is a property of the REQUEST, on both data
 *     routes: `encrypt: true` plus the consumer's ephemeral ECDH
 *     (P-256) public key seals the response — the /read JSON
 *     answer and the stream alike. A missing or malformed client
 *     key is a plain 400 before anything is served.
 *   - Key agreement: client ephemeral × the server's STORED
 *     public key, via ECDH; the content key by HKDF-SHA256 — the
 *     salt is SHA-256 over the two public keys concatenated
 *     (client first), the info binds the context string, the
 *     clientId, the account, and the feed. AES-256-GCM. The
 *     content key is derived fresh per request from the client's
 *     ephemeral key, so one request's key reveals nothing about
 *     another's; rotating the stored pair is an operator action
 *     that changes only future agreements.
 *   - ENVELOPE CLEAR, BODY SEALED (Andrew's refinement, Dec 12,
 *     2026). Only an item's body is sealed; its envelope crosses
 *     in the clear, byte-identical to the unencrypted response, so
 *     consumers can route, filter, and triage without decrypting —
 *     bodies stay sealed until a consumer actually needs content.
 *     For mail: the envelope is the item envelope plus, from the
 *     payload, the headers, snippet, labelIds, and message
 *     metadata; every MIME part's body object that carries `data`
 *     is lifted out and sealed as one JSON structure under a
 *     single { nonce, ciphertext } envelope (base64url) at
 *     payload.sealedBody, each lifted body replaced in place by a
 *     { size?, sealed: true } marker. For calendar: summary, start,
 *     end, location, and status stay clear; description and
 *     attendees are sealed the same way under
 *     payload.sealedContent, their values replaced in place by a
 *     { sealed: true } marker. Restoring is exact: decryption
 *     returns the item byte-identical to its unencrypted form.
 *     Thin projection runs first when both options are on — a thin
 *     mail item carries no body at all, so there is nothing further
 *     to seal and it crosses unchanged. Feeds without a defined
 *     body split (tasks, notes) cross as in plain mode under
 *     encrypt. Every sealed envelope gets a fresh random 96-bit
 *     nonce; nonces never repeat under a request's key. Stream
 *     control events (caught-up, done, reconnect, closing, error,
 *     keepalives) stay plaintext: they carry no content, only
 *     positions and signals.
 *
 * Key hygiene: the stored private key is imported as a
 * non-extractable WebCrypto key (the correspondence check is the
 * one extractable moment, at load), and derived content keys are
 * non-extractable keys held only in the request's closure. Key and
 * token material is never logged, never persisted by this module,
 * and never appears in any response or error. All primitives are
 * WebCrypto (crypto.subtle) — platform API, no dependencies.
 */

import { base64UrlDecode, base64UrlEncode, randomBytes } from '../auth/crypto.js';
import type { AccountId, CachedItem, FeedId } from './types.js';

const subtle = crypto.subtle;

/** The key-agreement context string; versioned so the construction can evolve. */
export const READ_ENCRYPT_CONTEXT = 'cm-read-encrypt/v1';

/** AES-GCM nonce size: 96 bits, fresh random per sealed envelope. */
export const READ_ENCRYPT_NONCE_BYTES = 12;

const P256_POINT_BYTES = 65; // uncompressed point: 0x04 || X(32) || Y(32)

/**
 * Validate a consumer-supplied ephemeral public key: base64url of
 * an uncompressed P-256 point that WebCrypto accepts as an ECDH
 * key. Returns the raw point bytes, or undefined for anything
 * missing or malformed — the caller refuses with a plain 400
 * before anything is served.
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

/** The service's stored read-encryption key pair, validated at load. */
export interface ReadKeyPair {
  /** The public half as deposited: base64url raw uncompressed P-256 point. */
  publicKeyB64: string;
  /** The public half's raw point bytes (the HKDF salt input). */
  publicKeyBytes: Uint8Array;
  /** The private half: a non-extractable ECDH key, deriveBits only. */
  privateKey: CryptoKey;
}

/**
 * Load and validate the deposited key pair from the two secret
 * slots. Returns undefined for ANY defect — a slot absent, a value
 * that does not decode or parse, or halves that do not correspond:
 * "no pair" is one state, and the request layer fails encrypted
 * requests closed on it. The correspondence check exports the
 * private key's JWK once, at load, to rebuild its public point;
 * the key the pair hands out is re-imported non-extractable.
 */
export async function loadReadKeyPair(
  privateKeyB64: string | undefined,
  publicKeyB64: string | undefined,
): Promise<ReadKeyPair | undefined> {
  if (!privateKeyB64 || !publicKeyB64) return undefined;
  try {
    const publicKeyBytes = base64UrlDecode(publicKeyB64);
    if (publicKeyBytes.length !== P256_POINT_BYTES || publicKeyBytes[0] !== 0x04) return undefined;
    // The public half must be a real point on the curve.
    await subtle.importKey(
      'raw',
      publicKeyBytes as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const pkcs8 = base64UrlDecode(privateKeyB64);
    const probe = await subtle.importKey(
      'pkcs8',
      pkcs8 as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    );
    const jwk = (await subtle.exportKey('jwk', probe)) as JsonWebKey;
    if (!jwk.x || !jwk.y) return undefined;
    const derivedPoint = new Uint8Array(P256_POINT_BYTES);
    derivedPoint[0] = 0x04;
    derivedPoint.set(base64UrlDecode(jwk.x), 1);
    derivedPoint.set(base64UrlDecode(jwk.y), 33);
    if (!derivedPoint.every((b, i) => b === publicKeyBytes[i])) return undefined;
    const privateKey = await subtle.importKey(
      'pkcs8',
      pkcs8 as BufferSource,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );
    return { publicKeyB64: base64UrlEncode(publicKeyBytes), publicKeyBytes, privateKey };
  } catch {
    return undefined;
  }
}

/** The HKDF info binding: context, client, account, feed. */
function hkdfInfo(clientId: string, accountId: AccountId, feed: FeedId): Uint8Array {
  return new TextEncoder().encode([READ_ENCRYPT_CONTEXT, clientId, accountId, feed].join('\n'));
}

/** One request's encryption state: the sealer for its items. */
export interface ReadEncryption {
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
 * Run the server side of one request's key agreement: ECDH of the
 * stored private key against the consumer's ephemeral public key,
 * HKDF-SHA256 to the AES-256-GCM content key.
 *
 * `clientPublicKey` must already have passed
 * validateClientPublicKey. Throws on any cryptographic failure —
 * the caller turns that into the plain pre-response refusal.
 */
export async function createReadEncryption(args: {
  keyPair: ReadKeyPair;
  clientPublicKey: Uint8Array;
  clientId: string;
  accountId: AccountId;
  feed: FeedId;
}): Promise<ReadEncryption> {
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
  const sharedSecret = new Uint8Array(
    await subtle.deriveBits(ecdhParams, args.keyPair.privateKey, 256),
  );

  // HKDF-SHA256: salt binds both public keys (hashed), info binds
  // the context, the client, the account, and the feed.
  const salt = new Uint8Array(
    await subtle.digest(
      'SHA-256',
      new Uint8Array([...args.clientPublicKey, ...args.keyPair.publicKeyBytes]),
    ),
  );
  const hkdfKey = await subtle.importKey('raw', sharedSecret as BufferSource, 'HKDF', false, [
    'deriveKey',
  ]);
  const contentKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt as BufferSource,
      info: hkdfInfo(args.clientId, args.accountId, args.feed) as BufferSource,
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  /** AES-256-GCM-seal one JSON structure into its {nonce, ciphertext} envelope. */
  const sealJson = async (value: unknown): Promise<{ nonce: string; ciphertext: string }> => {
    const nonce = randomBytes(READ_ENCRYPT_NONCE_BYTES);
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
