/**
 * Cryptographic primitives for token custody (spec §14.1), built on
 * WebCrypto only — no dependencies, available identically in Workers
 * and in Node 20+ for tests.
 *
 * The envelope scheme: a per-tenant data-encryption key (DEK, raw
 * AES-256) encrypts refresh tokens with AES-256-GCM. The DEK itself
 * is wrapped with the key-encryption key (KEK) using AES-KW. The KEK
 * lives outside the store, as an operator-side Worker secret
 * (CM_TOKEN_KEK), and never touches the store: only wrapped DEKs and
 * ciphertext are persisted.
 */

const subtle = crypto.subtle;

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(text: string): Uint8Array {
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Standard base64 (the KEK secret slot is deposited in this form). */
export function base64Decode(text: string): Uint8Array {
  const bin = atob(text.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmacSha256(keyBytes: Uint8Array, data: string): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', keyBytes as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, [
    'sign',
    'verify',
  ]);
  return new Uint8Array(await subtle.sign('HMAC', key, new TextEncoder().encode(data)));
}

/** HKDF-SHA256 key derivation (used to derive purpose keys from the KEK). */
export async function hkdfSha256(
  ikm: Uint8Array,
  info: string,
  lengthBytes = 32,
): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', ikm as BufferSource, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: new TextEncoder().encode(info),
    },
    key,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

/** Constant-time equality for byte arrays (invite/state comparisons). */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

// --- Envelope encryption -------------------------------------------------

export const DEK_BYTES = 32;
export const GCM_IV_BYTES = 12;

/** Import a KEK from its raw bytes (must be 16/24/32 bytes for AES-KW). */
export async function importKek(kekBytes: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey('raw', kekBytes as BufferSource, { name: 'AES-KW' }, false, ['wrapKey', 'unwrapKey']);
}

/** Generate a fresh per-tenant DEK (raw bytes). */
export function generateDek(): Uint8Array {
  return randomBytes(DEK_BYTES);
}

async function importDek(dekBytes: Uint8Array): Promise<CryptoKey> {
  return subtle.importKey('raw', dekBytes as BufferSource, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** Wrap a DEK under the KEK. Returns the wrapped bytes (persist these). */
export async function wrapDek(kek: CryptoKey, dekBytes: Uint8Array): Promise<Uint8Array> {
  const dekKey = await subtle.importKey('raw', dekBytes as BufferSource, { name: 'AES-GCM' }, true, [
    'encrypt',
    'decrypt',
  ]);
  return new Uint8Array(await subtle.wrapKey('raw', dekKey, kek, { name: 'AES-KW' }));
}

/** Unwrap a DEK with the KEK. Throws if the KEK does not match. */
export async function unwrapDek(kek: CryptoKey, wrapped: Uint8Array): Promise<Uint8Array> {
  const dekKey = await subtle.unwrapKey(
    'raw',
    wrapped as BufferSource,
    kek,
    { name: 'AES-KW' },
    { name: 'AES-GCM' },
    true,
    ['encrypt', 'decrypt'],
  );
  return new Uint8Array((await subtle.exportKey('raw', dekKey)) as ArrayBuffer);
}

export interface SealedText {
  /** base64url AES-256-GCM ciphertext. */
  ciphertext: string;
  /** base64url GCM IV. */
  iv: string;
}

/** Encrypt UTF-8 text under a DEK. */
export async function sealText(dekBytes: Uint8Array, plaintext: string): Promise<SealedText> {
  const key = await importDek(dekBytes);
  const iv = randomBytes(GCM_IV_BYTES);
  const ct = await subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    new TextEncoder().encode(plaintext),
  );
  return { ciphertext: base64UrlEncode(new Uint8Array(ct)), iv: base64UrlEncode(iv) };
}

/** Decrypt a SealedText under a DEK. Throws on tamper or wrong key. */
export async function openText(dekBytes: Uint8Array, sealed: SealedText): Promise<string> {
  const key = await importDek(dekBytes);
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: base64UrlDecode(sealed.iv) as BufferSource },
    key,
    base64UrlDecode(sealed.ciphertext) as BufferSource,
  );
  return new TextDecoder().decode(pt);
}
