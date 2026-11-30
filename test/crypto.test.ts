import { describe, expect, it } from 'vitest';
import {
  base64UrlDecode,
  base64UrlEncode,
  generateDek,
  hkdfSha256,
  importKek,
  openText,
  sealText,
  sha256Hex,
  timingSafeEqual,
  unwrapDek,
  wrapDek,
} from '../src/auth/crypto.js';

const KEK_A = new Uint8Array(32).fill(7);
const KEK_B = new Uint8Array(32).fill(9);

describe('crypto primitives', () => {
  it('base64url round-trips arbitrary bytes', () => {
    const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
    expect(base64UrlDecode(base64UrlEncode(bytes))).toEqual(bytes);
  });

  it('wrap/unwrap DEK round-trips under the same KEK', async () => {
    const kek = await importKek(KEK_A);
    const dek = generateDek();
    const wrapped = await wrapDek(kek, dek);
    expect(wrapped).not.toEqual(dek);
    expect(await unwrapDek(kek, wrapped)).toEqual(dek);
  });

  it('unwrap with the wrong KEK fails (crypto-shredding depends on it)', async () => {
    const wrapped = await wrapDek(await importKek(KEK_A), generateDek());
    await expect(unwrapDek(await importKek(KEK_B), wrapped)).rejects.toThrow();
  });

  it('seal/open round-trips text; tampered ciphertext fails', async () => {
    const dek = generateDek();
    const sealed = await sealText(dek, 'refresh-token-value');
    expect(sealed.ciphertext).not.toContain('refresh-token-value');
    await expect(openText(dek, sealed)).resolves.toBe('refresh-token-value');
    const tampered = { ciphertext: sealed.ciphertext.slice(0, -2) + 'AA', iv: sealed.iv };
    await expect(openText(dek, tampered)).rejects.toThrow();
  });

  it('HKDF is deterministic per info string and differs across infos', async () => {
    const a1 = await hkdfSha256(KEK_A, 'catchment-mirror/invite-v1');
    const a2 = await hkdfSha256(KEK_A, 'catchment-mirror/invite-v1');
    const b = await hkdfSha256(KEK_A, 'catchment-mirror/other');
    expect(a1).toEqual(a2);
    expect(a1).not.toEqual(b);
  });

  it('sha256Hex and timingSafeEqual behave', async () => {
    await expect(sha256Hex('abc')).resolves.toMatch(/^[0-9a-f]{64}$/);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2, 3]))).toBe(false);
  });
});
