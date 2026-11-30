import { describe, expect, it } from 'vitest';
import {
  MemoryTokenRecordStore,
  MissingSecretError,
  TokenVault,
  type TokenExchanger,
} from '../src/auth/token-vault.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OTHER_KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));

function exchanger(): TokenExchanger & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async refresh(refreshToken: string) {
      calls.push(refreshToken);
      return { accessToken: `at-for-${refreshToken}`, expiresAt: Date.now() + 3600_000 };
    },
  };
}

describe('TokenVault', () => {
  it('stores ciphertext only — the refresh token never appears in the record', async () => {
    const store = new MemoryTokenRecordStore();
    const vault = new TokenVault({ store, kekBase64: KEK, exchanger: exchanger() });
    await vault.putRefreshToken('t1', 'sub-1', 'super-secret-refresh-token');
    const record = await store.getTokenRecord('t1', 'sub-1');
    expect(record).toBeDefined();
    expect(JSON.stringify(record)).not.toContain('super-secret-refresh-token');
    await expect(vault.getRefreshToken('t1', 'sub-1')).resolves.toBe('super-secret-refresh-token');
  });

  it('missing KEK fails with the named slot (CM_TOKEN_KEK), never a generic error', async () => {
    const vault = new TokenVault({ store: new MemoryTokenRecordStore(), exchanger: exchanger() });
    await expect(vault.putRefreshToken('t1', 'sub-1', 'x')).rejects.toBeInstanceOf(MissingSecretError);
    await expect(vault.putRefreshToken('t1', 'sub-1', 'x')).rejects.toThrow(/CM_TOKEN_KEK/);
  });

  it('a short KEK is rejected: the slot must hold exactly 32 bytes (AES-256-KW)', async () => {
    const shortKek = btoa(String.fromCharCode(...new Uint8Array(16).fill(7)));
    const vault = new TokenVault({ store: new MemoryTokenRecordStore(), kekBase64: shortKek, exchanger: exchanger() });
    await expect(vault.putRefreshToken('t1', 'sub-1', 'x')).rejects.toThrow(/exactly 32 bytes/);
  });

  it('a vault with the wrong KEK cannot open stored tokens', async () => {
    const store = new MemoryTokenRecordStore();
    const good = new TokenVault({ store, kekBase64: KEK, exchanger: exchanger() });
    await good.putRefreshToken('t1', 'sub-1', 'tok');
    const wrong = new TokenVault({ store, kekBase64: OTHER_KEK, exchanger: exchanger() });
    await expect(wrong.getRefreshToken('t1', 'sub-1')).rejects.toThrow();
  });

  it('getAccessToken refreshes once and caches inside the margin', async () => {
    const ex = exchanger();
    const vault = new TokenVault({ store: new MemoryTokenRecordStore(), kekBase64: KEK, exchanger: ex });
    await vault.putRefreshToken('t1', 'sub-1', 'rt-1');
    await expect(vault.getAccessToken('t1', 'sub-1')).resolves.toBe('at-for-rt-1');
    await expect(vault.getAccessToken('t1', 'sub-1')).resolves.toBe('at-for-rt-1');
    expect(ex.calls).toEqual(['rt-1']);
  });

  it('destroyAccountToken removes the record; tenant key destruction shreds access', async () => {
    const store = new MemoryTokenRecordStore();
    const vault = new TokenVault({ store, kekBase64: KEK, exchanger: exchanger() });
    await vault.putRefreshToken('t1', 'sub-1', 'rt-1');
    await vault.destroyAccountToken('t1', 'sub-1');
    expect(await store.getTokenRecord('t1', 'sub-1')).toBeUndefined();
    await vault.putRefreshToken('t1', 'sub-2', 'rt-2');
    await vault.destroyTenantKeys('t1');
    expect(await store.getWrappedDek('t1')).toBeUndefined();
  });
});
