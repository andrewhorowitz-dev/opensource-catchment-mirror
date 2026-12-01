import { describe, expect, it } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { createMemoryStores } from '../src/store/memory.js';

/**
 * Failure recording on the non-alarm sync paths (Nov 30, 2026 sync
 * fault): recordSyncFailure() was called ONLY in the DO alarm()
 * handler, so failures on the /sync route (which is also how queued
 * work reaches the engine) and on the read-fill path never reached
 * the health signals — /health showed a merely "stale", never-synced
 * account while every sync threw. These tests pin the recording on
 * both paths.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

const oauthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true };
  },
};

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

/**
 * A DO whose sync engine always fails: no token record exists for
 * the account, so the vault throws on the engine's first external
 * step — the deterministic first-step failure shape seen live.
 */
function makeFailingDO(): AccountSyncDO {
  const stores = createMemoryStores();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    __test: {
      stores,
      oauthHttp,
      gmailFetch: (async () => {
        throw new Error('gmail transport unavailable');
      }) as typeof fetch,
    },
  };
  const state = { id: { name: 'andrew:sub-1' }, storage: new FakeStorage() } as never;
  return new AccountSyncDO(state, env);
}

async function healthSignals(instance: AccountSyncDO) {
  const res = await instance.fetch(new Request('https://do/health'));
  expect(res.status).toBe(200);
  return (await res.json()) as {
    lastSuccessfulSyncAt: number | null;
    lastFailedSyncAt: number | null;
    consecutiveFailures: number;
  };
}

describe('sync failure recording on the DO routes', () => {
  it('a failing /sync records a sync failure in the DO health signals', async () => {
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    // The minimal surface is unchanged: a bare 500, no detail.
    expect(res.status).toBe(500);
    const signals = await healthSignals(instance);
    expect(signals.consecutiveFailures).toBe(1);
    expect(signals.lastFailedSyncAt).not.toBeNull();
    expect(signals.lastSuccessfulSyncAt).toBeNull();
  });

  it('a failing read fill records a sync failure', async () => {
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    // The read contract is unchanged: the failed fill surfaces as
    // SOMETHING_WORSE, never a fake or empty answer.
    expect(await res.json()).toMatchObject({ kind: 'error', code: 'SOMETHING_WORSE' });
    const signals = await healthSignals(instance);
    expect(signals.consecutiveFailures).toBe(1);
    expect(signals.lastFailedSyncAt).not.toBeNull();
    expect(signals.lastSuccessfulSyncAt).toBeNull();
  });
});
