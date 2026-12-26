import { describe, expect, it, vi } from 'vitest';
import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import { createMemoryStores } from '../src/store/memory.js';
import { resetStubTracing, stubActiveSpan } from './stubs/cloudflare-workers.js';

/**
 * Failure recording on the non-alarm sync paths (Nov 30, 2026 sync
 * fault): recordSyncFailure() was called ONLY in the DO alarm()
 * handler, so failures on the /sync route (which is also how
 * host-called work reaches the engine) and on the read-fill path
 * never reached
 * the health signals — /health showed a merely "stale", never-synced
 * account while every sync threw. These tests pin the recording on
 * both paths. (§11.4, Dec 15, 2026: the read path no longer fills —
 * the fill, and its failure recording, live on the stream path.)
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
  async put(key: string | Record<string, unknown>, value?: unknown): Promise<void> {
    // Both storage.put forms: a single key, or the atomic
    // multi-key record form the failure recording writes through.
    if (typeof key === 'object') {
      for (const [k, v] of Object.entries(key)) this.map.set(k, v);
      return;
    }
    this.map.set(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
  async setAlarm(): Promise<void> {}
  async list(options?: { prefix?: string }): Promise<Map<string, unknown>> {
    const out = new Map<string, unknown>();
    for (const [k, v] of this.map) {
      if (!options?.prefix || k.startsWith(options.prefix)) out.set(k, v);
    }
    return out;
  }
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

  it('a failing /sync surfaces lastSyncError on DO health — class only, never the message (§10.6)', async () => {
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(res.status).toBe(500);
    const healthRes = await instance.fetch(new Request('https://do/health'));
    const health = (await healthRes.json()) as {
      lastSyncError?: { class: string; code?: string; at: number };
    };
    // The vault's missing-record failure is a plain Error with no
    // machine code; its message names the account and must not
    // appear anywhere in the health payload.
    expect(health.lastSyncError).toBeDefined();
    expect(health.lastSyncError?.class).toBe('Error');
    expect(health.lastSyncError?.code).toBeUndefined();
    expect(typeof health.lastSyncError?.at).toBe('number');
    expect(JSON.stringify(health)).not.toContain('no token record');
  });

  it('a failing /sync annotates the active span with account context and the error class (§10.6)', async () => {
    resetStubTracing();
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(res.status).toBe(500);
    const span = stubActiveSpan();
    expect(span?.attributes.get('tenant.id')).toBe('andrew');
    expect(span?.attributes.get('account.id')).toBe('sub-1');
    expect(span?.attributes.get('trigger.kind')).toBe('sync');
    expect(span?.attributes.get('sync.kind')).toBe('sync');
    expect(span?.attributes.get('error.class')).toBe('Error');
    // Exactly one synthetic exception for the one failure.
    expect(span?.exceptions).toEqual([{ name: 'Error', message: 'Error' }]);
    expect(span?.statuses).toEqual([{ code: 'error', message: 'Error' }]);
  });

  it('a failing /sync also emits the recorded failure at error level (§10.9)', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      const instance = makeFailingDO();
      const res = await instance.fetch(
        new Request('https://do/sync', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'sync' }),
        }),
      );
      expect(res.status).toBe(500);
      const emitted = spy.mock.calls.map((c) => c.join(' '));
      expect(emitted).toContain('sync failure: class=Error code=none failureClass=transient');
      // The vault failure's message names the account's token
      // record; it must never reach the log line.
      expect(emitted.join('\n')).not.toContain('no token record');
    } finally {
      spy.mockRestore();
    }
  });

  it('a failing stream fill records a sync failure (§11.4: the fill lives on the stream path)', async () => {
    const instance = makeFailingDO();
    // Establish the (empty) mirror first: the rebuild is the
    // only path that can, and an unestablished mirror would
    // answer the stream incomplete without ever filling.
    const rebuild = await instance.fetch(
      new Request('https://do/mirror-rebuild', { method: 'POST' }),
    );
    expect(rebuild.status).toBe(200);
    const res = await instance.fetch(
      new Request('https://do/read/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail', since: 0 }),
      }),
    );
    // The failed fill ends the stream with the truthful error
    // terminal, never a fake completion.
    const text = await res.text();
    expect(text).toContain('error');
    const signals = await healthSignals(instance);
    expect(signals.consecutiveFailures).toBe(1);
    expect(signals.lastFailedSyncAt).not.toBeNull();
    expect(signals.lastSuccessfulSyncAt).toBeNull();
  });
});
