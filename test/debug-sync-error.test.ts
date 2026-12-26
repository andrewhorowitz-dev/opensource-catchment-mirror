import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry, type GoogleOAuthHttp } from '../src/auth/oauth.js';
import {
  AccountCoordinator,
  DEFAULT_COLLATION_POLICY,
  MemoryStorage,
} from '../src/core/coordinator.js';
import { AccountSyncDO, type CoordinatorEnv } from '../src/core/durable-object.js';
import type { FreshnessVerdict } from '../src/core/freshness.js';
import { buildHealth } from '../src/host/health.js';
import {
  debugSyncErrorsEnabled,
  describeErrorForDebug,
  sanitizeErrorMessage,
} from '../src/host/debug-error.js';
import { handleRead } from '../src/host/reader.js';
import { createMemoryStores } from '../src/store/memory.js';
import { issueClientToken, startClientSession } from '../src/host/client-tokens.js';
import { issueReaderKey } from '../src/host/reader-keys.js';
import { configFromEnv } from '../src/host/config.js';

/**
 * The TEMPORARY sync diagnostic (Nov 30, 2026): gated on
 * CM_DEBUG_SYNC_ERRORS === "1" exactly, sanitized, and confined to
 * the DO /sync + /read path. These tests pin the gate, the
 * sanitizer, and the on/off response shapes. They are removed with
 * the diagnostic. The Dec 14, 2026 auto lane (per-account
 * auto-debug on a failure run) is pinned at the bottom of this
 * file; it is part of the same diagnostic and goes with it.
 */

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

describe('debugSyncErrorsEnabled — the gate fails closed', () => {
  it('is on only for exactly "1"', () => {
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: '1' })).toBe(true);
    expect(debugSyncErrorsEnabled({})).toBe(false);
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: 'true' })).toBe(false);
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: '0' })).toBe(false);
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: 'yes' })).toBe(false);
    expect(debugSyncErrorsEnabled({ CM_DEBUG_SYNC_ERRORS: ' 1' })).toBe(false);
  });
});

describe('sanitizeErrorMessage', () => {
  it('strips URLs, Bearer tokens, and email addresses', () => {
    const out = sanitizeErrorMessage(
      'GET https://gmail.googleapis.com/users/me failed for fourpshot@gmail.com with Bearer ya29-secret-value',
    );
    expect(out).not.toContain('gmail.googleapis.com');
    expect(out).not.toContain('fourpshot');
    expect(out).not.toContain('ya29-secret-value');
    expect(out).toContain('[url]');
    expect(out).toContain('[email]');
  });

  it('strips sensitive key=value pairs, plain and JSON-quoted', () => {
    const plain = sanitizeErrorMessage('refresh failed: refresh_token=rt-abcdef0123456789 code=4/0AfJohndoe'); // gitleaks:allow — synthetic fixture value, planted to prove the sanitizer strips it
    expect(plain).not.toContain('rt-abcdef0123456789');
    expect(plain).not.toContain('4/0AfJohndoe');
    const json = sanitizeErrorMessage('{"error": "invalid_grant", "client_secret": "GOCSPX-abcdef0123456789"}'); // gitleaks:allow — synthetic fixture value, planted to prove the sanitizer strips it
    expect(json).not.toContain('GOCSPX');
    expect(json).toContain('invalid_grant');
  });

  it('strips long numeric IDs and long base64-ish runs', () => {
    const out = sanitizeErrorMessage('account 101160831779494411941 key abcdefghijklmnopqrstuvwxyz0123456789 failed');
    expect(out).not.toContain('101160831779494411941');
    expect(out).not.toContain('abcdefghijklmnopqrstuvwxyz0123456789');
    expect(out).toContain('[id]');
  });

  it('keeps Google error codes and collapses whitespace, capped at 200 chars', () => {
    expect(sanitizeErrorMessage('token  exchange\n\nfailed: invalid_client')).toBe(
      'token exchange failed: invalid_client',
    );
    const long = sanitizeErrorMessage('word '.repeat(120));
    expect(long.length).toBe(200);
  });
});

describe('describeErrorForDebug', () => {
  it('surfaces the error name and sanitized message', () => {
    const err = new Error('no token record for account 101160831779494411941');
    err.name = 'VaultError';
    const out = describeErrorForDebug(err);
    expect(out.startsWith('VaultError: ')).toBe(true);
    expect(out).not.toContain('101160831779494411941');
  });

  it('falls back to a plain Error name for exotic names and non-Error values', () => {
    expect(describeErrorForDebug('boom')).toBe('Error: boom');
    const weird = new Error('x');
    weird.name = 'not a name!';
    expect(describeErrorForDebug(weird)).toBe('Error: x');
  });
});

// --- DO surface -------------------------------------------------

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

function makeFailingDO(gate?: string): AccountSyncDO {
  const stores = createMemoryStores();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    ...(gate !== undefined ? { CM_DEBUG_SYNC_ERRORS: gate } : {}),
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

describe('DO diagnostic surface', () => {
  it('a failing /sync carries a sanitized debug field while the gate is on', async () => {
    const instance = makeFailingDO('1');
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(res.status).toBe(500);
    const body = (await res.json()) as { error: string; debug?: string };
    expect(body.error).toBe('request failed');
    expect(body.debug).toBeDefined();
    expect(body.debug).toContain('no token record for account');
  });

  it('a failing /sync is byte-identical to the minimal surface while the gate is off', async () => {
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/sync', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'sync' }),
      }),
    );
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: 'request failed' });
  });

  it('a /read error carries the debug field while the gate is on (§11.4: the capture comes from the failing stream fill — reads no longer fill)', async () => {
    const instance = makeFailingDO('1');
    // Establish the (empty) mirror, then fail a stream fill:
    // the fill's throw is captured in-Object while the gate is
    // on. Revoking then makes the feed read as down, and the
    // /read refusal carries the captured description.
    await instance.fetch(new Request('https://do/mirror-rebuild', { method: 'POST' }));
    // Consume the stream body: the fill runs as the stream is
    // delivered, and its failure is what captures the debug
    // description.
    const streamRes = await instance.fetch(
      new Request('https://do/read/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail', since: 0 }),
      }),
    );
    await streamRes.text();
    await instance.fetch(new Request('https://do/revoke', { method: 'POST' }));
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    const body = (await res.json()) as { kind: string; code: string; debug?: string };
    expect(body.kind).toBe('error');
    expect(body.code).toBe('SOMETHING_WORSE');
    expect(body.debug).toBeDefined();
    expect(body.debug).toContain('no token record for account');
  });

  it('a failing read fill has no debug field while the gate is off', async () => {
    const instance = makeFailingDO();
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    expect(await res.json()).toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });
});

// --- Reader API passthrough --------------------------------------

async function readWithStub(debugField: string | undefined, gate: boolean, debugAuto = false) {
  const stores = createMemoryStores();
  const { record } = await issueReaderKey(stores.readerKeyStore, 'andrew', 'test');
  // Token-first (§11.2): the read presents a client token issued
  // under the reader key, never the key itself.
  const sessionId = await startClientSession(stores.clientTokenStore, 'andrew', record);
  const { clientToken, record: tokenRecord } = await issueClientToken(
    stores.clientTokenStore,
    'andrew',
    record,
    60 * 60 * 1000,
    sessionId,
  );
  const cfg = configFromEnv({ CM_TENANT_ID: 'andrew', CM_INGESTION_ENABLED: 'true' });
  const request = new Request('https://collector.example.com/read', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${clientToken}` },
    body: JSON.stringify({ feed: 'mail', accountId: 'sub-1', clientId: tokenRecord.clientId }),
  });
  return handleRead(request, {
    cfg,
    readerKeyStore: stores.readerKeyStore,
    clientTokenStore: stores.clientTokenStore,
    readKeyPair: async () => undefined,
    tenantIds: ['andrew'],
    accountStub: () => ({
      fetch: async () =>
        Response.json({
          kind: 'error',
          code: 'SOMETHING_WORSE',
          ...(debugField !== undefined ? { debug: debugField } : {}),
          ...(debugAuto ? { debugAuto: true } : {}),
        }),
    }),
    debugSyncErrors: gate,
  });
}

describe('reader API debug passthrough', () => {
  it('passes the debug field through on the 503 while the gate is on', async () => {
    const res = await readWithStub('Error: no token record for account [id]', true);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({
      kind: 'error',
      code: 'SOMETHING_WORSE',
      debug: 'Error: no token record for account [id]',
    });
  });

  it('drops the debug field while the gate is off, even if the DO sent one', async () => {
    const res = await readWithStub('Error: no token record for account [id]', false);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ kind: 'error', code: 'SOMETHING_WORSE' });
  });

  it('passes the debug field through with the gate off when the DO marks it debugAuto', async () => {
    const res = await readWithStub('Error: no token record for account [id]', false, true);
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({
      kind: 'error',
      code: 'SOMETHING_WORSE',
      debug: 'Error: no token record for account [id]',
    });
  });
});

describe('DO health stash (diagnostic extension: alarm/direct-call paths)', () => {
  it('a failing alarm stashes the error and /health surfaces it while the gate is on', async () => {
    const instance = makeFailingDO('1');
    await instance.alarm();
    const res = await instance.fetch(new Request('https://do/health'));
    expect(res.status).toBe(200);
    const body = (await res.json()) as { consecutiveFailures: number; debug?: string };
    // Two failures, not one: since the Dec 11, 2026 leg
    // isolation, the watch-renewal leg's failure no longer
    // aborts the fire — the sync leg runs too, fails on the
    // same missing token record, and each failure records.
    // (Before isolation the first throw ended the fire at 1.)
    expect(body.consecutiveFailures).toBe(2);
    expect(body.debug).toBeDefined();
    expect(body.debug).toContain('no token record for account');
  });

  it('/health carries no debug field while the gate is off, even after a failing alarm', async () => {
    const instance = makeFailingDO();
    await instance.alarm();
    const res = await instance.fetch(new Request('https://do/health'));
    const body = (await res.json()) as { consecutiveFailures: number; debug?: string };
    // 2, not 1 — the leg-isolation counting explained in the
    // test above applies with the gate off too.
    expect(body.consecutiveFailures).toBe(2);
    expect(body.debug).toBeUndefined();
  });
});

// --- Auto-debug (Dec 14, 2026) ------------------------------------
//
// The auto lane: per account, consecutive failures reaching
// CM_DEBUG_AUTO_THRESHOLD turn capture on for at least
// CM_DEBUG_AUTO_MINUTES, manual switch off or not. The manual
// switch still wins — on means on for every account.

function makeCoordinator(now: () => number, threshold = 3, minWindowMs = 60_000) {
  return new AccountCoordinator(
    'tenant-1',
    'sub-123',
    new MemoryStorage(),
    now,
    DEFAULT_COLLATION_POLICY,
    { threshold, minWindowMs },
  );
}

describe('auto-debug — coordinator trigger and window', () => {
  it('auto-debug stays off below the failure threshold', async () => {
    const c = makeCoordinator(() => 1_000);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    expect(await c.getDebugAutoState()).toBeNull();
    expect(await c.debugAutoActive()).toBe(false);
  });

  it('the failure that reaches the threshold opens the minimum window', async () => {
    const c = makeCoordinator(() => 1_000);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    expect(await c.getDebugAutoState()).toEqual({ triggeredAt: 1_000, until: 61_000 });
    expect(await c.debugAutoActive()).toBe(true);
  });

  it('a success inside the minimum window does not switch auto-debug off', async () => {
    let t = 1_000;
    const c = makeCoordinator(() => t);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    t += 30_000; // still inside the 60s window
    await c.recordSyncSuccess();
    expect(await c.debugAutoActive()).toBe(true);
    expect(await c.getDebugAutoState()).not.toBeNull();
  });

  it('continued failures keep auto-debug on past the window', async () => {
    let t = 1_000;
    const c = makeCoordinator(() => t);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    t += 120_000; // past the window, run unbroken
    await c.recordSyncFailure({});
    expect(await c.debugAutoActive()).toBe(true);
  });

  it('after the window, a success switches auto-debug off and clears the record', async () => {
    let t = 1_000;
    const c = makeCoordinator(() => t);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    t += 120_000; // past the window
    await c.recordSyncSuccess();
    expect(await c.debugAutoActive()).toBe(false);
    expect(await c.getDebugAutoState()).toBeNull();
  });

  it('a collation reset clears the auto-debug trigger with the failure run', async () => {
    const c = makeCoordinator(() => 1_000);
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    await c.recordSyncFailure({});
    expect(await c.getDebugAutoState()).not.toBeNull();
    await c.resetCollationState();
    expect(await c.getDebugAutoState()).toBeNull();
    expect(await c.debugAutoActive()).toBe(false);
  });
});

describe('auto-debug — config parsing', () => {
  it('configFromEnv defaults the auto-debug policy to threshold 5 and a 120-minute window', () => {
    expect(configFromEnv({}).debugAuto).toEqual({ threshold: 5, minWindowMs: 120 * 60_000 });
  });

  it('configFromEnv parses CM_DEBUG_AUTO_THRESHOLD and CM_DEBUG_AUTO_MINUTES', () => {
    const cfg = configFromEnv({ CM_DEBUG_AUTO_THRESHOLD: '3', CM_DEBUG_AUTO_MINUTES: '45' });
    expect(cfg.debugAuto).toEqual({ threshold: 3, minWindowMs: 45 * 60_000 });
  });

  it('configFromEnv falls back to the defaults for unparseable auto-debug vars', () => {
    const cfg = configFromEnv({ CM_DEBUG_AUTO_THRESHOLD: 'abc', CM_DEBUG_AUTO_MINUTES: '0' });
    expect(cfg.debugAuto).toEqual({ threshold: 5, minWindowMs: 120 * 60_000 });
  });
});

function makeAutoDO(autoThreshold: string): AccountSyncDO {
  const stores = createMemoryStores();
  const env: CoordinatorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_OAUTH_CLIENT_SECRET: 'secret-1',
    CM_TOKEN_KEK: KEK,
    CM_HOSTNAME: 'collector.example.com',
    CM_DEBUG_AUTO_THRESHOLD: autoThreshold,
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

describe('auto-debug — DO surface', () => {
  it('with the manual gate off, an alarm crossing the threshold captures and /health surfaces debug with the debugAuto marker', async () => {
    const instance = makeAutoDO('2');
    await instance.alarm();
    const res = await instance.fetch(new Request('https://do/health'));
    const body = (await res.json()) as {
      consecutiveFailures: number;
      debug?: string;
      debugAuto?: boolean;
    };
    expect(body.consecutiveFailures).toBe(2);
    expect(body.debug).toBeDefined();
    expect(body.debug).toContain('no token record for account');
    expect(body.debugAuto).toBe(true);
  });

  it('the manual gate on surfaces /health debug without the auto marker', async () => {
    const instance = makeFailingDO('1');
    await instance.alarm();
    const res = await instance.fetch(new Request('https://do/health'));
    const body = (await res.json()) as { debug?: string; debugAuto?: boolean };
    expect(body.debug).toBeDefined();
    expect(body.debugAuto).toBeUndefined();
  });

  it('with the manual gate off and threshold 1, the first failing stream fill arms auto-debug and the /read error carries debug with the debugAuto marker', async () => {
    const instance = makeAutoDO('1');
    await instance.fetch(new Request('https://do/mirror-rebuild', { method: 'POST' }));
    // Consume the stream body: the fill runs as the stream is
    // delivered, and its failure is what captures the debug
    // description.
    const streamRes = await instance.fetch(
      new Request('https://do/read/stream', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail', since: 0 }),
      }),
    );
    await streamRes.text();
    await instance.fetch(new Request('https://do/revoke', { method: 'POST' }));
    const res = await instance.fetch(
      new Request('https://do/read', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ feed: 'mail' }),
      }),
    );
    const body = (await res.json()) as {
      kind: string;
      code: string;
      debug?: string;
      debugAuto?: boolean;
    };
    expect(body.kind).toBe('error');
    expect(body.code).toBe('SOMETHING_WORSE');
    expect(body.debug).toBeDefined();
    expect(body.debug).toContain('no token record for account');
    expect(body.debugAuto).toBe(true);
  });
});

describe('auto-debug — worker health passthrough', () => {
  const FRESH: FreshnessVerdict = { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 };

  async function healthWithProbe(probeExtra: { debug?: string; debugAuto?: boolean }) {
    const registry = new MemoryAccountRegistry();
    await registry.putAccount({
      tenantId: 'tenant-1',
      accountId: 'sub-123',
      email: 'andrew@example.com',
      status: 'bound',
      feeds: ['mail'],
    });
    return buildHealth({
      registry,
      tenantId: 'tenant-1',
      ingestionEnabled: true,
      knownEmails: ['andrew@example.com'],
      probe: async () => ({
        freshness: FRESH,
        lastSuccessfulSyncAt: 1,
        lastFailedSyncAt: 2,
        consecutiveFailures: 9,
        ...probeExtra,
      }),
    });
  }

  it('buildHealth passes an auto-marked debug field through with the operator gate off', async () => {
    const health = await healthWithProbe({ debug: 'Error: boom', debugAuto: true });
    expect(health.accounts[0]!.debug).toBe('Error: boom');
  });

  it('buildHealth drops an unmarked debug field with the operator gate off', async () => {
    const health = await healthWithProbe({ debug: 'Error: boom' });
    expect(health.accounts[0]!.debug).toBeUndefined();
  });
});
