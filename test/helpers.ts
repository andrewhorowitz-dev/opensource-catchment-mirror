import type { GoogleOAuthHttp } from '../src/auth/oauth.js';
import { TokenVault } from '../src/auth/token-vault.js';
import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import { DEFAULT_DEBUG_AUTO_POLICY, DEFAULT_RECENT_BUFFER_POLICY } from '../src/core/coordinator.js';
import type { CachedItem, FeedId } from '../src/core/types.js';
import type { CollectorConfig } from '../src/host/config.js';
import type { StoreBundle } from '../src/host/stores.js';

export const NOW = 1_700_000_000_000;

export function makeItem(feed: FeedId, overrides: Partial<CachedItem> = {}): CachedItem {
  return {
    id: 'item-1',
    tenantId: 'tenant-1',
    accountId: 'sub-123',
    feed,
    ingestionClass: 'google',
    sourceCreatedAt: NOW,
    sourceUpdatedAt: NOW,
    payload: { stub: true },
    ...overrides,
  };
}

/**
 * The one shared hand-built CollectorConfig for the reader-layer
 * suites. It lived as a byte-identical literal in three test
 * files (read-encrypt, reader, stream-read) — real duplication
 * that Sonar's new-code gate bills to any change touching the
 * block — so it lives here once now, and the suites wrap it.
 */
export function makeTestConfig(overrides: Partial<CollectorConfig> = {}): CollectorConfig {
  return {
    tenantId: 'andrew',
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
    intakeEnabled: false,
    accessTeamDomain: null,
    intakeAccessAud: null,
    mailState: 'on',
    calendarState: 'off',
    knownEmails: [],
    accountFeeds: new Map(),
    accountFeedsIssues: [],
    accountCalendarIncludes: new Map(),
    accountCalendarIncludesIssues: [],
    collation: DEFAULT_COLLATION_POLICY,
    debugAuto: DEFAULT_DEBUG_AUTO_POLICY,
    recentBuffer: DEFAULT_RECENT_BUFFER_POLICY,
    cursorMaxAgeMs: 60 * 60 * 1000,
    pullBatchSize: 50,
    pullMaxRecords: 150,
    pullSubBatchPauseMs: 1000,
    httpTimeoutMs: 10_000,
    pullDeadlineMs: 600_000,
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
    ...overrides,
  };
}

/**
 * The Durable Object suites' shared harness pieces. The KEK,
 * the OAuth stub, the alarm-recording storage, and the token
 * seeding each lived as a copy in every DO-level test file —
 * real duplication that Sonar's new-code gate bills to any
 * change adding another copy — so they live here once now,
 * and new suites import them.
 */

/** The fixed test KEK: 32 bytes of 0x07, base64. */
export const TEST_KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

/** The OAuth transport stub every DO suite wires in. */
export const fakeOAuthHttp: GoogleOAuthHttp = {
  async tokenRequest() {
    return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  },
  async userinfo() {
    return { sub: 'sub-1', email: 'user@example.com', email_verified: true };
  },
};

/** In-memory DO storage that also records the alarm. */
export class AlarmStorage {
  private readonly map = new Map<string, unknown>();
  alarmAt: number | null = null;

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
  async setAlarm(at: number): Promise<void> {
    this.alarmAt = at;
  }
  async list(options?: {
    prefix?: string;
    startAfter?: string;
    limit?: number;
  }): Promise<Map<string, unknown>> {
    // Model the real storage list: lexicographic key order, the
    // prefix and the exclusive startAfter cursor applied by the
    // store, and at most `limit` entries per call — key
    // enumeration pages through this, so an unfaithful fake that
    // returns everything at once would hide (or hang) the paging.
    const keys = [...this.map.keys()]
      .filter((k) => !options?.prefix || k.startsWith(options.prefix))
      .filter((k) => options?.startAfter === undefined || k > options.startAfter)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const page = options?.limit === undefined ? keys : keys.slice(0, options.limit);
    const out = new Map<string, unknown>();
    for (const k of page) out.set(k, this.map.get(k));
    return out;
  }
  async getAlarm(): Promise<number | null> {
    return this.alarmAt;
  }
}

/** Seed the standard test account's refresh token into a stores bundle. */
export async function seedTestToken(
  stores: StoreBundle,
  tenantId = 'tenant-1',
  accountId = 'sub-123',
): Promise<void> {
  const vault = new TokenVault({
    store: stores.tokenStore,
    kekBase64: TEST_KEK,
    exchanger: {
      async refresh() {
        return { accessToken: 'x', expiresAt: Date.now() + 3600_000 };
      },
    },
  });
  await vault.putRefreshToken(tenantId, accountId, 'rt-seed');
}
