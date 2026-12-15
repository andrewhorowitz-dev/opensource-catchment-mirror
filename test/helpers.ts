import { DEFAULT_COLLATION_POLICY } from '../src/core/collation.js';
import { DEFAULT_DEBUG_AUTO_POLICY, DEFAULT_RECENT_BUFFER_POLICY } from '../src/core/coordinator.js';
import type { CachedItem, FeedId } from '../src/core/types.js';
import type { CollectorConfig } from '../src/host/config.js';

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
    mailState: 'on',
    calendarState: 'off',
    knownEmails: [],
    accountFeeds: new Map(),
    accountFeedsIssues: [],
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
