import type { CachedItem, FeedId } from '../src/core/types.js';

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
