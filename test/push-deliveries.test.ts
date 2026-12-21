/**
 * The seen-delivery record (audit item 5): the FIFO trim keeps the
 * record bounded, appends never duplicate an ID, and records are
 * scoped per tenant and per account.
 */

import { describe, expect, it } from 'vitest';
import {
  InMemoryPushDeliveryStore,
  appendSeenMessageId,
  pushDeliveriesPath,
} from '../src/store/push-deliveries.js';

describe('appendSeenMessageId', () => {
  it('appends a new ID and evicts the oldest past the bound', () => {
    expect(appendSeenMessageId(['a', 'b'], 'c', 3)).toEqual(['a', 'b', 'c']);
    expect(appendSeenMessageId(['a', 'b', 'c'], 'd', 3)).toEqual(['b', 'c', 'd']);
  });

  it('never duplicates an ID already in the list', () => {
    expect(appendSeenMessageId(['a', 'b'], 'a', 5)).toEqual(['a', 'b']);
  });
});

describe('InMemoryPushDeliveryStore', () => {
  it('round-trips a record and scopes it per tenant and account', async () => {
    const store = new InMemoryPushDeliveryStore();
    await store.putSeenMessageIds('tenant-1', 'sub-1', ['m-1', 'm-2']);
    expect(await store.getSeenMessageIds('tenant-1', 'sub-1')).toEqual(['m-1', 'm-2']);
    expect(await store.getSeenMessageIds('tenant-2', 'sub-1')).toEqual([]);
    expect(await store.getSeenMessageIds('tenant-1', 'sub-2')).toEqual([]);
  });

  it('deletes a record and reports whether one existed', async () => {
    const store = new InMemoryPushDeliveryStore();
    expect(await store.deleteSeenMessageIds('tenant-1', 'sub-1')).toBe(false);
    await store.putSeenMessageIds('tenant-1', 'sub-1', ['m-1']);
    expect(await store.deleteSeenMessageIds('tenant-1', 'sub-1')).toBe(true);
    expect(await store.getSeenMessageIds('tenant-1', 'sub-1')).toEqual([]);
  });

  it('addresses records under the tenant scope', () => {
    expect(pushDeliveriesPath('tenant-1', 'sub-1')).toBe('tenants/tenant-1/pushDeliveries/sub-1');
  });
});
