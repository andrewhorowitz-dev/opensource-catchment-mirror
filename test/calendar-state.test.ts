/**
 * The calendar state store (Phase 2): per-calendar sync state,
 * channel lookup for webhook verification, tenant isolation, and
 * the revocation purge.
 */

import { describe, expect, it } from 'vitest';
import {
  InMemoryCalendarStateStore,
  calendarStatePath,
  type CalendarSyncState,
} from '../src/store/calendar-state.js';

function state(overrides: Partial<CalendarSyncState> = {}): CalendarSyncState {
  return {
    tenantId: 'tenant-1',
    accountId: 'sub-123',
    calendarId: 'cal-1',
    syncToken: 'tok-1',
    channel: { channelId: 'chan-1', resourceId: 'res-1', calendarId: 'cal-1', expiration: 999 },
    ...overrides,
  };
}

describe('InMemoryCalendarStateStore', () => {
  it('round-trips state and finds it by channel ID', async () => {
    const store = new InMemoryCalendarStateStore();
    await store.putCalendarState(state());
    expect(await store.getCalendarState('tenant-1', 'sub-123', 'cal-1')).toEqual(state());
    const found = await store.findByChannelId('tenant-1', 'chan-1');
    expect(found?.accountId).toBe('sub-123');
    expect(found?.state.calendarId).toBe('cal-1');
    expect(await store.findByChannelId('tenant-1', 'chan-unknown')).toBeUndefined();
  });

  it('keeps tenants isolated: another tenant cannot see the state or the channel', async () => {
    const store = new InMemoryCalendarStateStore();
    await store.putCalendarState(state());
    expect(await store.getCalendarState('tenant-2', 'sub-123', 'cal-1')).toBeUndefined();
    expect(await store.findByChannelId('tenant-2', 'chan-1')).toBeUndefined();
    expect(await store.listCalendarStates('tenant-2', 'sub-123')).toEqual([]);
  });

  it('purgeAccount removes only that account\'s states', async () => {
    const store = new InMemoryCalendarStateStore();
    await store.putCalendarState(state());
    await store.putCalendarState(state({ calendarId: 'cal-2' }));
    await store.putCalendarState(state({ accountId: 'sub-other', calendarId: 'cal-3' }));
    const purged = await store.purgeAccount('tenant-1', 'sub-123');
    expect(purged).toBe(2);
    expect(await store.listCalendarStates('tenant-1', 'sub-123')).toEqual([]);
    expect(await store.listCalendarStates('tenant-1', 'sub-other')).toHaveLength(1);
  });

  it('calendarStatePath is tenant-scoped', () => {
    expect(calendarStatePath('tenant-1', 'sub-123', 'cal-1')).toMatch(/^tenants\/tenant-1\/calendarStates\//);
  });

  it('the sync rotation cursor round-trips per account and purges with the account', async () => {
    const store = new InMemoryCalendarStateStore();
    expect(await store.getSyncRotation('tenant-1', 'sub-123')).toBeUndefined();
    await store.putSyncRotation('tenant-1', 'sub-123', { lastWorkedCalendarId: 'cal-2' });
    expect(await store.getSyncRotation('tenant-1', 'sub-123')).toEqual({
      lastWorkedCalendarId: 'cal-2',
    });
    // Per-account: another account's cursor is its own.
    expect(await store.getSyncRotation('tenant-1', 'sub-other')).toBeUndefined();
    await store.putCalendarState(state());
    await store.purgeAccount('tenant-1', 'sub-123');
    expect(await store.getSyncRotation('tenant-1', 'sub-123')).toBeUndefined();
  });
});
