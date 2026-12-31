/**
 * The calendar channel webhook (spec §3.2, §8.2): the 'sync'
 * handshake is acked without resolving anything, verified
 * notifications stamp the account, and probing gets the identical
 * minimal 200 with no stamp.
 */

import { describe, expect, it } from 'vitest';
import { handleCalendarWebhook } from '../src/host/calendar-webhook.js';
import { InMemoryCalendarStateStore } from '../src/store/calendar-state.js';

const TENANT = 'tenant-1';

function webhookRequest(headers: Record<string, string>): Request {
  return new Request('https://collector.invalid/calendar/notify', { method: 'POST', headers });
}

async function seededStore() {
  const store = new InMemoryCalendarStateStore();
  await store.putCalendarState({
    tenantId: TENANT,
    accountId: 'sub-123',
    calendarId: 'cal-1',
    channel: { channelId: 'chan-1', resourceId: 'res-1', calendarId: 'cal-1', expiration: 999 },
  });
  return store;
}

describe('handleCalendarWebhook', () => {
  it('acks the sync handshake without resolving any registration', async () => {
    // An empty store: if the handler looked anything up it would
    // find nothing — the handshake must still be a plain 200.
    const store = new InMemoryCalendarStateStore();
    let notified = 0;
    let probed = 0;
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'sync',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async () => {
          notified++;
        },
        onProbing: () => {
          probed++;
        },
      },
    );
    expect(res.status).toBe(200);
    expect(notified).toBe(0);
    expect(probed).toBe(0);
  });

  it('stamps the account for a verified notification', async () => {
    const store = await seededStore();
    const stamps: { tenantId: string; accountId: string }[] = [];
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async (tenantId, accountId) => {
          stamps.push({ tenantId, accountId });
        },
      },
    );
    expect(res.status).toBe(200);
    expect(stamps).toEqual([{ tenantId: TENANT, accountId: 'sub-123' }]);
  });

  it('an unknown channel gets the identical 200, stamps nothing, and is reported as probing', async () => {
    const store = await seededStore();
    let notified = 0;
    const probes: { channelId: string }[] = [];
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-forged',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async () => {
          notified++;
        },
        onProbing: (info) => {
          probes.push(info);
        },
      },
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(notified).toBe(0);
    expect(probes).toEqual([{ channelId: 'chan-forged' }]);
  });

  it('a first numbered notification stamps and advances the channel mark', async () => {
    const store = await seededStore();
    const stamps: string[] = [];
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
        'x-goog-message-number': '7',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async (_tenantId, accountId) => {
          stamps.push(accountId);
        },
      },
    );
    expect(res.status).toBe(200);
    expect(stamps).toEqual(['sub-123']);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBe(7);
  });

  it('a replayed message number acks without stamping and leaves the mark', async () => {
    const store = await seededStore();
    let notified = 0;
    const deps = {
      tenantId: TENANT,
      calendarStateStore: store,
      notify: async () => {
        notified++;
      },
    };
    const headers = {
      'x-goog-channel-id': 'chan-1',
      'x-goog-resource-id': 'res-1',
      'x-goog-resource-state': 'exists',
      'x-goog-message-number': '7',
    };
    await handleCalendarWebhook(webhookRequest(headers), deps);
    const res = await handleCalendarWebhook(webhookRequest(headers), deps);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(notified).toBe(1);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBe(7);
  });

  it('a lower message number is a replay too: no stamp, no mark movement', async () => {
    const store = await seededStore();
    let notified = 0;
    const deps = {
      tenantId: TENANT,
      calendarStateStore: store,
      notify: async () => {
        notified++;
      },
    };
    const at = (n: string) =>
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
        'x-goog-message-number': n,
      });
    await handleCalendarWebhook(at('9'), deps);
    const res = await handleCalendarWebhook(at('4'), deps);
    expect(res.status).toBe(200);
    expect(notified).toBe(1);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBe(9);
  });

  it('a higher message number stamps and advances the mark', async () => {
    const store = await seededStore();
    let notified = 0;
    const deps = {
      tenantId: TENANT,
      calendarStateStore: store,
      notify: async () => {
        notified++;
      },
    };
    const at = (n: string) =>
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
        'x-goog-message-number': n,
      });
    await handleCalendarWebhook(at('3'), deps);
    await handleCalendarWebhook(at('4'), deps);
    expect(notified).toBe(2);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBe(4);
  });

  it('the sync handshake always processes: acked, never stamped, and it never moves the mark', async () => {
    const store = await seededStore();
    let notified = 0;
    const deps = {
      tenantId: TENANT,
      calendarStateStore: store,
      notify: async () => {
        notified++;
      },
    };
    await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
        'x-goog-message-number': '5',
      }),
      deps,
    );
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'sync',
        'x-goog-message-number': '6',
      }),
      deps,
    );
    expect(res.status).toBe(200);
    expect(notified).toBe(1);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBe(5);
  });

  it('a notification without a message number stamps as before and records no mark', async () => {
    const store = await seededStore();
    let notified = 0;
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-1',
        'x-goog-resource-state': 'exists',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async () => {
          notified++;
        },
      },
    );
    expect(res.status).toBe(200);
    expect(notified).toBe(1);
    const state = await store.getCalendarState(TENANT, 'sub-123', 'cal-1');
    expect(state?.channel?.lastMessageNumber).toBeUndefined();
  });

  it('a resource ID mismatch on a known channel is probing, not a stamp', async () => {
    const store = await seededStore();
    let notified = 0;
    const probes: { channelId: string; accountId?: string }[] = [];
    const res = await handleCalendarWebhook(
      webhookRequest({
        'x-goog-channel-id': 'chan-1',
        'x-goog-resource-id': 'res-OTHER',
        'x-goog-resource-state': 'exists',
      }),
      {
        tenantId: TENANT,
        calendarStateStore: store,
        notify: async () => {
          notified++;
        },
        onProbing: (info) => {
          probes.push(info);
        },
      },
    );
    expect(res.status).toBe(200);
    expect(notified).toBe(0);
    expect(probes).toEqual([{ channelId: 'chan-1', accountId: 'sub-123', tenantId: TENANT }]);
  });
});
