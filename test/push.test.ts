import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import { handlePubSubPush, type PushVerifier } from '../src/host/push.js';
import { InMemoryPushDeliveryStore, MAX_SEEN_PUSH_MESSAGE_IDS } from '../src/store/push-deliveries.js';

const TENANT = 'andrew';

function envelope(email: string, messageId = 'm-1'): Request {
  const data = btoa(JSON.stringify({ emailAddress: email, historyId: '55' }));
  return new Request('https://collector.invalid/pubsub/push', {
    method: 'POST',
    headers: { authorization: 'Bearer jwt', 'content-type': 'application/json' },
    body: JSON.stringify({ message: { data, messageId }, subscription: 'projects/p/subscriptions/s' }),
  });
}

function envelopeWithoutMessageId(email: string): Request {
  const data = btoa(JSON.stringify({ emailAddress: email, historyId: '55' }));
  return new Request('https://collector.invalid/pubsub/push', {
    method: 'POST',
    headers: { authorization: 'Bearer jwt', 'content-type': 'application/json' },
    body: JSON.stringify({ message: { data }, subscription: 'projects/p/subscriptions/s' }),
  });
}

async function setup(verifier: PushVerifier) {
  const registry = new MemoryAccountRegistry();
  await registry.putAccount({
    tenantId: TENANT,
    accountId: 'sub-1',
    email: 'fourpshot@gmail.com',
    status: 'bound',
    feeds: ['mail'],
  });
  const notified: string[] = [];
  const notify = async (_tenantId: string, accountId: string) => {
    notified.push(accountId);
  };
  return { registry, notify, notified, verifier, tenantId: TENANT };
}

const goodVerifier: PushVerifier = { async verify() { return { email: 'cm-pubsub-push@p.iam.gserviceaccount.com' }; } };
const badVerifier: PushVerifier = { async verify() { throw new Error('bad token'); } };

describe('handlePubSubPush (§8.2)', () => {
  it('verified push for a bound account stamps the notification on the account Object', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), deps);
    expect(res.status).toBe(200);
    expect(deps.notified).toEqual(['sub-1']);
  });

  it('a failing notification stamp never fails the push (the hourly probe is the backstop)', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), {
      ...deps,
      notify: async () => {
        throw new Error('do down');
      },
    });
    expect(res.status).toBe(200);
  });

  it('failed OIDC verification → identical 401, nothing stamped', async () => {
    const deps = await setup(badVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), deps);
    expect(res.status).toBe(401);
    expect(deps.notified).toHaveLength(0);
  });

  it('unknown mailbox → 200 with nothing stamped (no account oracle)', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('nobody@example.com'), deps);
    expect(res.status).toBe(200);
    expect(deps.notified).toHaveLength(0);
  });

  it('malformed body → 200, nothing stamped', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(
      new Request('https://collector.invalid/pubsub/push', {
        method: 'POST',
        headers: { authorization: 'Bearer jwt' },
        body: 'not json',
      }),
      deps,
    );
    expect(res.status).toBe(200);
    expect(deps.notified).toHaveLength(0);
  });
});

describe('handlePubSubPush delivery dedupe (audit item 5)', () => {
  async function dedupeSetup() {
    const deps = await setup(goodVerifier);
    const deliveries = new InMemoryPushDeliveryStore();
    return { ...deps, deliveries };
  }

  it('a first delivery stamps and records its messageId', async () => {
    const deps = await dedupeSetup();
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), deps);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(deps.notified).toEqual(['sub-1']);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual(['m-1']);
  });

  it('a redelivery of the same messageId acks as a duplicate without stamping again', async () => {
    const deps = await dedupeSetup();
    await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), deps);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), deps);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('duplicate');
    // The pull-gate stamp fired exactly once across both deliveries.
    expect(deps.notified).toEqual(['sub-1']);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual(['m-1']);
  });

  it('a failed stamp records nothing, so the redelivery under the same messageId still does the work', async () => {
    const deps = await dedupeSetup();
    const failing = await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), {
      ...deps,
      notify: async () => {
        throw new Error('do down');
      },
    });
    expect(failing.status).toBe(200);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual([]);
    // Pub/Sub redelivers under the same messageId: it must stamp,
    // not be swallowed as a duplicate.
    const retried = await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), deps);
    expect(retried.status).toBe(200);
    expect(await retried.text()).toBe('ok');
    expect(deps.notified).toEqual(['sub-1']);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual(['m-1']);
  });

  it('two distinct messageIds both stamp and both record', async () => {
    const deps = await dedupeSetup();
    await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-1'), deps);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-2'), deps);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(deps.notified).toEqual(['sub-1', 'sub-1']);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual(['m-1', 'm-2']);
  });

  it('an envelope without a messageId stamps every time and records nothing', async () => {
    const deps = await dedupeSetup();
    await handlePubSubPush(envelopeWithoutMessageId('fourpshot@gmail.com'), deps);
    const res = await handlePubSubPush(envelopeWithoutMessageId('fourpshot@gmail.com'), deps);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(deps.notified).toEqual(['sub-1', 'sub-1']);
    expect(await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1')).toEqual([]);
  });

  it('the seen record stays bounded: the oldest IDs are evicted past the cap', async () => {
    const deps = await dedupeSetup();
    const seeded = Array.from({ length: MAX_SEEN_PUSH_MESSAGE_IDS }, (_, i) => `m-${i}`);
    await deps.deliveries.putSeenMessageIds(TENANT, 'sub-1', seeded);
    await handlePubSubPush(envelope('fourpshot@gmail.com', 'm-new'), deps);
    const seen = await deps.deliveries.getSeenMessageIds(TENANT, 'sub-1');
    expect(seen).toHaveLength(MAX_SEEN_PUSH_MESSAGE_IDS);
    expect(seen[0]).toBe('m-1');
    expect(seen[seen.length - 1]).toBe('m-new');
  });
});
