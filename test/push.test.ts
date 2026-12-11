import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import { handlePubSubPush, type PushVerifier } from '../src/host/push.js';
import type { WorkMessage } from '../src/host/work.js';

const TENANT = 'andrew';

function envelope(email: string, messageId = 'm-1'): Request {
  const data = btoa(JSON.stringify({ emailAddress: email, historyId: '55' }));
  return new Request('https://collector.invalid/pubsub/push', {
    method: 'POST',
    headers: { authorization: 'Bearer jwt', 'content-type': 'application/json' },
    body: JSON.stringify({ message: { data, messageId }, subscription: 'projects/p/subscriptions/s' }),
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
  const sent: WorkMessage[] = [];
  const queue = { async send(m: WorkMessage) { sent.push(m); } };
  return { registry, queue, sent, verifier, tenantId: TENANT };
}

const goodVerifier: PushVerifier = { async verify() { return { email: 'cm-pubsub-push@p.iam.gserviceaccount.com' }; } };
const badVerifier: PushVerifier = { async verify() { throw new Error('bad token'); } };

describe('handlePubSubPush (§8.2)', () => {
  it('verified push for a bound account enqueues an opaque sync', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), deps);
    expect(res.status).toBe(200);
    expect(deps.sent).toHaveLength(1);
    expect(deps.sent[0]).toMatchObject({ kind: 'sync', accountId: 'sub-1', feed: 'mail' });
    expect(deps.sent[0]?.idempotencyKey).toBe('push:m-1');
    // The queue payload carries no mail content and no tokens.
    expect(JSON.stringify(deps.sent[0])).not.toContain('historyId');
  });

  it('verified push stamps the notification on the account Object', async () => {
    const deps = await setup(goodVerifier);
    const notified: string[] = [];
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), {
      ...deps,
      notify: async (_tenantId: string, accountId: string) => {
        notified.push(accountId);
      },
    });
    expect(res.status).toBe(200);
    expect(notified).toEqual(['sub-1']);
    expect(deps.sent).toHaveLength(1);
  });

  it('a failing notification stamp never fails the push (the queue message re-stamps on drain)', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), {
      ...deps,
      notify: async () => {
        throw new Error('do down');
      },
    });
    expect(res.status).toBe(200);
    expect(deps.sent).toHaveLength(1);
  });

  it('failed OIDC verification → identical 401, nothing enqueued', async () => {
    const deps = await setup(badVerifier);
    const res = await handlePubSubPush(envelope('fourpshot@gmail.com'), deps);
    expect(res.status).toBe(401);
    expect(deps.sent).toHaveLength(0);
  });

  it('unknown mailbox → 200 with nothing enqueued (no account oracle)', async () => {
    const deps = await setup(goodVerifier);
    const res = await handlePubSubPush(envelope('nobody@example.com'), deps);
    expect(res.status).toBe(200);
    expect(deps.sent).toHaveLength(0);
  });

  it('malformed body → 200, nothing enqueued', async () => {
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
    expect(deps.sent).toHaveLength(0);
  });
});
