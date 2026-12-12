import { describe, expect, it } from 'vitest';
import { MemoryAccountRegistry } from '../src/auth/oauth.js';
import { handlePubSubPush, type PushVerifier } from '../src/host/push.js';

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
