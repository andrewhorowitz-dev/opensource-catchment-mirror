import { describe, expect, it } from 'vitest';
import { drainBatch, makeWorkMessage, tierFor, type WorkMessage } from '../src/host/work.js';

const T = 'andrew';

function batchOf(messages: WorkMessage[]) {
  const acked: string[] = [];
  const retried: string[] = [];
  const batch = messages.map((body) => ({
    body,
    ack() { acked.push(body.idempotencyKey); },
    retry() { retried.push(body.idempotencyKey); },
  }));
  return { batch, acked, retried };
}

describe('work queue discipline (§12)', () => {
  it('tiers: sync=1 (active), reconcile/renew-watch=2 (backfill), purge=3', () => {
    expect(tierFor('sync')).toBe(1);
    expect(tierFor('reconcile')).toBe(2);
    expect(tierFor('renew-watch')).toBe(2);
    expect(tierFor('purge')).toBe(3);
  });

  it('drain executes active work before backfill before purge', async () => {
    const order: string[] = [];
    const { batch, acked } = batchOf([
      makeWorkMessage('purge', T, 'a', 'mail', 'k-purge'),
      makeWorkMessage('reconcile', T, 'a', 'mail', 'k-backfill'),
      makeWorkMessage('sync', T, 'a', 'mail', 'k-sync'),
    ]);
    await drainBatch(batch, { async execute(m) { order.push(m.idempotencyKey); } });
    expect(order).toEqual(['k-sync', 'k-backfill', 'k-purge']);
    expect(acked.sort()).toEqual(['k-backfill', 'k-purge', 'k-sync']);
  });

  it('duplicate idempotency keys in one batch execute once, both ack', async () => {
    const executed: string[] = [];
    const { batch, acked } = batchOf([
      makeWorkMessage('sync', T, 'a', 'mail', 'dup'),
      makeWorkMessage('sync', T, 'a', 'mail', 'dup'),
    ]);
    await drainBatch(batch, { async execute(m) { executed.push(m.idempotencyKey); } });
    expect(executed).toEqual(['dup']);
    expect(acked).toEqual(['dup', 'dup']);
  });

  it('a throwing execution retries that message and still drains the rest', async () => {
    const { batch, acked, retried } = batchOf([
      makeWorkMessage('sync', T, 'a', 'mail', 'bad'),
      makeWorkMessage('sync', T, 'a', 'mail', 'good'),
    ]);
    await drainBatch(batch, {
      async execute(m) {
        if (m.idempotencyKey === 'bad') throw new Error('boom');
      },
    });
    expect(retried).toEqual(['bad']);
    expect(acked).toEqual(['good']);
  });
});
