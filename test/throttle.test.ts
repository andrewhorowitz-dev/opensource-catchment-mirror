import { describe, expect, it } from 'vitest';
import {
  GMAIL_BURST_UNITS_PER_SECOND,
  GMAIL_PACE_UNITS_PER_SECOND,
  TokenBucket,
} from '../src/feeds/mail/throttle.js';

/**
 * The quota pacer (Nov 30, 2026 sync fault, third capture): the
 * token bucket throttle.ts always documented but never had. A
 * fake clock makes the pacing deterministic: sleep() advances
 * fake time by exactly the requested wait.
 */
function fakeClockBucket(capacity: number, refillPerSecond: number) {
  let now = 0;
  const sleeps: number[] = [];
  const bucket = new TokenBucket({
    capacity,
    refillPerSecond,
    now: () => now,
    sleep: async (ms) => {
      sleeps.push(ms);
      now += ms;
    },
  });
  return { bucket, sleeps, elapsed: () => now };
}

describe('TokenBucket', () => {
  it('serves a full burst immediately, then paces at the refill rate', async () => {
    const { bucket, sleeps, elapsed } = fakeClockBucket(250, 200);
    await bucket.acquire(250); // the whole burst budget: no wait
    expect(sleeps).toEqual([]);
    await bucket.acquire(50); // 50 units at 200/s = 250 ms of fake time
    expect(elapsed()).toBe(250);
    await bucket.acquire(200); // a full second of refill
    expect(elapsed()).toBe(1250);
  });

  it('never lets concurrent acquirers overspend the bucket', async () => {
    const { bucket, elapsed } = fakeClockBucket(10, 100);
    // Three acquirers × 10 units against a 10-unit bucket refilling
    // at 100/s: total fake time must reach at least 200 ms (the
    // second and third spends each need a full refill).
    await Promise.all([bucket.acquire(10), bucket.acquire(10), bucket.acquire(10)]);
    expect(elapsed()).toBeGreaterThanOrEqual(200);
  });
});

describe('default pace (live-capture regression pin)', () => {
  it('a first minute of spend stays inside the per-minute window', () => {
    // At the original 200/s refill, a re-baseline's first minute
    // spent 250 (burst) + ~12,000 (refill) and Gmail still refused
    // with rateLimitExceeded — the per-minute per-user window
    // (~12,000 units) binds too. The default pace must keep
    // burst + 60 s of refill inside it.
    expect(GMAIL_BURST_UNITS_PER_SECOND + GMAIL_PACE_UNITS_PER_SECOND * 60).toBeLessThanOrEqual(12000);
    expect(GMAIL_PACE_UNITS_PER_SECOND).toBe(100);
  });
});
