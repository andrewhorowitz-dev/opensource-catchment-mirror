import { describe, expect, it } from 'vitest';
import {
  RECONCILIATION_BASE_MS,
  RECONCILIATION_JITTER_MS,
  nextReconciliationDelayMs,
} from '../src/core/jitter.js';

const MIN = RECONCILIATION_BASE_MS - RECONCILIATION_JITTER_MS;
const MAX = RECONCILIATION_BASE_MS + RECONCILIATION_JITTER_MS;

describe('jittered reconciliation', () => {
  it('rng at 0 yields exactly 55 minutes (base minus jitter)', () => {
    expect(nextReconciliationDelayMs(() => 0)).toBe(MIN);
    expect(MIN).toBe(55 * 60 * 1000);
  });

  it('rng approaching 1 yields at most 65 minutes (base plus jitter)', () => {
    expect(nextReconciliationDelayMs(() => 0.999999)).toBeLessThanOrEqual(MAX);
    expect(MAX).toBe(65 * 60 * 1000);
  });

  it('rng at 0.5 yields exactly the 60-minute base', () => {
    expect(nextReconciliationDelayMs(() => 0.5)).toBe(RECONCILIATION_BASE_MS);
  });

  it('every sample from the default rng stays within the 55–65 minute bounds', () => {
    for (let i = 0; i < 1000; i++) {
      const delay = nextReconciliationDelayMs();
      expect(delay).toBeGreaterThanOrEqual(MIN);
      expect(delay).toBeLessThanOrEqual(MAX);
    }
  });

  it('samples actually spread: not all instances wake at the same minute', () => {
    const seen = new Set<number>();
    for (let i = 0; i < 200; i++) seen.add(Math.round(nextReconciliationDelayMs() / 1000));
    expect(seen.size).toBeGreaterThan(50);
  });
});
