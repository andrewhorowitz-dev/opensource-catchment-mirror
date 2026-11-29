import { describe, expect, it } from 'vitest';
import { computeFreshness, freshnessWindowMs } from '../src/core/freshness.js';
import type { HealthSignals } from '../src/core/types.js';
import { NOW } from './helpers.js';

function signals(partial: Partial<HealthSignals> = {}): HealthSignals {
  return {
    lastSuccessfulSyncAt: NOW,
    lastFailedSyncAt: null,
    consecutiveFailures: 0,
    apiHealthy: true,
    connectionState: 'connected',
    expectedCadenceMs: 15 * 60 * 1000,
    ...partial,
  };
}

describe('freshness contract', () => {
  it('a recent successful sync is fresh', () => {
    const verdict = computeFreshness(signals({ lastSuccessfulSyncAt: NOW - 60_000 }), NOW);
    expect(verdict.state).toBe('fresh');
    expect(verdict.lastSuccessAgeMs).toBe(60_000);
  });

  it('a feed that has never synced is stale (unknown), never fresh', () => {
    const verdict = computeFreshness(signals({ lastSuccessfulSyncAt: null }), NOW);
    expect(verdict.state).toBe('stale');
    expect(verdict.reasons).toContain('never-synced');
    expect(verdict.lastSuccessAgeMs).toBeNull();
  });

  it('a success older than the dynamic window is stale', () => {
    const s = signals({ lastSuccessfulSyncAt: NOW - freshnessWindowMs(signals()) - 1 });
    expect(computeFreshness(s, NOW).state).toBe('stale');
  });

  it('the freshness window is dynamic: a slower cadence widens it', () => {
    const fast = freshnessWindowMs(signals({ expectedCadenceMs: 5 * 60 * 1000 }));
    const slow = freshnessWindowMs(signals({ expectedCadenceMs: 60 * 60 * 1000 }));
    expect(slow).toBeGreaterThan(fast);
  });

  it('a revoked connection is down, with the reason named', () => {
    const verdict = computeFreshness(signals({ connectionState: 'revoked' }), NOW);
    expect(verdict.state).toBe('down');
    expect(verdict.reasons).toContain('connection-revoked');
  });

  it('an unhealthy API is down even with a recent success', () => {
    const verdict = computeFreshness(signals({ apiHealthy: false }), NOW);
    expect(verdict.state).toBe('down');
    expect(verdict.reasons).toContain('api-unhealthy');
  });

  it('repeated consecutive failures are down; one or two are not', () => {
    expect(computeFreshness(signals({ consecutiveFailures: 3 }), NOW).state).toBe('down');
    expect(computeFreshness(signals({ consecutiveFailures: 2 }), NOW).state).toBe('fresh');
  });
});
