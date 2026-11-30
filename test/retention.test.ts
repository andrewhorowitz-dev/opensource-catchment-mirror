import { describe, expect, it } from 'vitest';
import {
  DAY_MS,
  RETENTION_CEILINGS_MS,
  RetentionPolicyError,
  effectiveLimitMs,
  retainedItems,
  shouldTrim,
  validateHostPolicy,
} from '../src/core/retention.js';
import { makeItem, NOW } from './helpers.js';

describe('retention ceilings', () => {
  it('mail is kept at 2.9 days old and trimmed at 3.1 days old', () => {
    const fresh = makeItem('mail', { sourceCreatedAt: NOW - 2.9 * DAY_MS });
    const stale = makeItem('mail', { sourceCreatedAt: NOW - 3.1 * DAY_MS });
    expect(shouldTrim(fresh, {}, NOW)).toBe(false);
    expect(shouldTrim(stale, {}, NOW)).toBe(true);
  });

  it('a completed task is trimmed once 3 days past completion', () => {
    const done = makeItem('tasks', { completedAt: NOW - 3.1 * DAY_MS });
    expect(shouldTrim(done, {}, NOW)).toBe(true);
  });

  it('an incomplete task is never trimmed by the completed-task rule', () => {
    const open = makeItem('tasks', { sourceCreatedAt: NOW - 90 * DAY_MS, sourceUpdatedAt: NOW - 90 * DAY_MS });
    expect(shouldTrim(open, {}, NOW)).toBe(false);
  });

  it('a calendar event is trimmed once more than a week past its end', () => {
    const recent = makeItem('calendar', { sourceEndAt: NOW - 6 * DAY_MS });
    const longPast = makeItem('calendar', { sourceEndAt: NOW - 8 * DAY_MS });
    expect(shouldTrim(recent, {}, NOW)).toBe(false);
    expect(shouldTrim(longPast, {}, NOW)).toBe(true);
  });

  it('a note is trimmed after 30 days unmodified and kept at 29', () => {
    const kept = makeItem('notes', { sourceUpdatedAt: NOW - 29 * DAY_MS });
    const trimmed = makeItem('notes', { sourceUpdatedAt: NOW - 31 * DAY_MS });
    expect(shouldTrim(kept, {}, NOW)).toBe(false);
    expect(shouldTrim(trimmed, {}, NOW)).toBe(true);
  });

  it('retainedItems filters a mixed set down to what the policy keeps', () => {
    const items = [
      makeItem('mail', { id: 'a', sourceCreatedAt: NOW - DAY_MS }),
      makeItem('mail', { id: 'b', sourceCreatedAt: NOW - 10 * DAY_MS }),
      makeItem('notes', { id: 'c', sourceUpdatedAt: NOW - 10 * DAY_MS }),
    ];
    expect(retainedItems(items, {}, NOW).map((i) => i.id)).toEqual(['a', 'c']);
  });
});

describe('host policy validation', () => {
  it('rejects an empty policy: a host with no declared policy does not run the module', () => {
    expect(() => validateHostPolicy({})).toThrow(RetentionPolicyError);
  });

  it('rejects a host limit above the system-max ceiling', () => {
    expect(() => validateHostPolicy({ tasks: RETENTION_CEILINGS_MS.tasks + 1 })).toThrow(
      RetentionPolicyError,
    );
  });

  it('mail has no system-max ceiling entry (ruled 3-day ceiling carried by the module default)', () => {
    // Andrew ruled Nov 30, 2026: mail is kept up to 3 days old,
    // resolving spec §13.2/§20.1 for mail. The ruling is carried by
    // the 3-day module default, so the system-max table keeps no mail
    // entry and host-limit validation runs against Infinity here.
    expect(RETENTION_CEILINGS_MS.mail).toBe(Number.POSITIVE_INFINITY);
    expect(() => validateHostPolicy({ mail: 30 * DAY_MS })).not.toThrow();
  });

  it('mail falls back to the 3-day module default when undeclared', () => {
    expect(effectiveLimitMs({}, 'mail')).toBe(3 * DAY_MS);
    expect(effectiveLimitMs({ mail: 7 * DAY_MS }, 'mail')).toBe(7 * DAY_MS);
  });

  it('accepts a host limit below the ceiling', () => {
    expect(() => validateHostPolicy({ mail: DAY_MS })).not.toThrow();
  });

  it('accepts a host limit exactly at the ceiling', () => {
    expect(() => validateHostPolicy({ notes: RETENTION_CEILINGS_MS.notes })).not.toThrow();
  });

  it('effectiveLimitMs falls back to the ceiling for undeclared feeds', () => {
    expect(effectiveLimitMs({ mail: DAY_MS }, 'mail')).toBe(DAY_MS);
    expect(effectiveLimitMs({ mail: DAY_MS }, 'notes')).toBe(RETENTION_CEILINGS_MS.notes);
  });
});
