import { describe, expect, it } from 'vitest';
import {
  DAY_MS,
  MAIL_RETENTION_DEFAULT_MS,
  RETENTION_CEILINGS_MS,
  RetentionPolicyError,
  effectiveLimitMs,
  retainedItems,
  shouldTrim,
  validateHostPolicy,
} from '../src/core/retention.js';
import { makeItem, NOW } from './helpers.js';

describe('retention ceilings', () => {
  it('mail is kept at 29 days old and trimmed at 31 days old', () => {
    const fresh = makeItem('mail', { sourceCreatedAt: NOW - 29 * DAY_MS });
    const stale = makeItem('mail', { sourceCreatedAt: NOW - 31 * DAY_MS });
    expect(shouldTrim(fresh, {}, NOW)).toBe(false);
    expect(shouldTrim(stale, {}, NOW)).toBe(true);
  });

  it('a configured non-default mail retention trims older mail and keeps newer', () => {
    // A short configured retention (2 days) is honored by the trim:
    // mail younger than the limit is kept, older mail is trimmed.
    const policy = { mail: 2 * DAY_MS };
    const kept = makeItem('mail', { sourceCreatedAt: NOW - DAY_MS });
    const trimmed = makeItem('mail', { sourceCreatedAt: NOW - 3 * DAY_MS });
    expect(shouldTrim(kept, policy, NOW)).toBe(false);
    expect(shouldTrim(trimmed, policy, NOW)).toBe(true);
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
      makeItem('mail', { id: 'b', sourceCreatedAt: NOW - 31 * DAY_MS }),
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

  it('mail has no system-max ceiling entry (ruled 30-day retention carried by the module default)', () => {
    // Andrew ruled Dec 11, 2026: mail is kept up to 30 days old,
    // superseding the Nov 30, 2026 3-day ruling (spec §13.2/§20.1).
    // The ruling is carried by the 30-day module default, so the
    // system-max table keeps no mail entry and host-limit validation
    // runs against Infinity here.
    expect(RETENTION_CEILINGS_MS.mail).toBe(Number.POSITIVE_INFINITY);
    expect(() => validateHostPolicy({ mail: 30 * DAY_MS })).not.toThrow();
  });

  it('calendar has no system-max ceiling entry (the 7-day entry was the module default, never a ruled ceiling)', () => {
    // Same shape as mail above: the 7-day calendar entry in the
    // system-max table was the module's own default dressed as a
    // ceiling — the spec never authorized it. Andrew's Dec 12, 2026
    // ruling (calendar retention 30 days, matching mail) is host
    // configuration, so validation runs against Infinity here too.
    expect(RETENTION_CEILINGS_MS.calendar).toBe(Number.POSITIVE_INFINITY);
  });

  it('a host policy with calendar retention at 30 days validates without throwing (Dec 12, 2026 ruling)', () => {
    // Regression (Dec 12, 2026): with the 7-day ceiling entry in
    // place, this exact policy — Andrew's configured
    // CM_CALENDAR_RETENTION_DAYS=30 — threw RetentionPolicyError at
    // engine construction and failed every sync and read fill for
    // the account.
    expect(() => validateHostPolicy({ calendar: 30 * DAY_MS })).not.toThrow();
    expect(() => validateHostPolicy({ mail: 30 * DAY_MS, calendar: 30 * DAY_MS })).not.toThrow();
    // And no ceiling means longer host configurations validate too.
    expect(() => validateHostPolicy({ calendar: 365 * DAY_MS })).not.toThrow();
  });

  it('mail falls back to the 30-day module default when undeclared', () => {
    expect(MAIL_RETENTION_DEFAULT_MS).toBe(30 * DAY_MS);
    expect(effectiveLimitMs({}, 'mail')).toBe(30 * DAY_MS);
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
