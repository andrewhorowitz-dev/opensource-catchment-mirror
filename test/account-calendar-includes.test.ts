/**
 * Per-account calendar include lists (Dec 27, 2026):
 * CM_ACCOUNT_CALENDAR_INCLUDES is the positive counterpart
 * of the per-account feed map — config says, per account,
 * exactly which calendars collection selects.
 *
 * Pinned here:
 *  - the encoding parses (entries `email:id,id,...`,
 *    separated by ';'), an entry with no IDs is an explicit
 *    empty list that still governs, and an account the map
 *    does not name resolves no list at all (it keeps the
 *    sweep derivation);
 *  - validation is LOUD, like the feed map's: a malformed
 *    entry or an entry naming an account outside
 *    CM_KNOWN_EMAILS is a HARD validateConfig failure — a
 *    typo must never silently widen or narrow collection;
 *  - the settled seed shape: one account lists its seven
 *    calendars (the shared Family calendar among them), the
 *    two calendar-less accounts are named with empty lists,
 *    and Family appears on the first account's list only.
 */

import { describe, expect, it } from 'vitest';
import {
  accountCalendarIncludeList,
  configFingerprint,
  configFromEnv,
  validateConfig,
} from '../src/host/config.js';

const KNOWN = 'fourpshot@gmail.com,andrewhorowitz3@gmail.com,andrew@andrewlabresearchstudio.com';

describe('CM_ACCOUNT_CALENDAR_INCLUDES parsing and validation', () => {
  it('a valid map parses: per-account ID lists land in order', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES:
        'fourpshot@gmail.com:cal-primary,cal-family; andrewhorowitz3@gmail.com:cal-a',
    });
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(cfg.accountCalendarIncludes.get('fourpshot@gmail.com')).toEqual([
      'cal-primary',
      'cal-family',
    ]);
    expect(cfg.accountCalendarIncludes.get('andrewhorowitz3@gmail.com')).toEqual(['cal-a']);
    expect(validateConfig(cfg).hard).toEqual([]);
  });

  it('an entry with no IDs is an explicit empty list that still governs', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'andrewhorowitz3@gmail.com:',
    });
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(accountCalendarIncludeList(cfg, 'andrewhorowitz3@gmail.com')).toEqual([]);
    expect(validateConfig(cfg).hard).toEqual([]);
  });

  it('an absent var names no account: the map is empty and every lookup misses', () => {
    const cfg = configFromEnv({ CM_KNOWN_EMAILS: KNOWN });
    expect(cfg.accountCalendarIncludes.size).toBe(0);
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(accountCalendarIncludeList(cfg, 'fourpshot@gmail.com')).toBeUndefined();
    expect(accountCalendarIncludeList(cfg, undefined)).toBeUndefined();
    expect(validateConfig(cfg).hard).toEqual([]);
  });

  it('IDs are trimmed and empty tokens dropped; the lookup normalizes the email', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com: cal-1 ,, cal-2 ',
    });
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(accountCalendarIncludeList(cfg, ' Fourpshot@Gmail.com ')).toEqual(['cal-1', 'cal-2']);
  });

  it('an entry without the email:id form is a hard failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com',
    });
    expect(cfg.accountCalendarIncludesIssues.length).toBeGreaterThan(0);
    expect(cfg.accountCalendarIncludes.size).toBe(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain(
      'account_calendar_includes_valid',
    );
  });

  it('an entry that does not start with an account email is a hard failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'not-an-email:cal-1',
    });
    expect(cfg.accountCalendarIncludesIssues.length).toBeGreaterThan(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain(
      'account_calendar_includes_valid',
    );
  });

  it('an account named twice is a hard failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com:cal-1;fourpshot@gmail.com:cal-2',
    });
    expect(cfg.accountCalendarIncludesIssues.length).toBeGreaterThan(0);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain(
      'account_calendar_includes_valid',
    );
  });

  it('the same calendar ID twice in one entry is a hard failure and the entry is dropped', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com:cal-1,cal-1',
    });
    expect(cfg.accountCalendarIncludesIssues.length).toBeGreaterThan(0);
    expect(cfg.accountCalendarIncludes.has('fourpshot@gmail.com')).toBe(false);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain(
      'account_calendar_includes_valid',
    );
  });

  it('an entry naming an account outside CM_KNOWN_EMAILS is a hard failure', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'stranger@example.com:cal-1',
    });
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(validateConfig(cfg).hard.map((i) => i.invariant)).toContain(
      'account_calendar_includes_known_accounts',
    );
  });

  it('the settled seed shape validates clean, with Family on the first account\u2019s list only', () => {
    const cfg = configFromEnv({
      CM_KNOWN_EMAILS: KNOWN,
      CM_ACCOUNT_CALENDAR_INCLUDES:
        'fourpshot@gmail.com:cal-primary,cal-alexis,cal-bailey,cal-maybes,cal-molly,cal-family,cal-logistics' +
        ';andrewhorowitz3@gmail.com:;andrew@andrewlabresearchstudio.com:',
    });
    expect(cfg.accountCalendarIncludesIssues).toEqual([]);
    expect(validateConfig(cfg).hard).toEqual([]);
    expect(accountCalendarIncludeList(cfg, 'fourpshot@gmail.com')).toEqual([
      'cal-primary',
      'cal-alexis',
      'cal-bailey',
      'cal-maybes',
      'cal-molly',
      'cal-family',
      'cal-logistics',
    ]);
    expect(accountCalendarIncludeList(cfg, 'andrewhorowitz3@gmail.com')).toEqual([]);
    expect(accountCalendarIncludeList(cfg, 'andrew@andrewlabresearchstudio.com')).toEqual([]);
    // The fourpshot-only Family rule: the shared calendar's
    // ID is on fourpshot's list and on no other account's.
    const withFamily = [...cfg.accountCalendarIncludes.entries()]
      .filter(([, ids]) => ids.includes('cal-family'))
      .map(([email]) => email);
    expect(withFamily).toEqual(['fourpshot@gmail.com']);
  });

  it('the fingerprint names the lists: same value, same fingerprint; a changed list, a new one', () => {
    const base = { CM_KNOWN_EMAILS: KNOWN };
    const a = configFromEnv({
      ...base,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com:cal-1,cal-2',
    });
    const b = configFromEnv({
      ...base,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com:cal-1,cal-2',
    });
    const c = configFromEnv({
      ...base,
      CM_ACCOUNT_CALENDAR_INCLUDES: 'fourpshot@gmail.com:cal-1,cal-3',
    });
    expect(configFingerprint(a)).toBe(configFingerprint(b));
    expect(configFingerprint(a)).not.toBe(configFingerprint(c));
  });
});
