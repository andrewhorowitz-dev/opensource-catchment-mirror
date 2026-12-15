/**
 * Calendar configuration (Phase 2): CM_CALENDAR_RETENTION_DAYS,
 * CM_CALENDAR_WINDOW_BACK_DAYS / CM_CALENDAR_WINDOW_FORWARD_DAYS,
 * and CM_CALENDAR_EXCLUDE_NAMES follow the same never-throws
 * parsing discipline as the mail variables, and the webhook
 * address derives from the configured hostname.
 */

import { describe, expect, it } from 'vitest';
import { calendarWebhookAddress, configFromEnv } from '../src/host/config.js';

const DAY = 24 * 60 * 60 * 1000;

describe('calendar config', () => {
  it('CM_CALENDAR_RETENTION_DAYS parses to milliseconds and defaults to 7 days', () => {
    expect(configFromEnv({}).calendarRetentionMs).toBe(7 * DAY);
    expect(configFromEnv({ CM_CALENDAR_RETENTION_DAYS: '3' }).calendarRetentionMs).toBe(3 * DAY);
  });

  it('an unparseable retention value falls back to the default', () => {
    expect(configFromEnv({ CM_CALENDAR_RETENTION_DAYS: 'abc' }).calendarRetentionMs).toBe(7 * DAY);
    expect(configFromEnv({ CM_CALENDAR_RETENTION_DAYS: '0' }).calendarRetentionMs).toBe(7 * DAY);
  });

  it('CM_CALENDAR_WINDOW_BACK_DAYS and CM_CALENDAR_WINDOW_FORWARD_DAYS parse to milliseconds and default to 30 days each', () => {
    const dflt = configFromEnv({});
    expect(dflt.calendarWindowBackMs).toBe(30 * DAY);
    expect(dflt.calendarWindowForwardMs).toBe(30 * DAY);
    const cfg = configFromEnv({
      CM_CALENDAR_WINDOW_BACK_DAYS: '14',
      CM_CALENDAR_WINDOW_FORWARD_DAYS: '365',
    });
    expect(cfg.calendarWindowBackMs).toBe(14 * DAY);
    expect(cfg.calendarWindowForwardMs).toBe(365 * DAY);
  });

  it('unparseable or non-positive window edges fall back to the 30-day defaults', () => {
    for (const bad of ['abc', '0', '-5', '1.5']) {
      const cfg = configFromEnv({
        CM_CALENDAR_WINDOW_BACK_DAYS: bad,
        CM_CALENDAR_WINDOW_FORWARD_DAYS: bad,
      });
      expect(cfg.calendarWindowBackMs).toBe(30 * DAY);
      expect(cfg.calendarWindowForwardMs).toBe(30 * DAY);
    }
  });

  it('the window edges and the retention are independent knobs', () => {
    const widened = configFromEnv({ CM_CALENDAR_WINDOW_FORWARD_DAYS: '365' });
    expect(widened.calendarWindowForwardMs).toBe(365 * DAY);
    expect(widened.calendarRetentionMs).toBe(7 * DAY);
    const retained = configFromEnv({ CM_CALENDAR_RETENTION_DAYS: '30' });
    expect(retained.calendarRetentionMs).toBe(30 * DAY);
    expect(retained.calendarWindowBackMs).toBe(30 * DAY);
    expect(retained.calendarWindowForwardMs).toBe(30 * DAY);
  });

  it('CM_CALENDAR_EXCLUDE_NAMES parses a comma list of names and is empty when absent', () => {
    expect(configFromEnv({}).calendarExcludeNames).toEqual([]);
    expect(
      configFromEnv({ CM_CALENDAR_EXCLUDE_NAMES: 'Family, Logistics ,,Maybes' })
        .calendarExcludeNames,
    ).toEqual(['Family', 'Logistics', 'Maybes']);
  });

  it('CM_CALENDAR_NO_PUSH_NAMES parses a comma list of names and is empty when absent', () => {
    expect(configFromEnv({}).calendarNoPushNames).toEqual([]);
    expect(
      configFromEnv({ CM_CALENDAR_NO_PUSH_NAMES: 'WOHS Bands, School ICS' }).calendarNoPushNames,
    ).toEqual(['WOHS Bands', 'School ICS']);
  });

  it('CM_CALENDAR_PASS_MAX_CALENDARS and CM_CALENDAR_FILL_PAGE_BUDGET parse as counts and default to the module bounds', () => {
    const dflt = configFromEnv({});
    expect(dflt.calendarPassMaxCalendars).toBe(2);
    expect(dflt.calendarFillPageBudget).toBe(2);
    const cfg = configFromEnv({
      CM_CALENDAR_PASS_MAX_CALENDARS: '9',
      CM_CALENDAR_FILL_PAGE_BUDGET: '12',
    });
    expect(cfg.calendarPassMaxCalendars).toBe(9);
    expect(cfg.calendarFillPageBudget).toBe(12);
  });

  it('unparseable or non-positive pass bounds fall back to the module defaults', () => {
    for (const bad of ['abc', '0', '-2', '1.5']) {
      const cfg = configFromEnv({
        CM_CALENDAR_PASS_MAX_CALENDARS: bad,
        CM_CALENDAR_FILL_PAGE_BUDGET: bad,
      });
      expect(cfg.calendarPassMaxCalendars).toBe(2);
      expect(cfg.calendarFillPageBudget).toBe(2);
    }
  });

  it('calendarWebhookAddress derives from the configured hostname', () => {
    const cfg = configFromEnv({ CM_HOSTNAME: 'collector.example' });
    expect(calendarWebhookAddress(cfg)).toBe('https://collector.example/calendar/notify');
  });
});
