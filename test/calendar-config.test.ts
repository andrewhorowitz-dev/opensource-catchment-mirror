/**
 * Calendar configuration (Phase 2): CM_CALENDAR_RETENTION_DAYS and
 * CM_CALENDAR_IDS follow the same never-throws parsing discipline
 * as the mail variables, and the webhook address derives from the
 * configured hostname.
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

  it('CM_CALENDAR_IDS parses a comma list and is empty when absent', () => {
    expect(configFromEnv({}).calendarIds).toEqual([]);
    expect(configFromEnv({ CM_CALENDAR_IDS: 'cal-a, cal-b ,,cal-c' }).calendarIds).toEqual([
      'cal-a',
      'cal-b',
      'cal-c',
    ]);
  });

  it('calendarWebhookAddress derives from the configured hostname', () => {
    const cfg = configFromEnv({ CM_HOSTNAME: 'collector.example' });
    expect(calendarWebhookAddress(cfg)).toBe('https://collector.example/calendar/notify');
  });
});
