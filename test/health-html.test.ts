/**
 * The health page (Dec 15, 2026): the human presentation of
 * the same CollectorHealth the JSON route serves — a readable
 * per-account calendar table with effective statuses. The
 * renderer formats only; these tests pin the table's content,
 * the escaping (calendar names are account data), and the
 * absent-section behavior.
 */

import { describe, expect, it } from 'vitest';
import type { CollectorHealth } from '../src/host/health.js';
import { renderHealthHtml } from '../src/host/health-html.js';
import { NOW } from './helpers.js';

function healthWith(calendars?: {
  calendars: {
    calendarId: string;
    name: string | null;
    accessRole: string | null;
    accessClass: 'writable' | 'shared-read' | 'reference' | 'super-public';
    primary: boolean;
    status: 'mirrored' | 'excluded';
    pushUnsupported: boolean;
  }[];
  warnings: { kind: 'exclusion-unmatched'; name: string }[];
}): CollectorHealth {
  return {
    tenantId: 'tenant-1' as never,
    ingestionEnabled: true,
    config: { fingerprint: 'abcd1234', hardFailures: [], warnings: [] },
    accounts: [
      {
        accountId: 'sub-123' as never,
        email: 'andrew@example.com',
        status: 'bound',
        freshness: { state: 'fresh', reasons: [], lastSuccessAgeMs: 0 },
        lastSuccessfulSyncAt: NOW,
        lastFailedSyncAt: null,
        consecutiveFailures: 0,
        ...(calendars ? { calendars } : {}),
      },
    ],
    authorizedUserCount: 1,
    unknownIdentities: [],
  };
}

describe('renderHealthHtml', () => {
  it('renders the per-account calendar table with names, IDs, access, and effective statuses', () => {
    const html = renderHealthHtml(
      healthWith({
        calendars: [
          { calendarId: 'cal-primary', name: 'Main', accessRole: 'owner', accessClass: 'writable', primary: true, status: 'mirrored', pushUnsupported: false },
          { calendarId: 'cal-family', name: 'Family', accessRole: 'owner', accessClass: 'writable', primary: false, status: 'excluded', pushUnsupported: false },
          { calendarId: 'cal-bands', name: 'WOHS Bands', accessRole: 'reader', accessClass: 'shared-read', primary: false, status: 'mirrored', pushUnsupported: true },
        ],
        warnings: [{ kind: 'exclusion-unmatched', name: 'Nope' }],
      }),
    );
    expect(html).toContain('andrew@example.com');
    expect(html).toContain('<table>');
    expect(html).toContain('Family');
    expect(html).toContain('cal-family');
    expect(html).toContain('excluded');
    expect(html).toContain('WOHS Bands');
    expect(html).toContain('reader');
    expect(html).toContain('mirrored');
    expect(html).toContain('polling (push unsupported)');
    expect(html).toContain('push');
    expect(html).toContain('shared read');
    expect(html).toContain('writable');
    expect(html).toContain('exclusion-unmatched');
    expect(html).toContain('Nope');
    expect(html).toContain('abcd1234');
  });

  it('escapes calendar names — account data is not markup', () => {
    const html = renderHealthHtml(
      healthWith({
        calendars: [
          { calendarId: 'cal-x', name: '<script>alert(1)</script>', accessRole: 'owner', accessClass: 'writable', primary: false, status: 'mirrored', pushUnsupported: false },
        ],
        warnings: [],
      }),
    );
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;');
  });

  it('omits the calendar table when the account reports no coverage section', () => {
    const html = renderHealthHtml(healthWith(undefined));
    expect(html).toContain('andrew@example.com');
    expect(html).not.toContain('<table>');
    expect(html).not.toContain('Calendars');
  });
});
