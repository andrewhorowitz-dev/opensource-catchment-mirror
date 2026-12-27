/**
 * The health surface's human presentation (Dec 15, 2026).
 *
 * The JSON health payload is the machine-readable form; this
 * is the same derived data rendered for a person — one
 * computation, two presentations. This module only formats
 * what buildHealth produced (it derives nothing and reads
 * nothing), so the page can never disagree with the JSON.
 * Every interpolated value is escaped: calendar names are
 * account data, not markup.
 */

import type { CollectorHealth } from './health.js';

function esc(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
}

export function renderHealthHtml(health: CollectorHealth): string {
  const parts: string[] = [];
  parts.push('<!doctype html><meta charset="utf-8"><title>Catchment Mirror — health</title>');
  parts.push(
    '<style>body{font-family:system-ui,sans-serif;margin:2rem;max-width:64rem}' +
      'table{border-collapse:collapse;margin:0.5rem 0 1rem}th,td{border:1px solid #999;padding:0.3rem 0.6rem;text-align:left}' +
      '.excluded{opacity:0.65}.warn{color:#b00}</style>',
  );
  parts.push('<h1>Catchment Mirror — health</h1>');
  parts.push(
    `<p>Tenant ${esc(String(health.tenantId))} · ingestion ${health.ingestionEnabled ? 'on' : 'off'} · ` +
      `authorized users ${health.authorizedUserCount}` +
      (health.unknownIdentities.length > 0
        ? ` · <span class="warn">unknown identities: ${health.unknownIdentities.map((id) => esc(String(id))).join(', ')}</span>`
        : '') +
      '</p>',
  );
  if (health.config) {
    parts.push(
      `<p>Config fingerprint <code>${esc(health.config.fingerprint)}</code> · ` +
        `hard failures ${health.config.hardFailures.length} · warnings ${health.config.warnings.length}` +
        (health.config.feeds
          ? ` · feeds: mail ${esc(health.config.feeds.mail)} · calendar ${esc(health.config.feeds.calendar)}`
          : '') +
        '</p>',
    );
    for (const issue of [...health.config.hardFailures, ...health.config.warnings]) {
      parts.push(`<p class="warn">${esc(issue.invariant)}: ${esc(issue.detail)}</p>`);
    }
  }
  for (const account of health.accounts) {
    parts.push(`<h2>${esc(account.email)} (${esc(account.status)})</h2>`);
    parts.push(
      `<p>Freshness: ${esc(account.freshness.state)} · consecutive failures ${account.consecutiveFailures}</p>`,
    );
    if (account.feeds) {
      const feedText = (label: string, feed: { state: string; limitedBy: string | null }) =>
        `${label} ${esc(feed.state)}${feed.limitedBy ? ` (off at the ${esc(feed.limitedBy)} layer)` : ''}`;
      parts.push(
        `<p>Feeds: ${feedText('mail', account.feeds.mail)} · ${feedText('calendar', account.feeds.calendar)}</p>`,
      );
    }
    if (account.calendars) {
      parts.push('<h3>Calendars</h3>');
      if (account.calendars.listState) {
        parts.push(`<p>Calendar list: ${esc(account.calendars.listState.replace(/-/g, ' '))}</p>`);
      }
      parts.push(
        '<table><thead><tr><th>Calendar</th><th>ID</th><th>Access</th><th>Class</th><th>Primary</th><th>Status</th><th>Disposition</th><th>Updates</th></tr></thead><tbody>',
      );
      for (const cal of account.calendars.calendars) {
        parts.push(
          `<tr${cal.status === 'excluded' ? ' class="excluded"' : ''}>` +
            `<td>${esc(cal.name ?? '')}</td><td><code>${esc(cal.calendarId)}</code></td>` +
            `<td>${esc(cal.accessRole ?? '')}</td><td>${esc(cal.accessClass.replace('-', ' '))}</td><td>${cal.primary ? 'yes' : ''}</td>` +
            `<td>${esc(cal.status)}</td>` +
            `<td>${cal.coverageStatus ? esc(cal.coverageStatus.replace(/-/g, ' ')) : ''}${cal.cachedEventCount !== undefined ? ` · ${cal.cachedEventCount} cached` : ''}</td>` +
            `<td>${cal.status === 'excluded' ? '' : cal.pushStatus === 'skipped-by-class' ? 'push skipped by class (polling)' : cal.pushUnsupported ? 'polling (push unsupported)' : 'push'}</td></tr>`,
        );
      }
      parts.push('</tbody></table>');
      for (const warning of account.calendars.warnings) {
        const subject =
          warning.kind === 'calendar-not-included'
            ? (warning.name ?? warning.calendarId)
            : warning.kind === 'include-unmatched'
              ? warning.calendarId
              : warning.name;
        parts.push(`<p class="warn">Selection warning: ${esc(warning.kind)} — ${esc(subject)}</p>`);
      }
    }
  }
  return parts.join('\n');
}
