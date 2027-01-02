/**
 * The thin projection for the streaming read (§11.1, Dec 12, 2026).
 *
 * A stream request may carry `thin: true`: each item is then
 * projected down to its metadata/scheduling fields SERVER-SIDE,
 * before it is framed — in thin mode the full item never crosses
 * the wire at all. That is also the privacy property: a thin
 * consumer never receives body text, so a consumer that only needs
 * to know WHAT is scheduled, or THAT mail arrived, is never handed
 * content it has no business holding.
 *
 * The envelope (id, tenant/account, feed, ingestion class, the
 * source timestamps) always survives intact — watermark arithmetic
 * and dedupe-by-id work exactly as in full mode. What changes is
 * only the payload:
 *
 *   mail     → { from, subject, snippet }, read out of the cached
 *              Gmail message resource (the sender/subject headers
 *              and the snippet). No MIME parts, no body, nothing
 *              else from the resource.
 *   calendar → from the event resource only the keys it actually
 *              carries among summary, start, end, location, status.
 *              Description, attendees, and every other resource
 *              field are dropped. Tombstones (§9.2) are already thin
 *              by construction and pass through unchanged.
 *   other    → no projection is defined; the payload is dropped
 *              entirely (envelope only).
 *
 * Projection never throws: a payload that does not have the
 * expected shape projects to whatever could be read from it,
 * down to an empty object.
 */

import type { CachedItem } from './types.js';

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * One header out of a Gmail MIME part's [{name, value}] header list.
 * Exported for the read contract's from/subject filters
 * (bounded-read.ts), which read the same headers the thin
 * projection does — one walk, shared by both.
 */
export function headerValue(headers: unknown, name: string): string | undefined {
  if (!Array.isArray(headers)) return undefined;
  for (const header of headers) {
    const rec = asRecord(header);
    if (
      rec &&
      typeof rec.name === 'string' &&
      rec.name.toLowerCase() === name &&
      typeof rec.value === 'string'
    ) {
      return rec.value;
    }
  }
  return undefined;
}

/** The calendar payload keys a thin consumer receives — nothing else. */
const CALENDAR_THIN_KEYS = ['summary', 'start', 'end', 'location', 'status'] as const;

/** Project one cached item to its thin form (envelope intact, payload cut down). */
export function projectThinItem(item: CachedItem): CachedItem {
  const payload = asRecord(item.payload);
  if (!payload) return { ...item, payload: {} };

  if (item.feed === 'mail') {
    const thin: Record<string, unknown> = {};
    const mime = asRecord(payload.payload);
    const from = headerValue(mime?.headers, 'from');
    const subject = headerValue(mime?.headers, 'subject');
    if (from !== undefined) thin.from = from;
    if (subject !== undefined) thin.subject = subject;
    if (typeof payload.snippet === 'string') thin.snippet = payload.snippet;
    return { ...item, payload: thin };
  }

  if (item.feed === 'calendar') {
    // A tombstone (§9.2) is already thin by construction — the
    // content-free {id, calendarId, status, updated} shape passes
    // through unchanged rather than losing its id/calendarId.
    if (payload.status === 'cancelled' && !('summary' in payload) && !('start' in payload)) {
      return item;
    }
    const thin: Record<string, unknown> = {};
    for (const key of CALENDAR_THIN_KEYS) {
      if (key in payload) thin[key] = payload[key];
    }
    return { ...item, payload: thin };
  }

  return { ...item, payload: {} };
}
