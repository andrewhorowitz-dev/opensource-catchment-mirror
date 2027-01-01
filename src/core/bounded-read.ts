/**
 * The bounded read (board 999): how a plain /read answer is cut
 * into pages that can actually be served.
 *
 * The defect this replaces: the read path enumerated the whole
 * mirror into one array (mirrorList) and the Object answered
 * with one Response.json over it — one JSON.stringify of the
 * feed's entire payload set. For a large account (fourpshot's
 * mail mirror holds ~2,900 full Gmail payloads, 50–150 MB of
 * parsed JSON) that single string exceeds what the isolate can
 * build, and the read died as a bare RangeError dressed in the
 * SOMETHING_WORSE envelope — the health surface carried
 * "RangeError: Invalid string length" as the account's
 * debugLastSyncError while every consumer read a plain 503.
 * The stream path shared the defect (its sweep materialized
 * the same array before framing, so streams cut as STREAM_CUT).
 *
 * The fix is structural, not a bigger limit: no read ever
 * builds the one big string. Items are pulled from the mirror
 * one at a time (coordinator.mirrorIterate), filtered as they
 * pass, serialized one at a time into a ReadableStream that
 * keeps the existing answer envelope shape, and the page is
 * cut by two hard budgets — a maximum item count and a maximum
 * serialized byte size. When a page fills before the feed runs
 * out, the answer says so (`truncated: true`) and carries a
 * `nextCursor`; the next read resumes strictly after the last
 * delivered item. A truncated answer is labeled, never dressed
 * as complete — the same discipline the rest of the contract
 * keeps. And the one case paging cannot save — a single item
 * that alone exceeds the byte budget — fails closed with a
 * named SOMETHING_WORSE before the response opens, never a
 * RangeError and never a silently cut stream.
 *
 * This module is deliberately dependency-free: it is a small
 * boot-critical core (per-item serialization and byte
 * accounting) of the kind the fleet hand-writes rather than
 * adopting a library for.
 */

import { somethingWorse } from './errors.js';
import { headerValue } from './thin.js';
import type { CachedItem } from './types.js';

/**
 * The hard per-response budgets for a plain read. The item cap
 * is also the ceiling for a request's own `limit` knob (a limit
 * can only narrow a page, never widen it past the budget). The
 * byte cap counts the serialized envelope: 8 MiB sits far
 * under the isolate's memory while leaving room for the
 * reader layer to buffer and re-emit one page.
 */
export const READ_MAX_ITEMS = 1000;
export const READ_MAX_BYTES = 8 * 1024 * 1024;

/** Bytes held back for the envelope trailer when accounting a page. */
const TRAILER_RESERVE_BYTES = 256;

const ENVELOPE_PREFIX = '{"kind":"answer","items":[';

/**
 * The contract filters (§11, as amended Jan 1, 2027: reasonable
 * filters in the contract, applied per item during iteration —
 * the server-side form of the filters the VM-side reader shim
 * used to apply to a whole-window answer client-side, with the
 * same matching semantics):
 *
 *   from    — case-insensitive substring of the item's From
 *             header (mail; a missing header never matches).
 *   subject — case-insensitive substring of the Subject header.
 *   since   — the item's sourceCreatedAt is at or after it.
 *
 * The filters compose (all must pass). `limit` is NOT a filter:
 * it is a page size, applied where the page is cut (the
 * writer's maxItems), so a limited answer that stopped early
 * is still labeled truncated with a cursor.
 */
export interface ReadFilters {
  from?: string;
  subject?: string;
  since?: number;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** One Gmail header off a cached mail item, via the thin projection's walk. */
function mailHeader(item: CachedItem, name: string): string {
  const mime = asRecord(asRecord(item.payload)?.payload);
  return headerValue(mime?.headers, name) ?? '';
}

/** True when the item passes every filter present (an empty-string filter is no filter). */
export function itemMatchesFilters(item: CachedItem, filters: ReadFilters): boolean {
  if (filters.since !== undefined && item.sourceCreatedAt < filters.since) return false;
  if (filters.from) {
    if (!mailHeader(item, 'from').toLowerCase().includes(filters.from.toLowerCase())) return false;
  }
  if (filters.subject) {
    if (!mailHeader(item, 'subject').toLowerCase().includes(filters.subject.toLowerCase())) {
      return false;
    }
  }
  return true;
}

/** Apply the contract filters to an item source, per item, as items pass. */
export async function* filterReadItems(
  source: AsyncIterable<CachedItem>,
  filters: ReadFilters,
): AsyncGenerator<CachedItem> {
  for await (const item of source) {
    if (itemMatchesFilters(item, filters)) yield item;
  }
}

// ------------------------------------------------------------------
// Cursors. A cursor names the last item a page delivered; the
// next read resumes strictly after it. The wire form is opaque
// (a version prefix + base64url of the item id) so the shape
// can change without breaking the contract's meaning: a cursor
// is only ever valid handed back to a later read of the same
// feed, and a cursor this contract did not issue decodes to
// undefined and is refused, never guessed at.
// ------------------------------------------------------------------

const CURSOR_PREFIX = 'cmr1.';

export function encodeReadCursor(id: string): string {
  const bytes = new TextEncoder().encode(id);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return CURSOR_PREFIX + btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** The item id a cursor names, or undefined when the cursor is not one this contract issued. */
export function decodeReadCursor(cursor: string): string | undefined {
  if (typeof cursor !== 'string' || !cursor.startsWith(CURSOR_PREFIX)) return undefined;
  const body = cursor.slice(CURSOR_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) return undefined;
  try {
    const binary = atob(body.replaceAll('-', '+').replaceAll('_', '/'));
    const bytes = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

// ------------------------------------------------------------------
// The bounded writer.
// ------------------------------------------------------------------

export interface BoundedAnswerOptions {
  /** Hard item budget for this page (the request's limit, already clamped by the caller). */
  maxItems?: number;
  /** Hard serialized-byte budget for this page, envelope included. */
  maxBytes?: number;
  /**
   * Per-item wire transform, applied before serialization —
   * the encryption seal rides here, so byte accounting runs on
   * the sealed form the wire actually carries.
   */
  mapItem?: (item: CachedItem) => Promise<unknown> | unknown;
}

export interface BoundedAnswer {
  /** The answer envelope as a byte stream; read it to the end for the full page. */
  stream: ReadableStream<Uint8Array>;
}

/**
 * Cut one bounded page from an item source and stream it in
 * the answer envelope. The first item is pulled and serialized
 * BEFORE the stream is returned: if it alone exceeds the byte
 * budget, this rejects with a named SOMETHING_WORSE while the
 * caller can still answer with the plain error envelope —
 * fail closed, before a single byte of a doomed page is sent.
 */
export async function createBoundedAnswer(
  source: AsyncIterable<CachedItem>,
  opts: BoundedAnswerOptions = {},
): Promise<BoundedAnswer> {
  const maxItems = Math.max(1, Math.floor(opts.maxItems ?? READ_MAX_ITEMS));
  const maxBytes = Math.max(1, Math.floor(opts.maxBytes ?? READ_MAX_BYTES));
  const mapItem = opts.mapItem;
  const encoder = new TextEncoder();
  const prefixBytes = encoder.encode(ENVELOPE_PREFIX).length;

  const iterator = source[Symbol.asyncIterator]();

  /** Serialize one source item to its wire chunk text (array-element semantics). */
  const serialize = async (item: CachedItem): Promise<{ id: string; text: string }> => {
    const wire = mapItem ? await mapItem(item) : item;
    const text = JSON.stringify(wire) ?? 'null';
    return { id: item.id, text };
  };

  // Pre-pull the first item: the too-big-for-any-page case must
  // fail here, before the response opens (see the header).
  let pending: { id: string; text: string } | undefined;
  {
    const first = await iterator.next();
    if (!first.done) {
      pending = await serialize(first.value);
      const cost = encoder.encode(pending.text).length;
      if (prefixBytes + cost + TRAILER_RESERVE_BYTES > maxBytes) {
        throw somethingWorse(
          `item ${pending.id} serializes to ${cost} bytes, over the per-response budget of ` +
            `${maxBytes} bytes — it cannot be served by this read path`,
        );
      }
    }
  }

  async function* chunks(): AsyncGenerator<Uint8Array> {
    yield encoder.encode(ENVELOPE_PREFIX);
    let bytes = prefixBytes;
    let count = 0;
    let lastId: string | undefined;
    let truncated = false;
    while (pending) {
      const current: { id: string; text: string } = pending;
      pending = undefined;
      const cost = encoder.encode(current.text).length + (count > 0 ? 1 : 0);
      if (count >= maxItems || bytes + cost + TRAILER_RESERVE_BYTES > maxBytes) {
        // The page is full and this item did not fit (or the
        // item budget ran out): it stays undelivered, the
        // cursor names the last delivered item, and the next
        // read resumes at this one.
        truncated = true;
        break;
      }
      yield encoder.encode((count > 0 ? ',' : '') + current.text);
      bytes += cost;
      count++;
      lastId = current.id;
      const next = await iterator.next();
      if (!next.done) pending = await serialize(next.value);
    }
    if (truncated && lastId !== undefined) {
      yield encoder.encode(`],"truncated":true,"nextCursor":"${encodeReadCursor(lastId)}"}`);
    } else {
      yield encoder.encode(']}');
    }
  }

  const chunkIterator = chunks();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      const next = await chunkIterator.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
    async cancel() {
      await chunkIterator.return(undefined);
    },
  });
  return { stream };
}
