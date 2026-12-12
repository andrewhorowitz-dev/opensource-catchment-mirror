/**
 * The Server-Sent Events transport for the streaming read (§11,
 * Dec 12, 2026 addition). The StreamReadService decides WHAT is
 * delivered; this module decides how it is framed on the wire:
 *
 *   event: item      — one delivered item (the CachedItem as JSON),
 *                      with an `id:` line carrying the item's
 *                      sourceUpdatedAt — its watermark position, so
 *                      a browser EventSource tracks Last-Event-ID
 *                      in exactly the units the watermark uses
 *   : keepalive      — an SSE comment beat while waiting
 *   event: caught-up — follow mode: catch-up complete, stream open
 *   event: reconnect — follow mode's terminal event at the lifetime
 *                      bound: reopen with this watermark
 *   event: closing   — the stream is being dropped (slow consumer)
 *   event: done      — terminal success: { kind: 'done', watermark }
 *   event: error     — terminal failure: { kind: 'error', code }
 *
 * The framing carries the contract's core discipline: a stream NEVER
 * just ends and looks complete. It ends with `done`, `reconnect`, or
 * `error` — and a consumer that sees none of them knows the delivery
 * was cut, not completed.
 *
 * Slow-consumer discipline: every write races a stall deadline
 * (SSE_WRITE_STALL_MS). A consumer that stops reading blocks a write;
 * when the deadline passes the producer unwinds, one best-effort
 * `closing` event is attempted, and the stream is dropped. Buffering
 * never grows beyond the transform stream's own backpressure — the
 * watermark the consumer already holds makes the drop lossless.
 */

import { isReadContractError } from './errors.js';
import type { StreamOutcome, StreamSink } from './stream-read.js';
import type { CachedItem } from './types.js';

/** One framed SSE event (a JSON payload is always a single line). */
export function sseEvent(event: string, data: unknown): string {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

/** An item event: named, with the item's watermark position as its SSE id. */
export function sseItemEvent(item: CachedItem): string {
  return `event: item\nid: ${item.sourceUpdatedAt}\ndata: ${JSON.stringify(item)}\n\n`;
}

/** The keepalive beat: an SSE comment line, ignored by consumers. */
export const SSE_KEEPALIVE = ': keepalive\n\n';

/** A single write may block this long before the consumer is judged stalled. */
export const SSE_WRITE_STALL_MS = 15_000;

export interface StreamResponseOptions {
  /** Override the write-stall deadline (tests use a short one). */
  stallMs?: number;
}

/**
 * Run a stream producer and frame its deliveries as an SSE
 * response. The response returns immediately; the producer runs
 * detached and closes the stream after its terminal event.
 */
export function streamReadResponse(
  run: (sink: StreamSink) => Promise<{ watermark: number; outcome?: StreamOutcome }>,
  opts: StreamResponseOptions = {},
): Response {
  const stallMs = opts.stallMs ?? SSE_WRITE_STALL_MS;
  const encoder = new TextEncoder();
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  const writer = writable.getWriter();
  let stalled = false;
  let deliveredWatermark = 0;

  const writeRaw = async (text: string): Promise<void> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      await Promise.race([
        writer.write(encoder.encode(text)),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error('sse write stalled')), stallMs);
        }),
      ]);
    } catch (err) {
      stalled = true;
      throw err;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  };

  const sink: StreamSink = {
    item: async (item) => {
      if (item.sourceUpdatedAt > deliveredWatermark) deliveredWatermark = item.sourceUpdatedAt;
      await writeRaw(sseItemEvent(item));
    },
    keepalive: () => writeRaw(SSE_KEEPALIVE),
    caughtUp: (watermark) => writeRaw(sseEvent('caught-up', { kind: 'caught-up', watermark })),
    reconnect: (watermark) => writeRaw(sseEvent('reconnect', { kind: 'reconnect', watermark })),
  };

  void (async () => {
    try {
      const result = await run(sink);
      // A follow that reached its lifetime bound already sent its
      // terminal `reconnect` event through the sink; `done` is only
      // for catch-up streams.
      if (result.outcome !== 'reconnect') {
        await writeRaw(sseEvent('done', { kind: 'done', watermark: result.watermark }));
      }
    } catch (err) {
      if (stalled) {
        // Slow consumer: one best-effort closing event on a short
        // leash, then the stream is dropped (in the finally). The
        // watermark already delivered makes the drop lossless.
        await Promise.race([
          writer
            .write(
              encoder.encode(
                sseEvent('closing', {
                  kind: 'closing',
                  reason: 'slow-consumer',
                  watermark: deliveredWatermark,
                }),
              ),
            )
            .catch(() => undefined),
          new Promise((resolve) => setTimeout(resolve, 1000)),
        ]);
      } else {
        const code = isReadContractError(err) ? err.code : 'SOMETHING_WORSE';
        await writeRaw(sseEvent('error', { kind: 'error', code })).catch(() => undefined);
      }
    } finally {
      // Close on a short leash too: with a dead consumer the queued
      // chunks may never drain, and the runtime ends the request
      // when the client disconnects regardless.
      await Promise.race([
        writer.close().catch(() => undefined),
        new Promise((resolve) => setTimeout(resolve, 1000)),
      ]);
    }
  })();
  return new Response(readable, {
    headers: {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache',
    },
  });
}
