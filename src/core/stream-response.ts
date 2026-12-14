/**
 * The Server-Sent Events transport for the streaming read (§11,
 * Dec 12, 2026 addition). The StreamReadService decides WHAT is
 * delivered; this module decides how it is framed on the wire:
 *
 *   event: item      — one delivered item (the CachedItem as JSON),
 *                      with an `id:` line carrying the item's
 *                      sourceUpdatedAt — its watermark position, so
 *                      a browser EventSource tracks Last-Event-ID
 *                      in exactly the units the watermark uses.
 *                      On an encrypted stream (§11.2) item events
 *                      keep this same framing (envelope clear);
 *                      only each item's body is sealed in place
 *                      (read-encrypt.ts). No key material ever
 *                      crosses the stream: the service public key
 *                      reached the consumer in the /authenticate
 *                      response, before the stream opened
 *   : keepalive      — an SSE comment beat while waiting
 *   event: caught-up — follow mode: catch-up complete, stream open
 *   event: reconnect — follow mode's terminal event at the follow
 *                      bound or the session's token expiry:
 *                      { kind: 'reconnect', watermark, reason }
 *                      with reason 'bound' | 'token-expired'. The
 *                      event is a handover of everything needed to
 *                      resubscribe — the watermark (position) and
 *                      the reason (whether a fresh authenticate is
 *                      needed first). The protocol never
 *                      resubscribes anyone; resubscribing is the
 *                      consumer's own deliberate act, always from
 *                      the carried watermark, never from the
 *                      beginning
 *   event: closing   — best-effort courtesy when the stream is
 *                      dropped for a stalled consumer (who may not
 *                      be able to read it at all); carries the same
 *                      reason the done would have carried
 *   event: done      — the terminal event for every non-follow
 *                      ending and for follow's service-side endings:
 *                      { kind: 'done', watermark, reason } — the
 *                      watermark of what was actually delivered and
 *                      the TRUTHFUL reason the stream ended:
 *                      'complete' (ran to the end), 'revoked' (the
 *                      client, its reader, or the reader's ID was
 *                      revoked/changed), 'service-off' (ingestion
 *                      or the feed was switched off), 'key-rotated'
 *                      (the service key pair changed under an
 *                      encrypted stream), or 'error/<code>' (cut
 *                      short by a failure — the reason is what keeps
 *                      it from masquerading as a completion). A
 *                      done/'revoked' or done/'service-off' carries
 *                      NO resubscribe keys.
 *
 * The framing carries the contract's core discipline: a stream
 * never ends without the truthful reason on its done (or, for a
 * follow's bounded end, on its reconnect offer). A consumer that
 * sees no terminal event at all knows the delivery was cut by the
 * transport, not ended by the service.
 *
 * Slow-consumer discipline: every write races a stall deadline
 * (SSE_WRITE_STALL_MS). A consumer that stops reading blocks a write;
 * when the deadline passes the producer unwinds, one best-effort
 * `closing` event is attempted, and the stream is dropped. Buffering
 * never grows beyond the transform stream's own backpressure — the
 * watermark the consumer already holds makes the drop lossless.
 */

import { isReadContractError } from './errors.js';
import type { ReadEncryption } from './read-encrypt.js';
import type { StreamResult, StreamSink } from './stream-read.js';
import type { StreamTerminalEvent } from './stream-stats.js';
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
  /**
   * The request's key-agreement result (read-encrypt.ts), when the
   * caller opted into encryption: every item's body is sealed in
   * place (envelope clear) before framing. Absent → the stream is
   * byte-identical to the unencrypted framing.
   */
  encryption?: ReadEncryption;
  /**
   * Observability (§11.2 stream counters): the stream's single
   * terminal report — invoked exactly once, when the stream's
   * ending is known and before the stream closes: a done with its
   * truthful reason, a follow's reconnect offer, or the
   * slow-consumer drop. Awaited, but a failing callback never
   * breaks the stream it observes.
   */
  onTerminal?: (event: StreamTerminalEvent) => void | Promise<void>;
}

/**
 * Run a stream producer and frame its deliveries as an SSE
 * response. The response returns immediately; the producer runs
 * detached and closes the stream after its terminal event.
 */
export function streamReadResponse(
  run: (sink: StreamSink) => Promise<StreamResult>,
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

  const encryption = opts.encryption;
  const sink: StreamSink = {
    item: async (item) => {
      if (item.sourceUpdatedAt > deliveredWatermark) deliveredWatermark = item.sourceUpdatedAt;
      if (encryption) {
        // Sealing failure throws into the producer, which ends the
        // stream with the terminal done (reason 'error/<code>') —
        // an item whose body cannot be sealed is never sent in the
        // clear instead.
        await writeRaw(sseItemEvent(await encryption.sealItem(item)));
      } else {
        await writeRaw(sseItemEvent(item));
      }
    },
    keepalive: () => writeRaw(SSE_KEEPALIVE),
    caughtUp: (watermark) => writeRaw(sseEvent('caught-up', { kind: 'caught-up', watermark })),
    reconnect: (watermark, reason, clientId) =>
      writeRaw(
        sseEvent('reconnect', {
          kind: 'reconnect',
          watermark,
          reason,
          // The chaining key rides token-expired offers only: it
          // is the clientId to present as previousClientId at the
          // next authenticate (§11.2).
          ...(clientId ? { clientId } : {}),
        }),
      ),
  };

  const reportTerminal = async (event: StreamTerminalEvent): Promise<void> => {
    if (!opts.onTerminal) return;
    try {
      await opts.onTerminal(event);
    } catch {
      // The counter must never break the stream it observes.
    }
  };

  void (async () => {
    try {
      const result = await run(sink);
      // A follow that reached its bound already sent its terminal
      // reconnect OFFER through the sink; every other ending is
      // this done, carrying the service's truthful reason.
      if (result.outcome !== 'reconnect') {
        await writeRaw(
          sseEvent('done', {
            kind: 'done',
            watermark: result.watermark,
            reason: result.reason,
            // A paused ending (§10.7) names its pause on the
            // done itself — the code that engaged it and since
            // when — so the consumer presents "paused since
            // <time>" from the terminal event alone.
            ...(result.pause
              ? { pause: { code: result.pause.code, since: result.pause.since } }
              : {}),
          }),
        );
      }
      await reportTerminal(
        result.outcome === 'reconnect'
          ? { outcome: 'reconnect', reason: result.reason }
          : { outcome: 'done', reason: result.reason },
      );
    } catch (err) {
      if (stalled) {
        // Slow consumer: one best-effort closing event on a short
        // leash, carrying the same reason the done would have
        // carried, then the stream is dropped (in the finally).
        // The watermark already delivered makes the drop lossless.
        await Promise.race([
          writer
            .write(
              encoder.encode(
                sseEvent('closing', {
                  kind: 'closing',
                  reason: 'error/slow-consumer',
                  watermark: deliveredWatermark,
                }),
              ),
            )
            .catch(() => undefined),
          new Promise((resolve) => setTimeout(resolve, 1000)),
        ]);
        await reportTerminal({ outcome: 'dropped', reason: 'error/slow-consumer' });
      } else {
        // A failure after the stream opened: the terminal done
        // carries the delivered watermark and reason
        // 'error/<code>' — never a false 'complete'.
        const code = isReadContractError(err) ? err.code : 'SOMETHING_WORSE';
        const reason = `error/${code.toLowerCase().replace(/_/g, '-')}`;
        await writeRaw(
          sseEvent('done', { kind: 'done', watermark: deliveredWatermark, reason }),
        ).catch(() => undefined);
        await reportTerminal({ outcome: 'done', reason });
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
