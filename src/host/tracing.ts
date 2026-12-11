/**
 * Workers tracing context (spec §10.6).
 *
 * The collector annotates the invocation's active span — the
 * `cloudflare:workers` tracing pattern — with operational context
 * (tenant, account, route, trigger kind), and records a failed
 * sync's class/code on the span, so a trace in Workers
 * Observability answers the same "what's the error?" question as
 * the health surface's lastSyncError record.
 *
 * Discipline:
 *  - Attributes are operational metadata ONLY: tenant/account IDs
 *    (the operator's own, already on the health surface), route
 *    and trigger kinds, error classes/codes. Never mail content,
 *    never subjects, never credentials, never a raw error message.
 *  - The exception recorded on a span is SYNTHETIC — built from
 *    the error's class and code, never the thrown value — so no
 *    provider payload or message text can reach a trace.
 *  - Tracing is best-effort decoration: every helper swallows its
 *    own failures. A tracing problem must never break, slow, or
 *    change the outcome of the path it observes.
 *
 * The runtime's tracing surface (getActiveSpan / setAttributes /
 * recordException / setStatus — Workers changelog, Sep–Oct 2026)
 * is ahead of the pinned workers-types, whose Tracing interface
 * declares only the span-creation methods; the small surface used
 * here is therefore typed structurally and feature-detected, so an
 * older runtime simply no-ops.
 */

import { tracing } from 'cloudflare:workers';
import type { LastSyncError } from '../core/sync-error.js';

type SpanAttributeValue = string | number | boolean;

interface SpanLike {
  setAttribute?: (key: string, value: SpanAttributeValue) => unknown;
  setAttributes?: (attributes: Record<string, SpanAttributeValue>) => unknown;
  recordException?: (exception: { name?: string; message?: string; code?: string }) => void;
  setStatus?: (status: { code: 'error' | 'ok' | 'unset'; message?: string }) => void;
}

interface TracingLike {
  getActiveSpan?: () => SpanLike | undefined;
}

function activeSpan(): SpanLike | undefined {
  try {
    return (tracing as unknown as TracingLike).getActiveSpan?.() ?? undefined;
  } catch {
    return undefined;
  }
}

/** Set attributes on the invocation's active span, if there is one. */
export function setSpanAttributes(attributes: Record<string, SpanAttributeValue>): void {
  try {
    const span = activeSpan();
    if (!span) return;
    if (typeof span.setAttributes === 'function') {
      span.setAttributes(attributes);
      return;
    }
    if (typeof span.setAttribute === 'function') {
      for (const [key, value] of Object.entries(attributes)) {
        span.setAttribute(key, value);
      }
    }
  } catch {
    // Tracing must never break the path it observes.
  }
}

/**
 * Record a sync failure on the active span: the error class/code
 * as attributes, an error status, and a synthetic exception built
 * from the class/code only — never the raw error.
 */
export function recordSpanSyncError(error: Pick<LastSyncError, 'class' | 'code'>): void {
  try {
    const span = activeSpan();
    if (!span) return;
    setSpanAttributes({
      'error.class': error.class,
      ...(error.code !== undefined ? { 'error.code': error.code } : {}),
    });
    if (typeof span.recordException === 'function') {
      span.recordException({
        name: error.class,
        message: error.code !== undefined ? `${error.class}: ${error.code}` : error.class,
      });
    }
    if (typeof span.setStatus === 'function') {
      span.setStatus({ code: 'error', message: error.class });
    }
  } catch {
    // Tracing must never break the path it observes.
  }
}
