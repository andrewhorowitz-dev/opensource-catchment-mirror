/**
 * The reader API surface (spec §11, §14.5).
 *
 * Callers see one interface and no layers. A read is authenticated by
 * a per-tenant reader key; the tenant comes from the key record,
 * never from the request. The read itself is served by the account's
 * Durable Object under the §11 contract, and the two contract errors
 * stay distinguishable end-to-end:
 *
 *   answer            → 200 { kind: 'answer', items }
 *   WORK_IN_PROGRESS  → 503 { kind: 'error', code: 'WORK_IN_PROGRESS' } + Retry-After
 *   SOMETHING_WORSE   → 503 { kind: 'error', code: 'SOMETHING_WORSE' }
 *
 * A closed cache (ingestion off, §13.4) refuses reads as
 * SOMETHING_WORSE rather than serving frozen data as live.
 * Authentication failures are one identical 401 — no tenant or key
 * existence oracle.
 */

import type { AccountId, FeedId, TenantId } from '../core/types.js';
import type { CollectorConfig } from './config.js';
import { resolveReaderKey, type ReaderKeyStore } from './reader-keys.js';

export interface ReaderDeps {
  cfg: CollectorConfig;
  readerKeyStore: ReaderKeyStore;
  /** All tenants this deployment may serve (Andrew only, today). */
  tenantIds: readonly TenantId[];
  /** Resolve the account's Durable Object stub. */
  accountStub: (tenantId: TenantId, accountId: AccountId) => {
    fetch(input: string, init?: RequestInit): Promise<Response>;
  };
  /**
   * TEMPORARY diagnostic gate (Nov 30, 2026): when true, a sanitized
   * `debug` field from the DO's error payload is passed through on
   * the SOMETHING_WORSE response. Removed with the diagnostic
   * (src/host/debug-error.ts).
   */
  debugSyncErrors?: boolean;
}

const UNAUTHORIZED = () => Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });

export async function handleRead(request: Request, deps: ReaderDeps): Promise<Response> {
  const resolved = await resolveReaderKey(
    deps.readerKeyStore,
    deps.tenantIds,
    request.headers.get('authorization'),
  );
  if (!resolved) return UNAUTHORIZED();
  const { tenantId } = resolved;

  if (!deps.cfg.ingestionEnabled) {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' }, { status: 503 });
  }

  const body = (await request.json().catch(() => ({}))) as { feed?: FeedId; accountId?: AccountId };
  if (!body.feed || !body.accountId) {
    return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
  }

  const stub = deps.accountStub(tenantId, body.accountId);
  const res = await stub.fetch('https://do/read', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ feed: body.feed }),
  });
  const payload = (await res.json().catch(() => ({}))) as {
    kind?: string;
    items?: unknown[];
    code?: string;
    debug?: string;
  };
  if (payload.kind === 'answer') {
    return Response.json({ kind: 'answer', items: payload.items ?? [] });
  }
  if (payload.code === 'WORK_IN_PROGRESS') {
    return Response.json(
      { kind: 'error', code: 'WORK_IN_PROGRESS' },
      { status: 503, headers: { 'retry-after': '5' } },
    );
  }
  // TEMPORARY diagnostic (Nov 30, 2026): pass the DO's sanitized
  // debug field through only while the operator gate is on.
  if (deps.debugSyncErrors && typeof payload.debug === 'string') {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE', debug: payload.debug }, { status: 503 });
  }
  return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' }, { status: 503 });
}
