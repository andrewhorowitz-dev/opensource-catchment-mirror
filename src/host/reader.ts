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

import { validateClientPublicKey } from '../core/stream-encrypt.js';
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

/**
 * The streaming read (spec §11, Dec 12, 2026 addition): POST
 * /read/stream {accountId, feed, since} → text/event-stream.
 *
 * Auth and the closed-cache refusal are IDENTICAL to handleRead —
 * same key resolution, same single 401, same SOMETHING_WORSE refusal
 * before anything opens. The account Object then either refuses
 * pre-stream with the plain error JSON (mapped below exactly as
 * handleRead maps it) or answers with the event stream, which this
 * handler passes through untouched: the stream is the wait, so
 * WORK_IN_PROGRESS never appears as a response here — a fill that
 * outlives its timeout arrives as the stream's terminal error event.
 *
 * The encrypt opt-in rides the same path: the consumer's ephemeral
 * public key is validated here (a bad one is a plain 400) and the
 * handshake itself runs inside the Object's stream — no separate
 * endpoint (§11.1, stream-encrypt.ts).
 */
export async function handleReadStream(request: Request, deps: ReaderDeps): Promise<Response> {
  const resolved = await resolveReaderKey(
    deps.readerKeyStore,
    deps.tenantIds,
    request.headers.get('authorization'),
  );
  if (!resolved) return UNAUTHORIZED();
  const { tenantId, record } = resolved;

  if (!deps.cfg.ingestionEnabled) {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' }, { status: 503 });
  }

  const body = (await request.json().catch(() => ({}))) as {
    feed?: FeedId;
    accountId?: AccountId;
    since?: number;
    follow?: boolean;
    thin?: boolean;
    encrypt?: boolean;
    clientPublicKey?: string;
  };
  if (!body.feed || !body.accountId) {
    return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
  }

  // Encryption is opt-in (§11.1): encrypt: true demands the
  // consumer's ephemeral ECDH public key, validated here so a
  // missing or malformed key is a plain 400 before any stream
  // opens — never a silent fall back to cleartext. The Object
  // receives the key plus the resolved key record's stored hash
  // (the handshake's authentication-tag key, stream-encrypt.ts);
  // the raw token never leaves this layer, as everywhere else.
  let encryptFields: Record<string, unknown> = {};
  if (body.encrypt === true) {
    const clientPublicKey = await validateClientPublicKey(body.clientPublicKey);
    if (!clientPublicKey) {
      return Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });
    }
    encryptFields = {
      encrypt: true,
      clientPublicKey: body.clientPublicKey,
      readerKeyHash: record.keyHash,
    };
  }
  // The watermark is epoch ms; anything unusable means "from the
  // beginning" (0), never a hard failure — a consumer re-asking from
  // 0 with dedupe by item id is always safe.
  const since =
    typeof body.since === 'number' && Number.isFinite(body.since) && body.since > 0
      ? Math.floor(body.since)
      : 0;

  const stub = deps.accountStub(tenantId, body.accountId);
  const res = await stub.fetch('https://do/read/stream', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      feed: body.feed,
      since,
      // Follow and thin are opt-in and forwarded only when asked
      // for; the Object's stream stays open past catch-up only on
      // follow: true, and projects items only on thin: true.
      ...(body.follow === true ? { follow: true } : {}),
      ...(body.thin === true ? { thin: true } : {}),
      // Encryption likewise: the handshake fields cross only when
      // the caller opted in and its key validated.
      ...encryptFields,
    }),
  });

  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('text/event-stream')) {
    return new Response(res.body, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache',
      },
    });
  }

  // Pre-stream refusal: the Object answered the plain error JSON;
  // map it exactly as handleRead does.
  const payload = (await res.json().catch(() => ({}))) as {
    kind?: string;
    code?: string;
    debug?: string;
  };
  if (payload.code === 'WORK_IN_PROGRESS') {
    return Response.json(
      { kind: 'error', code: 'WORK_IN_PROGRESS' },
      { status: 503, headers: { 'retry-after': '5' } },
    );
  }
  if (deps.debugSyncErrors && typeof payload.debug === 'string') {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE', debug: payload.debug }, { status: 503 });
  }
  return Response.json({ kind: 'error', code: 'SOMETHING_WORSE' }, { status: 503 });
}
