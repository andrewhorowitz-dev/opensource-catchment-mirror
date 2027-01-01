/**
 * The reader API surface (spec §11, §11.2, §14.5).
 *
 * Callers see one interface and no layers. Since the token-first
 * rework (Dec 12, 2026, §11.2), authentication is two steps:
 *
 *   1. POST /authenticate — the caller presents its established
 *      reader credential (§14.5), the reader key's ONLY remaining
 *      use, and receives a clientId, a short-lived client token,
 *      its expiry, a sessionId (tokens rotate, the session
 *      endures: a resubscribe presents its previousClientId to
 *      continue the chain), and the service public key (the read
 *      encryption pair's public half, or null when no pair is
 *      deposited). The authenticate response is what vouches for
 *      the public key.
 *   2. The data routes — POST /read and POST /read/stream — take
 *      the clientId + client token (Bearer) and nothing else. A
 *      bare reader credential on a data route is refused like any
 *      other bad credential.
 *
 * The reads themselves are served by the account's Durable Object
 * under the §11 contract, and the two contract errors stay
 * distinguishable end-to-end:
 *
 *   answer            → 200 { kind: 'answer', items }
 *   WORK_IN_PROGRESS  → 503 { kind: 'error', code: 'WORK_IN_PROGRESS' } + Retry-After
 *   SOMETHING_WORSE   → 503 { kind: 'error', code: 'SOMETHING_WORSE' }
 *
 * A plain read's answer is one bounded page (board 999): when
 * the page fills before the feed runs out, the answer carries
 * `truncated: true` and a `nextCursor` the caller hands back
 * to resume. Callers may narrow the page themselves with
 * `limit`, resume it with `cursor`, and filter it server-side
 * with `from` / `subject` / `since`.
 *
 * A closed cache (ingestion off, §13.4) refuses reads as
 * SOMETHING_WORSE rather than serving frozen data as live.
 * Authentication failures are one identical 401 — no tenant, key,
 * clientId, or token existence oracle, and no distinction between
 * an unknown, expired, or revoked-reader token.
 *
 * Encryption is a property of the request on both routes
 * (§11.2): `encrypt: true` plus the consumer's ephemeral public
 * key seals the response's item bodies (envelope clear) under a
 * key agreed with the service's STORED pair. A missing or
 * malformed client key is a plain 400; an encrypted request when
 * no pair is deposited is refused as SOMETHING_WORSE — the option
 * never degrades silently to cleartext.
 */

import { sha256Hex } from '../auth/crypto.js';
import type { AuditLog } from '../auth/audit.js';
import {
  validateClientPublicKey,
  type ReadKeyPair,
} from '../core/read-encrypt.js';
import type { AccountId, FeedId, TenantId } from '../core/types.js';
import type { CollectorConfig } from './config.js';
import {
  issueClientToken,
  resolveClientToken,
  resolveSessionLink,
  startClientSession,
  type ClientTokenStore,
} from './client-tokens.js';
import { resolveReaderKey, type ReaderKeyStore } from './reader-keys.js';
import type { TokenResolutionCache } from './token-cache.js';

export interface ReaderDeps {
  cfg: CollectorConfig;
  readerKeyStore: ReaderKeyStore;
  clientTokenStore: ClientTokenStore;
  /**
   * The token-resolution cache (#846), when the host wires one:
   * /authenticate's reader-key resolution and the data routes'
   * client-token resolution consult it before the Firestore-backed
   * stores. Optional so read-only test fixtures can omit it; the
   * production Worker always wires its isolate-scoped instance.
   */
  tokenCache?: TokenResolutionCache;
  /**
   * Audit sink for continuity-claim rejections at authenticate
   * time (§11.2). Optional so read-only test fixtures can omit it;
   * the production Worker always wires the writer bundle's log.
   */
  auditLog?: AuditLog;
  /**
   * All tenants this deployment may serve (Step 3: the configured
   * tenant plus every provisioned isolate, from isolates.ts).
   * Resolution searches them in order; the tenant comes from the
   * matched record, never from the request.
   */
  tenantIds: readonly TenantId[];
  /** Resolve the account's Durable Object stub. */
  accountStub: (tenantId: TenantId, accountId: AccountId) => {
    fetch(input: string, init?: RequestInit): Promise<Response>;
  };
  /**
   * The stored read-encryption pair (§11.2), loaded lazily from
   * the secret slots; undefined when no pair is deposited (or the
   * deposit is malformed) — encrypted requests then fail closed
   * while plain requests are unaffected.
   */
  readKeyPair: () => Promise<ReadKeyPair | undefined>;
  /**
   * TEMPORARY diagnostic gate (Nov 30, 2026): when true, a sanitized
   * `debug` field from the DO's error payload is passed through on
   * the SOMETHING_WORSE response. A payload marked `debugAuto` (the
   * account's auto-debug opened its gate, Dec 14, 2026) passes
   * through regardless. Removed with the diagnostic
   * (src/host/debug-error.ts).
   */
  debugSyncErrors?: boolean;
}

const UNAUTHORIZED = () => Response.json({ kind: 'error', code: 'UNAUTHORIZED' }, { status: 401 });
const SOMETHING_WORSE = () =>
  Response.json({ kind: 'error', code: 'SOMETHING_WORSE' }, { status: 503 });
const BAD_REQUEST = () => Response.json({ kind: 'error', code: 'BAD_REQUEST' }, { status: 400 });

/**
 * POST /authenticate (§11.2): exchange the established reader
 * credential for a short-lived client token. The credential is
 * verified exactly as the data routes verified it before the
 * token-first rework — same resolution, same single 401. The
 * response carries the clientId, the token (shown once; only its
 * hash is stored), the expiry, the sessionId, and the service
 * public key — null when no encryption pair is deposited, in
 * which case issuance still succeeds for plain reads.
 *
 * Session continuity: the request body may carry the caller's
 * previousClientId — the clientId of the token it is rotating
 * away from. When that client was issued to THIS reader and its
 * session is live, the new token joins the same session (same
 * sessionId). The claim is never a credential: authentication
 * rests entirely on the reader credential above, and an
 * unhonored claim (unknown, another reader's, or a revoked
 * session's) simply starts a fresh session — with the claim
 * audit-logged (a hash of the claimed id only, §14.5).
 */
export async function handleAuthenticate(request: Request, deps: ReaderDeps): Promise<Response> {
  const resolved = await resolveReaderKey(
    deps.readerKeyStore,
    deps.tenantIds,
    request.headers.get('authorization'),
    deps.tokenCache,
  );
  if (!resolved) return UNAUTHORIZED();
  const { tenantId, record } = resolved;

  const body = (await request.json().catch(() => ({}))) as { previousClientId?: unknown };
  let sessionId: string | undefined;
  if (typeof body.previousClientId === 'string' && body.previousClientId.length > 0) {
    const link = await resolveSessionLink(
      deps.clientTokenStore,
      tenantId,
      record,
      body.previousClientId,
    );
    if ('sessionId' in link) {
      sessionId = link.sessionId;
    } else if (deps.auditLog) {
      await deps.auditLog.append({
        type: 'client-session-claim',
        tenantId,
        at: Date.now(),
        detail: {
          reason: link.rejection,
          readerKeyId: record.keyId,
          claimedClientIdHash: (await sha256Hex(body.previousClientId)).slice(0, 16),
        },
      });
    }
  }
  if (!sessionId) {
    sessionId = await startClientSession(deps.clientTokenStore, tenantId, record);
  }

  const { clientToken, record: tokenRecord } = await issueClientToken(
    deps.clientTokenStore,
    tenantId,
    record,
    deps.cfg.clientTokenTtlMs,
    sessionId,
  );
  const pair = await deps.readKeyPair();
  return Response.json({
    kind: 'authenticated',
    clientId: tokenRecord.clientId,
    clientToken,
    expiresAt: tokenRecord.expiresAt,
    sessionId,
    serverPublicKey: pair ? pair.publicKeyB64 : null,
  });
}

interface DataRequestBody {
  feed?: FeedId;
  accountId?: AccountId;
  clientId?: string;
  since?: number;
  follow?: boolean;
  thin?: boolean;
  encrypt?: boolean;
  clientPublicKey?: string;
  /** Plain-read page size (board 999): caps the answer's items for this page. */
  limit?: number;
  /** Plain-read resume cursor from a truncated answer (board 999). */
  cursor?: string;
  /** Plain-read contract filters (board 999): header substrings, mail. */
  from?: string;
  subject?: string;
}

/**
 * Authenticate a data-route request: the clientId rides the JSON
 * body, the client token the Bearer header. Returns the resolved
 * tenant + token record, or undefined for the one identical 401.
 */
async function authenticateDataRequest(
  request: Request,
  deps: ReaderDeps,
  body: DataRequestBody,
) {
  return resolveClientToken(
    deps.clientTokenStore,
    deps.readerKeyStore,
    deps.tenantIds,
    request.headers.get('authorization'),
    body.clientId,
    Date.now(),
    deps.tokenCache,
  );
}

/**
 * The encrypt opt-in, validated at this layer for both data
 * routes: a missing or malformed client key is a plain 400, and
 * no deposited pair is a plain SOMETHING_WORSE refusal — both
 * before anything is served, never a silent cleartext fallback.
 * Returns the fields to forward to the account Object, an error
 * Response, or null when encryption was not asked for.
 */
async function encryptForwardFields(
  deps: ReaderDeps,
  body: DataRequestBody,
  clientId: string,
): Promise<Record<string, unknown> | Response | null> {
  if (body.encrypt !== true) return null;
  const clientPublicKey = await validateClientPublicKey(body.clientPublicKey);
  if (!clientPublicKey) return BAD_REQUEST();
  const pair = await deps.readKeyPair();
  if (!pair) return SOMETHING_WORSE();
  return { encrypt: true, clientPublicKey: body.clientPublicKey, clientId };
}

export async function handleRead(request: Request, deps: ReaderDeps): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as DataRequestBody;
  const resolved = await authenticateDataRequest(request, deps, body);
  if (!resolved) return UNAUTHORIZED();
  const { tenantId, record: tokenRecord } = resolved;

  if (!deps.cfg.ingestionEnabled) return SOMETHING_WORSE();

  if (!body.feed || !body.accountId) return BAD_REQUEST();

  // The bounded-read knobs (board 999): page size, resume
  // cursor, and the contract filters. A knob present with the
  // wrong shape is a plain 400 — never silently dropped, since
  // a dropped filter would serve a wider answer than the
  // caller asked for, dressed as the one it wanted.
  if (
    (body.limit !== undefined &&
      (typeof body.limit !== 'number' || !Number.isFinite(body.limit) || body.limit <= 0)) ||
    (body.since !== undefined &&
      (typeof body.since !== 'number' || !Number.isFinite(body.since))) ||
    (body.cursor !== undefined && typeof body.cursor !== 'string') ||
    (body.from !== undefined && typeof body.from !== 'string') ||
    (body.subject !== undefined && typeof body.subject !== 'string')
  ) {
    return BAD_REQUEST();
  }

  const encryptFields = await encryptForwardFields(deps, body, tokenRecord.clientId);
  if (encryptFields instanceof Response) return encryptFields;

  const stub = deps.accountStub(tenantId, body.accountId);
  const res = await stub.fetch('https://do/read', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      feed: body.feed,
      // Encryption fields cross only when the caller opted in and
      // its key validated; the Object seals the answer's items.
      ...(encryptFields ?? {}),
      // The bounded-read knobs cross only when the caller sent
      // them; the Object applies them as it cuts the page.
      ...(body.limit !== undefined ? { limit: body.limit } : {}),
      ...(body.cursor !== undefined ? { cursor: body.cursor } : {}),
      ...(body.from !== undefined ? { from: body.from } : {}),
      ...(body.subject !== undefined ? { subject: body.subject } : {}),
      ...(body.since !== undefined ? { since: body.since } : {}),
    }),
  });
  const payload = (await res.json().catch(() => ({}))) as {
    kind?: string;
    items?: unknown[];
    truncated?: boolean;
    nextCursor?: string;
    code?: string;
    debug?: string;
    debugAuto?: boolean;
  };
  if (payload.kind === 'answer') {
    // A page that filled before the feed ran out says so and
    // carries its resume cursor (board 999) — the fields cross
    // verbatim, so a truncated answer is never dressed here as
    // a complete one either.
    return Response.json({
      kind: 'answer',
      items: payload.items ?? [],
      ...(payload.truncated === true
        ? { truncated: true, nextCursor: payload.nextCursor }
        : {}),
    });
  }
  if (payload.code === 'WORK_IN_PROGRESS') {
    return Response.json(
      { kind: 'error', code: 'WORK_IN_PROGRESS' },
      { status: 503, headers: { 'retry-after': '5' } },
    );
  }
  // TEMPORARY diagnostic (Nov 30, 2026): pass the DO's sanitized
  // debug field through while the operator gate is on — or when
  // the DO marked it `debugAuto` (the account's auto-debug opened
  // its gate, Dec 14, 2026).
  if ((deps.debugSyncErrors || payload.debugAuto === true) && typeof payload.debug === 'string') {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE', debug: payload.debug }, { status: 503 });
  }
  return SOMETHING_WORSE();
}

/**
 * The streaming read (spec §11.1, §11.2): POST /read/stream
 * {accountId, feed, since} → text/event-stream.
 *
 * Auth and the closed-cache refusal are IDENTICAL to handleRead —
 * same client-token resolution, same single 401, same
 * SOMETHING_WORSE refusal before anything opens. The account
 * Object then either refuses pre-stream with the plain error JSON
 * (mapped below exactly as handleRead maps it) or answers with the
 * event stream, which this handler passes through untouched: the
 * stream is the wait, so WORK_IN_PROGRESS never appears as a
 * response here — a fill that outlives its timeout arrives as the
 * stream's terminal error event.
 *
 * The token's expiry crosses to the Object as sessionExpiresAt: a
 * follow stream ends at the earlier of its own lifetime bound and
 * the token's expiry, with the terminal reconnect event — every
 * read happens inside a live token's lifetime (§11.2).
 */
export async function handleReadStream(request: Request, deps: ReaderDeps): Promise<Response> {
  const body = (await request.json().catch(() => ({}))) as DataRequestBody;
  const resolved = await authenticateDataRequest(request, deps, body);
  if (!resolved) return UNAUTHORIZED();
  const { tenantId, record: tokenRecord } = resolved;

  if (!deps.cfg.ingestionEnabled) return SOMETHING_WORSE();

  if (!body.feed || !body.accountId) return BAD_REQUEST();

  const encryptFields = await encryptForwardFields(deps, body, tokenRecord.clientId);
  if (encryptFields instanceof Response) return encryptFields;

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
      // Encryption likewise: the validated key and the clientId it
      // binds into the key agreement cross only on opt-in.
      ...(encryptFields ?? {}),
      // The clientId always crosses: the Object validates the
      // client record as it pushes, so a mid-stream revocation
      // cuts the stream promptly (§11.2).
      clientId: tokenRecord.clientId,
      // The session bound: a follow ends at the token's expiry
      // when that comes first (see header).
      sessionExpiresAt: tokenRecord.expiresAt,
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
    debugAuto?: boolean;
  };
  if (payload.code === 'WORK_IN_PROGRESS') {
    return Response.json(
      { kind: 'error', code: 'WORK_IN_PROGRESS' },
      { status: 503, headers: { 'retry-after': '5' } },
    );
  }
  if ((deps.debugSyncErrors || payload.debugAuto === true) && typeof payload.debug === 'string') {
    return Response.json({ kind: 'error', code: 'SOMETHING_WORSE', debug: payload.debug }, { status: 503 });
  }
  return SOMETHING_WORSE();
}
