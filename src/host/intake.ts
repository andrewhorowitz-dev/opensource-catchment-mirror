/**
 * The fleet intake route (§11.5, isolates programme Step 2,
 * Dec 31, 2026): POST /intake records that a user exists and
 * which streams they registered for; GET /intake reads a
 * pending-isolate record back.
 *
 * The route is the fleet registry's notify landing. Its
 * credential boundary is the Cloudflare Access application in
 * front of the path (Service Auth, the fleet caller token) —
 * the worker route additionally verifies the Access JWT
 * (Cf-Access-Jwt-Assertion; see access-jwt.ts) as the
 * in-Worker witness that the request came through that
 * application, and the whole route is gated fail-closed
 * behind CM_INTAKE_ENABLED, which a deployment flips on only
 * once the Access coverage exists.
 *
 * The notify is idempotent by construction: the merge lives in
 * the store module (mergeIntakeNotify), repeats answer
 * outcome 'seen', and both outcomes are acks — the caller's
 * resend-on-sign-in discipline depends on a lost ack being
 * safe to resend. Since Step 3 the merge also provisions the
 * isolate (status 'provisioned'); provisioning binds no account
 * and starts no collection — account binding remains the
 * invite-gated OAuth flow.
 */

import {
  mergeIntakeNotify,
  tenantIdForSub,
  type IntakeNotify,
  type PendingIsolateStore,
} from '../store/pending-isolates.js';

export interface IntakeDeps {
  store: PendingIsolateStore;
  /** Clock override (tests). Default Date.now. */
  now?: () => number;
}

function error(code: string, status: number): Response {
  return Response.json({ kind: 'error', code }, { status });
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Validate one notify body. Returns the IntakeNotify, or null
 * when the body is not a notify: the sub must be a non-empty
 * string that is not an email (an email is never a sub — the
 * registry's rule, §11.5), streams a non-empty list of non-empty
 * stream names, and email/label, when present, strings (email
 * must contain '@').
 */
export function parseIntakeNotify(body: unknown): IntakeNotify | null {
  if (!body || typeof body !== 'object') return null;
  const b = body as Record<string, unknown>;
  if (!isNonEmptyString(b.userSub) || b.userSub.includes('@')) return null;
  if (!Array.isArray(b.streams) || b.streams.length === 0) return null;
  if (!b.streams.every(isNonEmptyString)) return null;
  let email: string | null | undefined;
  if (b.email !== undefined && b.email !== null) {
    if (!isNonEmptyString(b.email) || !b.email.includes('@')) return null;
    email = b.email;
  }
  let label: string | null | undefined;
  if (b.label !== undefined && b.label !== null) {
    if (!isNonEmptyString(b.label)) return null;
    label = b.label;
  }
  return {
    userSub: b.userSub,
    streams: b.streams as string[],
    ...(email !== undefined ? { email } : {}),
    ...(label !== undefined ? { label } : {}),
  };
}

export async function handleIntakePost(request: Request, deps: IntakeDeps): Promise<Response> {
  const body: unknown = await request.json().catch(() => null);
  const notify = parseIntakeNotify(body);
  if (!notify) return error('BAD_REQUEST', 400);
  const tenantId = tenantIdForSub(notify.userSub);
  const existing = await deps.store.getPendingIsolate(tenantId);
  const { record, outcome } = mergeIntakeNotify(existing, notify, (deps.now ?? Date.now)());
  await deps.store.putPendingIsolate(record);
  return Response.json({ kind: 'intake', outcome, tenantId });
}

/**
 * Read-back: GET /intake?tenantId=u-<sub> (or ?userSub=<sub>).
 * The fleet's operator surface for "did Catchment learn about
 * this user" — the record itself is the answer.
 */
export async function handleIntakeGet(request: Request, deps: IntakeDeps): Promise<Response> {
  const url = new URL(request.url);
  const tenantIdParam = url.searchParams.get('tenantId');
  const userSubParam = url.searchParams.get('userSub');
  const tenantId = tenantIdParam ?? (userSubParam ? tenantIdForSub(userSubParam) : null);
  if (!tenantId) return error('BAD_REQUEST', 400);
  const record = await deps.store.getPendingIsolate(tenantId);
  if (!record) return error('NOT_FOUND', 404);
  return Response.json({ kind: 'intake', record });
}
