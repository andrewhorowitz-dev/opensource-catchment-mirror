/**
 * The Pub/Sub push webhook (spec §3.1, §8.1, §8.2).
 *
 * Every delivery is authenticated BEFORE any processing: the OIDC
 * JWT's signature, issuer, audience, and the push service account's
 * identity are verified. The handler then decodes the envelope,
 * resolves the mailbox to a BOUND account from the stored registry
 * (never trusting the push body for context beyond the lookup key),
 * enqueues an opaque sync reference, and returns 200.
 *
 * Rejection surface (§8.2, Security L1): all failures — bad auth,
 * malformed body, unknown account — return the same minimal shape,
 * and unknown accounts are indistinguishable from known ones (200,
 * nothing enqueued), so the endpoint is not an account oracle.
 *
 * A verified push for a bound account ALSO stamps the arrival on
 * the account's Object (the `notify` dep, §10.5): pulls are
 * notification-gated, and the stamp is what the gate reads — it
 * must land even while queue delivery is paused, when the
 * enqueued hint cannot reach the Object. The stamp is
 * best-effort: the queue message is the durable carrier (the
 * drained hint re-stamps its own arrival), so a lost stamp costs
 * at most a probe-interval delay, never the notification.
 */

import type { AccountRegistry } from '../auth/oauth.js';
import { sha256Hex } from '../auth/crypto.js';
import type { AccountId, TenantId } from '../core/types.js';
import { makeWorkMessage, type WorkQueue } from './work.js';

export interface PushVerifier {
  verify(authorization: string | null): Promise<{ email: string }>;
}

export interface PubSubPushDeps {
  verifier: PushVerifier;
  registry: AccountRegistry;
  tenantId: TenantId;
  queue: WorkQueue;
  /**
   * Stamp a notification arrival on the account's Object
   * (§10.5). Optional: without it, arrivals reach the gate only
   * when the queue drains. Best-effort — the handler swallows
   * its failures (see the module comment).
   */
  notify?: (tenantId: TenantId, accountId: AccountId) => Promise<void>;
  /** Injectable ID source for idempotency keys (tests). */
  newId?: () => string;
}

interface PushEnvelope {
  message?: { data?: string; messageId?: string };
  subscription?: string;
}

const REJECT = () => new Response('rejected', { status: 401 });
const OK = () => new Response('ok', { status: 200 });

export async function handlePubSubPush(request: Request, deps: PubSubPushDeps): Promise<Response> {
  // 1. Authenticate the delivery before any processing (§8.2).
  try {
    await deps.verifier.verify(request.headers.get('authorization'));
  } catch {
    return REJECT();
  }

  // 2. Decode the envelope. The body names a mailbox; it is a lookup
  //    key only — tenant/account context comes from the registry.
  let emailAddress: string | undefined;
  let messageId: string | undefined;
  try {
    const envelope = (await request.json()) as PushEnvelope;
    messageId = envelope.message?.messageId;
    const data = envelope.message?.data;
    if (typeof data !== 'string') return OK();
    const decoded = JSON.parse(
      new TextDecoder().decode(Uint8Array.from(atob(data), (c) => c.charCodeAt(0))),
    ) as { emailAddress?: unknown; historyId?: unknown };
    if (typeof decoded.emailAddress !== 'string') return OK();
    emailAddress = decoded.emailAddress;
  } catch {
    return OK();
  }

  // 3. Resolve to a bound account. Unknown or unbound mailboxes get
  //    the identical 200 with nothing enqueued (no oracle).
  const account = await deps.registry.findByEmail(deps.tenantId, emailAddress);
  if (!account || account.status !== 'bound') return OK();

  // 4. Enqueue an opaque reference and ack. The notification is a
  //    hint only: it says THAT the mailbox changed, never what to
  //    fetch — the sync pulls truth from the stored historyId (§8.1).
  const idempotencyKey =
    messageId ?? (await sha256Hex(`${account.accountId}:${emailAddress}:${deps.newId?.() ?? ''}`));
  await deps.queue.send(
    makeWorkMessage('sync', deps.tenantId, account.accountId, 'mail', `push:${idempotencyKey}`),
  );

  // 5. Stamp the arrival on the account's Object (§10.5), so the
  //    notification gate sees it even while queue delivery is
  //    paused. Best-effort: a failure here never changes the ack —
  //    the enqueued hint re-stamps its arrival when it drains.
  if (deps.notify) {
    try {
      await deps.notify(deps.tenantId, account.accountId);
    } catch {
      // The queue message above is the durable carrier.
    }
  }
  return OK();
}
