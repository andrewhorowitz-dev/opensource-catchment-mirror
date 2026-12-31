/**
 * The Pub/Sub push webhook (spec §3.1, §8.1, §8.2).
 *
 * Every delivery is authenticated BEFORE any processing: the OIDC
 * JWT's signature, issuer, audience, and the push service account's
 * identity are verified. The handler then decodes the envelope,
 * resolves the mailbox to a BOUND account from the stored registry
 * (never trusting the push body for context beyond the lookup key),
 * stamps the arrival on the account's Durable Object, and returns
 * 200.
 *
 * Rejection surface (§8.2, Security L1): all failures — bad auth,
 * malformed body, unknown account — return the same minimal shape,
 * and unknown accounts are indistinguishable from known ones (200,
 * nothing stamped), so the endpoint is not an account oracle.
 *
 * The stamp (the `notify` dep, §10.5) is the sole carrier of the
 * arrival signal: pulls are notification-gated, and the stamp is
 * what the gate reads — the handler reaches the account's Object
 * directly, with no queue in between (the cm-work queue was
 * removed on Dec 11, 2026). The stamp is best-effort: a lost
 * stamp costs at most a probe-interval delay, never the
 * notification — the hourly probe (§10.5) checks in regardless
 * of notifications, so a dropped stamp delays a pull by at most
 * the probe interval.
 *
 * Delivery dedupe (request-ID audit item 5, Dec 21, 2026): the
 * envelope's messageId is the platform's delivery ID — a
 * redelivery of the same notification carries the same one. When
 * the host wires the `deliveries` store, the handler checks the
 * account's seen-ID record before stamping: a delivery already
 * recorded is acknowledged as a duplicate ('duplicate', 200)
 * without a second stamp, so a redelivered poke no longer buys a
 * duplicate pull cycle. An ID is recorded ONLY once the delivery
 * has been processed — a failed stamp records nothing, because a
 * failure is exactly what a redelivery (same messageId) exists
 * to retry, and the retry must still do the work. The dedupe
 * record is itself best-effort, like the stamp: a store failure
 * on the check or the write degrades to the pre-dedupe behavior
 * (stamp, record nothing), never to a failed push.
 */

import type { AccountRegistry } from '../auth/oauth.js';
import type { AccountId, TenantId } from '../core/types.js';
import { appendSeenMessageId, type PushDeliveryStore } from '../store/push-deliveries.js';

export interface PushVerifier {
  verify(authorization: string | null): Promise<{ email: string }>;
}

export interface PubSubPushDeps {
  verifier: PushVerifier;
  registry: AccountRegistry;
  /**
   * The tenant to resolve the mailbox under. A single-tenant
   * deployment passes exactly one; Step 3 passes every active
   * isolate via tenantIds below.
   */
  tenantId: TenantId;
  /**
   * All tenants to resolve the mailbox under (Step 3), searched
   * in order — configured tenant first. The mailbox is resolved
   * per tenant and the account's OWN tenant governs the stamp
   * and the dedupe record: tenancy comes from the stored
   * registry record, never from the push body (§14.2). When
   * absent, only tenantId is searched (the pre-Step-3 shape).
   */
  tenantIds?: readonly TenantId[];
  /**
   * Stamp a notification arrival on the account's Object
   * (§10.5). The handler swallows its failures (see the module
   * comment): the hourly probe is the backstop.
   */
  notify?: (tenantId: TenantId, accountId: AccountId) => Promise<void>;
  /**
   * Seen-delivery record for messageId dedupe (audit item 5).
   * Optional: a host that does not wire it gets the pre-dedupe
   * behavior — every authenticated delivery for a bound account
   * stamps.
   */
  deliveries?: PushDeliveryStore;
}

interface PushEnvelope {
  message?: { data?: string; messageId?: string };
  subscription?: string;
}

const REJECT = () => new Response('rejected', { status: 401 });
const OK = () => new Response('ok', { status: 200 });
const DUPLICATE = () => new Response('duplicate', { status: 200 });

export async function handlePubSubPush(request: Request, deps: PubSubPushDeps): Promise<Response> {
  // 1. Authenticate the delivery before any processing (§8.2).
  try {
    await deps.verifier.verify(request.headers.get('authorization'));
  } catch {
    return REJECT();
  }

  // 2. Decode the envelope. The body names a mailbox; it is a lookup
  //    key only — tenant/account context comes from the registry.
  //    The envelope's messageId is captured alongside: it is the
  //    delivery ID the dedupe below keys on, never a context source.
  let emailAddress: string | undefined;
  let messageId: string | undefined;
  try {
    const envelope = (await request.json()) as PushEnvelope;
    const data = envelope.message?.data;
    if (typeof data !== 'string') return OK();
    const decoded = JSON.parse(
      new TextDecoder().decode(Uint8Array.from(atob(data), (c) => c.charCodeAt(0))),
    ) as { emailAddress?: unknown; historyId?: unknown };
    if (typeof decoded.emailAddress !== 'string') return OK();
    emailAddress = decoded.emailAddress;
    if (typeof envelope.message?.messageId === 'string' && envelope.message.messageId.length > 0) {
      messageId = envelope.message.messageId;
    }
  } catch {
    return OK();
  }

  // 3. Resolve to a bound account, per tenant (Step 3): the
  //    search walks the active tenants in order and the first
  //    tenant holding a BOUND record for the mailbox owns the
  //    delivery. Unknown or unbound mailboxes get the identical
  //    200 with nothing stamped (no oracle).
  const tenantIds = deps.tenantIds ?? [deps.tenantId];
  let account: Awaited<ReturnType<AccountRegistry['findByEmail']>>;
  let tenantId: TenantId = deps.tenantId;
  for (const candidate of tenantIds) {
    const found = await deps.registry.findByEmail(candidate, emailAddress);
    if (found && found.status === 'bound') {
      account = found;
      tenantId = candidate;
      break;
    }
  }
  if (!account) return OK();

  // 4. Dedupe (audit item 5): a delivery whose messageId is already
  //    recorded for this account is a redelivery — acknowledge it
  //    as a duplicate WITHOUT stamping again. The check is
  //    best-effort: a store failure reads as "not seen" and the
  //    delivery processes exactly as it did before dedupe existed.
  let seenIds: string[] | undefined;
  if (messageId !== undefined && deps.deliveries) {
    try {
      seenIds = await deps.deliveries.getSeenMessageIds(tenantId, account.accountId);
    } catch {
      seenIds = undefined;
    }
    if (seenIds?.includes(messageId)) return DUPLICATE();
  }

  // 5. Stamp the arrival on the account's Object (§10.5), so the
  //    notification gate sees it. The notification is a hint only:
  //    it says THAT the mailbox changed, never what to fetch — the
  //    sync pulls truth from the stored historyId (§8.1).
  //    Best-effort: a failure here never changes the ack — the
  //    hourly probe is the backstop for a lost stamp.
  let stamped = true;
  if (deps.notify) {
    try {
      await deps.notify(tenantId, account.accountId);
    } catch {
      // The probe backstop covers a lost stamp.
      stamped = false;
    }
  }

  // 6. Record the delivery — ONLY on success (audit item 5): a
  //    failed stamp records nothing, so the redelivery Pub/Sub
  //    sends under this same messageId still does the work instead
  //    of being swallowed as a duplicate. A failed write is
  //    swallowed the same way: the next redelivery just stamps
  //    again, as deliveries did before dedupe.
  if (messageId !== undefined && deps.deliveries && seenIds !== undefined && stamped) {
    try {
      await deps.deliveries.putSeenMessageIds(
        tenantId,
        account.accountId,
        appendSeenMessageId(seenIds, messageId),
      );
    } catch {
      // A lost record costs at most a duplicate stamp.
    }
  }
  return OK();
}
