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
 */

import type { AccountRegistry } from '../auth/oauth.js';
import type { AccountId, TenantId } from '../core/types.js';

export interface PushVerifier {
  verify(authorization: string | null): Promise<{ email: string }>;
}

export interface PubSubPushDeps {
  verifier: PushVerifier;
  registry: AccountRegistry;
  tenantId: TenantId;
  /**
   * Stamp a notification arrival on the account's Object
   * (§10.5). The handler swallows its failures (see the module
   * comment): the hourly probe is the backstop.
   */
  notify?: (tenantId: TenantId, accountId: AccountId) => Promise<void>;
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
  try {
    const envelope = (await request.json()) as PushEnvelope;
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
  //    the identical 200 with nothing stamped (no oracle).
  const account = await deps.registry.findByEmail(deps.tenantId, emailAddress);
  if (!account || account.status !== 'bound') return OK();

  // 4. Stamp the arrival on the account's Object (§10.5), so the
  //    notification gate sees it. The notification is a hint only:
  //    it says THAT the mailbox changed, never what to fetch — the
  //    sync pulls truth from the stored historyId (§8.1).
  //    Best-effort: a failure here never changes the ack — the
  //    hourly probe is the backstop for a lost stamp.
  if (deps.notify) {
    try {
      await deps.notify(deps.tenantId, account.accountId);
    } catch {
      // The probe backstop covers a lost stamp.
    }
  }
  return OK();
}
