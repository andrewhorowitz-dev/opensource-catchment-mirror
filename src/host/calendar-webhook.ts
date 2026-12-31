/**
 * The calendar channel webhook (spec §3.2, §8.2).
 *
 * Google delivers calendar change notifications directly to this
 * endpoint (no Pub/Sub in between). The delivery carries only
 * headers — channel ID, resource ID, resource state, token — and
 * no event data whatsoever.
 *
 * Verification before anything is recorded (§8.2): the channel ID
 * is a high-entropy bearer secret the collector issued at watch
 * registration; a notification is acted on only when the channel
 * ID AND resource ID match a stored registration. The 'sync'
 * handshake Google sends at registration is answered 200 with no
 * parsing and no stamp. Unknown channels and mismatches are
 * probing: nothing is stamped, the attempt is audit-logged by the
 * caller (channel IDs are never logged raw — §14.5), and the
 * response is the SAME minimal 200 as every other outcome, so the
 * endpoint is no oracle and a malformed or forged delivery never
 * triggers a Google retry storm.
 *
 * Sequence dedupe (request-ID audit item 5, Dec 21, 2026): Google
 * numbers each channel's notifications in sequence
 * (X-Goog-Message-Number). The registration stores the highest
 * number processed; a verified notification at or below that mark
 * is a replay of one already acted on and is acked WITHOUT a
 * stamp, so a redelivered notification no longer buys a duplicate
 * sync. A higher number stamps and advances the mark. The dedupe
 * never changes the response — a replay gets the same minimal 200
 * as every other outcome — and a notification WITHOUT a usable
 * message number processes exactly as it did before dedupe.
 */

import type { AccountId, TenantId } from '../core/types.js';
import type { CalendarStateStore } from '../store/calendar-state.js';

export interface CalendarWebhookDeps {
  tenantId: TenantId;
  /**
   * All tenants whose channel registrations may verify a
   * notification (Step 3), searched in order — configured tenant
   * first. A channel ID is a high-entropy bearer secret the
   * collector issued to ONE tenant's registration, so the tenant
   * whose store holds the verified registration owns the
   * delivery; the search never widens what verifies, it only
   * finds which tenant's registration this is. When absent,
   * only tenantId is searched (the pre-Step-3 shape).
   */
  tenantIds?: readonly TenantId[];
  calendarStateStore: CalendarStateStore;
  /** Stamp the account's Durable Object (the /notify route). */
  notify: (tenantId: TenantId, accountId: AccountId) => Promise<void>;
  /**
   * Called when a notification fails verification (probing). The
   * caller audit-logs it; the channel ID arrives here so the
   * caller can hash it — it is never logged raw (§14.5).
   */
  onProbing?: (info: {
    channelId: string;
    accountId?: AccountId;
    /** The tenant whose store held the channel ID, when one did (Step 3). */
    tenantId?: TenantId;
  }) => Promise<void> | void;
}

function ok(): Response {
  return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } });
}

/**
 * Parse an X-Goog-Message-Number header: a non-negative integer in
 * plain decimal. Anything else — absent, signed, fractional, too
 * large to represent exactly — is not a usable sequence number and
 * the delivery processes without dedupe, exactly as it did before.
 */
function parseMessageNumber(raw: string | null): number | undefined {
  if (raw === null || !/^\d+$/.test(raw)) return undefined;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : undefined;
}

export async function handleCalendarWebhook(
  request: Request,
  deps: CalendarWebhookDeps,
): Promise<Response> {
  const channelId = request.headers.get('x-goog-channel-id');
  const resourceId = request.headers.get('x-goog-resource-id');
  const resourceState = request.headers.get('x-goog-resource-state');
  const messageNumber = parseMessageNumber(request.headers.get('x-goog-message-number'));

  // The registration handshake: acknowledged, never parsed, never
  // stamped, and no registration is resolved for it (§3.2).
  if (resourceState === 'sync') return ok();

  if (channelId === null) {
    // No channel identity at all: nothing to verify, nothing to
    // stamp. Answered identically; not even a probing record,
    // because there is no channel ID to attribute the probe to.
    return ok();
  }

  // Registration lookup (Step 3): walk the active tenants in
  // order; the first tenant whose store holds this channel ID
  // owns the delivery, and verification (channel + resource ID)
  // runs against THAT tenant's registration only.
  let found: Awaited<ReturnType<CalendarStateStore['findByChannelId']>>;
  let tenantId: TenantId = deps.tenantId;
  for (const candidate of deps.tenantIds ?? [deps.tenantId]) {
    found = await deps.calendarStateStore.findByChannelId(candidate, channelId);
    if (found !== undefined) {
      tenantId = candidate;
      break;
    }
  }
  const verified =
    found !== undefined &&
    found.state.channel !== undefined &&
    found.state.channel.resourceId === resourceId;

  if (!verified || found === undefined) {
    // Probing (§8.2): no stamp, an audit record by the caller, and
    // the same minimal response as a verified delivery.
    await deps.onProbing?.({
      channelId,
      ...(found ? { accountId: found.accountId, tenantId } : {}),
    });
    return ok();
  }
  const reg = found;

  // Sequence dedupe (audit item 5): a verified notification whose
  // message number is at or below the channel's recorded mark is a
  // replay — ack it with the same minimal 200 and stamp nothing.
  const channel = reg.state.channel;
  if (
    messageNumber !== undefined &&
    channel?.lastMessageNumber !== undefined &&
    messageNumber <= channel.lastMessageNumber
  ) {
    return ok();
  }

  // Verified: stamp the account exactly as a Pub/Sub push stamps
  // a mail account — the stamp is a hint, and the pull itself is
  // gated by the account's collation state. A failed stamp is
  // swallowed: the hourly probe still pulls, and answering
  // non-200 would only make Google retry a delivery whose work is
  // already backstopped.
  try {
    await deps.notify(tenantId, reg.accountId);
  } catch {
    /* the hourly probe is the backstop */
  }

  // Advance the channel's mark past this delivery. Best-effort,
  // like the stamp: a lost mark costs at most a duplicate stamp on
  // the next replay, never a lost notification.
  if (messageNumber !== undefined && channel !== undefined) {
    try {
      await deps.calendarStateStore.putCalendarState({
        ...reg.state,
        channel: { ...channel, lastMessageNumber: messageNumber },
      });
    } catch {
      /* the hourly probe is the backstop */
    }
  }
  return ok();
}
