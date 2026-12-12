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
 */

import type { AccountId, TenantId } from '../core/types.js';
import type { CalendarStateStore } from '../store/calendar-state.js';

export interface CalendarWebhookDeps {
  tenantId: TenantId;
  calendarStateStore: CalendarStateStore;
  /** Stamp the account's Durable Object (the /notify route). */
  notify: (tenantId: TenantId, accountId: AccountId) => Promise<void>;
  /**
   * Called when a notification fails verification (probing). The
   * caller audit-logs it; the channel ID arrives here so the
   * caller can hash it — it is never logged raw (§14.5).
   */
  onProbing?: (info: { channelId: string; accountId?: AccountId }) => Promise<void> | void;
}

function ok(): Response {
  return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/plain' } });
}

export async function handleCalendarWebhook(
  request: Request,
  deps: CalendarWebhookDeps,
): Promise<Response> {
  const channelId = request.headers.get('x-goog-channel-id');
  const resourceId = request.headers.get('x-goog-resource-id');
  const resourceState = request.headers.get('x-goog-resource-state');

  // The registration handshake: acknowledged, never parsed, never
  // stamped, and no registration is resolved for it (§3.2).
  if (resourceState === 'sync') return ok();

  if (channelId === null) {
    // No channel identity at all: nothing to verify, nothing to
    // stamp. Answered identically; not even a probing record,
    // because there is no channel ID to attribute the probe to.
    return ok();
  }

  const found = await deps.calendarStateStore.findByChannelId(deps.tenantId, channelId);
  const verified =
    found !== undefined &&
    found.state.channel !== undefined &&
    found.state.channel.resourceId === resourceId;

  if (!verified) {
    // Probing (§8.2): no stamp, an audit record by the caller, and
    // the same minimal response as a verified delivery.
    await deps.onProbing?.({ channelId, ...(found ? { accountId: found.accountId } : {}) });
    return ok();
  }

  // Verified: stamp the account exactly as a Pub/Sub push stamps
  // a mail account — the stamp is a hint, and the pull itself is
  // gated by the account's collation state. A failed stamp is
  // swallowed: the hourly probe still pulls, and answering
  // non-200 would only make Google retry a delivery whose work is
  // already backstopped.
  try {
    await deps.notify(deps.tenantId, found.accountId);
  } catch {
    /* the hourly probe is the backstop */
  }
  return ok();
}
