/**
 * Pending-isolate records for the fleet intake route (§11.5,
 * isolates programme Step 2, Dec 31, 2026).
 *
 * The fleet registry learns about a user at sign-in; Catchment
 * learns about them through POST /intake. The intake writes one
 * record per PROSPECTIVE tenant here — the tenant the user will
 * get when their isolate is provisioned (Step 3) — keyed by that
 * prospective tenantId, `u-<google sub>`. The record is the whole
 * outcome of a notify: it says the user exists, which streams
 * they registered for, and that provisioning has not happened
 * yet (status stays 'pending' until Step 3). No collection
 * starts from this record, and it holds identity + stream names
 * only — no content, no tokens.
 *
 * Unlike the tenant-scoped stores (§14.2), this store is keyed by
 * the PROSPECTIVE tenant: the record lives at the top-level
 * `pendingIsolates/{tenantId}` collection because the tenant it
 * names does not exist inside any deployment's tenant scope yet —
 * naming it is the point. The mapping sub → tenantId is
 * deterministic (`tenantIdForSub`), so any fleet caller derives
 * the same key the registry marker refers to.
 */

/** A prospective tenant's pending-isolate record. */
export interface PendingIsolate {
  /** The prospective tenantId: `u-<userSub>`. Also the document ID. */
  tenantId: string;
  /** The Google `sub` the tenantId derives from. Never an email. */
  userSub: string;
  /** Display/lookup email, when the notify carried one. */
  email: string | null;
  /** The streams the user is registered for (union across notifies, sorted). */
  streams: string[];
  /** Registry label (e.g. 'private' for the owner's rows), when carried. */
  label: string | null;
  /** Provisioning state. Step 2 only ever writes 'pending'. */
  status: 'pending';
  /** Epoch ms of the first notify that recorded this tenant. */
  firstNotifiedAt: number;
  /** Epoch ms of the most recent notify, recorded or seen. */
  lastNotifiedAt: number;
  /** Total notifies received for this tenant, recorded or seen. */
  notifyCount: number;
}

export interface PendingIsolateStore {
  /** One prospective tenant's record, or undefined when never notified. */
  getPendingIsolate(tenantId: string): Promise<PendingIsolate | undefined>;
  /** Replace one prospective tenant's record (the merge is the caller's). */
  putPendingIsolate(record: PendingIsolate): Promise<void>;
}

/** The Firestore document path of one pending-isolate record. */
export function pendingIsolatePath(tenantId: string): string {
  return `pendingIsolates/${tenantId}`;
}

/**
 * The sub → tenantId mapping (isolates Step 2 ruling, Dec 30,
 * 2026): deterministic, injective, an opaque slug — `u-` plus the
 * Google sub verbatim. Subs are numeric strings, so the result is
 * a safe document ID and a safe tenant name.
 */
export function tenantIdForSub(userSub: string): string {
  return `u-${userSub}`;
}

/** One intake notify, as validated by the route. */
export interface IntakeNotify {
  userSub: string;
  email?: string | null;
  streams: readonly string[];
  label?: string | null;
}

/**
 * Merge one notify into the stored record (undefined = none yet).
 * Returns the record to store and the ack outcome:
 *
 * - 'recorded' — the notify changed what Catchment knows: a first
 *   record, or a stream set that grew.
 * - 'seen' — the notify repeated what the record already says
 *   ("I've seen this already, nothing to do"). Both outcomes are
 *   acks; the distinction is the caller's bookkeeping, and the
 *   resend-on-sign-in discipline depends on repeats being cheap
 *   and truthful.
 *
 * Streams merge as a union (a registration is never un-learned by
 * a later notify that names fewer streams); email/label are
 * overwritten only by non-null incoming values, matching the
 * registry writer's COALESCE discipline. firstNotifiedAt is set
 * on create only; lastNotifiedAt and notifyCount move on every
 * notify, seen or recorded.
 */
export function mergeIntakeNotify(
  existing: PendingIsolate | undefined,
  notify: IntakeNotify,
  now: number,
): { record: PendingIsolate; outcome: 'recorded' | 'seen' } {
  const tenantId = tenantIdForSub(notify.userSub);
  const incoming = [...new Set(notify.streams)].sort();
  if (!existing) {
    return {
      record: {
        tenantId,
        userSub: notify.userSub,
        email: notify.email ?? null,
        streams: incoming,
        label: notify.label ?? null,
        status: 'pending',
        firstNotifiedAt: now,
        lastNotifiedAt: now,
        notifyCount: 1,
      },
      outcome: 'recorded',
    };
  }
  const merged = [...new Set([...existing.streams, ...incoming])].sort();
  const grew = merged.length !== existing.streams.length;
  return {
    record: {
      ...existing,
      email: notify.email ?? existing.email,
      streams: merged,
      label: notify.label ?? existing.label,
      lastNotifiedAt: now,
      notifyCount: existing.notifyCount + 1,
    },
    outcome: grew ? 'recorded' : 'seen',
  };
}

/** In-memory PendingIsolateStore, for tests and local development. */
export class InMemoryPendingIsolateStore implements PendingIsolateStore {
  private readonly data = new Map<string, PendingIsolate>();

  async getPendingIsolate(tenantId: string): Promise<PendingIsolate | undefined> {
    const record = this.data.get(pendingIsolatePath(tenantId));
    return record ? { ...record, streams: [...record.streams] } : undefined;
  }

  async putPendingIsolate(record: PendingIsolate): Promise<void> {
    this.data.set(pendingIsolatePath(record.tenantId), {
      ...record,
      streams: [...record.streams],
    });
  }
}
