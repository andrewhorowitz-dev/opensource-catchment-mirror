/**
 * Isolate records for the fleet intake route (§11.5, isolates
 * programme Steps 2–3, Dec 31, 2026).
 *
 * The fleet registry learns about a user at sign-in; Catchment
 * learns about them through POST /intake. Step 2 recorded one
 * prospective tenant per user here, keyed by `u-<google sub>`,
 * with status 'pending'. Step 3 turns that record into the
 * provisioning record for the user's isolate: a notify now
 * provisions the isolate (status 'provisioned'), and a record
 * written by Step 2 is provisioned by the next notify or by the
 * host's provisioning pass. Provisioning creates the tenant
 * namespace only — it binds no account and starts no collection;
 * account binding remains the invite-gated OAuth flow, and the
 * §5.3 gate still governs any first non-owner authorization.
 * The record holds identity + stream names only — no content,
 * no tokens.
 *
 * Unlike the tenant-scoped stores (§14.2), this store is keyed by
 * the tenant it provisions: the record lives at the top-level
 * `pendingIsolates/{tenantId}` collection (the collection name is
 * Step 2's and is kept so existing records stay put) because the
 * tenant namespace it names is created by the record itself, not
 * by any deployment's configured tenant. The mapping sub →
 * tenantId is deterministic (`tenantIdForSub`), so any fleet
 * caller derives the same key the registry marker refers to.
 */

/** Provisioning state of one user's isolate. */
export type IsolateStatus = 'pending' | 'provisioned';

/** One user's isolate record (Step 2's pending-isolate record, generalized). */
export interface PendingIsolate {
  /** The tenantId: `u-<userSub>`. Also the document ID. */
  tenantId: string;
  /** The Google `sub` the tenantId derives from. Never an email. */
  userSub: string;
  /** Display/lookup email, when the notify carried one. */
  email: string | null;
  /** The streams the user is registered for (union across notifies, sorted). */
  streams: string[];
  /** Registry label (e.g. 'private' for the owner's rows), when carried. */
  label: string | null;
  /**
   * Provisioning state. Records written before Step 3 read back
   * as 'pending'; every notify under Step 3 provisions, and the
   * host's provisioning pass provisions the rest.
   */
  status: IsolateStatus;
  /** Epoch ms of the first notify that recorded this tenant. */
  firstNotifiedAt: number;
  /** Epoch ms of the most recent notify, recorded or seen. */
  lastNotifiedAt: number;
  /** Total notifies received for this tenant, recorded or seen. */
  notifyCount: number;
  /** Epoch ms at which the isolate was provisioned (Step 3). */
  provisionedAt?: number;
}

export interface PendingIsolateStore {
  /** One isolate's record, or undefined when never notified. */
  getPendingIsolate(tenantId: string): Promise<PendingIsolate | undefined>;
  /** Replace one isolate's record (the merge is the caller's). */
  putPendingIsolate(record: PendingIsolate): Promise<void>;
  /** Every isolate record, in no guaranteed order. */
  listPendingIsolates(): Promise<PendingIsolate[]>;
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
 * Provision one isolate record (Step 3): a 'pending' record
 * becomes 'provisioned', stamped at `now`; an already-provisioned
 * record is returned unchanged. Provisioning is the whole of the
 * act — the tenant namespace exists from this record forward,
 * and every tenant-scoped store addresses it by tenantId exactly
 * as it addresses the deployment's configured tenant. No account
 * is bound and no collection starts here.
 */
export function provisionIsolateRecord(
  record: PendingIsolate,
  now: number,
): { record: PendingIsolate; changed: boolean } {
  if (record.status === 'provisioned') return { record, changed: false };
  return {
    record: { ...record, status: 'provisioned', provisionedAt: record.provisionedAt ?? now },
    changed: true,
  };
}

/**
 * Merge one notify into the stored record (undefined = none yet).
 * Returns the record to store and the ack outcome:
 *
 * - 'recorded' — the notify changed what Catchment knows: a first
 *   record, a stream set that grew, or a Step 2 'pending' record
 *   this notify provisioned (Step 3).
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
 * notify, seen or recorded. Under Step 3 every notify provisions:
 * a created record is born 'provisioned', and a stored 'pending'
 * record is provisioned by the merge.
 */
export function mergeIntakeNotify(
  existing: PendingIsolate | undefined,
  notify: IntakeNotify,
  now: number,
): { record: PendingIsolate; outcome: 'recorded' | 'seen' } {
  const tenantId = tenantIdForSub(notify.userSub);
  const incoming = [...new Set(notify.streams)].sort((x, y) => x.localeCompare(y));
  if (!existing) {
    return {
      record: {
        tenantId,
        userSub: notify.userSub,
        email: notify.email ?? null,
        streams: incoming,
        label: notify.label ?? null,
        status: 'provisioned',
        firstNotifiedAt: now,
        lastNotifiedAt: now,
        notifyCount: 1,
        provisionedAt: now,
      },
      outcome: 'recorded',
    };
  }
  const merged = [...new Set([...existing.streams, ...incoming])].sort((x, y) => x.localeCompare(y));
  const grew = merged.length !== existing.streams.length;
  const provisioned = provisionIsolateRecord(existing, now);
  return {
    record: {
      ...provisioned.record,
      email: notify.email ?? existing.email,
      streams: merged,
      label: notify.label ?? existing.label,
      lastNotifiedAt: now,
      notifyCount: existing.notifyCount + 1,
    },
    outcome: grew || provisioned.changed ? 'recorded' : 'seen',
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

  async listPendingIsolates(): Promise<PendingIsolate[]> {
    return [...this.data.values()].map((record) => ({
      ...record,
      streams: [...record.streams],
    }));
  }
}
