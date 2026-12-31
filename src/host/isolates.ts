/**
 * The isolate directory (isolates programme Step 3, Dec 31, 2026).
 *
 * Before Step 3 the deployment served exactly one tenant: the
 * configured CM_TENANT_ID. Step 3 generalizes the shape to one
 * isolate per user WITHOUT redesigning the pull engine: every
 * store, Durable Object name, and reader credential was already
 * tenant-scoped, so an isolate is served by adding its tenantId
 * to the set of tenants the host resolves against. This module
 * owns that set.
 *
 * The active set is:
 *   1. the deployment's configured tenant (the owner isolate —
 *      it predates the registry, and it is served by exactly the
 *      same resolution path as every provisioned isolate; the
 *      only permitted difference is its registry label), then
 *   2. every PROVISIONED isolate record (src/store/pending-
 *      isolates.ts), in tenantId order.
 *
 * Tenancy still comes from stored records, never from a request:
 * reader-key and client-token resolution search this set and the
 * tenant is whichever record matched (§14.2/§14.5). A tenantId
 * that is neither configured nor provisioned resolves nothing.
 *
 * Provisioning pass: records Step 2 left 'pending' are
 * provisioned here — on the daily scheduled sweep, so a record
 * whose notify was lost still provisions without any caller
 * re-notifying. The intake notify itself provisions its own
 * record at merge time (mergeIntakeNotify), so this pass is the
 * backstop, not the only path.
 */

import type { TenantId } from '../core/types.js';
import {
  provisionIsolateRecord,
  type PendingIsolate,
  type PendingIsolateStore,
} from '../store/pending-isolates.js';

/**
 * The tenantIds this deployment serves, configured tenant first,
 * then provisioned isolates in tenantId order. Duplicates are
 * impossible: a provisioned record naming the configured tenant
 * adds nothing.
 */
export async function activeTenantIds(
  store: PendingIsolateStore,
  configuredTenantId: TenantId,
): Promise<TenantId[]> {
  const records = await store.listPendingIsolates();
  const provisioned = records
    .filter((r) => r.status === 'provisioned' && r.tenantId !== configuredTenantId)
    .map((r) => r.tenantId)
    .sort();
  return [configuredTenantId, ...provisioned];
}

/**
 * Every isolate record, keyed by tenantId — the directory the
 * health surface reports from. The configured tenant may have no
 * record (it predates the registry); callers treat a missing
 * record as label-less, never as missing.
 */
export async function isolateRecordsByTenant(
  store: PendingIsolateStore,
): Promise<Map<string, PendingIsolate>> {
  const records = await store.listPendingIsolates();
  return new Map(records.map((r) => [r.tenantId, r]));
}

/**
 * Provision every 'pending' isolate record. Returns the tenantIds
 * this pass provisioned (empty when none were pending). Each
 * record is written back through the store's own put — the same
 * record shape the intake merge writes — so the pass and the
 * notify path can never disagree about what 'provisioned' means.
 */
export async function provisionPendingIsolates(
  store: PendingIsolateStore,
  now = Date.now(),
): Promise<{ provisioned: TenantId[] }> {
  const records = await store.listPendingIsolates();
  const provisioned: TenantId[] = [];
  for (const record of records.sort((a, b) => a.tenantId.localeCompare(b.tenantId))) {
    const result = provisionIsolateRecord(record, now);
    if (result.changed) {
      await store.putPendingIsolate(result.record);
      provisioned.push(result.record.tenantId);
    }
  }
  return { provisioned };
}
