/**
 * AccountSyncDO — the Durable Object binding for one tenant-account
 * (spec §7). This class is the thin Cloudflare shell: storage and
 * alarms come from the runtime; all behavior lives in
 * AccountCoordinator so it can be tested without the runtime.
 *
 * The DO also owns the hourly reconciliation wake-up via its alarm,
 * scheduled with the jittered interval from §10.3.
 */

import { AccountCoordinator, type KeyValueStorage } from './coordinator.js';
import { nextReconciliationDelayMs } from './jitter.js';
import type { AccountId, TenantId } from './types.js';

export interface CoordinatorEnv {
  /** Tenant the owning deployment serves. Set by the host's wiring. */
  CM_TENANT_ID?: string;
  /** Account (`sub`) this Object instance is bound to. */
  CM_ACCOUNT_ID?: string;
}

class DOStorageAdapter implements KeyValueStorage {
  constructor(private readonly storage: DurableObjectStorage) {}
  async get<T>(key: string): Promise<T | undefined> {
    return this.storage.get<T>(key);
  }
  async put(key: string, value: unknown): Promise<void> {
    await this.storage.put(key, value);
  }
  async delete(key: string): Promise<boolean> {
    return this.storage.delete(key);
  }
}

export class AccountSyncDO implements DurableObject {
  private readonly coordinator: AccountCoordinator;

  constructor(
    private readonly state: DurableObjectState,
    env: CoordinatorEnv,
  ) {
    const tenantId = (env.CM_TENANT_ID ?? 'unknown-tenant') as TenantId;
    const accountId = (env.CM_ACCOUNT_ID ?? 'unknown-account') as AccountId;
    this.coordinator = new AccountCoordinator(
      tenantId,
      accountId,
      new DOStorageAdapter(state.storage),
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    try {
      switch (url.pathname) {
        case '/health': {
          const verdict = await this.coordinator.freshness();
          return Response.json({
            tenantId: this.coordinator.tenantId,
            accountId: this.coordinator.accountId,
            revoked: await this.coordinator.isRevoked(),
            freshness: verdict,
          });
        }
        case '/revoke': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const notice = await this.coordinator.revoke('user');
          return Response.json(notice);
        }
        case '/schedule-reconciliation': {
          if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
          const at = Date.now() + nextReconciliationDelayMs();
          await this.state.storage.setAlarm(at);
          return Response.json({ nextReconciliationAt: at });
        }
        default:
          return new Response('not found', { status: 404 });
      }
    } catch (err) {
      // Identical, minimal rejection surface (spec §8.2): no oracles.
      return Response.json({ error: 'request failed' }, { status: 500 });
    }
  }

  async alarm(): Promise<void> {
    // Reconciliation itself is host wiring (it enqueues sync work via
    // the queue). Here the Object guarantees the cadence: reschedule
    // the next wake-up with fresh jitter, whether or not the host's
    // reconciliation hook is attached.
    const at = Date.now() + nextReconciliationDelayMs();
    await this.state.storage.setAlarm(at);
  }
}
