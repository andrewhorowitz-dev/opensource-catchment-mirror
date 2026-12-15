/**
 * The bind/unbind audit record (spec §4).
 *
 * Every account bind, unbind, revocation, re-baseline, rejected
 * bind, and re-consent is recorded. Audit details NEVER contain
 * tokens, message content, or credentials — identifiers and event
 * facts only (spec §14.5 logging policy).
 */

import type { AccountId, TenantId } from '../core/types.js';

export type AuditEventType =
  | 'bind-pending'
  | 'bind'
  | 'reconsent'
  | 'bind-rejected'
  | 'unbind'
  | 'revocation-freeze'
  | 'collation-hold'
  | 'collation-release'
  | 'collation-reset'
  | 'mirror-rebuild'
  | 'sync-resume'
  | 'purge-complete'
  | 'rebaseline'
  | 'calendar-probe'
  | 'calendar-selection-warning'
  | 'client-session-claim'
  | 'unknown-user-detected';

export interface AuditEvent {
  type: AuditEventType;
  tenantId: TenantId;
  /** Account (`sub`) the event concerns, when known. */
  accountId?: AccountId;
  /** Epoch ms. */
  at: number;
  /** Non-sensitive facts only (e.g. an email for a bind, a reason code). */
  detail?: Record<string, string | number | boolean>;
}

export interface AuditLog {
  append(event: AuditEvent): Promise<void>;
  list(tenantId: TenantId): Promise<AuditEvent[]>;
}

/** In-memory AuditLog, for tests and local development. */
export class MemoryAuditLog implements AuditLog {
  private readonly events: AuditEvent[] = [];
  async append(event: AuditEvent): Promise<void> {
    this.events.push(event);
  }
  async list(tenantId: TenantId): Promise<AuditEvent[]> {
    return this.events.filter((e) => e.tenantId === tenantId);
  }
}
