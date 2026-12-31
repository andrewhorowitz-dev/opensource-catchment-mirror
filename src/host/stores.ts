/**
 * The store bundle every host component wires against: one of each
 * store interface. Production builds it from Firestore (separately
 * per service account); tests build it from memory. Components depend
 * on this shape, never on a concrete store.
 */

import type { AuditLog } from '../auth/audit.js';
import type { AccountRegistry, StateStore } from '../auth/oauth.js';
import type { TokenRecordStore } from '../auth/token-vault.js';
import type { TenantStore } from '../store/firestore.js';
import type { CalendarStateStore } from '../store/calendar-state.js';
import type { PushDeliveryStore } from '../store/push-deliveries.js';
import type { ReaderKeyStore } from './reader-keys.js';
import type { ClientTokenStore } from './client-tokens.js';
import type { PendingIsolateStore } from '../store/pending-isolates.js';

export interface StoreBundle {
  tenantStore: TenantStore;
  tokenStore: TokenRecordStore;
  stateStore: StateStore;
  registry: AccountRegistry;
  auditLog: AuditLog;
  readerKeyStore: ReaderKeyStore;
  /** Short-lived client tokens issued by /authenticate (§11.2). */
  clientTokenStore: ClientTokenStore;
  /** Per-calendar sync state (syncTokens + channel registrations), Phase 2. */
  calendarStateStore: CalendarStateStore;
  /** Seen Pub/Sub delivery IDs per account, for push dedupe (audit item 5). */
  pushDeliveryStore: PushDeliveryStore;
  /** Pending-isolate records for the fleet intake route (§11.5). */
  pendingIsolateStore: PendingIsolateStore;
}
