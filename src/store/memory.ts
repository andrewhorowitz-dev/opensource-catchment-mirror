/**
 * In-memory implementations of every store interface, bundled the
 * same way createFirestoreStores bundles the Firestore ones. Used by
 * tests and local development; production wiring uses Firestore.
 */

import { MemoryAuditLog, type AuditLog } from '../auth/audit.js';
import {
  MemoryAccountRegistry,
  MemoryStateStore,
  type AccountRegistry,
  type StateStore,
} from '../auth/oauth.js';
import { MemoryTokenRecordStore, type TokenRecordStore } from '../auth/token-vault.js';
import { MemoryReaderKeyStore, type ReaderKeyStore } from '../host/reader-keys.js';
import { MemoryClientTokenStore, type ClientTokenStore } from '../host/client-tokens.js';
import type { StoreBundle } from '../host/stores.js';
import { InMemoryTenantStore, type TenantStore } from './firestore.js';
import { InMemoryCalendarStateStore, type CalendarStateStore } from './calendar-state.js';
import { InMemoryPushDeliveryStore, type PushDeliveryStore } from './push-deliveries.js';
import {
  InMemoryPendingIsolateStore,
  type PendingIsolateStore,
} from './pending-isolates.js';

export interface MemoryStores extends StoreBundle {
  tenantStore: TenantStore;
  tokenStore: TokenRecordStore;
  stateStore: StateStore;
  registry: AccountRegistry;
  auditLog: AuditLog;
  readerKeyStore: ReaderKeyStore;
  clientTokenStore: ClientTokenStore;
  calendarStateStore: CalendarStateStore;
  pushDeliveryStore: PushDeliveryStore;
  pendingIsolateStore: PendingIsolateStore;
}

export function createMemoryStores(): MemoryStores {
  return {
    tenantStore: new InMemoryTenantStore(),
    tokenStore: new MemoryTokenRecordStore(),
    stateStore: new MemoryStateStore(),
    registry: new MemoryAccountRegistry(),
    auditLog: new MemoryAuditLog(),
    readerKeyStore: new MemoryReaderKeyStore(),
    clientTokenStore: new MemoryClientTokenStore(),
    calendarStateStore: new InMemoryCalendarStateStore(),
    pushDeliveryStore: new InMemoryPushDeliveryStore(),
    pendingIsolateStore: new InMemoryPendingIsolateStore(),
  };
}
