/**
 * catchment-mirror — public entry point.
 *
 * A common Google-data sync subsystem: per-feed sync modules, a
 * Durable Object coordinator per tenant-account, the freshness and
 * read contracts, and retention-ceiling enforcement. Mechanism only;
 * see README.md and docs/spec-v2.md.
 */

export * from './core/types.js';
export * from './core/errors.js';
export * from './core/sync-error.js';
export * from './core/retention.js';
export * from './core/jitter.js';
export * from './core/freshness.js';
export * from './core/queue.js';
export * from './core/coordinator.js';
export * from './core/mirror-writer.js';
export * from './core/rebuild.js';
export * from './core/read.js';
export * from './core/stream-read.js';
export * from './core/stream-response.js';
export * from './core/read-encrypt.js';
export * from './core/thin.js';
export { AccountSyncDO } from './core/durable-object.js';
export type { CoordinatorEnv } from './core/durable-object.js';
export * from './store/firestore.js';
export * from './feeds/types.js';
export { MailModule, MAIL_SCOPES, MAX_PULL_WINDOW_MS, anchorQueryFor } from './feeds/mail/mail.js';
export * from './feeds/mail/gmail-client.js';
export * from './feeds/mail/throttle.js';
export {
  CalendarModule,
  CALENDAR_SCOPES,
  SyncTokenGoneError,
  RESYNC_WINDOW_MS,
  CALENDAR_WINDOW_EDGE_DEFAULT_MS,
  CHANNEL_RENEWAL_MARGIN_MS,
  calendarItemId,
  tombstonePayload,
  type CalendarClient,
  type CalendarEvent,
  type CalendarListEntry,
  type CalendarModuleDeps,
  type CalendarSyncOutcome,
} from './feeds/calendar/calendar.js';
export * from './store/calendar-state.js';
export * from './store/push-deliveries.js';
export { TasksModule, TASKS_SCOPES } from './feeds/tasks/tasks.js';
export { NotesModule, NOTES_SCOPES } from './feeds/notes/notes.js';

// Phase 1: the collector host (auth, token custody, ingestion clients,
// reader API, health, worker surface).
export * from './auth/crypto.js';
export * from './auth/audit.js';
export * from './auth/token-vault.js';
export * from './auth/oauth.js';
export { RestGmailClient, GmailApiError } from './google/gmail-rest.js';
export { RestCalendarClient, CalendarApiError, calendarErrorReason } from './google/calendar-rest.js';
export * from './host/calendar-webhook.js';
export { PubSubOidcVerifier, OidcVerificationError } from './google/oidc.js';
export type { OidcFailureReason } from './google/oidc.js';
export { createFirestoreStores } from './store/firestore-rest.js';
export type { FirestoreClientDeps } from './store/firestore-rest.js';
export { createMemoryStores } from './store/memory.js';
export type { MemoryStores } from './store/memory.js';
export * from './host/config.js';
export type { StoreBundle } from './host/stores.js';
export * from './host/reader-keys.js';
export * from './host/client-tokens.js';
export * from './host/push.js';
export * from './host/reader.js';
export * from './host/intake.js';
export * from './host/isolates.js';
export * from './store/pending-isolates.js';
export * from './host/health.js';
export * from './host/engine.js';
export * from './host/debug-error.js';
export { createCollectorWorker } from './host/worker.js';
export type { CollectorWorkerDeps } from './host/worker.js';
export * from './readers/daily-digest.js';

import worker from './host/worker.js';

/** Worker entry: the collector surface (see src/host/worker.ts). */
export default worker;
