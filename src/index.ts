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
export * from './core/retention.js';
export * from './core/jitter.js';
export * from './core/freshness.js';
export * from './core/queue.js';
export * from './core/coordinator.js';
export * from './core/read.js';
export { AccountSyncDO } from './core/durable-object.js';
export type { CoordinatorEnv } from './core/durable-object.js';
export * from './store/firestore.js';
export * from './feeds/types.js';
export { MailModule, MAIL_SCOPES, REBASELINE_QUERY } from './feeds/mail/mail.js';
export * from './feeds/mail/gmail-client.js';
export * from './feeds/mail/throttle.js';
export { CalendarModule, CALENDAR_SCOPES } from './feeds/calendar/calendar.js';
export { TasksModule, TASKS_SCOPES } from './feeds/tasks/tasks.js';
export { NotesModule, NOTES_SCOPES } from './feeds/notes/notes.js';

import { AccountSyncDO } from './core/durable-object.js';

/** Worker entry: the Durable Object export is the deployable surface. */
export default {
  async fetch(_request: Request, _env: unknown): Promise<Response> {
    return new Response('catchment-mirror: sync subsystem (see /health on an account object)', {
      status: 200,
    });
  },
};
