/**
 * The tasks feed module (spec §3.3) — Phase 3's feed.
 *
 * Google Tasks has no push and no sync token. A single scheduled
 * poller per account keeps the cache current using `updatedMin` WITH
 * `showDeleted=true` — omitting showDeleted leaves deleted tasks as
 * ghosts in the cache. One poller, many readers.
 */

import type { CachedItem } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';

export const TASKS_SCOPES = ['https://www.googleapis.com/auth/tasks.readonly'] as const;

export interface GoogleTask {
  id: string;
  title: string;
  updated: number;
  completed?: number;
  deleted?: boolean;
  payload: unknown;
}

export interface TasksClient {
  listTasks(opts: { updatedMin: string; showDeleted: boolean }): Promise<{ tasks: GoogleTask[] }>;
}

export class TasksModule implements FeedModule {
  readonly id = 'tasks' as const;
  readonly scopes = TASKS_SCOPES;

  constructor(
    private readonly deps: {
      client: TasksClient;
      store: TenantStore;
      coordinator: AccountCoordinator;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  /** One poll for one account. Always requests showDeleted=true. */
  async poll(ctx: FeedContext, updatedMin: string): Promise<SyncResult> {
    const { client, store, coordinator } = this.deps;
    const { tasks } = await client.listTasks({ updatedMin, showDeleted: true });

    let upserted = 0;
    let deleted = 0;
    for (const task of tasks) {
      if (task.deleted) {
        if (await store.deleteItem(ctx.tenantId, 'tasks', task.id)) deleted++;
        continue;
      }
      const item: CachedItem = {
        id: task.id,
        tenantId: ctx.tenantId,
        accountId: ctx.accountId,
        feed: 'tasks',
        ingestionClass: 'google',
        sourceCreatedAt: task.updated,
        sourceUpdatedAt: task.updated,
        ...(task.completed !== undefined ? { completedAt: task.completed } : {}),
        payload: task.payload,
      };
      await store.putItem(ctx.tenantId, item);
      upserted++;
    }

    await coordinator.advanceCursors('tasks', { updatedMin: new Date(this.now()).toISOString() });
    await coordinator.recordSyncSuccess();
    return { feed: 'tasks', upserted, deleted, rebaselined: false };
  }
}
