/**
 * The notes feed module (spec §3.4) — Phase 4's feed.
 *
 * Notes sync via Google Drive/Docs: changes.list with a
 * startPageToken, plus Drive push notifications filtered by
 * file/folder/mimeType (a Drive watch fires for EVERY file change,
 * including autosave noise). A stale startPageToken (400/410)
 * triggers changes.getStartPageToken plus a targeted delta audit —
 * the audit is flagged in the result, never silently skipped.
 *
 * Google Keep is excluded: it has no usable API for personal accounts.
 * The notes store was confirmed as the Docs/Drive class (Nov 29, 2026).
 */

import type { CachedItem } from '../../core/types.js';
import type { AccountCoordinator } from '../../core/coordinator.js';
import type { TenantStore } from '../../store/firestore.js';
import type { FeedContext, FeedModule, SyncResult } from '../types.js';

export const NOTES_SCOPES = ['https://www.googleapis.com/auth/drive.readonly'] as const;

export class PageTokenStaleError extends Error {
  constructor() {
    super('startPageToken is no longer valid (400/410): a fresh token plus a delta audit is required');
    this.name = 'PageTokenStaleError';
  }
}

export interface DriveChange {
  fileId: string;
  removed: boolean;
  file?: {
    id: string;
    mimeType: string;
    createdTime: number;
    modifiedTime: number;
    payload: unknown;
  };
}

export interface DriveClient {
  changesList(startPageToken: string): Promise<{ changes: DriveChange[]; newStartPageToken: string }>;
  getStartPageToken(): Promise<string>;
}

export interface NotesSyncResult extends SyncResult {
  /** True when a stale token forced the delta-audit path. */
  auditRequired: boolean;
}

/** Only these mime types belong to the notes corpus. */
export const NOTES_MIME_TYPES: ReadonlySet<string> = new Set([
  'application/vnd.google-apps.document',
  'text/plain',
  'text/markdown',
]);

export class NotesModule implements FeedModule {
  readonly id = 'notes' as const;
  readonly scopes = NOTES_SCOPES;

  constructor(
    private readonly deps: {
      client: DriveClient;
      store: TenantStore;
      coordinator: AccountCoordinator;
    },
  ) {}

  /** Filter predicate: is this change part of the notes corpus? */
  isNotesChange(change: DriveChange): boolean {
    if (change.removed) return true; // removals always propagate (§9.2)
    return change.file !== undefined && NOTES_MIME_TYPES.has(change.file.mimeType);
  }

  /** Sync one account's notes from its startPageToken. */
  async sync(ctx: FeedContext, startPageToken: string): Promise<NotesSyncResult> {
    const { client, store, coordinator } = this.deps;
    let auditRequired = false;
    let page: { changes: DriveChange[]; newStartPageToken: string };
    try {
      page = await client.changesList(startPageToken);
    } catch (err) {
      if (!(err instanceof PageTokenStaleError)) throw err;
      // Fresh token + targeted delta audit (§3.4). The audit itself is
      // host wiring; the module flags it and re-syncs from the new token.
      auditRequired = true;
      const fresh = await client.getStartPageToken();
      page = await client.changesList(fresh);
    }

    let upserted = 0;
    let deleted = 0;
    for (const change of page.changes) {
      if (!this.isNotesChange(change)) continue;
      if (change.removed) {
        if (await store.deleteItem(ctx.tenantId, 'notes', change.fileId)) deleted++;
        continue;
      }
      const file = change.file;
      if (!file) continue;
      const item: CachedItem = {
        id: file.id,
        tenantId: ctx.tenantId,
        accountId: ctx.accountId,
        feed: 'notes',
        ingestionClass: 'google',
        sourceCreatedAt: file.createdTime,
        sourceUpdatedAt: file.modifiedTime,
        payload: file.payload,
      };
      await store.putItem(ctx.tenantId, item);
      upserted++;
    }

    await coordinator.advanceCursors('notes', { startPageToken: page.newStartPageToken }, { rebaseline: auditRequired });
    await coordinator.recordSyncSuccess();
    return { feed: 'notes', upserted, deleted, rebaselined: auditRequired, auditRequired };
  }
}
