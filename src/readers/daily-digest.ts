/**
 * First reader adapter: the daily digest (migration order: digests
 * first — settled with the spec, §6.3). BUILT, NOT CUT OVER: this
 * module is code + tests only; no live digest job uses it yet.
 * Cutover happens after freshness is proven in production.
 *
 * The adapter speaks the §11 caller contract and maps its three
 * outcomes faithfully:
 *   answer          → a digest built from the caller's own cache
 *   WORK_IN_PROGRESS → status 'warming' (caller retries; the digest
 *                      is NEVER rendered as "no mail")
 *   SOMETHING_WORSE  → status 'unavailable' (stale reads as unknown,
 *                      never as all-quiet — §10.2)
 */

import type { AccountId, CachedItem } from '../core/types.js';
import type { ReadErrorCode } from '../core/errors.js';
import { DEFAULT_HTTP_TIMEOUT_MS } from '../core/http.js';

/** The reader API's wire result: an answer, or one of the two errors. */
export type ReaderReadResult =
  | { kind: 'answer'; items: CachedItem[] }
  | { kind: 'error'; code: ReadErrorCode };

export interface ReaderApi {
  readMail(accountId: AccountId, limit: number): Promise<ReaderReadResult>;
}

export interface DigestEntry {
  id: string;
  subject: string;
  from: string;
  receivedAt: number;
  unread: boolean;
}

export type DigestOutcome =
  | { status: 'ready'; accountId: AccountId; generatedAt: number; entries: DigestEntry[] }
  | { status: 'warming'; accountId: AccountId; retryAfterMs: number }
  | { status: 'unavailable'; accountId: AccountId; reason: ReadErrorCode };

export interface DigestOptions {
  /** Window the digest covers (default: trailing 24 hours). */
  windowMs?: number;
  /** Maximum entries returned (default 50). */
  maxEntries?: number;
  now?: () => number;
}

interface GmailHeader {
  name?: string;
  value?: string;
}
interface GmailMessagePayload {
  payload?: { headers?: GmailHeader[] };
  labelIds?: string[];
}

function header(item: CachedItem, name: string): string {
  const payload = (item.payload ?? {}) as GmailMessagePayload;
  const found = (payload.payload?.headers ?? []).find(
    (h) => (h.name ?? '').toLowerCase() === name.toLowerCase(),
  );
  return found?.value ?? '';
}

export function toDigestEntry(item: CachedItem): DigestEntry {
  const payload = (item.payload ?? {}) as GmailMessagePayload;
  return {
    id: item.id,
    subject: header(item, 'Subject') || '(no subject)',
    from: header(item, 'From'),
    receivedAt: item.sourceUpdatedAt,
    unread: (payload.labelIds ?? []).includes('UNREAD'),
  };
}

export class DailyDigestReader {
  constructor(
    private readonly api: ReaderApi,
    private readonly options: DigestOptions = {},
  ) {}

  async digest(accountId: AccountId): Promise<DigestOutcome> {
    const now = (this.options.now ?? Date.now)();
    const windowMs = this.options.windowMs ?? 24 * 60 * 60 * 1000;
    const maxEntries = this.options.maxEntries ?? 50;
    const response = await this.api.readMail(accountId, 500);
    if (response.kind === 'error') {
      if (response.code === 'WORK_IN_PROGRESS') {
        return { status: 'warming', accountId, retryAfterMs: 5000 };
      }
      return { status: 'unavailable', accountId, reason: response.code };
    }
    const since = now - windowMs;
    const entries = response.items
      .filter((item) => item.sourceUpdatedAt >= since)
      .map(toDigestEntry)
      .sort((a, b) => b.receivedAt - a.receivedAt)
      .slice(0, maxEntries);
    return { status: 'ready', accountId, generatedAt: now, entries };
  }
}

/** Refresh the cached client token when it is this close to expiry. */
const TOKEN_REFRESH_MARGIN_MS = 60_000;

/**
 * HTTP client for the collector's reader API (POST /read). The
 * reader key is supplied by the caller's own secret handling and is
 * never logged by this client. Since the token-first rework
 * (§11.2) the key's only use here is the POST /authenticate
 * exchange: the client caches the issued clientId + client token
 * in memory until near expiry and presents those to /read. On
 * re-authentication it presents its previous clientId, so the new
 * token continues the same session (the sessionId is retained
 * alongside). A 401
 * from /authenticate is terminal for the call — the reader
 * credential itself was refused, and retrying cannot mint a token
 * (no retry loop). A 401 from /read (an expired or revoked token)
 * drops the cached session, re-authenticates ONCE, and retries the
 * read once — the normal expiry flow.
 */
export class HttpReaderApi implements ReaderApi {
  private session: {
    clientId: string;
    clientToken: string;
    expiresAt: number;
    sessionId: string | null;
  } | null = null;
  /**
   * The most recent clientId this client held, retained after the
   * session drops so the next authenticate can present it as the
   * continuity claim (§11.2): tokens rotate, the session endures.
   */
  private lastClientId: string | null = null;

  constructor(
    private readonly baseUrl: string,
    private readonly readerKey: string,
    private readonly fetchImpl: typeof fetch = fetch,
    /**
     * Per-call bound on both reader-API calls (§7 discipline):
     * every external fetch carries an AbortSignal.timeout
     * signal created per call, so a stalled service surfaces as
     * a TimeoutError instead of hanging the caller. Defaults to
     * the shared DEFAULT_HTTP_TIMEOUT_MS; a deployment's reader
     * jobs may pass their own bound.
     */
    private readonly timeoutMs: number = DEFAULT_HTTP_TIMEOUT_MS,
  ) {}

  /**
   * The fetch implementation, retrieved per call and then invoked
   * as a BARE call — never as a method of this client. workerd's
   * fetch throws "Illegal invocation" when its receiver is not the
   * global object (the Nov 30, 2026 sync fault; this client had the
   * identical latent defect). Same idiom as the Firestore client.
   */
  private fetchFn(): typeof fetch {
    return this.fetchImpl;
  }

  /** The cached session, re-authenticating when absent or near expiry. */
  private async ensureSession(): Promise<boolean> {
    if (this.session && this.session.expiresAt - Date.now() > TOKEN_REFRESH_MARGIN_MS) {
      return true;
    }
    const res = await this.fetchFn()(new URL('/authenticate', this.baseUrl).toString(), {
      method: 'POST',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${this.readerKey}`,
      },
      body: JSON.stringify(
        this.lastClientId ? { previousClientId: this.lastClientId } : {},
      ),
    });
    if (res.status !== 200) {
      this.session = null;
      return false;
    }
    const payload = (await res.json().catch(() => null)) as {
      kind?: string;
      clientId?: string;
      clientToken?: string;
      expiresAt?: number;
      sessionId?: string;
    } | null;
    if (
      !payload ||
      payload.kind !== 'authenticated' ||
      typeof payload.clientId !== 'string' ||
      typeof payload.clientToken !== 'string' ||
      typeof payload.expiresAt !== 'number'
    ) {
      this.session = null;
      return false;
    }
    this.session = {
      clientId: payload.clientId,
      clientToken: payload.clientToken,
      expiresAt: payload.expiresAt,
      sessionId: typeof payload.sessionId === 'string' ? payload.sessionId : null,
    };
    this.lastClientId = payload.clientId;
    return true;
  }

  async readMail(accountId: AccountId, limit: number): Promise<ReaderReadResult> {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!(await this.ensureSession())) return { kind: 'error', code: 'SOMETHING_WORSE' };
      const session = this.session as { clientId: string; clientToken: string };
      const res = await this.fetchFn()(new URL('/read', this.baseUrl).toString(), {
        method: 'POST',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${session.clientToken}`,
        },
        body: JSON.stringify({ accountId, feed: 'mail', limit, clientId: session.clientId }),
      });
      if (res.status === 401) {
        // Expired or revoked token: drop the session and let the
        // single retry re-authenticate. A second 401 falls through
        // to the error return below.
        this.session = null;
        continue;
      }
      const payload = (await res.json().catch(() => null)) as ReaderReadResult | null;
      if (!payload) return { kind: 'error', code: 'SOMETHING_WORSE' };
      return payload;
    }
    return { kind: 'error', code: 'SOMETHING_WORSE' };
  }
}
