/**
 * The OAuth connect flow (spec §4) — built like sign-in, because
 * binding an account to a tenant is an attack surface:
 *
 *  - Invite-only (§6.3): a connect can only start from an operator
 *    invite code, issued for one email address, HMAC-signed with a
 *    key derived from the KEK and expiring. The gate is the
 *    enforcement mechanism behind "not offered yet".
 *  - Strict state/nonce validation: every authorization request
 *    carries a random state recorded server-side; the callback must
 *    present it exactly once (take = read + delete, so a replayed
 *    callback fails).
 *  - Identity is keyed by the Google `sub` ID, never the email
 *    string. The email on the Google identity must match the invited
 *    email, or the bind is rejected and audited.
 *  - Explicit confirmation: the callback does NOT complete the bind.
 *    It stores the refresh token sealed in the vault, marks the
 *    account "pending", and returns a confirmation payload showing
 *    exactly which account is being bound, what will be cached per
 *    feed and for how long, and the "is this account used by anyone
 *    else?" prompt (§4, Trust & Safety M1). Only confirm() binds.
 *  - An audit record is written for every step (§4).
 *
 * The flow requests the data scopes of the feeds the collector
 * connects (§14.4): for Phase 1 that was gmail.readonly alone; since
 * Nov 30, 2026 it also requests calendar.readonly — the Phase 2
 * permission step, pulled forward at Andrew's direction so the
 * permission lands before the calendar module wiring. Requesting
 * the scope changes nothing for already-bound accounts: Google
 * grants an added scope only on a fresh consent through the invite
 * flow, existing tokens and mail behavior are untouched, and the
 * grant alone enables no feed — the calendar feed is switched on
 * by the operator's CM_CALENDAR_STATE var (§19), not here.
 *
 * A fresh consent for an already-bound account is a RE-CONSENT
 * (Dec 1, 2026, spec §4): the callback refreshes the existing bind
 * in place — sealed refresh token replaced when Google issued a
 * new one, granted scope set and re-consent time recorded on the
 * bind, a `reconsent` audit event written — instead of rejecting
 * the account as already bound. Identity, feeds, and sync state
 * are preserved; a re-consent enables no feed and needs no second
 * confirmation (the bind was confirmed once, at first bind).
 */

import type { AccountId, FeedId, TenantId } from '../core/types.js';
import { DAY_MS, effectiveLimitMs, type RetentionPolicy } from '../core/retention.js';
import { MAIL_SCOPES } from '../feeds/mail/mail.js';
import { CALENDAR_SCOPES } from '../feeds/calendar/calendar.js';
import type { AuditLog } from './audit.js';
import {
  base64Decode,
  base64UrlDecode,
  base64UrlEncode,
  hkdfSha256,
  hmacSha256,
  randomBytes,
  sha256Hex,
  timingSafeEqual,
} from './crypto.js';
import { MissingSecretError, TokenDeadError, type TokenVault } from './token-vault.js';

/**
 * The data scopes the connect flow requests: exactly the scopes of
 * the feed modules the collector connects (§14.4 — read-only,
 * narrowest workable). The identity scopes (openid, email) are not
 * data scopes; they are added at URL-build time.
 */
export const CONNECT_SCOPES = [...MAIL_SCOPES, ...CALENDAR_SCOPES] as const;

// --- Google OAuth client ---------------------------------------------------

export interface GoogleTokens {
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
  /**
   * The scope set Google actually granted, from the token
   * response's `scope` field — the provable record of the grant,
   * recorded on the bind at (re-)consent.
   */
  scopes: string[];
}

export interface GoogleIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
}

/** The two Google endpoints the flow needs, injectable for tests. */
export interface GoogleOAuthHttp {
  /** POST to the token endpoint (code exchange or refresh). */
  tokenRequest(params: Record<string, string>): Promise<Record<string, unknown>>;
  /** GET the OpenID userinfo endpoint with an access token. */
  userinfo(accessToken: string): Promise<Record<string, unknown>>;
}

export class GoogleOAuthClient {
  constructor(
    private readonly deps: {
      clientId: string;
      clientSecret?: string;
      redirectUri: string;
      http: GoogleOAuthHttp;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private clientSecret(): string {
    if (!this.deps.clientSecret) throw new MissingSecretError('CM_OAUTH_CLIENT_SECRET');
    return this.deps.clientSecret;
  }

  buildAuthorizeUrl(state: string, loginHintEmail: string): string {
    const params = new URLSearchParams({
      client_id: this.deps.clientId,
      redirect_uri: this.deps.redirectUri,
      response_type: 'code',
      scope: [...CONNECT_SCOPES, 'openid', 'email'].join(' '),
      access_type: 'offline',
      prompt: 'consent',
      include_granted_scopes: 'false',
      state,
      login_hint: loginHintEmail,
    });
    return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
  }

  async exchangeCode(code: string): Promise<GoogleTokens> {
    const body = await this.deps.http.tokenRequest({
      code,
      client_id: this.deps.clientId,
      client_secret: this.clientSecret(),
      redirect_uri: this.deps.redirectUri,
      grant_type: 'authorization_code',
    });
    // requireRefresh is deliberately false here: whether a refresh
    // token is mandatory depends on the flow path. A first bind
    // cannot proceed without one (ConnectFlow enforces that), but a
    // re-consent whose response carries none must keep the stored
    // token rather than fail. The authorize URL sends
    // access_type=offline + prompt=consent, so Google issues a
    // fresh refresh token on consent in the normal case.
    return this.parseTokens(body, false);
  }

  /** The TokenExchanger the vault uses for refresh. */
  async refresh(refreshToken: string): Promise<{ accessToken: string; expiresAt: number }> {
    let body: Record<string, unknown>;
    try {
      body = await this.deps.http.tokenRequest({
        refresh_token: refreshToken,
        client_id: this.deps.clientId,
        client_secret: this.clientSecret(),
        grant_type: 'refresh_token',
      });
    } catch (err) {
      if (err instanceof Error && /invalid_grant/.test(err.message)) throw new TokenDeadError();
      throw err;
    }
    if (body.error === 'invalid_grant') throw new TokenDeadError();
    const tokens = this.parseTokens(body, false);
    return { accessToken: tokens.accessToken, expiresAt: tokens.expiresAt };
  }

  private parseTokens(body: Record<string, unknown>, requireRefresh: boolean): GoogleTokens {
    if (typeof body.access_token !== 'string') {
      throw new Error(`token endpoint did not return an access token (error: ${String(body.error ?? 'unknown')})`);
    }
    const refreshToken = typeof body.refresh_token === 'string' ? body.refresh_token : undefined;
    if (requireRefresh && !refreshToken) {
      throw new Error('token endpoint did not return a refresh token (offline access was not granted)');
    }
    const expiresIn = typeof body.expires_in === 'number' ? body.expires_in : 3600;
    const scopes =
      typeof body.scope === 'string' ? body.scope.split(' ').filter((s) => s.length > 0) : [];
    return {
      accessToken: body.access_token,
      ...(refreshToken ? { refreshToken } : {}),
      expiresAt: this.now() + expiresIn * 1000,
      scopes,
    };
  }

  async userinfo(accessToken: string): Promise<GoogleIdentity> {
    const body = await this.deps.http.userinfo(accessToken);
    if (typeof body.sub !== 'string' || typeof body.email !== 'string') {
      throw new Error('userinfo response is missing sub/email');
    }
    return { sub: body.sub, email: body.email, emailVerified: body.email_verified === true };
  }
}

// --- Invite codes (§6.3) -----------------------------------------------------

interface InvitePayload {
  email: string;
  tenantId: TenantId;
  expiresAt: number;
}

/**
 * Stateless operator invite codes: base64url(JSON payload) + "." +
 * base64url(HMAC-SHA256(payload, inviteKey)), where inviteKey is
 * HKDF-derived from the KEK — so issuing/verifying invites needs the
 * same operator secret as token custody and no extra slot.
 */
export class InviteCodec {
  private keyBytes: Uint8Array | null = null;

  constructor(private readonly kekBase64?: string) {}

  private async key(): Promise<Uint8Array> {
    if (!this.kekBase64) throw new MissingSecretError('CM_TOKEN_KEK');
    if (!this.keyBytes) {
      this.keyBytes = await hkdfSha256(base64Decode(this.kekBase64), 'catchment-mirror/invite-v1');
    }
    return this.keyBytes;
  }

  async issue(email: string, tenantId: TenantId, ttlMs = 24 * 60 * 60 * 1000, now = Date.now()): Promise<string> {
    const payload: InvitePayload = { email: email.toLowerCase(), tenantId, expiresAt: now + ttlMs };
    const body = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
    const sig = await hmacSha256(await this.key(), body);
    return `${body}.${base64UrlEncode(sig)}`;
  }

  async verify(code: string, now = Date.now()): Promise<InvitePayload | null> {
    const parts = code.split('.');
    if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
    const expected = await hmacSha256(await this.key(), parts[0]);
    let given: Uint8Array;
    try {
      given = base64UrlDecode(parts[1]);
    } catch {
      return null;
    }
    if (!timingSafeEqual(expected, given)) return null;
    let payload: InvitePayload;
    try {
      payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as InvitePayload;
    } catch {
      return null;
    }
    if (typeof payload.email !== 'string' || typeof payload.expiresAt !== 'number') return null;
    if (payload.expiresAt <= now) return null;
    return payload;
  }
}

// --- State store ---------------------------------------------------------------

export interface StateRecord {
  state: string;
  tenantId: TenantId;
  inviteEmail: string;
  createdAt: number;
  expiresAt: number;
}

export interface StateStore {
  putState(record: StateRecord): Promise<void>;
  /** Read AND delete: a state is usable exactly once. */
  takeState(state: string): Promise<StateRecord | undefined>;
}

/**
 * The state token carries its own tenant scope:
 * `<tenantId>.<base64url random>`. takeState receives no tenant
 * argument — the callback query string is all Google gives us — so
 * the scope must travel inside the token itself. Anything kept
 * server-side in process memory cannot work: /connect/start and
 * /oauth/callback are separate Worker invocations, and the host
 * rebuilds the store bundle per request, so a state→tenant hint
 * recorded by begin() is never visible to the callback (the original
 * FirestoreStateStore did exactly that, and every real callback
 * failed with invalid-state). The random part is base64url, which
 * never contains '.', so splitting on the LAST '.' is unambiguous
 * even for a tenantId that itself contains dots. The tenantId is
 * not a secret: it already travels inside the invite code.
 *
 * Both segments are shape-validated here, before the tenant is ever
 * interpolated into a Firestore path: the callback's state parameter
 * is attacker-controlled, and the Firestore client builds document
 * URLs by raw interpolation, so a tenant segment carrying '/', '%',
 * or other path/query metacharacters must fail closed (Security
 * review S-L1). Tenant slugs are alphanumeric plus '.', '_', '-'.
 */
const STATE_TENANT_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const STATE_RANDOM_SEGMENT = /^[A-Za-z0-9_-]+$/;

export function stateTenantId(state: string): TenantId | undefined {
  const dot = state.lastIndexOf('.');
  if (dot <= 0 || dot === state.length - 1) return undefined;
  const tenant = state.slice(0, dot);
  const random = state.slice(dot + 1);
  if (!STATE_TENANT_SEGMENT.test(tenant) || !STATE_RANDOM_SEGMENT.test(random)) return undefined;
  return tenant;
}

export class MemoryStateStore implements StateStore {
  private readonly map = new Map<string, StateRecord>();
  async putState(record: StateRecord): Promise<void> {
    this.map.set(record.state, record);
  }
  async takeState(state: string): Promise<StateRecord | undefined> {
    const rec = this.map.get(state);
    this.map.delete(state);
    return rec;
  }
}

// --- Account registry ------------------------------------------------------------

export type AccountStatus = 'pending' | 'bound' | 'revoked';

export interface AccountRecord {
  tenantId: TenantId;
  /** Google `sub` ID — the account's identity (§4). */
  accountId: AccountId;
  /** Display/contact email at bind time. Never an identity key. */
  email: string;
  status: AccountStatus;
  feeds: FeedId[];
  /** Answer to "is this account used by anyone else?" (§4). */
  sharedAccount?: boolean;
  boundAt?: number;
  /**
   * The scope set Google granted at the latest (re-)consent, from
   * the token response — the provable record of what the account
   * has actually granted (e.g. that calendar.readonly landed).
   */
  grantedScopes?: string[];
  /** Epoch ms of the latest re-consent of an already-bound account. */
  reconsentedAt?: number;
  /**
   * SHA-256 (hex) of the one-time confirmation token for a PENDING
   * bind. The confirmation step must present the token itself, so
   * knowing an accountId is never enough to complete a bind
   * (Security review S1). Cleared when the bind completes.
   */
  confirmTokenHash?: string;
  /** A pending bind expires at this epoch ms if never confirmed. */
  pendingExpiresAt?: number;
}

export interface AccountRegistry {
  getAccount(tenantId: TenantId, accountId: AccountId): Promise<AccountRecord | undefined>;
  putAccount(record: AccountRecord): Promise<void>;
  listAccounts(tenantId: TenantId): Promise<AccountRecord[]>;
  findByEmail(tenantId: TenantId, email: string): Promise<AccountRecord | undefined>;
}

export class MemoryAccountRegistry implements AccountRegistry {
  private readonly map = new Map<string, AccountRecord>();
  private key(t: TenantId, a: AccountId): string {
    return `${t}/${a}`;
  }
  async getAccount(t: TenantId, a: AccountId) {
    return this.map.get(this.key(t, a));
  }
  async putAccount(record: AccountRecord) {
    this.map.set(this.key(record.tenantId, record.accountId), record);
  }
  async listAccounts(t: TenantId) {
    return [...this.map.values()].filter((r) => r.tenantId === t);
  }
  async findByEmail(t: TenantId, email: string) {
    const lower = email.toLowerCase();
    return [...this.map.values()].find((r) => r.tenantId === t && r.email.toLowerCase() === lower);
  }
}

// --- The connect flow -------------------------------------------------------------

export interface FeedCacheStatement {
  feed: FeedId;
  scopes: readonly string[];
  /** What will be cached, in plain words (§4 / Trust & Safety M1). */
  caches: string;
  /** How long it is kept, in plain words, from the retention config. */
  retention: string;
}

export interface PendingBind {
  /**
   * 'bind' — a first bind awaiting explicit confirmation (confirm()
   * completes it). 'reconsent' — an already-bound account re-granted
   * its scopes; the callback itself completed the refresh, there is
   * nothing to confirm, and confirmToken is empty.
   */
  kind: 'bind' | 'reconsent';
  accountId: AccountId;
  email: string;
  tenantId: TenantId;
  statements: FeedCacheStatement[];
  /** The question the confirmation must ask (§4). Unused for a re-consent. */
  sharedAccountQuestion: string;
  /**
   * The one-time confirmation token (shown once, on the confirmation
   * page rendered by the callback). confirm() requires it. Empty for
   * a re-consent, which has no confirmation step.
   */
  confirmToken: string;
}

export class ConnectError extends Error {
  constructor(
    readonly reason:
      | 'invalid-invite'
      | 'invalid-state'
      | 'email-mismatch'
      | 'unverified-email'
      | 'unknown-pending'
      | 'invalid-confirm-token'
      | 'pending-expired',
    message: string,
  ) {
    super(message);
    this.name = 'ConnectError';
  }
}

const STATE_TTL_MS = 10 * 60 * 1000;

/** A pending bind must be confirmed within this window (Security S1). */
export const PENDING_BIND_TTL_MS = 30 * 60 * 1000;

export class ConnectFlow {
  constructor(
    private readonly deps: {
      oauth: GoogleOAuthClient;
      invites: InviteCodec;
      states: StateStore;
      registry: AccountRegistry;
      vault: TokenVault;
      audit: AuditLog;
      retentionPolicy: RetentionPolicy;
      now?: () => number;
    },
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private statements(): FeedCacheStatement[] {
    const mailMs = effectiveLimitMs(this.deps.retentionPolicy, 'mail');
    const mailDays = Math.round(mailMs / DAY_MS);
    const calendarMs = effectiveLimitMs(this.deps.retentionPolicy, 'calendar');
    const calendarDays = Math.round(calendarMs / DAY_MS);
    return [
      {
        feed: 'mail',
        scopes: MAIL_SCOPES,
        caches:
          'Full message content of the INBOX (headers, body, labels) for this account, mirrored into the collector cache so reader apps read the cache instead of Gmail.',
        retention: `Cached mail is trimmed once it is ${mailDays} days old (the configured mail retention). Deleting a message in Gmail deletes the cached copy. Revoking access freezes the account at once and purges the cache and the stored token.`,
      },
      {
        feed: 'calendar',
        scopes: CALENDAR_SCOPES,
        caches:
          'Calendar events (titles, times, locations, descriptions, and attendee addresses) from this account\'s primary calendar, plus any additional calendars the operator has configured, mirrored into the collector cache so reader apps read the cache instead of Google Calendar. Calendar caching starts when the calendar feed is enabled for the account (Phase 2); the permission is granted at this consent.',
        retention: `Cached calendar events are trimmed once they are more than ${calendarDays} days past their end (the configured calendar retention). Deleting an event in Google Calendar replaces the cached copy with a content-free record of the deletion, trimmed on the same schedule. Revoking access freezes the account at once and purges the cache and the stored token.`,
      },
    ];
  }

  /** Start a connect: verify the invite, record the state, return the Google URL. */
  async begin(inviteCode: string): Promise<{ authorizeUrl: string }> {
    const invite = await this.deps.invites.verify(inviteCode, this.now());
    if (!invite) throw new ConnectError('invalid-invite', 'invite code is invalid or expired');
    // The tenant scope rides inside the token (see stateTenantId):
    // the callback must be able to resolve it with no server-side
    // memory of this request.
    const state = `${invite.tenantId}.${base64UrlEncode(randomBytes(32))}`;
    await this.deps.states.putState({
      state,
      tenantId: invite.tenantId,
      inviteEmail: invite.email,
      createdAt: this.now(),
      expiresAt: this.now() + STATE_TTL_MS,
    });
    return { authorizeUrl: this.deps.oauth.buildAuthorizeUrl(state, invite.email) };
  }

  /**
   * Handle the OAuth callback. Validates state (one-time), exchanges
   * the code, checks the identity against the invite, seals the
   * refresh token, and returns the PENDING bind for confirmation.
   * Nothing syncs until confirm() runs. For an account already bound
   * to the tenant this is a re-consent instead: the grant is
   * refreshed in place and the result has kind 'reconsent' (see the
   * branch below).
   */
  async handleCallback(code: string, state: string): Promise<PendingBind> {
    const record = await this.deps.states.takeState(state);
    if (!record || record.expiresAt <= this.now()) {
      throw new ConnectError('invalid-state', 'state is unknown, expired, or already used');
    }
    const tokens = await this.deps.oauth.exchangeCode(code);
    const identity = await this.deps.oauth.userinfo(tokens.accessToken);
    const auditBase = { tenantId: record.tenantId, accountId: identity.sub, at: this.now() };
    if (!identity.emailVerified) {
      await this.deps.audit.append({
        ...auditBase,
        type: 'bind-rejected',
        detail: { reason: 'unverified-email', email: identity.email },
      });
      throw new ConnectError('unverified-email', 'the Google account email is not verified');
    }
    if (identity.email.toLowerCase() !== record.inviteEmail.toLowerCase()) {
      await this.deps.audit.append({
        ...auditBase,
        type: 'bind-rejected',
        detail: { reason: 'email-mismatch', email: identity.email },
      });
      throw new ConnectError('email-mismatch', 'the signed-in account does not match the invited email');
    }
    const existing = await this.deps.registry.getAccount(record.tenantId, identity.sub);
    if (existing?.status === 'bound') {
      // RE-CONSENT (Dec 1, 2026, §4): a fresh consent for an account
      // already bound to THIS tenant (same tenant, same `sub` — the
      // lookup above is tenant-scoped and identity-keyed, so no
      // other account and no other tenant can reach this branch)
      // refreshes the existing bind in place. It is not an error and
      // needs no second confirmation: the bind was confirmed once.
      // The sealed refresh token is replaced when Google issued a
      // new one; if the response carries none, the stored token is
      // kept rather than wiped. The granted scope set and the
      // re-consent time are recorded on the bind so the grant (e.g.
      // calendar.readonly) is provable later. Everything else is
      // preserved by the spread: identity (accountId, email), feeds
      // (a re-consent enables NO feed — the calendar feed's switch
      // is the operator's CM_CALENDAR_STATE var, §19, and the
      // record's feeds list is informational only), sharedAccount,
      // and the original boundAt. Sync state (history cursor,
      // account DO state) lives outside the registry record and
      // is untouched.
      const refreshTokenReplaced = tokens.refreshToken !== undefined;
      if (tokens.refreshToken) {
        await this.deps.vault.putRefreshToken(record.tenantId, identity.sub, tokens.refreshToken);
      }
      await this.deps.registry.putAccount({
        ...existing,
        grantedScopes: tokens.scopes,
        reconsentedAt: this.now(),
      });
      await this.deps.audit.append({
        ...auditBase,
        type: 'reconsent',
        detail: {
          email: identity.email,
          refreshTokenReplaced,
          grantedScopes: tokens.scopes.join(' '),
        },
      });
      return {
        kind: 'reconsent',
        accountId: identity.sub,
        email: identity.email,
        tenantId: record.tenantId,
        statements: this.statements(),
        confirmToken: '',
        sharedAccountQuestion: '',
      };
    }
    // First bind: offline access is mandatory — without a refresh
    // token there is nothing to seal and the account could never
    // sync. (exchangeCode deliberately does not enforce this; the
    // re-consent branch above is why.)
    if (!tokens.refreshToken) {
      throw new Error('token endpoint did not return a refresh token (offline access was not granted)');
    }
    // Seal the refresh token immediately; it never sits in plaintext
    // storage, and the account cannot sync while merely pending.
    await this.deps.vault.putRefreshToken(record.tenantId, identity.sub, tokens.refreshToken);
    // The confirmation step is bound to THIS browser flow by a
    // one-time token (only its hash is stored) and expires in 30
    // minutes — an accountId alone can never complete a bind (S1).
    const confirmToken = base64UrlEncode(randomBytes(32));
    await this.deps.registry.putAccount({
      tenantId: record.tenantId,
      accountId: identity.sub,
      email: identity.email,
      status: 'pending',
      feeds: ['mail'],
      grantedScopes: tokens.scopes,
      confirmTokenHash: await sha256Hex(confirmToken),
      pendingExpiresAt: this.now() + PENDING_BIND_TTL_MS,
    });
    await this.deps.audit.append({
      ...auditBase,
      type: 'bind-pending',
      detail: { email: identity.email },
    });
    return {
      kind: 'bind',
      accountId: identity.sub,
      email: identity.email,
      tenantId: record.tenantId,
      statements: this.statements(),
      confirmToken,
      sharedAccountQuestion: 'Is this Google account used by anyone else?',
    };
  }

  /**
   * Complete a pending bind after the explicit confirmation. The
   * caller must present the one-time confirmation token issued by
   * handleCallback, inside its 30-minute window (Security S1).
   */
  async confirm(
    accountId: AccountId,
    tenantId: TenantId,
    sharedAccount: boolean,
    confirmToken: string,
  ): Promise<AccountRecord> {
    const record = await this.deps.registry.getAccount(tenantId, accountId);
    if (!record || record.status !== 'pending') {
      throw new ConnectError('unknown-pending', 'no pending bind for this account');
    }
    if (record.pendingExpiresAt !== undefined && record.pendingExpiresAt <= this.now()) {
      throw new ConnectError('pending-expired', 'this pending bind has expired; start the connect flow again');
    }
    const givenHash = await sha256Hex(confirmToken);
    const expected = new TextEncoder().encode(record.confirmTokenHash ?? '');
    const given = new TextEncoder().encode(givenHash);
    if (!record.confirmTokenHash || !timingSafeEqual(expected, given)) {
      throw new ConnectError('invalid-confirm-token', 'the confirmation token does not match this pending bind');
    }
    const bound: AccountRecord = {
      ...record,
      status: 'bound',
      sharedAccount,
      boundAt: this.now(),
      confirmTokenHash: undefined,
      pendingExpiresAt: undefined,
    };
    await this.deps.registry.putAccount(bound);
    await this.deps.audit.append({
      tenantId,
      accountId,
      at: this.now(),
      type: 'bind',
      detail: { email: record.email, sharedAccount },
    });
    return bound;
  }
}
