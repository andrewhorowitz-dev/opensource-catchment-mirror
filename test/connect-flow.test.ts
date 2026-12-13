import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import {
  CONNECT_SCOPES,
  ConnectError,
  ConnectFlow,
  GoogleOAuthClient,
  InviteCodec,
  MemoryAccountRegistry,
  MemoryStateStore,
  stateTenantId,
  type GoogleOAuthHttp,
} from '../src/auth/oauth.js';
import { MAIL_SCOPES } from '../src/feeds/mail/mail.js';
import { CALENDAR_SCOPES } from '../src/feeds/calendar/calendar.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const TENANT = 'andrew';

function fakeHttp(identity: { sub: string; email: string; email_verified: boolean }): GoogleOAuthHttp {
  return {
    async tokenRequest(params) {
      if (params.grant_type === 'refresh_token') {
        return { access_token: 'at-refreshed', expires_in: 3600 };
      }
      return { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
    },
    async userinfo() {
      return identity;
    },
  };
}

async function setup(
  identity = { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true },
  now?: () => number,
) {
  const audit = new MemoryAuditLog();
  const registry = new MemoryAccountRegistry();
  const vault = new TokenVault({
    store: new MemoryTokenRecordStore(),
    kekBase64: KEK,
    exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
  });
  const oauth = new GoogleOAuthClient({
    clientId: 'client-1',
    clientSecret: 'secret-1',
    redirectUri: 'https://collector.invalid/oauth/callback',
    http: fakeHttp(identity),
  });
  const invites = new InviteCodec(KEK);
  const flow = new ConnectFlow({
    oauth,
    invites,
    states: new MemoryStateStore(),
    registry,
    vault,
    audit,
    retentionPolicy: {},
    ...(now ? { now } : {}),
  });
  const invite = await invites.issue('fourpshot@gmail.com', TENANT);
  return { flow, invites, registry, audit, vault, invite };
}

function stateFrom(authorizeUrl: string): string {
  return new URL(authorizeUrl).searchParams.get('state') as string;
}

describe('ConnectFlow (§4)', () => {
  it('begin rejects a tampered or unknown invite', async () => {
    const { flow } = await setup();
    await expect(flow.begin('bogus.code')).rejects.toBeInstanceOf(ConnectError);
    await expect(flow.begin('bogus.code')).rejects.toMatchObject({ reason: 'invalid-invite' });
  });

  it('invite codec rejects a code with a flipped character', async () => {
    const { invites, invite } = await setup();
    // Flip the FIRST character of the signature segment: every bit of a
    // leading base64url character is significant, so the tamper always
    // changes the decoded signature and the rejection is deterministic.
    // Flipping the LAST character was flaky (issue #57): a 32-byte
    // signature encodes to 43 base64url characters whose final character
    // carries 2 padding bits, so an A<->B flip there was a no-op for
    // ~1 in 16 generated codes and verify() accepted the "tampered" code.
    const dot = invite.indexOf('.');
    const sigFirst = invite.charAt(dot + 1);
    const tampered =
      invite.slice(0, dot + 1) + (sigFirst === 'A' ? 'B' : 'A') + invite.slice(dot + 2);
    await expect(invites.verify(tampered)).resolves.toBeNull();
  });

  it('begin embeds the tenant scope in the state token', async () => {
    const { flow, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    const state = stateFrom(authorizeUrl);
    // Format: <tenantId>.<base64url random> — the callback resolves
    // the tenant from the token itself (stateTenantId), because no
    // server-side memory survives between the two invocations.
    expect(state.startsWith(`${TENANT}.`)).toBe(true);
    const randomPart = state.slice(TENANT.length + 1);
    expect(randomPart).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('stateTenantId parses the scope and fails closed on malformed tokens', async () => {
    expect(stateTenantId('andrew.ABC_-123')).toBe('andrew');
    // Dotted tenantIds stay unambiguous: the random part never has a dot.
    expect(stateTenantId('a.b.ABC123')).toBe('a.b');
    expect(stateTenantId('nodot')).toBeUndefined();
    expect(stateTenantId('tenant.')).toBeUndefined();
    expect(stateTenantId('.abc')).toBeUndefined();
    // Path/query metacharacters in either segment fail closed.
    expect(stateTenantId('tenant/x.ABC123')).toBeUndefined();
    expect(stateTenantId('tenant.ABC 123')).toBeUndefined();
    expect(stateTenantId('tenant.ABC?x=1')).toBeUndefined();
  });

  it('happy path: callback → pending with cache statements; confirm → bound; audit written', async () => {
    const { flow, registry, audit, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    expect(authorizeUrl).toContain('access_type=offline');
    expect(authorizeUrl).toContain('scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly');
    const pending = await flow.handleCallback('code-1', stateFrom(authorizeUrl));
    expect(pending.accountId).toBe('sub-1');
    expect(pending.email).toBe('fourpshot@gmail.com');
    expect(pending.statements).toHaveLength(2);
    expect(pending.statements[0]?.feed).toBe('mail');
    expect(pending.statements[0]?.caches).toContain('INBOX');
    expect(pending.statements[0]?.retention).toContain('30 days');
    // The confirmation discloses every granted scope (§4): the
    // calendar statement names its scope, its retention (a week
    // past the event's end, §13.2), and that caching starts when
    // the feed is enabled — the grant alone collects nothing.
    expect(pending.statements[1]?.feed).toBe('calendar');
    expect(pending.statements[1]?.scopes).toEqual(CALENDAR_SCOPES);
    expect(pending.statements[1]?.caches).toContain('Calendar events');
    expect(pending.statements[1]?.caches).toContain('enabled for the account');
    expect(pending.statements[1]?.retention).toContain('7 days past their end');
    expect(pending.sharedAccountQuestion.length).toBeGreaterThan(0);
    // Pending is not bound: nothing may sync yet.
    expect((await registry.getAccount(TENANT, 'sub-1'))?.status).toBe('pending');
    const bound = await flow.confirm('sub-1', TENANT, false, pending.confirmToken);
    expect(bound.status).toBe('bound');
    expect(bound.sharedAccount).toBe(false);
    const types = (await audit.list(TENANT)).map((e) => e.type);
    expect(types).toEqual(['bind-pending', 'bind']);
  });

  it('confirm requires the one-time token: an accountId alone cannot complete a bind (Security S1)', async () => {
    const { flow, registry, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    await flow.handleCallback('code-1', stateFrom(authorizeUrl));
    await expect(flow.confirm('sub-1', TENANT, false, '')).rejects.toMatchObject({
      reason: 'invalid-confirm-token',
    });
    await expect(flow.confirm('sub-1', TENANT, false, 'some-other-token')).rejects.toMatchObject({
      reason: 'invalid-confirm-token',
    });
    expect((await registry.getAccount(TENANT, 'sub-1'))?.status).toBe('pending');
  });

  it('a pending bind expires after 30 minutes (Security S1)', async () => {
    let clock = 1_800_000_000_000;
    const { flow, invites } = await setup(
      { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true },
      () => clock,
    );
    const invite = await invites.issue('fourpshot@gmail.com', TENANT, 24 * 3600_000, clock);
    const { authorizeUrl } = await flow.begin(invite);
    const pending = await flow.handleCallback('code-1', stateFrom(authorizeUrl));
    clock += 31 * 60 * 1000;
    await expect(flow.confirm('sub-1', TENANT, false, pending.confirmToken)).rejects.toMatchObject({
      reason: 'pending-expired',
    });
  });

  it('state is one-time: replaying the callback state is rejected', async () => {
    const { flow, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    const state = stateFrom(authorizeUrl);
    await flow.handleCallback('code-1', state);
    await expect(flow.handleCallback('code-1', state)).rejects.toMatchObject({ reason: 'invalid-state' });
  });

  it('email mismatch is rejected and audited as bind-rejected', async () => {
    const { flow, audit, invite } = await setup({ sub: 'sub-9', email: 'someone-else@example.com', email_verified: true });
    const { authorizeUrl } = await flow.begin(invite);
    await expect(flow.handleCallback('code-1', stateFrom(authorizeUrl))).rejects.toMatchObject({
      reason: 'email-mismatch',
    });
    expect((await audit.list(TENANT)).map((e) => e.type)).toEqual(['bind-rejected']);
  });

  it('unverified email is rejected and audited', async () => {
    const { flow, audit, invite } = await setup({ sub: 'sub-2', email: 'fourpshot@gmail.com', email_verified: false });
    const { authorizeUrl } = await flow.begin(invite);
    await expect(flow.handleCallback('code-1', stateFrom(authorizeUrl))).rejects.toMatchObject({
      reason: 'unverified-email',
    });
    expect((await audit.list(TENANT)).map((e) => e.type)).toEqual(['bind-rejected']);
  });

  it('authorize URL requests exactly the mail and calendar scopes plus identity scopes', async () => {
    const { flow, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    const scope = new URL(authorizeUrl).searchParams.get('scope') ?? '';
    expect(scope.split(' ').sort()).toEqual([
      'email',
      'https://www.googleapis.com/auth/calendar.readonly',
      'https://www.googleapis.com/auth/gmail.readonly',
      'openid',
    ]);
  });

  it('CONNECT_SCOPES is exactly the mail and calendar module scope sets (§14.4)', () => {
    // The connect flow's scope set is the union of the connected
    // feed modules' scopes — nothing more (no write scopes, no
    // other feeds), so scope creep fails here first.
    expect([...CONNECT_SCOPES]).toEqual([...MAIL_SCOPES, ...CALENDAR_SCOPES]);
    expect(CONNECT_SCOPES.every((s) => s.endsWith('.readonly'))).toBe(true);
  });

  it('a new bind still enables only the mail feed (calendar enablement is the Phase 2 build)', async () => {
    const { flow, invite } = await setup();
    const { authorizeUrl } = await flow.begin(invite);
    const pending = await flow.handleCallback('code-1', stateFrom(authorizeUrl));
    expect(pending.kind).toBe('bind');
    const bound = await flow.confirm('sub-1', TENANT, false, pending.confirmToken);
    // The consent now grants calendar.readonly, but the grant alone
    // enables no feed: the account record still lists mail only
    // until the Phase 2 build switches the calendar feed on.
    expect(bound.feeds).toEqual(['mail']);
  });
});

describe('ConnectFlow re-consent (Dec 1, 2026)', () => {
  const FULL_SCOPES =
    'https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly openid email';

  /** A harness whose fake Google endpoints can change their answers between calls. */
  function harness() {
    const audit = new MemoryAuditLog();
    const registry = new MemoryAccountRegistry();
    const vault = new TokenVault({
      store: new MemoryTokenRecordStore(),
      kekBase64: KEK,
      exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
    });
    const httpState: {
      identity: { sub: string; email: string; email_verified: boolean };
      tokenResponse: Record<string, unknown>;
    } = {
      identity: { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true },
      tokenResponse: { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600, scope: FULL_SCOPES },
    };
    const http: GoogleOAuthHttp = {
      async tokenRequest(params) {
        if (params.grant_type === 'refresh_token') return { access_token: 'at-r', expires_in: 3600 };
        return httpState.tokenResponse;
      },
      async userinfo() {
        return httpState.identity;
      },
    };
    const oauth = new GoogleOAuthClient({
      clientId: 'client-1',
      clientSecret: 'secret-1',
      redirectUri: 'https://collector.invalid/oauth/callback',
      http,
    });
    const invites = new InviteCodec(KEK);
    let clock = 1_800_000_000_000;
    const flow = new ConnectFlow({
      oauth,
      invites,
      states: new MemoryStateStore(),
      registry,
      vault,
      audit,
      retentionPolicy: {},
      now: () => clock,
    });
    return {
      flow,
      invites,
      registry,
      vault,
      audit,
      httpState,
      now: () => clock,
      advance: (ms: number) => {
        clock += ms;
      },
    };
  }

  type Harness = ReturnType<typeof harness>;

  /** Issue a fresh invite and drive begin → callback for it. */
  async function runFlow(h: Harness, email = 'fourpshot@gmail.com') {
    const invite = await h.invites.issue(email, TENANT, 24 * 3600_000, h.now());
    const { authorizeUrl } = await h.flow.begin(invite);
    return h.flow.handleCallback('code-1', stateFrom(authorizeUrl));
  }

  /** Bind sub-1 fully (callback → confirm) and return the bound record. */
  async function bindFully(h: Harness) {
    const pending = await runFlow(h);
    expect(pending.kind).toBe('bind');
    return h.flow.confirm('sub-1', TENANT, false, pending.confirmToken);
  }

  it('re-consent replaces the sealed token, records the grant, and preserves the bind', async () => {
    const h = harness();
    const bound = await bindFully(h);
    // Google re-issues on the fresh consent: a new refresh token.
    h.httpState.tokenResponse = {
      access_token: 'at-2',
      refresh_token: 'rt-2',
      expires_in: 3600,
      scope: FULL_SCOPES,
    };
    h.advance(60_000);
    const result = await runFlow(h);
    expect(result.kind).toBe('reconsent');
    // The sealed token was replaced, atomically, in the vault.
    await expect(h.vault.getRefreshToken(TENANT, 'sub-1')).resolves.toBe('rt-2');
    const record = await h.registry.getAccount(TENANT, 'sub-1');
    expect(record?.status).toBe('bound');
    // Identity and binding facts are preserved.
    expect(record?.email).toBe('fourpshot@gmail.com');
    expect(record?.boundAt).toBe(bound.boundAt);
    expect(record?.sharedAccount).toBe(false);
    // Feeds untouched: a re-consent enables NO feed (calendar
    // enablement stays with the Phase 2 build). Sync state — the
    // history cursor and account DO state — lives outside the
    // registry record and the flow holds no handle to it.
    expect(record?.feeds).toEqual(['mail']);
    // The grant is recorded on the bind, provably, with its time.
    expect(record?.grantedScopes).toEqual(FULL_SCOPES.split(' '));
    expect(record?.reconsentedAt).toBe(h.now());
    const events = await h.audit.list(TENANT);
    expect(events.map((e) => e.type)).toEqual(['bind-pending', 'bind', 'reconsent']);
    expect(events[2]?.detail?.refreshTokenReplaced).toBe(true);
    expect(events[2]?.detail?.grantedScopes).toBe(FULL_SCOPES);
  });

  it('re-consent without a new refresh token keeps the stored token and still records the grant', async () => {
    const h = harness();
    await bindFully(h);
    // A token response with no refresh_token: the stored token must
    // survive — never wiped — while the scope re-grant is recorded.
    h.httpState.tokenResponse = { access_token: 'at-2', expires_in: 3600, scope: FULL_SCOPES };
    const result = await runFlow(h);
    expect(result.kind).toBe('reconsent');
    await expect(h.vault.getRefreshToken(TENANT, 'sub-1')).resolves.toBe('rt-1');
    const record = await h.registry.getAccount(TENANT, 'sub-1');
    expect(record?.status).toBe('bound');
    expect(record?.grantedScopes).toEqual(FULL_SCOPES.split(' '));
    expect(record?.reconsentedAt).toBe(h.now());
    const events = await h.audit.list(TENANT);
    expect(events.at(-1)?.type).toBe('reconsent');
    expect(events.at(-1)?.detail?.refreshTokenReplaced).toBe(false);
  });

  it('re-consent still requires a valid invite (the §6.3 gate is unchanged)', async () => {
    const h = harness();
    await bindFully(h);
    await expect(h.flow.begin('bogus.code')).rejects.toMatchObject({ reason: 'invalid-invite' });
    // The rejected attempt leaves the bind exactly as it was.
    const record = await h.registry.getAccount(TENANT, 'sub-1');
    expect(record?.status).toBe('bound');
    expect(record?.reconsentedAt).toBeUndefined();
  });

  it('a different sub follows the first-bind path and cannot touch the existing bind', async () => {
    const h = harness();
    await bindFully(h);
    h.httpState.identity = { sub: 'sub-2', email: 'andrewhorowitz3@gmail.com', email_verified: true };
    h.httpState.tokenResponse = {
      access_token: 'at-9',
      refresh_token: 'rt-9',
      expires_in: 3600,
      scope: FULL_SCOPES,
    };
    const pending = await runFlow(h, 'andrewhorowitz3@gmail.com');
    expect(pending.kind).toBe('bind');
    expect(pending.accountId).toBe('sub-2');
    // sub-1's bind and sealed token are exactly as before.
    const first = await h.registry.getAccount(TENANT, 'sub-1');
    expect(first?.status).toBe('bound');
    expect(first?.reconsentedAt).toBeUndefined();
    await expect(h.vault.getRefreshToken(TENANT, 'sub-1')).resolves.toBe('rt-1');
    // sub-2 is an ordinary pending bind awaiting its own confirmation.
    expect((await h.registry.getAccount(TENANT, 'sub-2'))?.status).toBe('pending');
  });

  it('re-consent is tenant-scoped: a bind under another tenant is neither matched nor modified', async () => {
    const h = harness();
    await h.registry.putAccount({
      tenantId: 'other-tenant',
      accountId: 'sub-1',
      email: 'fourpshot@gmail.com',
      status: 'bound',
      feeds: ['mail'],
      boundAt: 42,
    });
    await h.vault.putRefreshToken('other-tenant', 'sub-1', 'rt-other');
    // The same Google account connecting under THIS tenant is a
    // first bind here: the re-consent branch only ever sees the
    // record stored under the invite's own tenant.
    const pending = await runFlow(h);
    expect(pending.kind).toBe('bind');
    const other = await h.registry.getAccount('other-tenant', 'sub-1');
    expect(other?.boundAt).toBe(42);
    expect(other?.reconsentedAt).toBeUndefined();
    expect(other?.grantedScopes).toBeUndefined();
    await expect(h.vault.getRefreshToken('other-tenant', 'sub-1')).resolves.toBe('rt-other');
  });

  it('first bind without a refresh token still fails: offline access is mandatory', async () => {
    const h = harness();
    h.httpState.tokenResponse = { access_token: 'at-1', expires_in: 3600, scope: FULL_SCOPES };
    await expect(runFlow(h)).rejects.toThrow(/refresh token/);
    // Nothing was recorded: no pending bind, nothing to confirm.
    expect(await h.registry.getAccount(TENANT, 'sub-1')).toBeUndefined();
  });
});
