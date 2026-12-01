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
    const tampered = invite.slice(0, -1) + (invite.endsWith('A') ? 'B' : 'A');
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
    expect(pending.statements[0]?.retention).toContain('3 days');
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
    const bound = await flow.confirm('sub-1', TENANT, false, pending.confirmToken);
    // The consent now grants calendar.readonly, but the grant alone
    // enables no feed: the account record still lists mail only
    // until the Phase 2 build switches the calendar feed on.
    expect(bound.feeds).toEqual(['mail']);
  });
});
