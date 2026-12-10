import { describe, expect, it } from 'vitest';
import { InviteCodec } from '../src/auth/oauth.js';
import {
  InviteIssueError,
  inviteConfigFromEnv,
  issueInvites,
  requireTty,
  validateKekBase64,
  type InviteConfig,
} from '../tools/issue-invites.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OTHER_KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));

// The deployment under test is supplied by configuration, exactly as
// an operator supplies their own: example tenant, hostname, accounts.
const CONFIG: InviteConfig = {
  tenantId: 'tenant-one',
  hostname: 'collector.example.com',
  accounts: ['operator@example.com', 'second@example.org', 'third@example.net'],
};

describe('issueInvites (operator invite issuance, §6.3)', () => {
  it('issues invites for exactly the configured accounts, in order', async () => {
    const issued = await issueInvites(KEK, CONFIG);
    expect(issued.map((i) => i.email)).toEqual([...CONFIG.accounts]);
  });

  for (const email of CONFIG.accounts) {
    it(`round-trips the ${email} invite through the /connect/start verification path`, async () => {
      const before = Date.now();
      const issued = await issueInvites(KEK, CONFIG);
      const invite = issued.find((i) => i.email === email);
      expect(invite).toBeDefined();
      // A fresh codec constructed exactly as the Worker constructs it
      // (from the raw CM_TOKEN_KEK secret string) must accept the code.
      const payload = await new InviteCodec(KEK).verify(invite?.code as string);
      expect(payload?.email).toBe(email);
      expect(payload?.tenantId).toBe(CONFIG.tenantId);
      // Default TTL is 24h: expiry lands in (before+23h, before+24h].
      expect(payload?.expiresAt).toBeGreaterThan(before + 23 * 3600_000);
      expect(payload?.expiresAt).toBeLessThanOrEqual(before + 24 * 3600_000 + 1000);
      expect(invite?.expiresAt).toBe(payload?.expiresAt);
      expect(invite?.url).toBe(
        `https://${CONFIG.hostname}/connect/start?invite=${invite?.code}`,
      );
    });
  }

  it('a code issued under one KEK does not verify under another', async () => {
    const issued = await issueInvites(KEK, CONFIG);
    for (const invite of issued) {
      await expect(new InviteCodec(OTHER_KEK).verify(invite.code)).resolves.toBeNull();
    }
  });

  it('rejects a KEK that is not valid base64', async () => {
    await expect(issueInvites('not!!base64!!', CONFIG)).rejects.toBeInstanceOf(InviteIssueError);
    expect(() => validateKekBase64('not!!base64!!')).toThrow(/not valid base64/);
  });

  it('rejects a KEK that decodes to other than 32 bytes', async () => {
    const short = btoa(String.fromCharCode(...new Uint8Array(16).fill(3)));
    await expect(issueInvites(short, CONFIG)).rejects.toBeInstanceOf(InviteIssueError);
    expect(() => validateKekBase64(short)).toThrow(/exactly 32 bytes/);
    expect(() => validateKekBase64('')).toThrow(/exactly 32 bytes/);
  });

  it('accepts a KEK pasted with surrounding whitespace', async () => {
    expect(validateKekBase64(`  ${KEK}\n`)).toBe(KEK);
    const issued = await issueInvites(`\n ${KEK} `, CONFIG);
    expect(issued).toHaveLength(CONFIG.accounts.length);
  });

  it('refuses to run without a TTY', () => {
    expect(() => requireTty({ isTTY: false })).toThrow(InviteIssueError);
    expect(() => requireTty({})).toThrow(/No interactive terminal/);
    expect(() => requireTty({ isTTY: true })).not.toThrow();
  });
});

describe('inviteConfigFromEnv (deployment comes from the environment)', () => {
  it('reads the CM_* deployment values', () => {
    const cfg = inviteConfigFromEnv({
      CM_TENANT_ID: 'tenant-one',
      CM_HOSTNAME: 'collector.example.com',
      CM_INVITE_ACCOUNTS: 'operator@example.com, second@example.org ,third@example.net',
    });
    expect(cfg).toEqual(CONFIG);
  });

  it('refuses a deployment that is not configured', () => {
    expect(() => inviteConfigFromEnv({})).toThrow(InviteIssueError);
    expect(() =>
      inviteConfigFromEnv({ CM_TENANT_ID: 'tenant-one', CM_HOSTNAME: 'collector.example.com' }),
    ).toThrow(/CM_INVITE_ACCOUNTS/);
  });
});
