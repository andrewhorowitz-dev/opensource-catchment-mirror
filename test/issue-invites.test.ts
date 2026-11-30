import { describe, expect, it } from 'vitest';
import { InviteCodec } from '../src/auth/oauth.js';
import {
  INVITE_ACCOUNTS,
  INVITE_HOSTNAME,
  INVITE_TENANT_ID,
  InviteIssueError,
  issueInvites,
  requireTty,
  validateKekBase64,
} from '../tools/issue-invites.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
const OTHER_KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(9)));

describe('issueInvites (operator invite issuance, §6.3)', () => {
  it('issues invites for exactly the three Phase 1 accounts, in order', async () => {
    const issued = await issueInvites(KEK);
    expect(issued.map((i) => i.email)).toEqual([...INVITE_ACCOUNTS]);
    expect(issued.map((i) => i.email)).toEqual([
      'fourpshot@gmail.com',
      'andrewhorowitz3@gmail.com',
      'andrew@andrewdhorowitz.com',
    ]);
  });

  for (const email of INVITE_ACCOUNTS) {
    it(`round-trips the ${email} invite through the /connect/start verification path`, async () => {
      const before = Date.now();
      const issued = await issueInvites(KEK);
      const invite = issued.find((i) => i.email === email);
      expect(invite).toBeDefined();
      // A fresh codec constructed exactly as the Worker constructs it
      // (from the raw CM_TOKEN_KEK secret string) must accept the code.
      const payload = await new InviteCodec(KEK).verify(invite?.code as string);
      expect(payload?.email).toBe(email);
      expect(payload?.tenantId).toBe(INVITE_TENANT_ID);
      // Default TTL is 24h: expiry lands in (before+23h, before+24h].
      expect(payload?.expiresAt).toBeGreaterThan(before + 23 * 3600_000);
      expect(payload?.expiresAt).toBeLessThanOrEqual(before + 24 * 3600_000 + 1000);
      expect(invite?.expiresAt).toBe(payload?.expiresAt);
      expect(invite?.url).toBe(
        `https://${INVITE_HOSTNAME}/connect/start?invite=${invite?.code}`,
      );
      expect(INVITE_HOSTNAME).toBe('catchmentmirror.andrewdhorowitz.com');
    });
  }

  it('a code issued under one KEK does not verify under another', async () => {
    const issued = await issueInvites(KEK);
    for (const invite of issued) {
      await expect(new InviteCodec(OTHER_KEK).verify(invite.code)).resolves.toBeNull();
    }
  });

  it('rejects a KEK that is not valid base64', async () => {
    await expect(issueInvites('not!!base64!!')).rejects.toBeInstanceOf(InviteIssueError);
    expect(() => validateKekBase64('not!!base64!!')).toThrow(/not valid base64/);
  });

  it('rejects a KEK that decodes to other than 32 bytes', async () => {
    const short = btoa(String.fromCharCode(...new Uint8Array(16).fill(3)));
    await expect(issueInvites(short)).rejects.toBeInstanceOf(InviteIssueError);
    expect(() => validateKekBase64(short)).toThrow(/exactly 32 bytes/);
    expect(() => validateKekBase64('')).toThrow(/exactly 32 bytes/);
  });

  it('accepts a KEK pasted with surrounding whitespace', async () => {
    expect(validateKekBase64(`  ${KEK}\n`)).toBe(KEK);
    const issued = await issueInvites(`\n ${KEK} `);
    expect(issued).toHaveLength(3);
  });

  it('refuses to run without a TTY', () => {
    expect(() => requireTty({ isTTY: false })).toThrow(InviteIssueError);
    expect(() => requireTty({})).toThrow(/No interactive terminal/);
    expect(() => requireTty({ isTTY: true })).not.toThrow();
  });
});
