/**
 * Operator invite issuance (spec §6.3) — the missing half of the
 * connect flow. The Worker only VERIFIES invite codes at
 * /connect/start; until now nothing could ISSUE them outside tests.
 *
 * This tool runs on the operator's own machine,
 * exactly like the secrets-deposit converger, because issuance needs
 * the token KEK (CM_TOKEN_KEK) and the KEK never leaves the
 * operator's custody: it is read from a HIDDEN interactive prompt
 * (raw-mode stdin, no echo) — never from argv, never from an
 * environment variable, never printed, never logged, never written
 * anywhere. Without a TTY the tool refuses to run.
 *
 * The codec is imported, not reimplemented: codes are built by the
 * same InviteCodec the Worker constructs from the CM_TOKEN_KEK
 * secret (src/host/worker.ts), so a code issued here is verified by
 * the deployed /connect/start with no translation layer.
 *
 * Usage (from the repo root):
 *
 *   npx tsx tools/issue-invites.ts
 *
 * Output: one /connect/start URL per account, labeled, with the
 * expiry time. Invite codes expire 24 hours after issue (the codec
 * default), so issue them in the same sitting as the consents.
 */

import { base64Decode } from '../src/auth/crypto.js';
import { InviteCodec } from '../src/auth/oauth.js';
import type { TenantId } from '../src/core/types.js';

export interface InviteConfig {
  tenantId: TenantId;
  hostname: string;
  accounts: readonly string[];
}

/**
 * The deployment this tool issues for comes from the environment —
 * the same CM_* values the Worker is configured with — never from a
 * list committed here:
 *   CM_TENANT_ID        tenant the deployed collector serves
 *   CM_HOSTNAME         the deployed collector hostname
 *   CM_INVITE_ACCOUNTS  comma-separated account emails, in consent order
 * Missing or empty values are an operator error, reported plainly.
 */
export function inviteConfigFromEnv(env: Record<string, string | undefined>): InviteConfig {
  const tenantId = (env.CM_TENANT_ID ?? '').trim();
  const hostname = (env.CM_HOSTNAME ?? '').trim();
  const accounts = (env.CM_INVITE_ACCOUNTS ?? '')
    .split(',')
    .map((e) => e.trim())
    .filter((e) => e.length > 0);
  if (!tenantId || !hostname || accounts.length === 0) {
    throw new InviteIssueError(
      'Set CM_TENANT_ID, CM_HOSTNAME and CM_INVITE_ACCOUNTS (comma-separated account emails) ' +
        'for the deployment you are issuing invites for, then re-run.',
    );
  }
  return { tenantId: tenantId as TenantId, hostname, accounts };
}

function nodeEnv(): Record<string, string | undefined> {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env ?? {};
}

/** Operator-facing failure: print the message plainly, deposit nothing, exit nonzero. */
export class InviteIssueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InviteIssueError';
  }
}

/**
 * Validate a pasted KEK exactly the way the token vault does
 * (src/auth/token-vault.ts): standard base64 decoding to exactly
 * 32 bytes. Surrounding whitespace from a 1Password paste is
 * trimmed. Returns the trimmed base64 for the codec.
 */
export function validateKekBase64(input: string): string {
  const trimmed = input.trim();
  let bytes: Uint8Array;
  try {
    bytes = base64Decode(trimmed);
  } catch {
    throw new InviteIssueError(
      'That is not valid base64. Paste the full CM_TOKEN_KEK value from 1Password and try again.',
    );
  }
  if (bytes.length !== 32) {
    throw new InviteIssueError(
      `That decoded to ${bytes.length} bytes; CM_TOKEN_KEK must decode to exactly 32 bytes. ` +
        'Check that the whole value was pasted (no truncation) and try again.',
    );
  }
  return trimmed;
}

/** The fail-closed TTY gate, kept separate so it is unit-testable. */
export function requireTty(stream: { isTTY?: boolean }): void {
  if (!stream.isTTY) {
    throw new InviteIssueError(
      'No interactive terminal: the KEK is only ever typed at a hidden prompt, never piped, ' +
        'passed as an argument, or read from the environment. Run this directly in Termux.',
    );
  }
}

export interface IssuedInvite {
  email: string;
  code: string;
  url: string;
  /** Epoch ms at which the code stops verifying (from the verified payload). */
  expiresAt: number;
}

/**
 * Issue one invite per account and round-trip each code through the
 * codec's verify() — the exact path /connect/start uses — before
 * returning it. A code that does not verify is never handed out.
 */
export async function issueInvites(
  kekBase64: string,
  config: InviteConfig = inviteConfigFromEnv(nodeEnv()),
): Promise<IssuedInvite[]> {
  const codec = new InviteCodec(validateKekBase64(kekBase64));
  const issued: IssuedInvite[] = [];
  for (const email of config.accounts) {
    const code = await codec.issue(email, config.tenantId);
    const payload = await codec.verify(code);
    if (!payload || payload.email !== email.toLowerCase() || payload.tenantId !== config.tenantId) {
      throw new InviteIssueError(`internal error: the invite for ${email} did not verify after issue`);
    }
    issued.push({
      email,
      code,
      url: `https://${config.hostname}/connect/start?invite=${code}`,
      expiresAt: payload.expiresAt,
    });
  }
  return issued;
}

// --- Hidden prompt (live entry point only) --------------------------------

interface ProcessLike {
  stdin: {
    isTTY?: boolean;
    setRawMode?: (mode: boolean) => void;
    resume(): void;
    pause(): void;
    on(event: 'data', listener: (chunk: Uint8Array) => void): void;
    removeListener(event: 'data', listener: (chunk: Uint8Array) => void): void;
  };
  stdout: { write(text: string): void };
  stderr: { write(text: string): void };
  exitCode: number;
}

function nodeProcess(): ProcessLike {
  const proc = (globalThis as { process?: ProcessLike }).process;
  if (!proc) throw new InviteIssueError('this tool must run under Node (npx tsx) in a terminal');
  return proc;
}

/**
 * Read one line with echo disabled (raw mode). Handles backspace and
 * Ctrl-C. The typed value exists only in this promise's resolution.
 */
function readHiddenLine(proc: ProcessLike, prompt: string): Promise<string> {
  requireTty(proc.stdin);
  const stdin = proc.stdin;
  if (typeof stdin.setRawMode !== 'function') {
    throw new InviteIssueError('this terminal cannot disable echo; refusing to read the KEK in the clear');
  }
  const setRawMode = stdin.setRawMode.bind(stdin);
  proc.stdout.write(prompt);
  return new Promise<string>((resolve, reject) => {
    const chars: string[] = [];
    const decoder = new TextDecoder();
    const cleanup = () => {
      stdin.removeListener('data', onData);
      setRawMode(false);
      stdin.pause();
      proc.stdout.write('\n');
    };
    const onData = (chunk: Uint8Array) => {
      for (const byte of chunk) {
        if (byte === 0x03) {
          // Ctrl-C: abort without issuing anything.
          cleanup();
          reject(new InviteIssueError('aborted; no invites were issued'));
          return;
        }
        if (byte === 0x0d || byte === 0x0a || byte === 0x04) {
          // Enter (or Ctrl-D): done.
          cleanup();
          resolve(chars.join(''));
          return;
        }
        if (byte === 0x7f || byte === 0x08) {
          chars.pop();
          continue;
        }
        if (byte < 0x20) continue; // ignore other control bytes
        chars.push(decoder.decode(new Uint8Array([byte])));
      }
    };
    setRawMode(true);
    stdin.resume();
    stdin.on('data', onData);
  });
}

/* istanbul ignore next -- live entry point; logic is unit-tested via issueInvites/validateKekBase64/requireTty */
async function main(): Promise<void> {
  const proc = nodeProcess();
  try {
    requireTty(proc.stdin);
    const config = inviteConfigFromEnv(nodeEnv());
    proc.stdout.write(
      'Catchment Mirror — issue operator invite codes\n' +
        `One link per account, for tenant "${config.tenantId}". Links expire 24 hours after issue.\n\n`,
    );
    const kek = await readHiddenLine(proc, 'Paste CM_TOKEN_KEK (hidden, from 1Password): ');
    const issued = await issueInvites(kek, config);
    const expires = new Date(issued[0]?.expiresAt ?? 0);
    proc.stdout.write(`\nAll links expire at ${expires.toLocaleString()} (${expires.toISOString()}).\n`);
    for (const invite of issued) {
      proc.stdout.write(`\n${invite.email}:\n${invite.url}\n`);
    }
    proc.stdout.write(
      '\nOpen each link while signed in to THAT Google account, then complete the confirmation page.\n',
    );
  } catch (err) {
    proc.stderr.write(`\n${err instanceof Error ? err.message : String(err)}\nNo invites were issued.\n`);
    proc.exitCode = 1;
  }
}

const argv = (globalThis as { process?: { argv: string[] } }).process?.argv ?? [];
if (argv[1]?.endsWith('issue-invites.ts')) {
  void main();
}
