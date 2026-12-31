/**
 * Reader-key issuance (runbook §6) — the attended half.
 *
 * Issuance is a Firestore WRITE through FirestoreReaderKeyStore,
 * and the only credential that can make it is the cm-ingest-writer
 * service account — which lives in the operator's custody (Andrew's
 * phone / 1Password). The Worker's copy of CM_INGEST_SA_KEY is
 * write-only: it can be deposited but never read back. So, exactly
 * like invite issuance (tools/issue-invites.ts), the tool runs
 * attended on the operator's own machine (Termux) and the
 * credential never leaves his custody.
 *
 * How the SA key is found: by CONTENT, never by filename. Downloads
 * accumulates same-named downloads (" (1)", " (2)") and a filename
 * says nothing about which service account a JSON belongs to — the
 * Nov 30 callback diagnosis turned on exactly that. Every *.json in
 * Downloads is parsed and matched on the service-account identity
 * itself: type "service_account", project_id "catchment-mirror",
 * client_email cm-ingest-writer@catchment-mirror.iam.gserviceaccount.com.
 * If several files match, the newest by modification time wins and
 * every match is listed. If none match, the tool fails with
 * instructions to download a fresh key — it never guesses.
 *
 * The SA key is never printed and never written anywhere by this
 * tool, and never accepted via argv or the environment (one
 * optional explicit file path argument is allowed, and it is
 * content-checked like any other candidate). The bytes that are
 * content-checked are the bytes used — the chosen file is read
 * exactly once.
 * The file text is handed straight to the repo's own FirestoreClient
 * construction — the same class the Worker builds from the
 * CM_INGEST_SA_KEY secret — and issuance goes through the repo's own
 * issueReaderKey() (src/host/reader-keys.ts), so only the key's
 * SHA-256 hash is ever stored, at tenants/{tenantId}/readerKeys/{keyId}
 * — the configured tenant 'andrew' by default, or the isolate named
 * by --tenant (isolates Step 3: one reader key per isolate, issued
 * by this same attended pattern).
 *
 * The issued reader key is shown exactly ONCE, at the end, to a live
 * terminal only: the tool refuses to run without a TTY, so the key
 * can never be piped into a file or a log by accident. Before it is
 * shown, the record is read back from the store and verified — a key
 * that does not verify is never handed out.
 *
 * Each key carries an operator label; there is at most one LIVE key
 * per label. With no --label the tool issues under the first key's
 * label ("claude-reader-1") exactly as it always has. Pass --label
 * to issue an additional key under another label (e.g.
 * "claude-reader-2"): issuance refuses only when a live key already
 * carries the requested label, and every other label's keys are
 * left untouched.
 *
 * Usage (from the repo root):
 *
 *   npx tsx tools/issue-reader-key.ts [--label <label>] [--tenant <tenantId>] [path-to-sa-key.json]
 */

import type { TenantId } from '../src/core/types.js';
import { issueReaderKey, type ReaderKeyRecord, type ReaderKeyStore } from '../src/host/reader-keys.js';
import { FirestoreClient, FirestoreReaderKeyStore } from '../src/store/firestore-rest.js';

/**
 * The deployment's configured tenant (CM_TENANT_ID) — the DEFAULT
 * tenant for issuance. Since Step 3 the collector serves one
 * isolate per user; --tenant names another isolate's tenantId.
 */
export const READER_KEY_TENANT_ID = 'andrew' as TenantId;

/** The dedicated collector project (CM_PROJECT_ID). */
export const READER_KEY_PROJECT_ID = 'catchment-mirror';

/** The only service account whose key may issue reader keys. */
export const INGEST_WRITER_CLIENT_EMAIL =
  'cm-ingest-writer@catchment-mirror.iam.gserviceaccount.com';

/** Label for the first reader key: Muse's reader-API credential. */
export const FIRST_READER_KEY_LABEL = 'claude-reader-1';

/** Operator-facing failure: print the message plainly, issue nothing, exit nonzero. */
export class ReaderKeyIssueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReaderKeyIssueError';
  }
}

// --- Service-account file selection (by content, never by name) ------------

export interface ServiceAccountIdentity {
  type?: string;
  project_id?: string;
  client_email?: string;
}

/**
 * Extract only the identity fields from a downloaded JSON. The
 * private key is deliberately NOT carried into the returned object —
 * selection decisions never need it in hand.
 */
export function parseServiceAccountIdentity(text: string): ServiceAccountIdentity | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  return {
    type: typeof obj.type === 'string' ? obj.type : undefined,
    project_id: typeof obj.project_id === 'string' ? obj.project_id : undefined,
    client_email: typeof obj.client_email === 'string' ? obj.client_email : undefined,
  };
}

/** True only for THE cm-ingest-writer key of the catchment-mirror project. */
export function isIngestWriterKey(identity: ServiceAccountIdentity | undefined): boolean {
  return (
    identity?.type === 'service_account' &&
    identity.project_id === READER_KEY_PROJECT_ID &&
    identity.client_email === INGEST_WRITER_CLIENT_EMAIL
  );
}

export interface SaKeyCandidate {
  /** Basename, for display. */
  name: string;
  /** Full path, for reading. */
  path: string;
  mtimeMs: number;
  identity: ServiceAccountIdentity | undefined;
}

const NO_MATCH_MESSAGE =
  `No cm-ingest-writer service-account key found. ` +
  `Download a fresh key for cm-ingest-writer (GCP console → IAM & Admin → ` +
  `Service Accounts → cm-ingest-writer@catchment-mirror.iam.gserviceaccount.com → ` +
  `Keys → Add key → Create new key → JSON) into Downloads, then re-run. Nothing was issued.`;

/**
 * Choose the ingest-writer key among parsed candidates. Several
 * matches → newest by modification time (an older download can be a
 * rotated-out key). No match → fail closed with the download
 * instructions; a key for any other service account or project is
 * never substituted.
 */
export function selectIngestWriterKey(candidates: readonly SaKeyCandidate[]): {
  chosen: SaKeyCandidate;
  matchingNames: string[];
} {
  const matching = candidates.filter((c) => isIngestWriterKey(c.identity));
  if (matching.length === 0) throw new ReaderKeyIssueError(NO_MATCH_MESSAGE);
  const sorted = [...matching].sort(
    (a, b) => b.mtimeMs - a.mtimeMs || a.name.localeCompare(b.name),
  );
  const chosen = sorted[0] as SaKeyCandidate;
  return { chosen, matchingNames: matching.map((c) => c.name) };
}

// --- Downloads access (injected, so selection is unit-testable) ------------

export interface DownloadsEntry {
  name: string;
  mtimeMs: number;
}

export interface DownloadsFs {
  homeDir(): string;
  isDirectory(path: string): Promise<boolean>;
  listEntries(dir: string): Promise<DownloadsEntry[]>;
  readTextFile(path: string): Promise<string>;
}

/** Downloads locations in Termux, in the fleet scripts' order. */
export function downloadsDirCandidates(home: string): string[] {
  return [`${home}/storage/downloads`, `${home}/Downloads`];
}

export async function resolveDownloadsDir(fs: DownloadsFs): Promise<string> {
  for (const dir of downloadsDirCandidates(fs.homeDir())) {
    if (await fs.isDirectory(dir)) return dir;
  }
  throw new ReaderKeyIssueError(
    'Downloads directory not found (looked in ~/storage/downloads and ~/Downloads). ' +
      'Run termux-setup-storage once so Downloads is reachable, then re-run. Nothing was issued.',
  );
}

export interface FoundSaKey {
  /** The file's full text — handed to FirestoreClient, never printed. */
  saKeyJson: string;
  /** Basename of the file used. */
  fileName: string;
  /** Every Downloads *.json considered, basenames only. */
  candidateNames: string[];
  /** Every file whose content matched the ingest-writer identity. */
  matchingNames: string[];
}

/**
 * Find the cm-ingest-writer SA key. Without an explicit path: scan
 * Downloads' *.json files and select by content. With one: read that
 * file — and content-check it exactly the same way; naming the wrong
 * file is an error, not an override.
 */
export async function findIngestWriterSaKey(
  fs: DownloadsFs,
  explicitPath?: string,
): Promise<FoundSaKey> {
  if (explicitPath !== undefined) {
    let text: string;
    try {
      text = await fs.readTextFile(explicitPath);
    } catch {
      throw new ReaderKeyIssueError(
        `Cannot read ${explicitPath}. Check the path and re-run. Nothing was issued.`,
      );
    }
    const identity = parseServiceAccountIdentity(text);
    if (!isIngestWriterKey(identity)) {
      const who =
        identity?.type === 'service_account' && identity.client_email
          ? `a service-account key for ${identity.client_email}` +
            (identity.project_id ? ` in project ${identity.project_id}` : '')
          : 'not a service-account key for this project';
      throw new ReaderKeyIssueError(
        `${explicitPath} is ${who} — not the cm-ingest-writer key for catchment-mirror. ` +
          'Nothing was issued.',
      );
    }
    const name = explicitPath.split('/').pop() ?? explicitPath;
    return { saKeyJson: text, fileName: name, candidateNames: [name], matchingNames: [name] };
  }

  const dir = await resolveDownloadsDir(fs);
  const entries = (await fs.listEntries(dir)).filter((e) => e.name.toLowerCase().endsWith('.json'));
  const candidates: SaKeyCandidate[] = [];
  // The exact bytes that were content-checked, kept by path: the
  // chosen file is NEVER re-read, so the bytes handed to
  // FirestoreClient are the bytes the selection verified (no
  // check-then-read gap if the file changes between the two).
  const checkedBytes = new Map<string, string>();
  for (const entry of entries) {
    const path = `${dir}/${entry.name}`;
    let identity: ServiceAccountIdentity | undefined;
    try {
      const text = await fs.readTextFile(path);
      checkedBytes.set(path, text);
      identity = parseServiceAccountIdentity(text);
    } catch {
      identity = undefined; // an unreadable file is simply not a candidate
    }
    candidates.push({ name: entry.name, path, mtimeMs: entry.mtimeMs, identity });
  }
  const { chosen, matchingNames } = selectIngestWriterKey(candidates);
  const saKeyJson = checkedBytes.get(chosen.path);
  if (saKeyJson === undefined) {
    throw new ReaderKeyIssueError('internal error: the selected file could not be read');
  }
  return {
    saKeyJson,
    fileName: chosen.name,
    candidateNames: candidates.map((c) => c.name),
    matchingNames,
  };
}

// --- Issuance ---------------------------------------------------------------

/** How a lost key is retired so a replacement can be issued. */
export function revokeInstruction(tenantId: TenantId): string {
  return (
    'set revoked=true on the record in the Firestore console ' +
    `(Firestore Database → tenants/${tenantId}/readerKeys/<keyId>)`
  );
}

/** The configured tenant's revoke instruction (the tool's original tenant). */
export const REVOKE_INSTRUCTION = revokeInstruction(READER_KEY_TENANT_ID);

/**
 * Issue a reader key under `label` through the repo's own
 * issueReaderKey() and read the record back before returning the
 * key — the same verify-before-handing-out discipline as the invite
 * issuer. The key is returned (for its single print) only if the
 * stored record matches and is not revoked.
 *
 * One live key per label: if a non-revoked key already carries the
 * requested label, issuance refuses and names the existing keyId —
 * a re-run can never silently mint a second live credential under
 * the same label. Keys under other labels are untouched. A lost
 * key is revoked first (REVOKE_INSTRUCTION), then re-issued.
 */
export async function issueLabeledReaderKey(
  store: ReaderKeyStore,
  label: string,
  now = Date.now(),
  tenantId: TenantId = READER_KEY_TENANT_ID,
): Promise<{ key: string; record: ReaderKeyRecord }> {
  const existing = (await store.listReaderKeys(tenantId)).filter(
    (r) => r.label === label && !r.revoked,
  );
  if (existing.length > 0) {
    throw new ReaderKeyIssueError(
      `A live reader key labeled "${label}" already exists ` +
        `(keyId ${existing.map((r) => r.keyId).join(', ')}). This tool keeps one ` +
        'live key per label and will not mint a second live one under the same ' +
        `label. If that key is lost, revoke it first — ${revokeInstruction(tenantId)} — ` +
        'then re-run.',
    );
  }
  const { key, record } = await issueReaderKey(store, tenantId, label, now);
  const stored = await store.findReaderKeyByHash(tenantId, record.keyHash);
  if (!stored || stored.keyId !== record.keyId || stored.revoked) {
    throw new ReaderKeyIssueError(
      'A reader-key record WAS written but could not be verified on read-back, so ' +
        'its key was discarded and must not be used. The record is inert — it holds ' +
        'only a hash and the key itself is unrecoverable. Delete it (or set ' +
        `revoked=true) in the Firestore console (tenants/${tenantId}/readerKeys), then ` +
        're-run to issue a verified key.',
    );
  }
  return { key, record };
}

/**
 * Issue under the first key's label — the tool's original behavior,
 * kept as the default: issueLabeledReaderKey with
 * FIRST_READER_KEY_LABEL, for the configured tenant unless one is
 * named (Step 3: per-isolate issuance, --tenant).
 */
export async function issueFirstReaderKey(
  store: ReaderKeyStore,
  now = Date.now(),
  tenantId: TenantId = READER_KEY_TENANT_ID,
): Promise<{ key: string; record: ReaderKeyRecord }> {
  return issueLabeledReaderKey(store, FIRST_READER_KEY_LABEL, now, tenantId);
}

/** The fail-closed TTY gate, kept separate so it is unit-testable. */
export function requireInteractiveTerminal(proc: {
  stdin: { isTTY?: boolean };
  stdout: { isTTY?: boolean };
}): void {
  if (!proc.stdin.isTTY || !proc.stdout.isTTY) {
    throw new ReaderKeyIssueError(
      'No interactive terminal: the reader key is printed exactly once, to a live ' +
        'terminal only — never piped, redirected, or captured. Run this directly in Termux.',
    );
  }
}

// --- Command line --------------------------------------------------------------

export interface IssueArgs {
  /** Label the issued key carries; the first key's label when --label is absent. */
  label: string;
  /**
   * The tenant (isolate) the key is issued for (Step 3); the
   * configured tenant when --tenant is absent.
   */
  tenantId: TenantId;
  /** Explicit service-account JSON path, when one was named. */
  explicitPath?: string;
}

const USAGE_MESSAGE =
  'Usage: npx tsx tools/issue-reader-key.ts [--label <label>] [--tenant <tenantId>] ' +
  '[path-to-sa-key.json] — ' +
  'the optional positional argument is a service-account JSON file, content-checked ' +
  'like any candidate; --label names the key being issued (default ' +
  `"${FIRST_READER_KEY_LABEL}"); --tenant names the isolate the key is issued for ` +
  `(default "${READER_KEY_TENANT_ID}").`;

/** A tenantId is an opaque slug: letters, digits, '-' and '_', no path separators. */
const TENANT_ID_SHAPE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

/**
 * Parse the tool's arguments (everything after the script name).
 * The label comes only from --label — never from the environment —
 * and the one positional argument keeps its original meaning: a
 * service-account JSON file. Anything unrecognized fails closed
 * with the usage text; a key is never issued under a label or for
 * a tenant the operator did not plainly name.
 */
export function parseIssueArgs(args: readonly string[]): IssueArgs {
  let label: string | undefined;
  let tenantId: string | undefined;
  let explicitPath: string | undefined;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] as string;
    if (arg === '--label') {
      const value = args[i + 1];
      if (label !== undefined || value === undefined || value.startsWith('--')) {
        throw new ReaderKeyIssueError(USAGE_MESSAGE);
      }
      label = value;
      i += 1;
    } else if (arg === '--tenant') {
      const value = args[i + 1];
      if (tenantId !== undefined || value === undefined || value.startsWith('--')) {
        throw new ReaderKeyIssueError(USAGE_MESSAGE);
      }
      tenantId = value;
      i += 1;
    } else if (arg.startsWith('--')) {
      throw new ReaderKeyIssueError(USAGE_MESSAGE);
    } else {
      if (explicitPath !== undefined || !arg.toLowerCase().endsWith('.json')) {
        throw new ReaderKeyIssueError(USAGE_MESSAGE);
      }
      explicitPath = arg;
    }
  }
  const resolvedLabel = (label ?? FIRST_READER_KEY_LABEL).trim();
  if (resolvedLabel.length === 0) throw new ReaderKeyIssueError(USAGE_MESSAGE);
  const resolvedTenant = (tenantId ?? READER_KEY_TENANT_ID).trim();
  if (!TENANT_ID_SHAPE.test(resolvedTenant)) throw new ReaderKeyIssueError(USAGE_MESSAGE);
  return explicitPath === undefined
    ? { label: resolvedLabel, tenantId: resolvedTenant as TenantId }
    : { label: resolvedLabel, tenantId: resolvedTenant as TenantId, explicitPath };
}

// --- Live entry point --------------------------------------------------------

interface ProcessLike {
  argv: string[];
  env: Record<string, string | undefined>;
  stdin: { isTTY?: boolean };
  stdout: { isTTY?: boolean; write(text: string): void };
  stderr: { write(text: string): void };
  exitCode: number;
}

function nodeProcess(): ProcessLike {
  const proc = (globalThis as { process?: ProcessLike }).process;
  if (!proc) throw new ReaderKeyIssueError('this tool must run under Node (npx tsx) in a terminal');
  return proc;
}

interface FsPromisesLike {
  readdir(dir: string): Promise<string[]>;
  readFile(path: string, encoding: 'utf8'): Promise<string>;
  stat(path: string): Promise<{ mtimeMs: number; isDirectory(): boolean }>;
}

async function nodeDownloadsFs(home: string): Promise<DownloadsFs> {
  const specifier = 'node:fs/promises';
  const fs = (await import(/* @vite-ignore */ specifier)) as unknown as FsPromisesLike;
  return {
    homeDir: () => home,
    async isDirectory(path: string): Promise<boolean> {
      try {
        return (await fs.stat(path)).isDirectory();
      } catch {
        return false;
      }
    },
    async listEntries(dir: string): Promise<DownloadsEntry[]> {
      const names = await fs.readdir(dir);
      const entries: DownloadsEntry[] = [];
      for (const name of names) {
        try {
          const st = await fs.stat(`${dir}/${name}`);
          if (!st.isDirectory()) entries.push({ name, mtimeMs: st.mtimeMs });
        } catch {
          // An entry that cannot be stat'ed is not a candidate.
        }
      }
      return entries;
    },
    readTextFile: (path: string) => fs.readFile(path, 'utf8'),
  };
}

/* istanbul ignore next -- live entry point; logic is unit-tested via findIngestWriterSaKey/issueLabeledReaderKey/parseIssueArgs/requireInteractiveTerminal */
async function main(): Promise<void> {
  const proc = nodeProcess();
  let saKeyJsonForRedaction = '';
  try {
    requireInteractiveTerminal(proc);
    const { label, tenantId, explicitPath } = parseIssueArgs(proc.argv.slice(2));
    const home = proc.env.HOME;
    if (!home) throw new ReaderKeyIssueError('HOME is not set; cannot locate Downloads.');
    proc.stdout.write(
      'Catchment Mirror — issue a reader key\n' +
        `Tenant "${tenantId}", label "${label}". Only the key's hash is stored.\n\n`,
    );
    const fs = await nodeDownloadsFs(home);
    const found = await findIngestWriterSaKey(fs, explicitPath);
    saKeyJsonForRedaction = found.saKeyJson;
    if (explicitPath === undefined) {
      proc.stdout.write(
        `Downloads *.json considered: ${found.candidateNames.join(', ') || '(none)'}\n` +
          `cm-ingest-writer matches: ${found.matchingNames.join(', ')}\n` +
          `Using: ${found.fileName} (content-matched, newest if several)\n\n`,
      );
    } else {
      proc.stdout.write(`Using: ${found.fileName} (content-matched)\n\n`);
    }
    const client = new FirestoreClient({
      projectId: READER_KEY_PROJECT_ID,
      saKeyJson: found.saKeyJson,
      slotName: 'CM_INGEST_SA_KEY',
    });
    const store = new FirestoreReaderKeyStore(client);
    const { key, record } = await issueLabeledReaderKey(store, label, Date.now(), tenantId);
    proc.stdout.write(
      `Stored: tenants/${tenantId}/readerKeys/${record.keyId} (hash only).\n\n` +
        '================================================================\n' +
        'READER KEY — shown exactly once. It is not stored anywhere in\n' +
        'readable form. If it is lost: revoke this keyId first (set\n' +
        'revoked=true on its record in the Firestore console, under\n' +
        `tenants/${tenantId}/readerKeys), then run this tool again with ` +
        `--label ${record.label}.\n` +
        `keyId: ${record.keyId}\n` +
        `label: ${record.label}\n\n` +
        `${key}\n\n` +
        'Give this key to Muse via the secure entry page — never paste\n' +
        'it in chat, email, or a note.\n' +
        '================================================================\n\n' +
        `Housekeeping: ${found.fileName} in Downloads is a full write\n` +
        'credential for the collector. Move it into 1Password or delete\n' +
        'it from Downloads now that issuance is done — a fresh key can\n' +
        'be downloaded from the GCP console whenever one is needed.\n',
    );
  } catch (err) {
    // Upstream (Google) error text is useful diagnosis and carries no
    // secret today; redact defensively anyway so the SA file's bytes
    // can never ride out on an error path.
    let message = err instanceof Error ? err.message : String(err);
    if (saKeyJsonForRedaction) {
      message = message.split(saKeyJsonForRedaction).join('[redacted]');
    }
    message = message.replace(
      /-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g,
      '[redacted key material]',
    );
    proc.stderr.write(`\n${message}\nIssuance did not complete.\n`);
    proc.exitCode = 1;
  }
}

const argv = (globalThis as { process?: { argv: string[] } }).process?.argv ?? [];
if (argv[1]?.endsWith('issue-reader-key.ts')) {
  void main();
}
