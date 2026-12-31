import { describe, expect, it } from 'vitest';
import {
  MemoryReaderKeyStore,
  resolveReaderKey,
} from '../src/host/reader-keys.js';
import { sha256Hex } from '../src/auth/crypto.js';
import {
  FIRST_READER_KEY_LABEL,
  INGEST_WRITER_CLIENT_EMAIL,
  READER_KEY_TENANT_ID,
  ReaderKeyIssueError,
  downloadsDirCandidates,
  findIngestWriterSaKey,
  isIngestWriterKey,
  issueFirstReaderKey,
  issueLabeledReaderKey,
  parseIssueArgs,
  parseServiceAccountIdentity,
  requireInteractiveTerminal,
  selectIngestWriterKey,
  type DownloadsFs,
  type SaKeyCandidate,
} from '../tools/issue-reader-key.js';

const WRITER_KEY = JSON.stringify({
  type: 'service_account',
  project_id: 'catchment-mirror',
  client_email: INGEST_WRITER_CLIENT_EMAIL,
  private_key: 'fake-private-key-material-test-fixture-only',
});
const READER_SA_KEY = JSON.stringify({
  type: 'service_account',
  project_id: 'catchment-mirror',
  client_email: 'cm-reader@catchment-mirror.iam.gserviceaccount.com',
  private_key: 'fake-private-key-material-test-fixture-only',
});
const OTHER_PROJECT_WRITER_KEY = JSON.stringify({
  type: 'service_account',
  project_id: 'family-routines-app',
  client_email: 'cm-ingest-writer@family-routines-app.iam.gserviceaccount.com',
  private_key: 'fake-private-key-material-test-fixture-only',
});
const OAUTH_CLIENT_JSON = JSON.stringify({
  web: { client_id: '433340300416-x.apps.googleusercontent.com', client_secret: 'nope' },
});

interface FakeFile {
  text: string;
  mtimeMs: number;
}

/** In-memory DownloadsFs over one flat directory. */
function fakeFs(
  files: Record<string, FakeFile>,
  dir = '/home/test/storage/downloads',
): DownloadsFs {
  return {
    homeDir: () => '/home/test',
    isDirectory: async (path: string) => path === dir,
    listEntries: async (path: string) => {
      if (path !== dir) throw new Error('no such dir');
      return Object.entries(files).map(([name, f]) => ({ name, mtimeMs: f.mtimeMs }));
    },
    readTextFile: async (path: string) => {
      const name = path.split('/').pop() as string;
      const f = files[name];
      if (!f) throw new Error('no such file');
      return f.text;
    },
  };
}

function candidate(name: string, text: string, mtimeMs = 1): SaKeyCandidate {
  return {
    name,
    path: `/dl/${name}`,
    mtimeMs,
    identity: parseServiceAccountIdentity(text),
  };
}

describe('issue-reader-key SA selection (by content, never by name)', () => {
  it('matches only the cm-ingest-writer identity of this project', () => {
    expect(isIngestWriterKey(parseServiceAccountIdentity(WRITER_KEY))).toBe(true);
    expect(isIngestWriterKey(parseServiceAccountIdentity(READER_SA_KEY))).toBe(false);
    expect(isIngestWriterKey(parseServiceAccountIdentity(OTHER_PROJECT_WRITER_KEY))).toBe(false);
    expect(isIngestWriterKey(parseServiceAccountIdentity(OAUTH_CLIENT_JSON))).toBe(false);
    expect(isIngestWriterKey(parseServiceAccountIdentity('not json'))).toBe(false);
    expect(isIngestWriterKey(undefined)).toBe(false);
    // Identity extraction never carries the private key along.
    expect(parseServiceAccountIdentity(WRITER_KEY)).not.toHaveProperty('private_key');
  });

  it('selects the writer key by content even under a misleading filename', async () => {
    const fs = fakeFs({
      // Named like the writer key, but its content is the READER key.
      'catchment-mirror-aaaa1111.json': { text: READER_SA_KEY, mtimeMs: 300 },
      // An innocuous name whose content is the real writer key.
      'download (2).json': { text: WRITER_KEY, mtimeMs: 100 },
      'client_secret_2_433340300416.json': { text: OAUTH_CLIENT_JSON, mtimeMs: 200 },
      'notes.txt': { text: WRITER_KEY, mtimeMs: 400 }, // not .json: never considered
    });
    const found = await findIngestWriterSaKey(fs);
    expect(found.fileName).toBe('download (2).json');
    expect(found.saKeyJson).toBe(WRITER_KEY);
    expect(found.matchingNames).toEqual(['download (2).json']);
    expect(found.candidateNames).not.toContain('notes.txt');
  });

  it('with several content matches, uses the newest by modification time', async () => {
    const fs = fakeFs({
      'catchment-mirror-old.json': { text: WRITER_KEY, mtimeMs: 100 },
      'catchment-mirror-new.json': { text: WRITER_KEY, mtimeMs: 500 },
    });
    const found = await findIngestWriterSaKey(fs);
    expect(found.fileName).toBe('catchment-mirror-new.json');
    expect(found.matchingNames).toEqual(
      expect.arrayContaining(['catchment-mirror-old.json', 'catchment-mirror-new.json']),
    );
    const { chosen } = selectIngestWriterKey([
      candidate('a.json', WRITER_KEY, 10),
      candidate('b.json', WRITER_KEY, 20),
    ]);
    expect(chosen.name).toBe('b.json');
  });

  it('rejects a Downloads holding only the wrong service account', async () => {
    const fs = fakeFs({
      'catchment-mirror-reader.json': { text: READER_SA_KEY, mtimeMs: 1 },
      'writer-other-project.json': { text: OTHER_PROJECT_WRITER_KEY, mtimeMs: 2 },
    });
    await expect(findIngestWriterSaKey(fs)).rejects.toBeInstanceOf(ReaderKeyIssueError);
    await expect(findIngestWriterSaKey(fs)).rejects.toThrow(/download a fresh key/i);
  });

  it('fails with download instructions when nothing matches at all', async () => {
    const fs = fakeFs({ 'random.json': { text: '{"hello":true}', mtimeMs: 1 } });
    await expect(findIngestWriterSaKey(fs)).rejects.toThrow(/cm-ingest-writer/);
    await expect(findIngestWriterSaKey(fs)).rejects.toThrow(/GCP console/);
    expect(() => selectIngestWriterKey([])).toThrow(ReaderKeyIssueError);
  });

  it('an explicit file argument is still content-checked', async () => {
    const fs = fakeFs({ 'reader.json': { text: READER_SA_KEY, mtimeMs: 1 } });
    await expect(
      findIngestWriterSaKey(fs, '/home/test/storage/downloads/reader.json'),
    ).rejects.toThrow(/not the cm-ingest-writer key/);
    const ok = fakeFs({ 'w.json': { text: WRITER_KEY, mtimeMs: 1 } });
    const found = await findIngestWriterSaKey(ok, '/home/test/storage/downloads/w.json');
    expect(found.fileName).toBe('w.json');
    expect(found.saKeyJson).toBe(WRITER_KEY);
  });

  it('Downloads resolution follows the fleet order (storage/downloads, then Downloads)', () => {
    expect(downloadsDirCandidates('/home/test')).toEqual([
      '/home/test/storage/downloads',
      '/home/test/Downloads',
    ]);
  });

  it('falls back to ~/Downloads when ~/storage/downloads does not exist', async () => {
    const fs = fakeFs(
      { 'writer.json': { text: WRITER_KEY, mtimeMs: 1 } },
      '/home/test/Downloads',
    );
    const found = await findIngestWriterSaKey(fs);
    expect(found.fileName).toBe('writer.json');
  });

  it('uses the exact bytes it content-checked — the chosen file is read once', async () => {
    // A file whose content changes between reads (rotated or replaced
    // mid-run) must not slip unchecked bytes into the Firestore
    // client: the first read is both the checked and the used text.
    let reads = 0;
    const fs: DownloadsFs = {
      homeDir: () => '/home/test',
      isDirectory: async (p: string) => p === '/home/test/storage/downloads',
      listEntries: async () => [{ name: 'writer.json', mtimeMs: 1 }],
      readTextFile: async () => {
        reads += 1;
        return reads === 1 ? WRITER_KEY : READER_SA_KEY;
      },
    };
    const found = await findIngestWriterSaKey(fs);
    expect(found.saKeyJson).toBe(WRITER_KEY);
    expect(reads).toBe(1);
  });

  it('an unreadable explicit file fails with a clear message', async () => {
    const fs = fakeFs({});
    await expect(
      findIngestWriterSaKey(fs, '/home/test/storage/downloads/missing.json'),
    ).rejects.toThrow(/Cannot read/);
  });
});

describe('issueFirstReaderKey (issuance through the repo’s own path)', () => {
  it('issues a cmr_ key whose hash — and only the hash — is stored, and the key resolves', async () => {
    const store = new MemoryReaderKeyStore();
    const { key, record } = await issueFirstReaderKey(store, 1_700_000_000_000);
    expect(key.startsWith('cmr_')).toBe(true);
    expect(record.label).toBe(FIRST_READER_KEY_LABEL);
    expect(record.label).toBe('claude-reader-1');
    expect(record.createdAt).toBe(1_700_000_000_000);
    expect(record.keyHash).toBe(await sha256Hex(key));
    // The stored record is findable by hash and the issued key
    // authenticates through the repo's own reader-key resolver.
    const listed = await store.listReaderKeys(READER_KEY_TENANT_ID);
    expect(listed).toEqual([record]);
    expect(JSON.stringify(listed)).not.toContain(key);
    const resolved = await resolveReaderKey(store, [READER_KEY_TENANT_ID], `Bearer ${key}`);
    expect(resolved?.record.keyId).toBe(record.keyId);
    expect(resolved?.tenantId).toBe(READER_KEY_TENANT_ID);
  });

  it('never hands out a key whose record does not read back', async () => {
    // A store that silently drops writes: issuance must fail rather
    // than print a key that was never stored.
    const droppingStore = {
      putReaderKey: async () => {},
      findReaderKeyByHash: async () => undefined,
      findReaderKeyById: async () => undefined,
      listReaderKeys: async () => [],
    };
    await expect(issueFirstReaderKey(droppingStore)).rejects.toBeInstanceOf(ReaderKeyIssueError);
    await expect(issueFirstReaderKey(droppingStore)).rejects.toThrow(/could not be verified/);
  });

  it('refuses to mint a second live key under the first key’s label', async () => {
    const store = new MemoryReaderKeyStore();
    const first = await issueFirstReaderKey(store, 1_700_000_000_000);
    // A re-run names the existing keyId and mints nothing.
    await expect(issueFirstReaderKey(store)).rejects.toBeInstanceOf(ReaderKeyIssueError);
    await expect(issueFirstReaderKey(store)).rejects.toThrow(/already exists/);
    await expect(issueFirstReaderKey(store)).rejects.toThrow(first.record.keyId);
    expect(await store.listReaderKeys(READER_KEY_TENANT_ID)).toHaveLength(1);
    // Once the first key is revoked, a replacement can be issued.
    await store.putReaderKey(READER_KEY_TENANT_ID, { ...first.record, revoked: true });
    const second = await issueFirstReaderKey(store);
    expect(second.record.keyId).not.toBe(first.record.keyId);
    expect(await store.listReaderKeys(READER_KEY_TENANT_ID)).toHaveLength(2);
  });
});

describe('issueLabeledReaderKey (additional labels)', () => {
  it('issues a second key under claude-reader-2 while claude-reader-1 stays live and untouched', async () => {
    const store = new MemoryReaderKeyStore();
    const first = await issueFirstReaderKey(store, 1_700_000_000_000);
    const second = await issueLabeledReaderKey(store, 'claude-reader-2', 1_700_000_100_000);
    expect(second.key.startsWith('cmr_')).toBe(true);
    expect(second.record.label).toBe('claude-reader-2');
    expect(second.record.createdAt).toBe(1_700_000_100_000);
    expect(second.record.keyHash).toBe(await sha256Hex(second.key));
    // Both records are stored; the first key's record is byte-identical
    // to what the first issuance wrote — untouched by the second.
    const listed = await store.listReaderKeys(READER_KEY_TENANT_ID);
    expect(listed).toHaveLength(2);
    expect(listed).toContainEqual(first.record);
    expect(listed).toContainEqual(second.record);
    expect(JSON.stringify(listed)).not.toContain(second.key);
    // Each key resolves under its own record.
    const resolvedFirst = await resolveReaderKey(
      store,
      [READER_KEY_TENANT_ID],
      `Bearer ${first.key}`,
    );
    expect(resolvedFirst?.record.keyId).toBe(first.record.keyId);
    const resolvedSecond = await resolveReaderKey(
      store,
      [READER_KEY_TENANT_ID],
      `Bearer ${second.key}`,
    );
    expect(resolvedSecond?.record.keyId).toBe(second.record.keyId);
    expect(resolvedSecond?.record.label).toBe('claude-reader-2');
  });

  it('refuses a second live key under the same non-default label, naming the existing keyId', async () => {
    const store = new MemoryReaderKeyStore();
    const first = await issueLabeledReaderKey(store, 'claude-reader-2');
    await expect(issueLabeledReaderKey(store, 'claude-reader-2')).rejects.toBeInstanceOf(
      ReaderKeyIssueError,
    );
    await expect(issueLabeledReaderKey(store, 'claude-reader-2')).rejects.toThrow(/already exists/);
    await expect(issueLabeledReaderKey(store, 'claude-reader-2')).rejects.toThrow(
      first.record.keyId,
    );
    // Nothing extra was minted, and the default label is still free.
    expect(await store.listReaderKeys(READER_KEY_TENANT_ID)).toHaveLength(1);
    const other = await issueLabeledReaderKey(store, 'claude-reader-1');
    expect(other.record.label).toBe('claude-reader-1');
  });

  it('after the claude-reader-2 key is revoked, a replacement can be issued under that label', async () => {
    const store = new MemoryReaderKeyStore();
    const first = await issueLabeledReaderKey(store, 'claude-reader-2');
    await store.putReaderKey(READER_KEY_TENANT_ID, { ...first.record, revoked: true });
    const second = await issueLabeledReaderKey(store, 'claude-reader-2');
    expect(second.record.keyId).not.toBe(first.record.keyId);
    expect(second.record.label).toBe('claude-reader-2');
    expect(await store.listReaderKeys(READER_KEY_TENANT_ID)).toHaveLength(2);
  });

  it('never hands out an unverified key under a non-default label either', async () => {
    const droppingStore = {
      putReaderKey: async () => {},
      findReaderKeyByHash: async () => undefined,
      findReaderKeyById: async () => undefined,
      listReaderKeys: async () => [],
    };
    await expect(
      issueLabeledReaderKey(droppingStore, 'claude-reader-2'),
    ).rejects.toBeInstanceOf(ReaderKeyIssueError);
    await expect(issueLabeledReaderKey(droppingStore, 'claude-reader-2')).rejects.toThrow(
      /could not be verified/,
    );
  });
});

describe('parseIssueArgs (tool command line)', () => {
  it('defaults to the first key’s label with no arguments', () => {
    expect(parseIssueArgs([])).toEqual({ label: 'claude-reader-1', tenantId: 'andrew' });
    expect(parseIssueArgs([]).label).toBe(FIRST_READER_KEY_LABEL);
  });

  it('a lone .json positional stays the SA path and the label stays default', () => {
    expect(parseIssueArgs(['keys/writer.json'])).toEqual({
      label: 'claude-reader-1',
      tenantId: 'andrew',
      explicitPath: 'keys/writer.json',
    });
  });

  it('--label names the key being issued, with or without the SA path', () => {
    expect(parseIssueArgs(['--label', 'claude-reader-2'])).toEqual({
      label: 'claude-reader-2',
      tenantId: 'andrew',
    });
    expect(parseIssueArgs(['--label', 'claude-reader-2', 'keys/writer.json'])).toEqual({
      label: 'claude-reader-2',
      tenantId: 'andrew',
      explicitPath: 'keys/writer.json',
    });
    expect(parseIssueArgs(['keys/writer.json', '--label', 'claude-reader-2'])).toEqual({
      label: 'claude-reader-2',
      tenantId: 'andrew',
      explicitPath: 'keys/writer.json',
    });
  });

  it('rejects a missing label value, unknown flags, and extra positionals', () => {
    expect(() => parseIssueArgs(['--label'])).toThrow(ReaderKeyIssueError);
    expect(() => parseIssueArgs(['--label', '--label', 'claude-reader-2'])).toThrow(/Usage/);
    expect(() => parseIssueArgs(['--bogus'])).toThrow(ReaderKeyIssueError);
    expect(() => parseIssueArgs(['a.json', 'b.json'])).toThrow(/Usage/);
    expect(() => parseIssueArgs(['not-a-key.txt'])).toThrow(ReaderKeyIssueError);
    expect(() => parseIssueArgs(['--label', 'claude-reader-2', '--label', 'x'])).toThrow(
      /Usage/,
    );
  });

  it('--tenant names the isolate the key is issued for (Step 3)', () => {
    expect(parseIssueArgs(['--tenant', 'u-123'])).toEqual({
      label: 'claude-reader-1',
      tenantId: 'u-123',
    });
    expect(parseIssueArgs(['--tenant', 'u-123', '--label', 'isolate-reader'])).toEqual({
      label: 'isolate-reader',
      tenantId: 'u-123',
    });
  });

  it('rejects a missing, repeated, or malformed --tenant value', () => {
    expect(() => parseIssueArgs(['--tenant'])).toThrow(ReaderKeyIssueError);
    expect(() => parseIssueArgs(['--tenant', 'u-1', '--tenant', 'u-2'])).toThrow(/Usage/);
    expect(() => parseIssueArgs(['--tenant', 'a/b'])).toThrow(/Usage/);
    expect(() => parseIssueArgs(['--tenant', ''])).toThrow(/Usage/);
    expect(() => parseIssueArgs(['--tenant', '--label', 'x'])).toThrow(/Usage/);
  });
});

describe('per-isolate issuance (Step 3)', () => {
  it('issues a key under a named tenant; the configured tenant stays untouched', async () => {
    const store = new MemoryReaderKeyStore();
    const owner = await issueFirstReaderKey(store, 1_700_000_000_000);
    const iso = await issueLabeledReaderKey(store, 'isolate-reader', 1_700_000_100_000, 'u-123');
    // The isolate's key is stored under the isolate's tenant only,
    // and resolves to that tenant.
    expect(await store.listReaderKeys('u-123')).toEqual([iso.record]);
    expect(await store.listReaderKeys(READER_KEY_TENANT_ID)).toEqual([owner.record]);
    const resolved = await resolveReaderKey(store, ['andrew', 'u-123'], `Bearer ${iso.key}`);
    expect(resolved?.tenantId).toBe('u-123');
    // The same label under the other tenant is a different key —
    // one live key per label PER TENANT, not per deployment.
    const other = await issueLabeledReaderKey(store, 'isolate-reader', 1_700_000_200_000);
    expect(other.record.keyId).not.toBe(iso.record.keyId);
    await expect(
      issueLabeledReaderKey(store, 'isolate-reader', 1_700_000_300_000, 'u-123'),
    ).rejects.toThrow(/already exists/);
  });
});

describe('issue-reader-key terminal gate', () => {
  it('refuses to run without an interactive terminal on both streams', () => {
    expect(() =>
      requireInteractiveTerminal({ stdin: { isTTY: false }, stdout: { isTTY: true } }),
    ).toThrow(ReaderKeyIssueError);
    expect(() =>
      requireInteractiveTerminal({ stdin: { isTTY: true }, stdout: { isTTY: false } }),
    ).toThrow(/printed exactly once/);
    expect(() => requireInteractiveTerminal({ stdin: {}, stdout: {} })).toThrow(
      ReaderKeyIssueError,
    );
    expect(() =>
      requireInteractiveTerminal({ stdin: { isTTY: true }, stdout: { isTTY: true } }),
    ).not.toThrow();
  });
});
