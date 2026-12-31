/**
 * The fleet intake route (§11.5, isolates Step 2): POST /intake
 * records a pending isolate per prospective tenant, GET /intake
 * reads it back. Covers the fail-closed gate, the Access-JWT
 * witness (a real verifier over a test keypair — Access consumes
 * the caller's client-id/secret headers at the edge and forwards
 * only the signed JWT, so the JWT is what the route verifies),
 * the recorded/seen ack discipline, the stream-union merge, and
 * the validation rules — against the in-memory stores, through
 * the real Worker surface.
 */
import { describe, expect, it } from 'vitest';
import type { CollectorEnv } from '../src/host/config.js';
import { createCollectorWorker } from '../src/host/worker.js';
import { AccessJwtVerifier } from '../src/host/access-jwt.js';
import { createMemoryStores, type MemoryStores } from '../src/store/memory.js';
import {
  mergeIntakeNotify,
  tenantIdForSub,
} from '../src/store/pending-isolates.js';

const SUB = '101160831779494411941';
const TENANT_ID = `u-${SUB}`;
const TEAM_DOMAIN = 'intake-test.cloudflareaccess.com';
const AUD = 'intake-test-aud';
const KID = 'intake-test-key-1';
const NOW_MS = 1_700_000_000_000;
const NOW_S = Math.floor(NOW_MS / 1000);

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function encodeJson(value: unknown): string {
  return base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)));
}

interface TestKeys {
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
}

async function generateKeys(): Promise<TestKeys> {
  const keyPair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const publicJwk = (await crypto.subtle.exportKey('jwk', keyPair.publicKey)) as JsonWebKey & Record<string, unknown>;
  publicJwk.kid = KID;
  publicJwk.alg = 'RS256';
  publicJwk.use = 'sig';
  return { privateKey: keyPair.privateKey, publicJwk };
}

function validClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    iss: `https://${TEAM_DOMAIN}`,
    aud: AUD,
    exp: NOW_S + 3600,
    iat: NOW_S,
    sub: 'caller-service-token',
    type: 'app',
    ...overrides,
  };
}

async function signJwt(
  keys: TestKeys,
  claims: Record<string, unknown>,
  options: { signingKey?: CryptoKey } = {},
): Promise<string> {
  const header = { alg: 'RS256', typ: 'JWT', kid: KID };
  const signingInput = `${encodeJson(header)}.${encodeJson(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    options.signingKey ?? keys.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

interface Rig {
  stores: MemoryStores;
  env: CollectorEnv;
  handlers: ReturnType<typeof createCollectorWorker>;
  keys: TestKeys;
  /** Headers carrying a valid Access JWT for the intake application. */
  headers: Record<string, string>;
  /** Mint an Access JWT with arbitrary claims / signing key. */
  sign: (claims?: Record<string, unknown>, options?: { signingKey?: CryptoKey }) => Promise<string>;
}

async function setup(extraEnv: Partial<CollectorEnv> = {}): Promise<Rig> {
  const keys = await generateKeys();
  const fetchFn = (async () =>
    new Response(JSON.stringify({ keys: [keys.publicJwk] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as unknown as typeof fetch;
  const verifier = new AccessJwtVerifier({
    teamDomain: TEAM_DOMAIN,
    audience: AUD,
    fetchFn,
    now: () => NOW_MS,
  });
  const stores: MemoryStores = createMemoryStores();
  const env: CollectorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    ...extraEnv,
  };
  const handlers = createCollectorWorker({
    stores: { writer: stores, reader: stores },
    accessVerifier: verifier,
  });
  const sign = (claims: Record<string, unknown> = validClaims(), options?: { signingKey?: CryptoKey }) =>
    signJwt(keys, claims, options);
  const token = await sign();
  return { stores, env, handlers, keys, headers: { 'cf-access-jwt-assertion': token }, sign };
}

/** A worker with NO witness configured (no override, no env config). */
function setupUnwitnessed(extraEnv: Partial<CollectorEnv> = {}) {
  const stores: MemoryStores = createMemoryStores();
  const env: CollectorEnv = {
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_NUMBER: '433340300416',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_HOSTNAME: 'collector.example.com',
    CM_TOPIC_ID: 'cm-gmail-events',
    ...extraEnv,
  };
  const handlers = createCollectorWorker({ stores: { writer: stores, reader: stores } });
  return { stores, env, handlers };
}

function post(rig: Rig, body: unknown, headers: Record<string, string> = rig.headers) {
  return rig.handlers.fetch(
    new Request('https://collector.example.com/intake', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }),
    rig.env,
  );
}

function get(rig: Rig, query: string, headers: Record<string, string> = rig.headers) {
  return rig.handlers.fetch(
    new Request(`https://collector.example.com/intake?${query}`, { method: 'GET', headers }),
    rig.env,
  );
}

describe('intake route gates', () => {
  it('refuses while CM_INTAKE_ENABLED is not exactly true', async () => {
    const rig = await setup();
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] });
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ kind: 'error', code: 'INTAKE_DISABLED' });
  });

  it('refuses a request with no Access JWT once enabled', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] }, {});
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses an expired Access JWT', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const token = await rig.sign(validClaims({ exp: NOW_S - 60, iat: NOW_S - 7200 }));
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] }, { 'cf-access-jwt-assertion': token });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses an Access JWT minted for another application (wrong aud)', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const token = await rig.sign(validClaims({ aud: 'some-other-application-aud' }));
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] }, { 'cf-access-jwt-assertion': token });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses an Access JWT with a bad signature', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const stranger = await generateKeys();
    const token = await rig.sign(validClaims(), { signingKey: stranger.privateKey });
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] }, { 'cf-access-jwt-assertion': token });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses every request when the deployment has not configured the witness', async () => {
    const { handlers, env } = setupUnwitnessed({ CM_INTAKE_ENABLED: 'true' });
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await handlers.fetch(
      new Request('https://collector.example.com/intake', {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...rig.headers },
        body: JSON.stringify({ userSub: SUB, streams: ['calendar'] }),
      }),
      env,
    );
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });

  it('refuses other methods', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await rig.handlers.fetch(
      new Request('https://collector.example.com/intake', { method: 'PUT', headers: rig.headers }),
      rig.env,
    );
    expect(res.status).toBe(405);
  });
});

describe('intake notify', () => {
  it('records a first notify as a provisioned isolate (Step 3)', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await post(rig, {
      userSub: SUB,
      email: 'person@example.com',
      streams: ['calendar'],
      label: 'private',
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'recorded', tenantId: TENANT_ID });
    const record = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record).toMatchObject({
      tenantId: TENANT_ID,
      userSub: SUB,
      email: 'person@example.com',
      streams: ['calendar'],
      label: 'private',
      status: 'provisioned',
      notifyCount: 1,
    });
    expect(record!.firstNotifiedAt).toBe(record!.lastNotifiedAt);
    expect(record!.provisionedAt).toBe(record!.firstNotifiedAt);
  });

  it('provisions a Step 2 pending record on its next notify, as a recorded change', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    // A record in Step 2's shape: status 'pending', no provisionedAt.
    await rig.stores.pendingIsolateStore.putPendingIsolate({
      tenantId: TENANT_ID,
      userSub: SUB,
      email: null,
      streams: ['calendar'],
      label: null,
      status: 'pending',
      firstNotifiedAt: 100,
      lastNotifiedAt: 100,
      notifyCount: 3,
    });
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'recorded', tenantId: TENANT_ID });
    const record = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record!.status).toBe('provisioned');
    expect(record!.provisionedAt).toBeGreaterThan(100);
    expect(record!.firstNotifiedAt).toBe(100);
    expect(record!.notifyCount).toBe(4);
  });

  it('answers seen to a repeat notify and only moves the counters', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    await post(rig, { userSub: SUB, streams: ['calendar'] });
    const first = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    const res = await post(rig, { userSub: SUB, streams: ['calendar'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'seen', tenantId: TENANT_ID });
    const second = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(second!.notifyCount).toBe(2);
    expect(second!.firstNotifiedAt).toBe(first!.firstNotifiedAt);
    expect(second!.streams).toEqual(['calendar']);
  });

  it('records again when the stream set grows, as a union', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    await post(rig, { userSub: SUB, streams: ['calendar'] });
    const res = await post(rig, { userSub: SUB, streams: ['mail', 'calendar'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'recorded', tenantId: TENANT_ID });
    const record = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record!.streams).toEqual(['calendar', 'mail']);
  });

  it('never un-learns a stream from a narrower repeat', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    await post(rig, { userSub: SUB, streams: ['calendar', 'mail'] });
    const res = await post(rig, { userSub: SUB, streams: ['mail'] });
    expect(await res.json()).toEqual({ kind: 'intake', outcome: 'seen', tenantId: TENANT_ID });
    const record = await rig.stores.pendingIsolateStore.getPendingIsolate(TENANT_ID);
    expect(record!.streams).toEqual(['calendar', 'mail']);
  });
});

describe('intake read-back', () => {
  it('reads the record back by tenantId and by userSub', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    await post(rig, { userSub: SUB, streams: ['calendar'] });
    for (const query of [`tenantId=${TENANT_ID}`, `userSub=${SUB}`]) {
      const res = await get(rig, query);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { kind: string; record: { tenantId: string } };
      expect(body.kind).toBe('intake');
      expect(body.record.tenantId).toBe(TENANT_ID);
    }
  });

  it('answers NOT_FOUND for a tenant never notified', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    const res = await get(rig, 'tenantId=u-999');
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ kind: 'error', code: 'NOT_FOUND' });
  });

  it('refuses a read-back with no Access JWT', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    await post(rig, { userSub: SUB, streams: ['calendar'] });
    const res = await get(rig, `tenantId=${TENANT_ID}`, {});
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ kind: 'error', code: 'UNAUTHORIZED' });
  });
});

describe('intake validation', () => {
  it('rejects an email in the sub slot, empty streams, and a bad email', async () => {
    const rig = await setup({ CM_INTAKE_ENABLED: 'true' });
    for (const body of [
      { userSub: 'person@example.com', streams: ['calendar'] },
      { userSub: SUB, streams: [] },
      { userSub: SUB, streams: [''] },
      { userSub: SUB, streams: ['calendar'], email: 'not-an-email' },
      { streams: ['calendar'] },
    ]) {
      const res = await post(rig, body);
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({ kind: 'error', code: 'BAD_REQUEST' });
    }
  });
});

describe('pending-isolate merge (unit)', () => {
  it('derives tenantId deterministically from the sub', () => {
    expect(tenantIdForSub('123')).toBe('u-123');
  });

  it('keeps firstNotifiedAt and COALESCEs email/label', () => {
    const first = mergeIntakeNotify(undefined, { userSub: '1', email: 'a@x.com', streams: ['mail'], label: 'private' }, 100);
    const second = mergeIntakeNotify(first.record, { userSub: '1', streams: ['mail'] }, 200);
    expect(second.outcome).toBe('seen');
    expect(second.record.firstNotifiedAt).toBe(100);
    expect(second.record.lastNotifiedAt).toBe(200);
    expect(second.record.email).toBe('a@x.com');
    expect(second.record.label).toBe('private');
    expect(second.record.notifyCount).toBe(2);
  });
});
