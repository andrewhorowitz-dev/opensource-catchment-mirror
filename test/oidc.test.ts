import { describe, expect, it } from 'vitest';
import { OidcVerificationError, PubSubOidcVerifier, type OidcFailureReason } from '../src/google/oidc.js';

const AUDIENCE = 'https://collector.example.com/push';
const EMAIL = 'cm-pubsub-push@project.iam.gserviceaccount.com';
const KID = 'test-key-1';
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
    iss: 'https://accounts.google.com',
    aud: AUDIENCE,
    exp: NOW_S + 3600,
    iat: NOW_S,
    sub: '1234567890',
    email: EMAIL,
    email_verified: true,
    ...overrides,
  };
}

async function signJwt(
  keys: TestKeys,
  claims: Record<string, unknown>,
  options: { kid?: string; signingKey?: CryptoKey } = {},
): Promise<string> {
  const header = { alg: 'RS256', typ: 'JWT', kid: options.kid ?? KID };
  const signingInput = `${encodeJson(header)}.${encodeJson(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: 'RSASSA-PKCS1-v1_5' },
    options.signingKey ?? keys.privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(signature))}`;
}

function makeVerifier(publicJwk: JsonWebKey) {
  let certsFetches = 0;
  const fetchFn = (async () => {
    certsFetches++;
    return new Response(JSON.stringify({ keys: [publicJwk] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  const verifier = new PubSubOidcVerifier({
    audience: AUDIENCE,
    expectedEmail: EMAIL,
    fetchFn,
    now: () => NOW_MS,
  });
  return { verifier, certsFetches: () => certsFetches };
}

async function reasonOf(promise: Promise<unknown>): Promise<OidcFailureReason> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(OidcVerificationError);
    return (error as OidcVerificationError).reason;
  }
  throw new Error('expected verification to fail');
}

describe('PubSubOidcVerifier', () => {
  it('returns the email for a valid token', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims());
    await expect(verifier.verify(`Bearer ${token}`)).resolves.toEqual({ email: EMAIL });
  });

  it('accepts the bare accounts.google.com issuer', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ iss: 'accounts.google.com' }));
    await expect(verifier.verify(`Bearer ${token}`)).resolves.toEqual({ email: EMAIL });
  });

  it('rejects a wrong audience', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ aud: 'https://other.example.com/push' }));
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('audience');
  });

  it('rejects a wrong issuer', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ iss: 'https://evil.example.com' }));
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('issuer');
  });

  it('rejects an expired token', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ exp: NOW_S - 60 }));
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('expired');
  });

  it('rejects a wrong email', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ email: 'someone-else@project.iam.gserviceaccount.com' }));
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('email');
  });

  it('rejects email_verified false', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims({ email_verified: false }));
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('email');
  });

  it('rejects a tampered signature', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims());
    const parts = token.split('.');
    const signature = parts[2]!;
    const flipped = (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1);
    const tampered = `${parts[0]}.${parts[1]}.${flipped}`;
    expect(await reasonOf(verifier.verify(`Bearer ${tampered}`))).toBe('signature');
  });

  it('rejects a token signed by a different key under the same kid', async () => {
    const keys = await generateKeys();
    const other = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims(), { signingKey: other.privateKey });
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('signature');
  });

  it('rejects a missing authorization header', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    expect(await reasonOf(verifier.verify(null))).toBe('missing');
    expect(await reasonOf(verifier.verify(''))).toBe('missing');
  });

  it('rejects a malformed authorization header', async () => {
    const keys = await generateKeys();
    const { verifier } = makeVerifier(keys.publicJwk);
    expect(await reasonOf(verifier.verify('Token abc'))).toBe('malformed');
    expect(await reasonOf(verifier.verify('Bearer only.two'))).toBe('malformed');
    expect(await reasonOf(verifier.verify('Bearer !!!.@@@.###'))).toBe('malformed');
  });

  it('rejects an unknown kid after exactly one certs refetch', async () => {
    const keys = await generateKeys();
    const { verifier, certsFetches } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims(), { kid: 'no-such-kid' });
    expect(await reasonOf(verifier.verify(`Bearer ${token}`))).toBe('unknown-kid');
    expect(certsFetches()).toBe(2);
  });

  it('caches certs: repeated verifies with a known kid fetch the certs endpoint once', async () => {
    const keys = await generateKeys();
    const { verifier, certsFetches } = makeVerifier(keys.publicJwk);
    const token = await signJwt(keys, validClaims());
    await verifier.verify(`Bearer ${token}`);
    await verifier.verify(`Bearer ${token}`);
    await verifier.verify(`Bearer ${token}`);
    expect(certsFetches()).toBe(1);
  });
});

describe('PubSubOidcVerifier fetch invocation (workerd receiver rule)', () => {
  it('invokes the certs fetch with a bare receiver, never as a verifier method', async () => {
    const keys = await generateKeys();
    // workerd's fetch throws "Illegal invocation" when its receiver
    // is a random object; Node's ignores it (Nov 30, 2026 fault).
    const fetchFn = function (this: unknown) {
      if (this !== undefined && this !== globalThis) {
        throw new TypeError("Illegal invocation: function called with incorrect `this` reference.");
      }
      return Promise.resolve(
        new Response(JSON.stringify({ keys: [keys.publicJwk] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    } as unknown as typeof fetch;
    const verifier = new PubSubOidcVerifier({
      audience: AUDIENCE,
      expectedEmail: EMAIL,
      fetchFn,
      now: () => NOW_MS,
    });
    const token = await signJwt(keys, validClaims());
    await expect(verifier.verify(`Bearer ${token}`)).resolves.toEqual({ email: EMAIL });
  });
});
