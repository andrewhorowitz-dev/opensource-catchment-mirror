/**
 * Pub/Sub push OIDC verification (spec §8.2).
 *
 * Every push delivery carries a Google-signed identity token for the
 * push service account. Signature, issuer, audience, expiry, and the
 * service account's email are all verified on EVERY delivery before any
 * processing happens — an unauthenticated push endpoint would let
 * anyone inject fake history notifications.
 */

export type OidcFailureReason =
  | 'missing'
  | 'malformed'
  | 'unknown-kid'
  | 'signature'
  | 'issuer'
  | 'audience'
  | 'expired'
  | 'email';

export class OidcVerificationError extends Error {
  readonly reason: OidcFailureReason;

  constructor(reason: OidcFailureReason) {
    super(`Pub/Sub OIDC verification failed: ${reason}`);
    this.name = 'OidcVerificationError';
    this.reason = reason;
  }
}

export interface PubSubOidcVerifierDeps {
  /** Expected `aud` claim (the push endpoint URL). */
  audience: string;
  /** The push service account's email; the token's `email` must match. */
  expectedEmail: string;
  fetchFn?: typeof fetch;
  /** Google's JWKS endpoint; defaults to the OAuth2 v3 certs URL. */
  certsUrl?: string;
  /** Epoch ms clock, injectable for tests. Defaults to Date.now. */
  now?: () => number;
}

const DEFAULT_CERTS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const VALID_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);

function base64UrlDecode(segment: string): Uint8Array {
  const base64 = segment.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function parseJsonSegment(segment: string): Record<string, unknown> {
  try {
    const text = new TextDecoder().decode(base64UrlDecode(segment));
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== 'object' || parsed === null) throw new Error('not an object');
    return parsed as Record<string, unknown>;
  } catch {
    throw new OidcVerificationError('malformed');
  }
}

export class PubSubOidcVerifier {
  private readonly audience: string;
  private readonly expectedEmail: string;
  private readonly fetchImpl: typeof fetch | undefined;
  private readonly certsUrl: string;
  private readonly now: () => number;
  private cachedKeys: JsonWebKey[] | undefined;

  constructor(deps: PubSubOidcVerifierDeps) {
    this.audience = deps.audience;
    this.expectedEmail = deps.expectedEmail;
    this.fetchImpl = deps.fetchFn;
    this.certsUrl = deps.certsUrl ?? DEFAULT_CERTS_URL;
    this.now = deps.now ?? Date.now;
  }

  /**
   * The fetch implementation, retrieved per call and then invoked
   * as a BARE call — never as a method of this verifier. workerd's
   * fetch throws "Illegal invocation" when its receiver is not the
   * global object (the Nov 30, 2026 sync fault in the Gmail client;
   * this verifier had the identical latent defect on the push
   * path). Same idiom as the Firestore client.
   */
  private fetchFn(): typeof fetch {
    return this.fetchImpl ?? fetch;
  }

  private async fetchKeys(): Promise<JsonWebKey[]> {
    const response = await this.fetchFn()(this.certsUrl);
    if (!response.ok) throw new OidcVerificationError('unknown-kid');
    const data = (await response.json()) as { keys?: JsonWebKey[] };
    this.cachedKeys = data.keys ?? [];
    return this.cachedKeys;
  }

  private async findKey(kid: string): Promise<JsonWebKey> {
    const keys = this.cachedKeys ?? (await this.fetchKeys());
    const match = keys.find((key) => (key as { kid?: string }).kid === kid);
    if (match) return match;
    // Google rotates signing keys; a kid we have never seen may just be
    // new. Refetch exactly once before giving up.
    const refreshed = await this.fetchKeys();
    const retried = refreshed.find((key) => (key as { kid?: string }).kid === kid);
    if (!retried) throw new OidcVerificationError('unknown-kid');
    return retried;
  }

  async verify(authorization: string | null): Promise<{ email: string }> {
    if (authorization === null || authorization === '') {
      throw new OidcVerificationError('missing');
    }
    if (!authorization.startsWith('Bearer ')) {
      throw new OidcVerificationError('malformed');
    }
    const parts = authorization.slice('Bearer '.length).split('.');
    if (parts.length !== 3 || parts.some((part) => part === '')) {
      throw new OidcVerificationError('malformed');
    }
    const [headerSegment, payloadSegment, signatureSegment] = parts as [string, string, string];

    const header = parseJsonSegment(headerSegment);
    if (header['alg'] !== 'RS256' || typeof header['kid'] !== 'string') {
      throw new OidcVerificationError('malformed');
    }
    const claims = parseJsonSegment(payloadSegment);

    const jwk = await this.findKey(header['kid']);
    let signatureValid = false;
    try {
      const key = await crypto.subtle.importKey(
        'jwk',
        jwk,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      );
      signatureValid = await crypto.subtle.verify(
        { name: 'RSASSA-PKCS1-v1_5' },
        key,
        base64UrlDecode(signatureSegment),
        new TextEncoder().encode(`${headerSegment}.${payloadSegment}`),
      );
    } catch (error) {
      if (error instanceof OidcVerificationError) throw error;
      throw new OidcVerificationError('signature');
    }
    if (!signatureValid) throw new OidcVerificationError('signature');

    if (typeof claims['iss'] !== 'string' || !VALID_ISSUERS.has(claims['iss'])) {
      throw new OidcVerificationError('issuer');
    }
    if (claims['aud'] !== this.audience) {
      throw new OidcVerificationError('audience');
    }
    if (typeof claims['exp'] !== 'number' || claims['exp'] * 1000 <= this.now()) {
      throw new OidcVerificationError('expired');
    }
    if (claims['email'] !== this.expectedEmail || claims['email_verified'] !== true) {
      throw new OidcVerificationError('email');
    }
    return { email: claims['email'] };
  }
}
