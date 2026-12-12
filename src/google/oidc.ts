/**
 * Pub/Sub push OIDC verification (spec §8.2).
 *
 * Every push delivery carries a Google-signed identity token for the
 * push service account. Signature, issuer, audience, expiry, and the
 * service account's email are all verified on EVERY delivery before any
 * processing happens — an unauthenticated push endpoint would let
 * anyone inject fake history notifications.
 *
 * Verification runs on jose (the JOSE reference implementation):
 * createRemoteJWKSet fetches and caches Google's signing keys and
 * jwtVerify checks the signature and the iss/aud/exp claims. jose's
 * error classes are mapped onto this module's OidcFailureReason
 * taxonomy, so the push path's accept/reject behavior and error
 * surfaces are exactly what they were with the hand-rolled verifier.
 */

import {
  createRemoteJWKSet,
  customFetch,
  decodeProtectedHeader,
  errors as joseErrors,
  jwtVerify,
  type JWTPayload,
} from 'jose';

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
const VALID_ISSUERS = ['https://accounts.google.com', 'accounts.google.com'];

/**
 * Map a jose failure onto the failure taxonomy. The mapping preserves
 * the hand-rolled verifier's outcomes case for case: key-lookup and
 * certs-endpoint failures are 'unknown-kid' (the certs fetch failing
 * was 'unknown-kid' before jose too), time-validity failures are
 * 'expired', claim failures name their claim, and structural problems
 * are 'malformed'.
 */
function toOidcError(error: unknown): OidcVerificationError {
  if (error instanceof joseErrors.JWKSNoMatchingKey) {
    return new OidcVerificationError('unknown-kid');
  }
  if (error instanceof joseErrors.JWKSTimeout) {
    return new OidcVerificationError('unknown-kid');
  }
  if (error instanceof joseErrors.JWTExpired) {
    return new OidcVerificationError('expired');
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') return new OidcVerificationError('issuer');
    if (error.claim === 'aud') return new OidcVerificationError('audience');
    // nbf (and any residual exp claim failure): a time-validity
    // rejection, reported in the taxonomy's time bucket.
    if (error.claim === 'nbf' || error.claim === 'exp') {
      return new OidcVerificationError('expired');
    }
    return new OidcVerificationError('malformed');
  }
  if (error instanceof joseErrors.JWSSignatureVerificationFailed) {
    return new OidcVerificationError('signature');
  }
  if (error instanceof joseErrors.JOSEError && error.message.includes('JSON Web Key Set')) {
    // The certs endpoint itself failed (non-200 or unparseable body):
    // no key could be established, the pre-jose 'unknown-kid' outcome.
    return new OidcVerificationError('unknown-kid');
  }
  return new OidcVerificationError('malformed');
}

export class PubSubOidcVerifier {
  private readonly audience: string;
  private readonly expectedEmail: string;
  private readonly now: () => number;
  private readonly getKey: ReturnType<typeof createRemoteJWKSet>;

  constructor(deps: PubSubOidcVerifierDeps) {
    this.audience = deps.audience;
    this.expectedEmail = deps.expectedEmail;
    this.now = deps.now ?? Date.now;
    this.getKey = createRemoteJWKSet(new URL(deps.certsUrl ?? DEFAULT_CERTS_URL), {
      // Preserve the pre-jose rotation contract exactly: on an
      // unknown kid the certs are refetched exactly once before
      // giving up. jose's default 30s refetch cooldown would skip
      // that refetch, so it is pinned to 0; the JWKS cache age keeps
      // jose's 10-minute default.
      cooldownDuration: 0,
      // The injected fetch is handed to jose as a bare function
      // value; jose invokes it as a plain call, never as a method —
      // workerd's fetch throws "Illegal invocation" when its
      // receiver is not the global object (the Nov 30, 2026 fault
      // class this verifier's predecessor guarded against by hand).
      ...(deps.fetchFn ? { [customFetch]: deps.fetchFn } : {}),
    });
  }

  async verify(authorization: string | null): Promise<{ email: string }> {
    if (authorization === null || authorization === '') {
      throw new OidcVerificationError('missing');
    }
    if (!authorization.startsWith('Bearer ')) {
      throw new OidcVerificationError('malformed');
    }
    const token = authorization.slice('Bearer '.length);
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some((part) => part === '')) {
      throw new OidcVerificationError('malformed');
    }

    let header: { alg?: unknown; kid?: unknown };
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new OidcVerificationError('malformed');
    }
    // The algorithm is pinned to RS256 (here, and again in the
    // jwtVerify options below) and a key id must be present —
    // nothing about the algorithm is negotiated from token contents.
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
      throw new OidcVerificationError('malformed');
    }

    let payload: JWTPayload;
    try {
      const result = await jwtVerify(token, this.getKey, {
        algorithms: ['RS256'],
        issuer: VALID_ISSUERS,
        audience: this.audience,
        currentDate: new Date(this.now()),
      });
      payload = result.payload;
    } catch (error) {
      throw toOidcError(error);
    }

    // jose enforces exp only when the claim is present; the contract
    // here requires it. A token with no usable exp is 'expired',
    // exactly as the hand-rolled verifier treated it.
    if (typeof payload['exp'] !== 'number' || payload['exp'] * 1000 <= this.now()) {
      throw new OidcVerificationError('expired');
    }
    if (payload['email'] !== this.expectedEmail || payload['email_verified'] !== true) {
      throw new OidcVerificationError('email');
    }
    return { email: payload['email'] };
  }
}
