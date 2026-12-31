/**
 * Cloudflare Access JWT verification for the fleet intake
 * route (§11.5).
 *
 * The intake path's credential boundary is the Cloudflare
 * Access application in front of it (Service Auth, the fleet
 * caller token). Access consumes the caller's
 * CF-Access-Client-Id / CF-Access-Client-Secret headers at the
 * edge — they never reach the Worker — and forwards the request
 * with a signed JWT in the Cf-Access-Jwt-Assertion header
 * instead. The in-Worker witness therefore verifies THAT token:
 * signature against the team domain's Access certs endpoint,
 * issuer, expiry, and audience equal to the intake
 * application's AUD tag. (The route's first build witnessed the
 * client-id header, which the edge strips — every live call
 * failed 401 while the header-setting unit tests passed. The
 * witness moved to the JWT on Dec 31, 2026, at Andrew's ruling:
 * "Witness the Access JWT instead.")
 *
 * Verification runs on jose, like the Pub/Sub OIDC verifier
 * (src/google/oidc.ts): createRemoteJWKSet fetches and caches
 * the Access signing keys (jose's 10-minute JWKS cache age; an
 * unknown kid refetches once, the rotation contract oidc.ts
 * pins) and jwtVerify checks the signature and the iss/aud/exp
 * claims. jose's error classes are mapped onto this module's
 * failure taxonomy, and every failure is the same refusal at
 * the route — the taxonomy exists for server-side logs only,
 * never for the response (§8.2 minimal surface).
 */

import {
  createRemoteJWKSet,
  customFetch,
  decodeProtectedHeader,
  errors as joseErrors,
  jwtVerify,
  type JWTPayload,
} from 'jose';

export type AccessJwtFailureReason =
  | 'missing'
  | 'malformed'
  | 'unknown-kid'
  | 'signature'
  | 'issuer'
  | 'audience'
  | 'expired';

export class AccessJwtError extends Error {
  readonly reason: AccessJwtFailureReason;

  constructor(reason: AccessJwtFailureReason) {
    super(`Access JWT verification failed: ${reason}`);
    this.name = 'AccessJwtError';
    this.reason = reason;
  }
}

export interface AccessJwtVerifierDeps {
  /** The Access team domain, e.g. 'wandering-dust-4a62.cloudflareaccess.com'. */
  teamDomain: string;
  /** The intake Access application's AUD tag; the token's aud must name it. */
  audience: string;
  fetchFn?: typeof fetch;
  /** Epoch ms clock, injectable for tests. Defaults to Date.now. */
  now?: () => number;
  /** Certs endpoint override (tests); defaults to the team domain's /cdn-cgi/access/certs. */
  certsUrl?: string;
}

/**
 * Map a jose failure onto the failure taxonomy, mirroring
 * oidc.ts: key-lookup and certs-endpoint failures are
 * 'unknown-kid', time-validity failures are 'expired', claim
 * failures name their claim, and structural problems are
 * 'malformed'.
 */
function toAccessJwtError(error: unknown): AccessJwtError {
  if (error instanceof joseErrors.JWKSNoMatchingKey) {
    return new AccessJwtError('unknown-kid');
  }
  if (error instanceof joseErrors.JWKSTimeout) {
    return new AccessJwtError('unknown-kid');
  }
  if (error instanceof joseErrors.JWTExpired) {
    return new AccessJwtError('expired');
  }
  if (error instanceof joseErrors.JWTClaimValidationFailed) {
    if (error.claim === 'iss') return new AccessJwtError('issuer');
    if (error.claim === 'aud') return new AccessJwtError('audience');
    // nbf (and any residual exp claim failure): a time-validity
    // rejection, reported in the taxonomy's time bucket.
    if (error.claim === 'nbf' || error.claim === 'exp') {
      return new AccessJwtError('expired');
    }
    return new AccessJwtError('malformed');
  }
  if (error instanceof joseErrors.JWSSignatureVerificationFailed) {
    return new AccessJwtError('signature');
  }
  if (error instanceof joseErrors.JOSEError && error.message.includes('JSON Web Key Set')) {
    // The certs endpoint itself failed (non-200 or unparseable
    // body): no key could be established, the 'unknown-kid'
    // outcome.
    return new AccessJwtError('unknown-kid');
  }
  return new AccessJwtError('malformed');
}

export class AccessJwtVerifier {
  private readonly teamDomain: string;
  private readonly audience: string;
  private readonly now: () => number;
  private readonly getKey: ReturnType<typeof createRemoteJWKSet>;

  constructor(deps: AccessJwtVerifierDeps) {
    this.teamDomain = deps.teamDomain;
    this.audience = deps.audience;
    this.now = deps.now ?? Date.now;
    const certsUrl = deps.certsUrl ?? `https://${deps.teamDomain}/cdn-cgi/access/certs`;
    this.getKey = createRemoteJWKSet(new URL(certsUrl), {
      // On an unknown kid the certs are refetched exactly once
      // before giving up — jose's default 30s refetch cooldown
      // would skip that refetch, so it is pinned to 0; the JWKS
      // cache age keeps jose's 10-minute default. (Same contract
      // as the Pub/Sub verifier, oidc.ts.)
      cooldownDuration: 0,
      // The injected fetch is handed to jose as a bare function
      // value; jose invokes it as a plain call, never as a
      // method — workerd's fetch throws "Illegal invocation"
      // when its receiver is not the global object.
      ...(deps.fetchFn ? { [customFetch]: deps.fetchFn } : {}),
    });
  }

  /**
   * Verify one Cf-Access-Jwt-Assertion value. Resolves with the
   * token's claims on success; throws AccessJwtError on any
   * failure — missing, malformed, expired, wrong audience or
   * issuer, unknown key, or bad signature all refuse.
   */
  async verify(token: string | null): Promise<JWTPayload> {
    if (token === null || token === '') {
      throw new AccessJwtError('missing');
    }
    const parts = token.split('.');
    if (parts.length !== 3 || parts.some((part) => part === '')) {
      throw new AccessJwtError('malformed');
    }

    let header: { alg?: unknown; kid?: unknown };
    try {
      header = decodeProtectedHeader(token);
    } catch {
      throw new AccessJwtError('malformed');
    }
    // The algorithm is pinned to RS256 (here, and again in the
    // jwtVerify options below) and a key id must be present —
    // nothing about the algorithm is negotiated from token
    // contents.
    if (header.alg !== 'RS256' || typeof header.kid !== 'string') {
      throw new AccessJwtError('malformed');
    }

    let payload: JWTPayload;
    try {
      const result = await jwtVerify(token, this.getKey, {
        algorithms: ['RS256'],
        issuer: `https://${this.teamDomain}`,
        audience: this.audience,
        currentDate: new Date(this.now()),
      });
      payload = result.payload;
    } catch (error) {
      throw toAccessJwtError(error);
    }

    // jose enforces exp only when the claim is present; the
    // witness contract requires it. A token with no usable exp
    // is 'expired', exactly as the Pub/Sub verifier treats it.
    if (typeof payload.exp !== 'number' || payload.exp * 1000 <= this.now()) {
      throw new AccessJwtError('expired');
    }
    return payload;
  }
}
