// Gatekeeper service — the fleet's shared authentication
// machinery: device enrollment with Android key attestation,
// challenge/response, check-in verdicts, the global-password
// bypass, owner faces, and owner tickets.
//
// Extracted from services-fleet-hooks (fleet-hooks breakup Step 1,
// Dec 31, 2026): the Gatekeeper complex (plan legs B1–B6) moved to
// its own Worker in this repo, with NO data move — the gate store
// is the same Cloud SQL gk_documents table through the same
// GK_HYPERDRIVE config, and the Firestore faces read and write the
// same family-routines-app collections through the same
// google-bridge (gb-firebase / gb-integrity) path fleet-hooks
// uses. The old legs in fleet-hooks keep running untouched
// through the soak; the hooks.andrewlabresearchstudio.com
// /gatekeeper/* and /owner-ticket* routes move to this Worker
// only after the new home is verified end to end.
//
// Bindings (names only; secret values are deposited, never in
// this repo):
//   GK_HYPERDRIVE            (hyperdrive) — the fleet-config-
//                            gatekeeper config, re-bound here,
//                            not recreated; its connectionString
//                            carries the origin credentials, so
//                            no GK_SQL_* bindings exist (they
//                            are the code's test-rig fallback).
//   GK_STORE                 (plain text) — "sql", as live.
//   GK_CHECKIN_WINDOW_HOURS  (plain text) — "24", as live.
//   GB_FIREBASE_URL          (plain text) — gb-firebase base.
//   GB_FIREBASE_TOKEN        (secret) — gb-firebase bearer;
//                            home: Secret Manager
//                            gb-firebase-bearer (family-routines-
//                            app), pulled by the deposit
//                            machinery.
//   GB_INTEGRITY_URL         (plain text) — gb-integrity base.
//   GB_INTEGRITY_TOKEN       (secret) — gb-integrity bearer;
//                            home: Secret Manager
//                            gb-integrity-bearer (play-publisher-
//                            513614), pulled by the deposit
//                            machinery.
//   GATE_CLIENT_READER_SA_JSON (secret) — the bypass client-salt
//                            reader; home: Secret Manager
//                            (fleet-config-516603), pulled by
//                            the deposit machinery.
//   GATEKEEPER_SIGNER_SA_JSON (secret) — the KMS signer account
//                            (cert issuance). NOT deposited by
//                            this build: no deposit-machinery
//                            copy exists (its only home is the
//                            fleet-hooks Worker's write-only
//                            settings) — Andrew deposits it;
//                            until then /gatekeeper/enroll and
//                            /gatekeeper/sign-cert fail closed
//                            with sa_missing, and every other
//                            leg works.
//   GK_OWNER_TOKEN           (secret) — the Gatekeeper owner
//                            token (owner faces + admin
//                            backfill). NEW: created by Andrew;
//                            until deposited those faces fail
//                            closed as unconfigured. This is the
//                            deliberate untangling of the plan's
//                            coupling #7 (the owner faces used
//                            to borrow RUNNER_STATUS_TOKEN).
//   GK_INTERNAL_TOKEN        (secret) — gates the service-
//                            binding-only /internal/device-
//                            candidates leg used by fleet-hooks'
//                            gate-pass/gate-bind lookups. A new
//                            credential generated at this
//                            extraction's deploy time and
//                            deposited into both Workers by the
//                            deploy machinery (the CM_TOKEN_KEK
//                            generated-at-deploy precedent);
//                            rotate by regenerating and
//                            redepositing into both Workers.
//
// Every request is wrapped by fleetFetch, which records one
// structured event per request into the shared fleet_events
// collection — the same layer-1 event shape fleet-hooks emits —
// so this service's traffic stays visible on the fleet's event
// faces after the move.
//
// Code provenance: the sections below are verbatim copies of the
// corresponding sections of fleet-hooks' receiver/worker.js as of
// the extraction (the marked sections are byte-for-byte, markers
// included, so the receiver gatekeeper test suites drive the
// exact deployed decisions under plain node). The only adapted
// pieces are recordEventSafe (the Step 0 pattern: the same
// failure counted on a local health object instead of the
// fleet-hooks resilience isolate's counters) and
// rcStatusAuthorized (same name and contract so the B4 code is
// verbatim; it reads GK_OWNER_TOKEN instead of the runner
// controller's status token — see GK_OWNER_TOKEN above).

const PROJECT_ID = "family-routines-app";

const TENANT_CONFIG_COLLECTION = "bridge_config";

const TENANT_REGISTRY_DOC_ID = "tenant_registry";

const TENANT_REGISTRY_SEED = { tenant_id: "andrews-bridge", label: "Andrew's Bridge", owner_email: "fourpshot@gmail.com", users: ["fourpshot@gmail.com", "andrewhorowitz3@gmail.com"] };

const FIREBASE_ADMIN_SCOPE = "https://www.googleapis.com/auth/firebase";

const TOKEN_URL = "https://oauth2.googleapis.com/token";

const DATASTORE_SCOPE = "https://www.googleapis.com/auth/datastore";

const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";

const PLAY_INTEGRITY_SCOPE = "https://www.googleapis.com/auth/playintegrity";

const PLAY_PACKAGE = "com.andrewdhorowitz.bridge";

const APPS_WEB_CLIENT_ID = "826159679918-vqg2kd88n2tkchc2f2cfoofj1prgmtpa.apps.googleusercontent.com";

const FCM_SEND_URL = `https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`;

const FIRESTORE_BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)`;

const oauthCaches = {
  [DATASTORE_SCOPE]: { token: null, expiresAtMs: 0 },
  [FCM_SCOPE]: { token: null, expiresAtMs: 0 },
};

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function json(status, obj, extraHeaders) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", ...(extraHeaders || {}) },
  });
}

function storeError(cls, httpStatus) {
  const err = new Error(cls);
  err.cls = cls;
  if (httpStatus) err.httpStatus = httpStatus;
  return err;
}

// === GOOGLE BRIDGE BEGIN ===
// Class B keyless conversion (Dec 25, 2026; see
// google-bridge/README.md): three google-bridge Cloud Run services
// carry the service accounts that used to sit on this Worker as
// stored keys — gb-integrity (PLAY_INTEGRITY_SA_JSON), gb-firebase
// (FIREBASE_SERVICE_ACCOUNT_JSON), gb-homegraph
// (GOOGLE_HOME_SA_JSON). A consumer is in bridge mode exactly when
// BOTH of its bindings are present after trimming (a whitespace-only
// value counts as unconfigured, per the fleet input-trimming rule):
// the GB_*_URL plain-text binding and the GB_*_TOKEN secret. In
// bridge mode the helpers below rewrite that consumer's Google URLs
// to the bridge (same path, per-surface prefix) and getAccessToken /
// getHomeGraphToken return the bridge bearer as the "token"; the
// bridge substitutes a real token from its attached account and
// forwards the call. With the bindings absent, every path below is
// byte-identical to the pre-bridge behavior — the key path stays as
// the rollback until Andrew removes each key binding after its
// bridge proof.
const GB_SERVICE_BINDINGS = {
  integrity: ["GB_INTEGRITY_URL", "GB_INTEGRITY_TOKEN"],
  firebase: ["GB_FIREBASE_URL", "GB_FIREBASE_TOKEN"],
  homegraph: ["GB_HOMEGRAPH_URL", "GB_HOMEGRAPH_TOKEN"],
};

function gbTrimValue(v) {
  return typeof v === "string" ? v.trim() : "";
}

/** { base, token } for a bridge service, or null when unconfigured. */
function gbServiceConfig(env, service) {
  const names = GB_SERVICE_BINDINGS[service];
  if (!names || !env) return null;
  const base = gbTrimValue(env[names[0]]).replace(/\/+$/, "");
  const token = gbTrimValue(env[names[1]]);
  if (!base || !token) return null;
  return { base, token };
}

/**
 * Which bridge service serves an OAuth scope, or null when the scope
 * keeps its own credential (Gatekeeper KMS signer, runner Compute)
 * or is not a service-account scope at all. The GK_SM_SCOPE leg that
 * reaches getAccessToken is always the bypass SERVER route — the
 * client salt's reader credential never comes through here — so it
 * maps to gb-firebase like the other Firebase-account scopes.
 */
function gbScopeService(scope) {
  if (scope === PLAY_INTEGRITY_SCOPE) return "integrity";
  if (
    scope === DATASTORE_SCOPE ||
    scope === FCM_SCOPE ||
    scope === FIREBASE_ADMIN_SCOPE ||
    scope === REMOTE_CONFIG_SCOPE ||
    scope === GK_SM_SCOPE
  ) {
    return "firebase";
  }
  return null;
}

/**
 * Rewrite a Google API URL to its bridge form
 * (<bridge base><prefix><original path+query>), or return it
 * unchanged when the service is not configured.
 */
function gbRewriteUrl(env, service, prefix, googleUrl) {
  const cfg = gbServiceConfig(env, service);
  if (!cfg) return googleUrl;
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^/]+(\/.*)$/i.exec(googleUrl);
  if (!m) return googleUrl;
  return cfg.base + prefix + m[1];
}
// === GOOGLE BRIDGE END ===

function gbFirestoreBase(env) {
  return gbRewriteUrl(env, "firebase", "/firestore", FIRESTORE_BASE);
}

function gbFcmUrl(env) {
  return gbRewriteUrl(env, "firebase", "/fcm", FCM_SEND_URL);
}

function gbIntegrityUrl(env, pkg) {
  return gbRewriteUrl(
    env, "integrity", "/integrity",
    `https://playintegrity.googleapis.com/v1/${pkg}:decodeIntegrityToken`);
}

// ---------- Service-account OAuth (RS256 JWT -> OAuth2 token exchange) ----------

function b64urlEncode(bytes) {
  const arr = new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < arr.length; i++) s += String.fromCharCode(arr[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlText(text) {
  return b64urlEncode(new TextEncoder().encode(text));
}

function pemToDer(pem) {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  const bin = atob(body);
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
  return der;
}

async function getAccessToken(env, scope) {
  const useScope = scope || DATASTORE_SCOPE;
  // Class B bridge mode (see GOOGLE BRIDGE above): a configured
  // bridge serves this scope — the bearer is the token, and the URL
  // helpers route the call to the bridge. Checked BEFORE the token
  // cache so a cutover can never pair a cached Google token with a
  // bridge URL, or a bearer with a Google URL.
  const gbService = gbScopeService(useScope);
  if (gbService) {
    const gb = gbServiceConfig(env, gbService);
    if (gb) return gb.token;
  }
  const cache = oauthCaches[useScope] || (oauthCaches[useScope] = { token: null, expiresAtMs: 0 });
  if (cache.token && Date.now() < cache.expiresAtMs - 60000) {
    return cache.token;
  }
  // The Play Integrity scope is served by a different service account
  // (PLAY_INTEGRITY_SA_JSON, from the Play-linked Cloud project), the
  // Gatekeeper KMS scope by the dedicated signer account
  // (GATEKEEPER_SIGNER_SA_JSON, whose only grant is signing with the
  // Gatekeeper root key), and the Phase 5 runner controller's Compute
  // scope by its own account (RUNNER_GCP_SA_JSON, scoped to
  // start/stop/get on fleet-runner-1); the Gatekeeper bypass
  // Secret Manager scope uses the Firebase service account for
  // the server-side secrets (server salt + pepper), whose only
  // Secret Manager grants are per-secret roles on those secrets
  // themselves — the client salt is read from its own project
  // with the dedicated reader credential instead (see the
  // GATEKEEPER BYPASS section); every other scope uses the
  // Firebase service account as before.
  const saRaw =
    scope === PLAY_INTEGRITY_SCOPE
      ? env.PLAY_INTEGRITY_SA_JSON
      : scope === GK_KMS_SCOPE
        ? env.GATEKEEPER_SIGNER_SA_JSON
        : scope === RUNNER_COMPUTE_SCOPE
          ? env.RUNNER_GCP_SA_JSON
          : env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!saRaw) {
    throw storeError("sa_missing");
  }
  let sa;
  try {
    sa = JSON.parse(saRaw);
  } catch (_) {
    throw storeError("sa_parse_failed");
  }
  if (!sa.client_email || !sa.private_key) {
    throw storeError("sa_parse_failed");
  }

  let signingKey;
  try {
    signingKey = await crypto.subtle.importKey(
      "pkcs8",
      pemToDer(sa.private_key),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"]
    );
  } catch (_) {
    throw storeError("sa_key_import_failed");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64urlText(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64urlText(
    JSON.stringify({
      iss: sa.client_email,
      sub: sa.client_email,
      aud: TOKEN_URL,
      iat: nowSec,
      exp: nowSec + 3600,
      scope: useScope,
    })
  );
  const signingInput = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    signingKey,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${b64urlEncode(signature)}`;

  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=${encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion=${encodeURIComponent(assertion)}`,
  });
  if (!res.ok) {
    throw storeError("oauth_exchange_failed", res.status);
  }
  const data = await res.json();
  if (!data.access_token) {
    throw storeError("oauth_exchange_failed", res.status);
  }
  cache.token = data.access_token;
  cache.expiresAtMs = Date.now() + (data.expires_in || 3600) * 1000;
  return cache.token;
}

async function tokenOk(env, request, secretName) {
  const expected = env[secretName];
  if (!expected) return false;
  const auth = request.headers.get("Authorization") || "";
  const presented = auth.startsWith("Bearer ") ? auth.slice("Bearer ".length) : null;
  if (!presented) return false;
  const [presentedHash, expectedHash] = await Promise.all([
    sha256Hex(presented),
    sha256Hex(expected),
  ]);
  return presentedHash === expectedHash;
}

// === INTEGRITY VERIFY BEGIN ===
// Pure policy check over a decoded Play Integrity payload
// (tokenPayloadExternal). expected: { packageName, nonce, nowMs,
// maxAgeMs }. Returns { ok: true, tier: "strong" | "device" } or
// { ok: false, reason }. Policy (Andrew, Nov 7, 2026): the app must be
// Play-recognized under the expected package, the token must carry the
// relay-issued nonce and be fresh, and the device verdict must reach
// MEETS_STRONG_INTEGRITY — or MEETS_DEVICE_INTEGRITY as a logged
// fallback. Anything weaker or unverifiable fails closed.
function evaluateIntegrityVerdict(payload, expected) {
  if (!payload || typeof payload !== "object") {
    return { ok: false, reason: "payload_missing" };
  }
  const appIntegrity = payload.appIntegrity || {};
  const requestDetails = payload.requestDetails || {};
  const deviceIntegrity = payload.deviceIntegrity || {};
  // Decode a base64/base64url string to a binary string for byte
  // comparison (null when undecodable). Shared by the certificate
  // digest pin below and the nonce comparison.
  const b64ToBytesLoose = (s) => {
    try {
      const norm = String(s).replace(/-/g, "+").replace(/_/g, "/");
      return atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
    } catch (_) {
      return null;
    }
  };
  if (
    appIntegrity.packageName !== expected.packageName ||
    (requestDetails.requestPackageName &&
      requestDetails.requestPackageName !== expected.packageName)
  ) {
    return { ok: false, reason: "package_mismatch" };
  }
  if (appIntegrity.appRecognitionVerdict !== "PLAY_RECOGNIZED") {
    return { ok: false, reason: "app_not_recognized" };
  }
  // Signing-certificate pin (optional — enforced only when the
  // caller supplies expected.certificateSha256Digest): the payload's
  // appIntegrity.certificateSha256Digest list must contain the
  // pinned digest. Compared as decoded BYTES, like the nonce below,
  // so base64 spelling differences cannot fail a genuine app.
  // PLAY_RECOGNIZED already means Google matched the cert against
  // its own Play record; the pin additionally binds the enrollment
  // to the one cert the fleet expects, and fails closed if Google
  // ever reports a different one. Legs that do not pass the field
  // (Bridge / Home Helper / Family Board) are unchanged.
  if (expected.certificateSha256Digest) {
    const digests = Array.isArray(appIntegrity.certificateSha256Digest)
      ? appIntegrity.certificateSha256Digest
      : [];
    const wantBytes = b64ToBytesLoose(expected.certificateSha256Digest);
    const digestMatch =
      wantBytes !== null &&
      digests.some((d) => b64ToBytesLoose(d) === wantBytes);
    if (!digestMatch) {
      return { ok: false, reason: "cert_digest_mismatch" };
    }
  }
  // Compare nonce BYTES, not spellings: the server issues an unpadded
  // base64url nonce, while the value echoed in the verdict may use the
  // padded standard alphabet (observed live Nov 8, 2026: 43-char issued
  // vs 44-char echoed, decoded bytes identical). Byte equality preserves
  // the binding to this enrollment attempt; only the representation
  // differs.
  const nonceBytes = b64ToBytesLoose;
  const echoedNonce = requestDetails.nonce;
  const echoedBytes = echoedNonce ? nonceBytes(echoedNonce) : null;
  const expectedBytes = expected.nonce ? nonceBytes(expected.nonce) : null;
  const nonceMatch =
    !!echoedNonce &&
    (echoedNonce === expected.nonce ||
      (echoedBytes !== null && expectedBytes !== null && echoedBytes === expectedBytes));
  if (!nonceMatch) {
    return { ok: false, reason: "nonce_mismatch" };
  }
  const ts = Number(requestDetails.timestampMillis);
  if (!Number.isFinite(ts)) {
    return { ok: false, reason: "timestamp_missing" };
  }
  if (expected.nowMs - ts > expected.maxAgeMs) {
    return { ok: false, reason: "token_stale" };
  }
  if (ts - expected.nowMs > 60 * 1000) {
    return { ok: false, reason: "token_from_future" };
  }
  const verdicts = Array.isArray(deviceIntegrity.deviceRecognitionVerdict)
    ? deviceIntegrity.deviceRecognitionVerdict
    : [];
  if (verdicts.includes("MEETS_STRONG_INTEGRITY")) {
    return { ok: true, tier: "strong" };
  }
  if (verdicts.includes("MEETS_DEVICE_INTEGRITY")) {
    return { ok: true, tier: "device" };
  }
  return { ok: false, reason: "device_verdict_insufficient" };
}
// === INTEGRITY VERIFY END ===

async function decodeIntegrityToken(env, integrityToken, packageName) {
  const pkg = packageName || PLAY_PACKAGE;
  const token = await getAccessToken(env, PLAY_INTEGRITY_SCOPE);
  const res = await fetch(gbIntegrityUrl(env, pkg), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ integrity_token: integrityToken }),
    }
  );
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    // Diagnostic detail (2026-11-16, HH enrollment decode 403): Google's
    // error body names the exact cause — SERVICE_DISABLED (API not
    // enabled in the app's linked project) vs PERMISSION_DENIED (the
    // decode credential not authorized for that project) — and the two
    // have different fixes, so surface a bounded, sanitized form of the
    // status + message in the error class, which the callers pass
    // through as the failure reason the app displays. Google's error
    // body carries no secrets. Fail-closed is unchanged: the throw
    // still enrolls nothing.
    const gErr = (data && data.error) || {};
    const gStatus = typeof gErr.status === "string" ? gErr.status : "";
    const gMsg = typeof gErr.message === "string" ? gErr.message : "";
    const gDetail = [gStatus, gMsg]
      .filter(Boolean)
      .join(": ")
      .replace(/[^A-Za-z0-9 ._:,'"()@/-]/g, " ")
      .slice(0, 220);
    throw storeError(
      `integrity_decode_http_${res.status}${gDetail ? " — " + gDetail : ""}`,
      res.status
    );
  }
  return data && data.tokenPayloadExternal ? data.tokenPayloadExternal : null;
}

function normalizeTenantRegistry(doc) {
  const seed = TENANT_REGISTRY_SEED;
  if (!doc || typeof doc !== "object") {
    return { tenant_id: seed.tenant_id, label: seed.label, owner_email: seed.owner_email, users: seed.users.slice() };
  }
  const users = Array.isArray(doc.users)
    ? doc.users.map((u) => String(u).trim().toLowerCase()).filter(Boolean)
    : seed.users.slice();
  return {
    tenant_id: typeof doc.tenant_id === "string" && doc.tenant_id ? doc.tenant_id : seed.tenant_id,
    label: typeof doc.label === "string" && doc.label ? doc.label : seed.label,
    owner_email: typeof doc.owner_email === "string" && doc.owner_email ? doc.owner_email.trim().toLowerCase() : seed.owner_email,
    users: users.length ? users : seed.users.slice(),
  };
}

async function loadTenantRegistry(env) {
  try {
    const doc = await firestoreGetDoc(env, TENANT_CONFIG_COLLECTION, TENANT_REGISTRY_DOC_ID);
    if (doc) return normalizeTenantRegistry(doc);
  } catch (_) {
    // Registry read failure falls back to the seed; it must never
    // break a request path.
  }
  return normalizeTenantRegistry(null);
}

async function verifyGoogleIdToken(env, idToken, opts) {
  if (!idToken || typeof idToken !== "string") return null;
  if (opts && opts.acceptFirebaseWebToken === true) {
    const jwksVerified = await verifyFirebaseWebTokenJwks(idToken);
    if (jwksVerified) return jwksVerified;
  }
  try {
    const res = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken));
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    if (!data || typeof data.email !== "string" || !data.email) return null;
    if (data.email_verified !== "true" && data.email_verified !== true) return null;
    // Audience: the token must be minted for one of the fleet's web
    // clients — the board-link code flow's client (GOOGLE_OAUTH_CLIENT_ID)
    // or the private apps' sign-in client (APPS_WEB_CLIENT_ID). Any
    // other audience fails, exactly as before. Sole opt-in exception
    // (owner-ticket legs only, Dec 16, 2026): a Firebase web sign-in
    // token for the fleet project — see ownerTicketWebClaimsOk.
    const acceptedAud = [env && env.GOOGLE_OAUTH_CLIENT_ID, APPS_WEB_CLIENT_ID].filter(Boolean);
    const audOk =
      acceptedAud.includes(data.aud) ||
      (opts && opts.acceptFirebaseWebToken === true && ownerTicketWebClaimsOk(data));
    if (acceptedAud.length && !audOk) return null;
    return { email: data.email.trim().toLowerCase() };
  } catch (_) {
    return null;
  }
}

function fromFirestoreValue(v) {
  if (!v || typeof v !== "object") return null;
  if ("stringValue" in v) return v.stringValue;
  if ("booleanValue" in v) return v.booleanValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return v.doubleValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("nullValue" in v) return null;
  if ("arrayValue" in v) return (v.arrayValue.values || []).map(fromFirestoreValue);
  if ("mapValue" in v) {
    const o = {};
    for (const [k, val] of Object.entries(v.mapValue.fields || {})) {
      o[k] = fromFirestoreValue(val);
    }
    return o;
  }
  return null;
}

function docToObject(doc) {
  const o = {};
  for (const [k, v] of Object.entries((doc && doc.fields) || {})) {
    o[k] = fromFirestoreValue(v);
  }
  return o;
}

async function firestoreGetDoc(env, collection, id) {
  const token = await getAccessToken(env);
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}/${encodeURIComponent(id)}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (res.status === 404) return null;
  if (!res.ok) throw storeError(`firestore_get_http_${res.status}`, res.status);
  return docToObject(await res.json());
}

async function firestoreListDocs(env, collection, pageSize) {
  const token = await getAccessToken(env);
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}?pageSize=${pageSize || 100}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (!res.ok) throw storeError(`firestore_list_http_${res.status}`, res.status);
  const data = await res.json();
  return (data.documents || []).map(docToObject);
}

async function firestoreRunQuery(env, collection, query) {
  const token = await getAccessToken(env);
  const res = await fetch(`${gbFirestoreBase(env)}/documents:runQuery`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: collection }],
        ...(query || {}),
      },
    }),
  });
  if (!res.ok) throw storeError(`firestore_query_http_${res.status}`, res.status);
  const rows = await res.json();
  const docs = [];
  for (const row of rows || []) {
    if (row && row.document) docs.push(row.document);
  }
  return docs;
}

async function firestorePatchFields(env, collection, id, fieldsObj) {
  const token = await getAccessToken(env);
  const fields = {};
  for (const [k, v] of Object.entries(fieldsObj)) {
    if (v !== undefined) fields[k] = toFirestoreValue(v);
  }
  const mask = Object.keys(fields)
    .map((p) => `updateMask.fieldPaths=${encodeURIComponent(p)}`)
    .join("&");
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}/${encodeURIComponent(id)}?${mask}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ fields }),
    }
  );
  if (!res.ok) throw storeError(`firestore_patch_http_${res.status}`, res.status);
  return true;
}

async function firestoreCreateDoc(env, collection, fieldsObj) {
  const token = await getAccessToken(env);
  const fields = {};
  for (const [k, v] of Object.entries(fieldsObj)) {
    if (v !== undefined) fields[k] = toFirestoreValue(v);
  }
  const res = await fetch(`${gbFirestoreBase(env)}/documents/${collection}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ fields }),
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    throw storeError(`firestore_create_http_${res.status}`, res.status);
  }
  const name = data && data.name;
  return name ? name.split("/").pop() : null;
}

async function firestoreDeleteDoc(env, collection, id) {
  const token = await getAccessToken(env);
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}/${encodeURIComponent(id)}`,
    { method: "DELETE", headers: { Authorization: `Bearer ${token}` } }
  );
  if (res.status === 404) return false;
  if (!res.ok) throw storeError(`firestore_delete_http_${res.status}`, res.status);
  return true;
}

function toFirestoreValue(value) {
  if (value === null || value === undefined) return { nullValue: null };
  if (typeof value === "boolean") return { booleanValue: value };
  if (typeof value === "number") {
    if (Number.isInteger(value) && Number.isSafeInteger(value)) {
      return { integerValue: String(value) };
    }
    return { doubleValue: value };
  }
  if (typeof value === "string") return { stringValue: value };
  if (Array.isArray(value)) {
    return { arrayValue: { values: value.map(toFirestoreValue) } };
  }
  if (typeof value === "object") {
    const fields = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) fields[k] = toFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(value) };
}

// === PAIRING TICKET BEGIN ===
// Pairing rework (Dec 13, 2026, board item 813): the ticket flow's
// pure decisions. The model, in Andrew's terms: the 6-character
// code is a TICKET (device-code flow) — short-lived, human-typable,
// single-use, TLS only. The TV asks the Worker to generate a
// ticket against its own device ID; the already-signed-in phone
// claims the ticket as the account's stand-in (the phone is NOT
// pairing with the TV). The Worker generates the ticket AND the
// profile's encryption key server-side — no key ever comes from a
// client, which is the point of the rework: the legacy claim leg
// took the phone-generated key in the request body. Every claim
// attempt returns a transaction ID (UUID) and writes a transaction
// record tying ticket + claiming phone + TV + time together; the
// record outlives the ticket. A UUID alone grants nothing — it is
// layered over the ticket's time window and attempt burn, and the
// transaction document's ID (the UUID as the Firestore document
// name) is the uniqueness guarantee. Ticket termination states:
// claimed, expired (TTL), burned (failed-attempt limit), revoked
// (unpair). These functions decide; the legs in handleBoardProfiles
// do the storage I/O around them.

// Format 16 random bytes as a UUID (version 4, variant 1) — the
// claim transaction ID. Pure over the bytes it is handed.
function uuidFromRandomBytes(bytes) {
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    const v = bytes ? Number(bytes[i]) : 0;
    b[i] = Number.isFinite(v) ? v & 0xff : 0;
  }
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return (
    hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) +
    "-" + hex.slice(16, 20) + "-" + hex.slice(20)
  );
}

// A ticket is expired when its expiry is missing, unparseable, or
// past — the fail-closed reading the pairing legs have always used.
function ticketExpiredAt(doc, nowMs) {
  if (!doc || typeof doc.expires_at !== "string") return true;
  const t = Date.parse(doc.expires_at);
  return Number.isNaN(t) || t <= nowMs;
}

// Decide a ticket claim from the stored ticket document alone.
// Returns { outcome, reason_code, http_status, counts_attempt }:
// outcome "yes" only for a live pending ticket; every "no" carries
// a public reason code, and counts_attempt says whether the refusal
// counts toward the burn limit (a claim against an existing ticket
// that does not succeed counts, exactly as on the legacy leg; a
// burned ticket and an unknown code count nothing). A document
// that is not a ticket document (a legacy pairing, or no document
// at all) reads as no_such_ticket — the two flows never cross.
function ticketClaimDecision(doc, nowMs, maxAttempts) {
  if (!doc || doc.flow !== "ticket") {
    return { outcome: "no", reason_code: "no_such_ticket",
      http_status: 404, counts_attempt: false };
  }
  const attempts = Number.isInteger(doc.attempts) ? doc.attempts : 0;
  if (doc.status === "burned" || attempts >= maxAttempts) {
    return { outcome: "no", reason_code: "ticket_burned",
      http_status: 410, counts_attempt: false };
  }
  if (doc.status !== "pending") {
    return { outcome: "no", reason_code: "ticket_not_pending",
      http_status: 409, counts_attempt: true };
  }
  if (ticketExpiredAt(doc, nowMs)) {
    return { outcome: "no", reason_code: "ticket_expired",
      http_status: 410, counts_attempt: true };
  }
  return { outcome: "yes", reason_code: "claimed",
    http_status: 200, counts_attempt: false };
}

// Decide whether a ticket claim BODY is itself a refusal, before
// any key is generated or written. A client-supplied encryption
// key is never accepted on the ticket leg — its presence is a
// refusal (client_key_not_accepted), not a fallback. A body
// profile_key, when present, must be the presented key (the legacy
// claim's discipline). Returns null when the body is acceptable.
function ticketClaimBodyRejection(body, presentedKey) {
  if (!body || typeof body !== "object") return null;
  if (body.encryption_key_b64 !== undefined &&
      body.encryption_key_b64 !== null &&
      body.encryption_key_b64 !== "") {
    return { outcome: "no", reason_code: "client_key_not_accepted",
      http_status: 400, counts_attempt: true };
  }
  if (body.profile_key !== undefined &&
      (typeof body.profile_key !== "string" ||
       body.profile_key !== presentedKey)) {
    return { outcome: "no", reason_code: "bad_profile_key",
      http_status: 400, counts_attempt: true };
  }
  return null;
}

// What the TV's status poll may say about a ticket, and whether
// this poll is the one that delivers the transfer. The transfer
// rides exactly one poll: status claimed, not yet delivered, with
// a transfer object present. A pending ticket past its TTL reads
// "expired" without any write. Non-ticket documents return null.
function ticketStatusView(doc, nowMs) {
  if (!doc || doc.flow !== "ticket") return null;
  if (doc.status === "pending" && ticketExpiredAt(doc, nowMs)) {
    return { status: "expired", deliver_transfer: false };
  }
  const deliver = doc.status === "claimed" && doc.delivered !== true &&
    !!doc.transfer && typeof doc.transfer === "object" &&
    !Array.isArray(doc.transfer);
  return {
    status: typeof doc.status === "string" && doc.status
      ? doc.status : "pending",
    deliver_transfer: deliver,
  };
}

// Shape one claim transaction record. The projection names every
// field the record may carry — identifiers, device IDs, the
// outcome, and the time — so key material, ticket codes, and any
// other caller-supplied field can never reach the record, even if
// the caller's input object carries them.
function buildPairingTransactionRecord(input) {
  const src = input && typeof input === "object" ? input : {};
  const str = (v, max) =>
    (typeof v === "string" && v ? v.slice(0, max) : null);
  return {
    transaction_id: str(src.transaction_id, 64),
    ticket_id: str(src.ticket_id, 128),
    profile_id: str(src.profile_id, 128),
    phone_device_id: str(src.phone_device_id, 128),
    tv_device_id: str(src.tv_device_id, 128),
    outcome: ["yes", "no", "error"].includes(src.outcome)
      ? src.outcome : "error",
    reason_code: str(src.reason_code, 64) || "unknown",
    created_at: str(src.created_at, 40),
  };
}
// === PAIRING TICKET END ===

// === OWNER TICKET BEGIN ===
// Owner one-time tickets (Dec 16, 2026): the Invite Bridge owner
// path's replacement for the static owner code. The model: the
// owner page proves Andrew live (a Google ID token, verified by
// the legs below via the fleet's shared verifier) and the Worker
// mints a single-use ticket bound to the exact action payload —
// respondent, target, action string, group labels — hashed as
// payload_hash. The ticket rides the Google Form's owner-code
// field to the Invite Bridge processor, which redeems it here
// over the operator token; redemption burns the ticket in the
// same write that honors it. A leaked form response therefore
// replays nothing, and no standing secret sits in response data.
// These functions decide; the legs in handleOwnerTicket do the
// token verification and storage I/O around them.

// Canonicalize one owner-action payload and render the canonical
// string every side hashes: JSON with keys in exactly the order
// respondent, target, action, groups; no spaces; non-ASCII not
// escaped. Defensive by design — the page, the processor, and
// this Worker each build the payload from their own view of the
// same submission, so missing fields default to "" / [] and
// group labels are coerced to trimmed strings, deduplicated, and
// sorted lexicographically before they can reach the hash.
function ownerTicketCanonical(payload) {
  const src = payload && typeof payload === "object" ? payload : {};
  const email = (v) =>
    (typeof v === "string" ? v : "").trim().toLowerCase();
  const text = (v) => (typeof v === "string" ? v.trim() : "");
  const seen = new Set();
  const groups = [];
  for (const g of Array.isArray(src.groups) ? src.groups : []) {
    const s = text(g);
    if (s && !seen.has(s)) {
      seen.add(s);
      groups.push(s);
    }
  }
  groups.sort();
  return JSON.stringify({
    respondent: email(src.respondent),
    target: email(src.target),
    action: text(src.action),
    groups,
  });
}

// SHA-256 of a text's UTF-8 bytes, lowercase hex. Own copy inside
// the markers (the test harness extracts only this slice), same
// construction as the file's shared sha256Hex.
async function ownerTicketSha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(String(text == null ? "" : text))
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// A ticket string is "ot1." + 48 lowercase hex chars (24 random
// bytes). Anything else is not a ticket and is never looked up.
function ownerTicketFormatOk(ticket) {
  return typeof ticket === "string" && /^ot1\.[0-9a-f]{48}$/.test(ticket);
}

// Decide a mint from the verified sign-in identity alone: the
// verified email must be one of the tenant's owner identities
// (the registry's users, normalized the same way). Anything else
// is not_owner — a ticket is never minted for a stranger.
function ownerTicketMintDecision(verifiedEmail, ownerEmails) {
  const email =
    typeof verifiedEmail === "string"
      ? verifiedEmail.trim().toLowerCase()
      : "";
  const owners = (Array.isArray(ownerEmails) ? ownerEmails : []).map(
    (e) => (typeof e === "string" ? e.trim().toLowerCase() : "")
  );
  if (email && owners.includes(email)) return { ok: true };
  return { ok: false, error: "not_owner" };
}

// The mint leg has no Turnstile gate (Andrew, Dec 16, 2026):
// Turnstile is the private section's page-level gate only.
// The owner legs' one check is the re-done is-owner
// verification of the forced-fresh ID token above.

/**
 * Whether tokeninfo claims describe a Firebase WEB sign-in token
 * for the fleet's project: the private section's browser sign-in
 * mints ID tokens whose audience is the project id itself (not an
 * OAuth client), issued by the project's securetoken issuer. The
 * shared verifyGoogleIdToken audience list names OAuth clients
 * only, so these genuine owner tokens failed it (the same failure
 * class as the Nov 16, 2026 Home Helper note at
 * APPS_WEB_CLIENT_ID). Owner legs accept this shape through the
 * acceptFirebaseWebToken option; every other leg stays strict.
 */
function ownerTicketWebClaimsOk(data) {
  return (
    !!data &&
    data.aud === "family-routines-app" &&
    data.iss === "https://securetoken.google.com/family-routines-app"
  );
}

// --- Firebase web token verification (JWKS, RS256) ---
// The owner legs' primary verification for Firebase web sign-in
// tokens, mirroring the private section's proven verifyIdToken
// (web-private-section _worker.js): the token is verified locally
// against Google's securetoken JWKS instead of tokeninfo, whose
// claim shape for these tokens does not match what the shared
// verifier reads (genuine owner tokens answered bad_token through
// tokeninfo alone — live failure, Dec 16, 2026). Claims required,
// exactly the section gate's shape: iss is the project's
// securetoken issuer, aud is the project id, the token is live
// (exp in the future, iat not beyond a 300s clock skew), the email
// is present, and email_verified is the boolean true. Returns
// { email } with the email trimmed and lowercased, or null.

const FIREBASE_WEB_PROJECT_ID = "family-routines-app";
const FIREBASE_WEB_ISSUER =
  "https://securetoken.google.com/" + FIREBASE_WEB_PROJECT_ID;
const SECURETOKEN_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let securetokenJwksCache = { keys: null, until: 0 };

function ownerTicketB64urlDecodeBytes(part) {
  const b64 = String(part).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function ownerTicketB64urlDecodeText(part) {
  return new TextDecoder().decode(ownerTicketB64urlDecodeBytes(part));
}

async function getSecuretokenJwks(nowMs) {
  if (securetokenJwksCache.keys && securetokenJwksCache.until > nowMs) {
    return securetokenJwksCache.keys;
  }
  const resp = await fetch(SECURETOKEN_JWKS_URL);
  if (!resp.ok) throw new Error("jwks fetch failed");
  const data = await resp.json();
  let maxAge = 300;
  const cc = resp.headers.get("cache-control") || "";
  const m = cc.match(/max-age=(\d+)/);
  if (m) maxAge = Math.min(parseInt(m[1], 10), 3600);
  securetokenJwksCache = {
    keys: data.keys || [],
    until: nowMs + maxAge * 1000,
  };
  return securetokenJwksCache.keys;
}

async function verifyFirebaseWebTokenJwks(idToken, nowMs = Date.now()) {
  if (!idToken || typeof idToken !== "string") return null;
  const parts = idToken.split(".");
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(ownerTicketB64urlDecodeText(parts[0]));
    payload = JSON.parse(ownerTicketB64urlDecodeText(parts[1]));
  } catch (_) {
    return null;
  }
  if (!header || header.alg !== "RS256" || !header.kid) return null;
  if (!payload || payload.iss !== FIREBASE_WEB_ISSUER) return null;
  if (payload.aud !== FIREBASE_WEB_PROJECT_ID) return null;
  const nowSec = Math.floor(nowMs / 1000);
  if (!(payload.exp > nowSec)) return null;
  if (!(payload.iat <= nowSec + 300)) return null;
  let keys;
  try {
    keys = await getSecuretokenJwks(nowMs);
  } catch (_) {
    return null;
  }
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    // Unknown kid: the signing keys may have rotated — drop the
    // cache and refetch once before giving up.
    securetokenJwksCache = { keys: null, until: 0 };
    try {
      keys = await getSecuretokenJwks(nowMs);
    } catch (_) {
      return null;
    }
    jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;
  }
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const ok = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      ownerTicketB64urlDecodeBytes(parts[2]),
      new TextEncoder().encode(parts[0] + "." + parts[1])
    );
    if (!ok) return null;
  } catch (_) {
    return null;
  }
  const email =
    typeof payload.email === "string"
      ? payload.email.trim().toLowerCase()
      : "";
  if (!email || payload.email_verified !== true) return null;
  return { email };
}

// Decide a redemption from the stored ticket document alone.
// Checks run in a fixed order — not_found, used, expired,
// payload_mismatch — so the answer never depends on which field
// a caller got wrong first. A missing or unparseable expiry
// fails closed as expired. On ok the caller burns the ticket
// (used: true) in the same step that honors it.
function ownerTicketRedeemDecision(doc, presentedHash, nowMs) {
  if (!doc) return { ok: false, error: "not_found" };
  if (doc.used) return { ok: false, error: "used" };
  const expires = Number(doc.expires_ms);
  if (!Number.isFinite(expires) || expires <= nowMs) {
    return { ok: false, error: "expired" };
  }
  if (
    typeof presentedHash !== "string" ||
    !presentedHash ||
    doc.payload_hash !== presentedHash
  ) {
    return { ok: false, error: "payload_mismatch" };
  }
  return { ok: true, owner_email: doc.owner_email };
}
// === OWNER TICKET END ===

// === GATEKEEPER BEGIN ===
// Gatekeeper Phase 1 — pure section (spec: gatekeeper/SPEC.md).
// Everything between the GATEKEEPER BEGIN/END markers is pure:
// no env, no fetch, no Firestore — inputs in, decisions out, so
// receiver/gatekeeper_test.mjs can extract this block and run it
// under plain node. The impure glue (Firestore store, KMS call,
// HTTP handlers) lives outside the markers, below.
//
// What this implements:
//   §4 enrollment verification — the Android key-attestation
//      chain check (chain of X.509 certs anchored at a pinned
//      Google attestation root key, KeyDescription extension
//      parsed and checked), and the §4 app-integrity gate
//      decision (gkEnrollIntegrityDecision — the genuine-app
//      precondition, composed over the shared
//      evaluateIntegrityVerdict from the INTEGRITY VERIFY
//      section above; that function is the one cross-section
//      call, and the test extracts both sections together).
//   §5 certificate decisions — who may be issued a cert, the
//      payload shape, the 12-hour TTL.
//   §4/§5.1 status transitions — owner-gated activation,
//      revocation; a revoked pairing is over (re-enrollment is a
//      new enrollment, never a reactivation).
//
// Attestation verification approach (survey in the Phase 1 build
// report): no maintained JS library verifies Android key
// attestation in a Worker-shaped runtime — Google's reference
// verifier is Kotlin/JVM; the npm options are either ASN.1 schema
// packages without chain logic (@peculiar/asn1-android) or young,
// runtime-coupled verifiers. The verifier below therefore follows
// Google's reference semantics directly, with the @peculiar
// KeyDescription ASN.1 schema as the grammar reference. Recorded
// exit path: if the receiver ever gains a bundler, swap the
// hand-rolled DER/KeyDescription parser for @peculiar/asn1-android
// + @peculiar/x509 and keep every decision function unchanged.
//
// Anchor pins: Google's attestation roots, pinned by SPKI
// (subject public key) rather than by whole certificate — the
// anchor fact is the key. Source: Google's canonical roots file
// (android/keyattestation repo, roots.json — the same data served
// from android.googleapis.com/attestation/root), fetched
// 2026-12-17; each root's self-signature verified and its SPKI
// fingerprint cross-checked against independent tooling before
// pinning.
//   root 0: RSA-4096, subject serial f92009e853b6b045,
//           SPKI sha256 feb2ea7551ee316e… (full value in tests)
//   root 1: ECDSA P-384 "Key Attestation CA1",
//           SPKI sha256 3ee44512a1af2beb…
// Google's third current root (PQC "Key Attestation CA1",
// ML-DSA-87, Oct 2026) is deliberately NOT pinned: WebCrypto has
// no ML-DSA, so its signatures cannot be verified in this runtime
// at all, and a pin that cannot verify is decoration. No fleet
// device issues PQC attestation keys today; adding the pin is a
// one-line change when the runtime can verify it.

const GK_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
const GK_CERT_TTL_MS = 12 * 3600 * 1000;
const GK_CHALLENGE_TTL_MS = 10 * 60 * 1000;

// §4 app-integrity gate (Andrew's ruling, Dec 17, 2026): key
// attestation alone proves a hardware key, not WHICH app holds
// it — enrollment additionally requires a Play Integrity verdict
// naming the genuine It's Me app, so the authenticator itself is
// authenticated. GK_PLAY_PACKAGE is the app's real applicationId
// (apps-itsme app/build.gradle.kts; the fleet-convention name is
// a different, future identifier — see apps-itsme issue #49).
const GK_PLAY_PACKAGE = "com.andrewdhorowitz.me";
const GK_INTEGRITY_TOKEN_MAX_AGE_MS = 5 * 60 * 1000;
// It's Me's Play App Signing certificate SHA-256 digest, in the
// base64 form the Play Integrity payload returns in
// appIntegrity.certificateSha256Digest (Play Console shows hex
// colon-separated; convert hex -> bytes -> base64).
// Supplied by Andrew 2026-12-17 from Play Console -> It's Me ->
// Release -> Setup -> App signing: the "App signing key
// certificate" (Classical key) SHA-256 fingerprint
// CD:B0:10:34:...:C2:2D, converted hex -> bytes -> base64.
// (The upload-key digest on record from Nov 24, 2026 is a
// different key and is NOT this value.) If this were empty the
// gate would fail closed — every enrollment rejected with
// enroll_integrity_failed / cert_digest_unconfigured and nothing
// written to the registry. A second signer exists (the
// post-quantum key, E7:39:5C:85:...:91:95); the pin check matches
// against the list Google reports, so if a future rejection shows
// cert_digest_mismatch with that digest in cert_digests_seen, the
// pin extends to it.
const GK_PLAY_CERT_SHA256_DIGEST = "zbAQNJh1M+WPkToerrWw43lACNx6CjdL7QCMQahpwi0=";
// §4 enroll integrity, per-package (Dec 21, 2026 — generalizes
// the Dec 17 It's-Me-only gate above): the 0.1.6 gate front made
// /gatekeeper/enroll the mandatory first step for EVERY gated
// app, but the gate accepted only It's Me, and the front
// attaches an integrity token only for It's Me — so every
// regular app's first enrollment arrived tokenless and was
// rejected token_absent. The gate is now a table: each known
// gate package maps to its pinned Play App Signing digest (the
// base64 form the verdict carries) or to null — UNPINNED,
// meaning PLAY_RECOGNIZED alone binds the app to Google's Play
// record (the posture the Home Helper / Family Board legs
// already run). A package outside the table rejects
// package_not_recognized. It's Me's entry is the pinned
// constant above, so its behavior is unchanged. The org pins
// landed Dec 21, 2026 from Andrew's Play Console cert sweep —
// the classical SHA-256 digest (base64) of each app's Play App
// Signing key, the same form as It's Me's pin. Every entry
// is pinned today: the personal packages carry pins too
// (Dec 23, 2026 — the Dec 21 unpinned posture for them was
// superseded), and Family Board's org package is pinned now
// that its Play app exists, so the null / UNPINNED form
// survives only as a code path for a future entry. Routines
// Clarity's org package joined the table Dec 24, 2026,
// pinned from the Play App Signing certificate in the
// certificates download Andrew supplied that day. Status
// Board's org package
// (com.andrewdhorowitz.statusboard.org) was missing
// from the first cut of this table and was added with its pin
// in the same pass.
const GK_ENROLL_PACKAGE_TABLE = {
  [GK_PLAY_PACKAGE]: { certDigest: GK_PLAY_CERT_SHA256_DIGEST },
  "com.andrewlabresearchstudio.fleethub": { certDigest: "PboGoTAYg7RB1go8qVZJtEx0lm+GHLYdDIZvrLh51EU=" },
  "com.andrewdhorowitz.homehelper": { certDigest: "xglCvsOH2oVdOlFvIw1GKg1yddUI876Y34zqujcrlaU=" },
  "com.andrewlabresearchstudio.homehelper": { certDigest: "9eMDk7t5SbGmvZGu++N8SRlyTgZtf91Y7IwKl1z+TzI=" },
  "com.andrewdhorowitz.statusboard": { certDigest: "4GnHwDKH0ebWNssXV7lJbrardJJyHG0V7vJ67W+eegs=" },
  "com.andrewdhorowitz.statusboard.org": { certDigest: "J+hMmMgTlcf+9pgEF7iBSxSWc9BQIKgquxQxtwbAlCA=" },
  "com.andrewdhorowitz.quillsend": { certDigest: "ncLCiH6YADH/rrt7dFTR5+7e2vcAL/+rK7poWmXFGTo=" },
  "com.andrewdhorowitz.quillsend.priv": { certDigest: "oA5D6lc81cszWtuajwZbY0oYC+sjXrn4HV1LClw+hYA=" },
  "com.andrewdhorowitz.bridge": { certDigest: "5zLKg9WIaWte/YJZwbrekXwXCHJROwl3eavqTx3hxi4=" },
  "com.andrewdhorowitz.bridge.org": { certDigest: "h7zk4RAHI2aogMjhR75omno41OS98vn6alR9TPcibBk=" },
  "com.andrewlabresearchstudio.homeworkclarity": { certDigest: "ZHbTEOuNJ7isMkyR1CTR310QfeQfUF7vNqxAjcNNCqk=" },
  "com.andrewlabresearchstudio.familyboard": { certDigest: "rzDlhm4PfbhmKj/dYi4Jo1fL6YenIJJWLSPwWpKS5vA=" },
  "com.andrewdhorowitz.familyboard": { certDigest: "pHFb6dqcfpk8tn9e9mmwnnIIxAdTXXfFvrUWa537o7I=" },
  "com.andrewlabresearchstudio.routinesandstreaks": { certDigest: "PrJwtB6QOHeUGzyPkVpioZATPugB5HHNpvOQrzeBdQ4=" },
};
// The table entry for a package, or null when the package is
// not a known gate package.
function gkEnrollPackageEntry(packageName) {
  if (typeof packageName !== "string") return null;
  return Object.prototype.hasOwnProperty.call(GK_ENROLL_PACKAGE_TABLE, packageName)
    ? GK_ENROLL_PACKAGE_TABLE[packageName]
    : null;
}
// Legacy default (Dec 21, 2026): It's Me's current front sends
// an integrity token and NO package_name. A payload decoded
// under It's Me's package that names that package earns the
// legacy default; anything else earns nothing (the glue rejects
// package_absent), so a foreign token can never borrow it.
function gkEnrollLegacyPackage(payload) {
  const ai = (payload && payload.appIntegrity) || {};
  return ai.packageName === GK_PLAY_PACKAGE ? GK_PLAY_PACKAGE : null;
}
const GK_ROOT_SPKI_B64 = [
  // RSA-4096 root (f92009e853b6b045)
  "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdSSxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggjnar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGqC4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQoVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+OJtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/EgsTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRiigHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+MRPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9EaDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5UmAGMCAwEAAQ==",
  // ECDSA P-384 root (Key Attestation CA1)
  "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEI9ojcU7fPlsFCjxy6IRqzgeOoK0b+YsV9FPQywiyw8EQRTkJ9u3qwfnI4DGoSLlBqClTXJfgfCcZvs60FikNMHnu4fkRzObfgDkU2KNXezT9/RQ+XvNslxPHrHCowhGr",
];

// ---------- base64 helpers (pure; atob/btoa exist in Workers and node) ----------
function gkB64ToBytes(b64) {
  const s = atob(String(b64).replace(/\s+/g, ""));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function gkBytesToB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function gkBytesToHex(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
function gkBytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------- minimal DER reader ----------
// One TLV at `off`. Handles short/long lengths and the
// high-tag-number form (KeyMint authorization tags run past 30).
function gkDerRead(buf, off) {
  if (off >= buf.length) return null;
  const first = buf[off];
  const cls = first & 0xc0, constructed = !!(first & 0x20);
  let tagNum = first & 0x1f, p = off + 1;
  if (tagNum === 0x1f) {
    tagNum = 0;
    let b;
    do {
      if (p >= buf.length) return null;
      b = buf[p++];
      tagNum = tagNum * 128 + (b & 0x7f);
    } while (b & 0x80);
  }
  if (p >= buf.length) return null;
  let len = buf[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || p + n > buf.length) return null;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[p++];
  }
  if (p + len > buf.length) return null;
  return {
    cls, constructed, tagNum, headerLen: p - off, length: len,
    start: off, contentStart: p, contentEnd: p + len, end: p + len,
    raw: buf.subarray(off, p + len),
    content: buf.subarray(p, p + len),
  };
}
function gkDerChildren(node) {
  const out = [];
  let p = node.contentStart;
  const buf = node._buf;
  while (p < node.contentEnd) {
    const child = gkDerRead(buf, p);
    if (!child || child.end > node.contentEnd) return null;
    child._buf = buf;
    out.push(child);
    p = child.end;
  }
  return p === node.contentEnd ? out : null;
}
function gkDerTop(buf) {
  const top = gkDerRead(buf, 0);
  if (!top) return null;
  top._buf = buf;
  return top;
}
function gkDerIntValue(node) {
  // Small non-negative INTEGER (versions, enums, levels). Values
  // here are tiny; 6 content bytes is far beyond any of them.
  const c = node.content;
  if (!c.length || c.length > 6) return null;
  let v = 0;
  for (let i = 0; i < c.length; i++) v = v * 256 + c[i];
  return v;
}
function gkOidString(content) {
  if (!content.length) return "";
  const parts = [Math.floor(content[0] / 40), content[0] % 40];
  let v = 0;
  for (let i = 1; i < content.length; i++) {
    v = v * 128 + (content[i] & 0x7f);
    if (!(content[i] & 0x80)) { parts.push(v); v = 0; }
  }
  return parts.join(".");
}
function gkDerTimeMs(node) {
  const s = new TextDecoder().decode(node.content);
  let m;
  if ((m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
    const yy = +m[1];
    return Date.UTC(yy < 50 ? 2000 + yy : 1900 + yy, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  }
  if ((m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s))) {
    return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
  }
  return null;
}

// ---------- X.509 certificate (the fields attestation needs) ----------
function gkParseCertificate(der) {
  const top = gkDerTop(der);
  if (!top || top.tagNum !== 16 || !top.constructed) return { error: "cert_not_sequence" };
  const parts = gkDerChildren(top);
  if (!parts || parts.length !== 3) return { error: "cert_shape" };
  const [tbsNode, algNode, sigNode] = parts;
  const tbsKids = gkDerChildren(tbsNode);
  if (!tbsKids || tbsKids.length < 7) return { error: "tbs_shape" };
  let i = 0;
  if (tbsKids[0].cls === 0x80) i = 1; // [0] version
  const serialNode = tbsKids[i++];
  const validity = gkDerChildren(tbsKids[i + 2]);
  if (!validity || validity.length !== 2) return { error: "validity_shape" };
  const notBeforeMs = gkDerTimeMs(validity[0]);
  const notAfterMs = gkDerTimeMs(validity[1]);
  const spkiNode = tbsKids[i + 4];
  const spkiKids = gkDerChildren(spkiNode);
  if (!spkiKids || spkiKids.length !== 2) return { error: "spki_shape" };
  const spkiAlgKids = gkDerChildren(spkiKids[0]);
  if (!spkiAlgKids || !spkiAlgKids.length) return { error: "spki_alg_shape" };
  const outerAlgKids = gkDerChildren(algNode);
  if (!outerAlgKids || !outerAlgKids.length) return { error: "sig_alg_shape" };
  // Extensions: last TBS child, [3] wrapping a SEQUENCE of
  // SEQUENCE { oid, critical?, OCTET STRING }.
  const extensions = new Map();
  const last = tbsKids[tbsKids.length - 1];
  if (last.cls === 0x80 && last.tagNum === 3 && last.constructed) {
    const wrap = gkDerChildren(last);
    const seqKids = wrap && wrap.length === 1 ? gkDerChildren(wrap[0]) : null;
    if (seqKids) {
      for (const ext of seqKids) {
        const ek = gkDerChildren(ext);
        if (!ek || ek.length < 2) continue;
        const oid = gkOidString(ek[0].content);
        const valNode = ek[ek.length - 1];
        if (oid && valNode.tagNum === 4) extensions.set(oid, valNode.content);
      }
    }
  }
  const sigBits = sigNode.content;
  if (!sigBits.length || sigBits[0] !== 0) return { error: "sig_bits" };
  return {
    raw: der,
    tbsRaw: tbsNode.raw,
    serialHex: gkBytesToHex(serialNode.content).replace(/^0+(?=.)/, ""),
    notBeforeMs, notAfterMs,
    sigAlgOid: gkOidString(outerAlgKids[0].content),
    signature: sigBits.subarray(1),
    spkiDer: spkiNode.raw,
    spkiAlgOid: gkOidString(spkiAlgKids[0].content),
    spkiCurveOid: spkiAlgKids.length > 1 ? gkOidString(spkiAlgKids[1].content) : null,
    extensions,
  };
}

// ---------- signature verification (WebCrypto) ----------
const GK_SIG_ALGS = {
  "1.2.840.113549.1.1.11": { kind: "rsa", hash: "SHA-256" },
  "1.2.840.113549.1.1.12": { kind: "rsa", hash: "SHA-384" },
  "1.2.840.113549.1.1.13": { kind: "rsa", hash: "SHA-512" },
  "1.2.840.10045.4.3.2": { kind: "ec", hash: "SHA-256", curve: "P-256" },
  "1.2.840.10045.4.3.3": { kind: "ec", hash: "SHA-384", curve: "P-384" },
  "1.2.840.10045.4.3.4": { kind: "ec", hash: "SHA-512", curve: "P-521" },
};
const GK_CURVE_OIDS = {
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521",
};
function gkEcdsaDerToRaw(derSig, partLen) {
  const top = gkDerTop(derSig);
  if (!top || top.tagNum !== 16) return null;
  const kids = gkDerChildren(top);
  if (!kids || kids.length !== 2) return null;
  const out = new Uint8Array(partLen * 2);
  for (let k = 0; k < 2; k++) {
    let c = kids[k].content;
    while (c.length > 1 && c[0] === 0) c = c.subarray(1);
    if (c.length > partLen) return null;
    out.set(c, k * partLen + (partLen - c.length));
  }
  return out;
}
async function gkImportSpki(spkiDer, algOid, curveOid, hashName = "SHA-256") {
  if (algOid === "1.2.840.113549.1.1.1") {
    return crypto.subtle.importKey(
      "spki", spkiDer, { name: "RSASSA-PKCS1-v1_5", hash: hashName }, false, ["verify"]);
  }
  if (algOid === "1.2.840.10045.2.1") {
    const namedCurve = GK_CURVE_OIDS[curveOid];
    if (!namedCurve) return null;
    return crypto.subtle.importKey("spki", spkiDer, { name: "ECDSA", namedCurve }, false, ["verify"]);
  }
  return null;
}
async function gkVerifySignature(childCert, issuerSpkiDer, issuerAlgOid, issuerCurveOid) {
  const spec = GK_SIG_ALGS[childCert.sigAlgOid];
  if (!spec) return false;
  const key = await gkImportSpki(issuerSpkiDer, issuerAlgOid, issuerCurveOid, spec.hash);
  if (!key) return false;
  if (spec.kind === "rsa") {
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, childCert.signature, childCert.tbsRaw);
  }
  const issuerCurve = GK_CURVE_OIDS[issuerCurveOid] || spec.curve;
  const partLen = { "P-256": 32, "P-384": 48, "P-521": 66 }[issuerCurve];
  const raw = gkEcdsaDerToRaw(childCert.signature, partLen);
  if (!raw) return false;
  return crypto.subtle.verify({ name: "ECDSA", hash: spec.hash }, key, raw, childCert.tbsRaw);
}

// ---------- KeyDescription (the attestation extension) ----------
// Grammar per AOSP Keymaster/KeyMint (the @peculiar/asn1-android
// schema is the same grammar):
//   KeyDescription ::= SEQUENCE {
//     attestationVersion INTEGER, attestationSecurityLevel ENUM,
//     keymaster/keyMintVersion INTEGER,
//     keymaster/keyMintSecurityLevel ENUM,
//     attestationChallenge OCTET STRING, uniqueId OCTET STRING,
//     softwareEnforced AuthorizationList,
//     teeEnforced/hardwareEnforced AuthorizationList }
//   AuthorizationList ::= SEQUENCE OF [tag] value — each entry is
//   context-constructed with the tag number, wrapping the value.
// Tags checked below (KeyMint Tag enum):
//   1 PURPOSE (SET OF INT), 2 ALGORITHM, 5 DIGEST (SET OF INT),
//   503 NO_AUTH_REQUIRED (NULL), 504 USER_AUTH_TYPE,
//   505 AUTH_TIMEOUT (seconds),
//   704 ROOT_OF_TRUST (SEQUENCE), 705 OS_VERSION, 706 OS_PATCHLEVEL.
// KeyMint enums: Algorithm EC=3; Digest SHA-256=4;
// SecurityLevel SOFTWARE=0, TEE=1, STRONGBOX=2;
// VerifiedBootState Verified=0.
function gkParseAuthList(node) {
  const kids = gkDerChildren(node);
  if (!kids) return null;
  const map = new Map();
  for (const entry of kids) {
    if (entry.cls !== 0x80) return null;
    const inner = gkDerChildren(entry);
    if (!inner || inner.length !== 1) return null;
    map.set(entry.tagNum, inner[0]);
  }
  return map;
}
function gkAuthInt(authMap, tag) {
  const n = authMap && authMap.get(tag);
  return n ? gkDerIntValue(n) : null;
}
function gkAuthIntSet(authMap, tag) {
  const n = authMap && authMap.get(tag);
  if (!n) return null;
  const kids = gkDerChildren(n);
  if (!kids) return null;
  const out = [];
  for (const k of kids) {
    const v = gkDerIntValue(k);
    if (v === null) return null;
    out.push(v);
  }
  return out;
}
function gkParseKeyDescription(derBytes) {
  const top = gkDerTop(derBytes);
  if (!top || top.tagNum !== 16 || !top.constructed) return { error: "kd_not_sequence" };
  const f = gkDerChildren(top);
  if (!f || f.length !== 8) return { error: "kd_shape" };
  const softwareEnforced = gkParseAuthList(f[6]);
  const teeEnforced = gkParseAuthList(f[7]);
  if (!softwareEnforced || !teeEnforced) return { error: "kd_authlist_shape" };
  let rootOfTrust = null;
  const rotNode = teeEnforced.get(704) || softwareEnforced.get(704);
  if (rotNode) {
    const rk = gkDerChildren(rotNode);
    if (rk && rk.length >= 3) {
      rootOfTrust = {
        deviceLocked: rk[1].content.length ? rk[1].content[0] !== 0 : null,
        verifiedBootState: gkDerIntValue(rk[2]),
      };
    }
  }
  const allAuth = new Map([...softwareEnforced, ...teeEnforced]);
  return {
    attestationVersion: gkDerIntValue(f[0]),
    attestationSecurityLevel: gkDerIntValue(f[1]),
    keyVersion: gkDerIntValue(f[2]),
    keySecurityLevel: gkDerIntValue(f[3]),
    challenge: f[4].content,
    softwareEnforced, teeEnforced,
    algorithm: gkAuthInt(teeEnforced, 2) ?? gkAuthInt(softwareEnforced, 2),
    purposes: gkAuthIntSet(teeEnforced, 1) || gkAuthIntSet(softwareEnforced, 1),
    digests: gkAuthIntSet(teeEnforced, 5) || gkAuthIntSet(softwareEnforced, 5) || [],
    noAuthRequired:
      softwareEnforced.has(503) || teeEnforced.has(503),
    userAuthType:
      gkAuthInt(teeEnforced, 504) ?? gkAuthInt(softwareEnforced, 504),
    authTimeout:
      gkAuthInt(teeEnforced, 505) ?? gkAuthInt(softwareEnforced, 505),
    osVersion: gkAuthInt(allAuth, 705),
    osPatchLevel: gkAuthInt(allAuth, 706),
    rootOfTrust,
  };
}

// ---------- §4 step 3: verify an attestation chain ----------
// chainDers: leaf first, root last (the order Android returns).
// opts: { challengeBytes, nowMs, rootSpkiDers (array of Uint8Array;
// production passes the pinned GK_ROOT_SPKI_B64 keys, tests pass
// fixture roots), revokedSerials (Set of lowercase hex serials, or
// null when the revocation list could not be fetched — recorded
// in the verdict, not a rejection: owner activation is the human
// gate, and §7's no-false-negatives posture starts here).
// Returns { ok, level, verdict } — verdict is the object stored
// (as JSON) in the registry's attestation_verdict.
async function gkVerifyAttestationChain(chainDers, opts) {
  const verdict = { result: "rejected" };
  const fail = (reason, detail) => {
    verdict.reason = reason;
    if (detail) verdict.detail = detail;
    return { ok: false, verdict };
  };
  if (!Array.isArray(chainDers) || chainDers.length < 2 || chainDers.length > 10) {
    return fail("chain_length");
  }
  const certs = [];
  for (const der of chainDers) {
    const c = gkParseCertificate(der);
    if (c.error) return fail("cert_parse", c.error);
    certs.push(c);
  }
  for (const c of certs) {
    if (c.notBeforeMs === null || c.notAfterMs === null ||
        opts.nowMs < c.notBeforeMs || opts.nowMs > c.notAfterMs) {
      return fail("cert_validity", c.serialHex);
    }
  }
  // Signatures: each cert signed by the next; the last cert is
  // anchored when it IS a pinned root (SPKI byte-equal + self-
  // signature verifies) or was ISSUED by one (signature verifies
  // under a pinned root key).
  for (let k = 0; k + 1 < certs.length; k++) {
    const ok = await gkVerifySignature(
      certs[k], certs[k + 1].spkiDer, certs[k + 1].spkiAlgOid, certs[k + 1].spkiCurveOid);
    if (!ok) return fail("chain_signature", String(k));
  }
  const last = certs[certs.length - 1];
  const rootSpkis = opts.rootSpkiDers || [];
  let anchored = false;
  for (const rootSpki of rootSpkis) {
    if (gkBytesEqual(last.spkiDer, rootSpki)) {
      anchored = await gkVerifySignature(last, last.spkiDer, last.spkiAlgOid, last.spkiCurveOid);
      break;
    }
  }
  if (!anchored) {
    for (const rootSpki of rootSpkis) {
      // The pinned roots are RSA-4096 and EC P-384; try both key
      // shapes against the last cert's signature algorithm.
      for (const shape of [
        { alg: "1.2.840.113549.1.1.1", curve: null },
        { alg: "1.2.840.10045.2.1", curve: "1.3.132.0.34" },
      ]) {
        try {
          if (await gkVerifySignature(last, rootSpki, shape.alg, shape.curve)) {
            anchored = true;
            break;
          }
        } catch (e) { /* wrong key shape for this signature */ }
      }
      if (anchored) break;
    }
  }
  if (!anchored) return fail("chain_unanchored");
  // Revocation (Google's published status list). Unfetchable is
  // recorded, not fatal — see the header note on opts.
  if (opts.revokedSerials) {
    for (const c of certs) {
      if (opts.revokedSerials.has(c.serialHex.toLowerCase())) {
        return fail("cert_revoked", c.serialHex);
      }
    }
    verdict.revocationChecked = true;
  } else {
    verdict.revocationChecked = false;
  }
  // The leaf carries the KeyDescription.
  const kdBytes = certs[0].extensions.get(GK_ATTESTATION_OID);
  if (!kdBytes) return fail("no_attestation_extension");
  const kd = gkParseKeyDescription(kdBytes);
  if (kd.error) return fail("key_description_parse", kd.error);
  if (!gkBytesEqual(kd.challenge, opts.challengeBytes)) {
    return fail("challenge_mismatch");
  }
  if (kd.attestationSecurityLevel !== 1 && kd.attestationSecurityLevel !== 2) {
    return fail("attestation_level_software", String(kd.attestationSecurityLevel));
  }
  if (kd.keySecurityLevel !== 1 && kd.keySecurityLevel !== 2) {
    return fail("key_level_software", String(kd.keySecurityLevel));
  }
  if (kd.algorithm !== 3) return fail("key_algorithm", String(kd.algorithm));
  if (!kd.digests.includes(4)) return fail("key_digest_no_sha256");
  // §4 step 2's user-auth-required window key (Andrew's ruling,
  // Dec 17, 2026): NO_AUTH_REQUIRED in either list means the key
  // needs no auth at all — reject. USER_AUTH_TYPE (504) is present
  // on every auth-required key on this KeyMint (enrollment
  // attempts 1–3), so it is no longer rejected for presence: it
  // is REQUIRED, and its value must have the biometric bit set
  // (KeyMint HW_AUTH bitmask: biometric = 1<<1 = 2; a
  // password-only value such as 1 fails). AUTH_TIMEOUT (505) is
  // the validity duration — it must be present and exactly 900,
  // the 15-minute session window (§6).
  if (kd.noAuthRequired) return fail("key_no_auth_required_flag");
  if (kd.userAuthType === null || kd.userAuthType === undefined ||
      (kd.userAuthType & 2) === 0) {
    return fail("key_user_auth_type_invalid", String(kd.userAuthType));
  }
  if (kd.authTimeout !== 900) {
    return fail("key_auth_timeout_invalid", String(kd.authTimeout));
  }
  verdict.result = "ok";
  verdict.attestationSecurityLevel = kd.attestationSecurityLevel;
  verdict.keySecurityLevel = kd.keySecurityLevel;
  verdict.keyVersion = kd.keyVersion;
  verdict.attestationVersion = kd.attestationVersion;
  verdict.algorithm = kd.algorithm;
  verdict.userAuthType = kd.userAuthType;
  verdict.authTimeout = kd.authTimeout;
  verdict.digests = kd.digests;
  verdict.purposes = kd.purposes;
  verdict.osVersion = kd.osVersion;
  verdict.osPatchLevel = kd.osPatchLevel;
  if (kd.rootOfTrust) {
    verdict.deviceLocked = kd.rootOfTrust.deviceLocked;
    verdict.verifiedBootState = kd.rootOfTrust.verifiedBootState;
  }
  verdict.leafSerial = certs[0].serialHex;
  verdict.chainLength = certs.length;
  return {
    ok: true,
    level: kd.keySecurityLevel === 2 ? "STRONGBOX" : "TEE",
    verdict,
    leafSpkiDer: certs[0].spkiDer,
    leafSerialHex: certs[0].serialHex,
  };
}

// ---------- §5 certificate decisions ----------
function gkDeviceVerdictOk(device) {
  if (!device || typeof device.attestation_verdict !== "string") return false;
  try {
    return JSON.parse(device.attestation_verdict).result === "ok";
  } catch (e) {
    return false;
  }
}
// May this device be issued a certificate right now? (§5: status
// ACTIVE, attestation verdict ok. Revocation bites here — and at
// status — never retroactively: an issued cert lives out its 12h.)
// §4 app-integrity gate — the pure decision. The impure glue
// (gkCheckEnrollIntegrity) fetches/decodes the token and hands
// the outcome here; every failure is enroll_integrity_failed
// with a reason, and a failure means the device is NOT written
// to the registry — not even as PENDING. The token binds to
// THIS enrollment by its nonce: the client requests the token
// against the same single-use "attest" challenge the key is
// generated against, so one challenge ties the key attestation
// and the app verdict to the same attempt (the fleet's other
// legs bind to a server-issued nonce the same way). Fail closed
// at every step, mirroring the retired checkEnrollmentIntegrity: no token,
// no decoder credential, no pinned cert digest, a failed
// decode, or a weak verdict all reject.
// Per-package (Dec 21, 2026): the verdict is evaluated against
// the REQUEST's package (input.packageName, resolved by the
// glue — the request's own validated value or the legacy It's
// Me default), never a server constant. input.packageKnown is
// the glue's table lookup; input.packageAbsent marks a token
// that arrived with no package name and did not earn the
// legacy default. The cert pin binds only for a pinned table
// entry (input.certPinRequired): a pinned entry with an empty
// digest still fails closed (cert_digest_unconfigured), while
// an unpinned entry skips the digest check entirely —
// PLAY_RECOGNIZED is its binding, as on the other fleet legs.
function gkEnrollIntegrityDecision(input) {
  const fail = (reason, diag) => ({
    ok: false,
    error: "enroll_integrity_failed",
    reason,
    diag: diag || {},
  });
  if (!input || !input.tokenPresent) return fail("token_absent");
  const pkg =
    typeof input.packageName === "string" && input.packageName
      ? input.packageName
      : GK_PLAY_PACKAGE;
  if (input.packageAbsent) {
    return fail("package_absent", { requested_package: null });
  }
  if (input.packageKnown === false) {
    return fail("package_not_recognized", { requested_package: pkg });
  }
  if (!input.saConfigured) return fail("sa_secret_absent");
  const pinRequired =
    input.certPinRequired !== undefined
      ? !!input.certPinRequired
      : typeof input.certDigest === "string";
  if (pinRequired && !input.certDigest) {
    return fail("cert_digest_unconfigured");
  }
  if (input.decodeErrorCls) return fail(input.decodeErrorCls);
  if (!input.payload) return fail("payload_missing");
  const expected = {
    packageName: pkg,
    nonce: input.challengeNonce,
    nowMs: input.nowMs,
    maxAgeMs: GK_INTEGRITY_TOKEN_MAX_AGE_MS,
  };
  if (pinRequired) expected.certificateSha256Digest = input.certDigest;
  const verdict = evaluateIntegrityVerdict(input.payload, expected);
  if (!verdict.ok) {
    const rd = input.payload.requestDetails || {};
    const ai = input.payload.appIntegrity || {};
    const di = input.payload.deviceIntegrity || {};
    const tsNum = Number(rd.timestampMillis);
    return fail(verdict.reason, {
      requested_package: pkg,
      app_recognition: ai.appRecognitionVerdict || null,
      device_verdicts: Array.isArray(di.deviceRecognitionVerdict)
        ? di.deviceRecognitionVerdict
        : [],
      package_seen: ai.packageName || null,
      request_package_seen: rd.requestPackageName || null,
      cert_digests_seen: Array.isArray(ai.certificateSha256Digest)
        ? ai.certificateSha256Digest
        : [],
      token_age_ms: Number.isFinite(tsNum) ? input.nowMs - tsNum : null,
      nonce_present: !!rd.nonce,
    });
  }
  return { ok: true, tier: verdict.tier, packageName: pkg, certPinned: pinRequired };
}

function gkSignCertDecision(device) {
  if (!device) return { ok: false, error: "device_unknown" };
  if (device.status === "PENDING") return { ok: false, error: "device_pending" };
  if (device.status === "REVOKED") return { ok: false, error: "device_revoked" };
  if (device.status !== "ACTIVE") return { ok: false, error: "device_status" };
  if (!gkDeviceVerdictOk(device)) return { ok: false, error: "device_unverified" };
  return { ok: true };
}
function gkCertTimes(nowMs) {
  const iat = Math.floor(nowMs / 1000);
  return { iat, exp: iat + GK_CERT_TTL_MS / 1000 };
}
// §4 authenticator role (Andrew's ruling, Dec 17, 2026): a device
// may REQUEST a role at enrollment — the closed set below is the
// only requestable value — but a request grants nothing. The
// grant is the owner's activation act (gkTransitionDecision), and
// only a granted role ever reaches a certificate (§5 role claim)
// or counts anywhere else. requested_role / granted_role stay
// separate fields on the record for exactly that reason.
// The decision validates the VALUE only (SPEC §4: the closed
// set is the only requestable value, and "an unrecognized
// requested value rejects the enrollment outright"). A
// recognized ask never rejects: the ask grants nothing, and
// which asks may take effect is settled at storage time by
// gkStoredRequestedRole below, on the integrity-VALIDATED
// package — never on the claimed one.
const GK_REQUESTABLE_ROLES = ["authenticator"];
function gkRequestedRoleDecision(raw) {
  if (raw === undefined || raw === null) return { ok: true, role: null };
  if (typeof raw === "string" && GK_REQUESTABLE_ROLES.includes(raw)) {
    return { ok: true, role: raw };
  }
  return { ok: false, error: "bad_requested_role" };
}
// The role an enrollment may have STORED on its record (SPEC
// §4: "The Gatekeeper app (It's Me) enrolls requesting
// authenticator; other devices enroll ordinary"). Only It's
// Me's ask is a real ask: an authenticator ask validated under
// any other package — the gate 0.1.9 front sent it from EVERY
// app — is recorded as an ordinary enrollment (null), never as
// a request. That is what keeps the pairing of properties the
// spec wants: a legacy front's enrollment is never refused for
// asking (the ask grants nothing and the enrollment is the
// owner's to activate), and activation — which grants the
// stored ask verbatim (gkTransitionDecision) — can never
// confer the authenticator role on a non-It's-Me record. An
// unvalidated (null) package fails closed to ordinary too:
// the legacy It's Me front names no package, but the integrity
// gate resolves its validated package to It's Me's before this
// runs, so no genuine It's Me ask is lost.
function gkStoredRequestedRole(role, validatedPackage) {
  if (role !== "authenticator") return null;
  return validatedPackage === GK_PLAY_PACKAGE ? "authenticator" : null;
}
// The two role fields of a stored device record, shaped for the
// owner-facing surfaces (list row, status): the stored string, or
// null when the field was never set. Roles only — never key
// material or verdict JSON.
function gkRoleFields(device) {
  const text = (v) => (typeof v === "string" && v ? v : null);
  if (!device || typeof device !== "object") {
    return { requested_role: null, granted_role: null };
  }
  return {
    requested_role: text(device.requested_role),
    granted_role: text(device.granted_role),
  };
}
// The role a §14.9 check-in row records: the role the
// check-in call declares, server-clamped EXACTLY as at
// enrollment. A role presented on the call runs the same
// closed-set validation (gkRequestedRoleDecision) and the
// same stored-role clamp (gkStoredRequestedRole) the enroll
// leg applies — only It's Me's authenticator ask survives,
// under It's Me's package only. A presented value that does
// not validate, or that the clamp reduces, never rejects
// the check-in (the field is descriptive on this leg, unlike
// enroll where a bad role refuses the enrollment): the row
// falls back to the device record's stored requested_role,
// which enrollment already clamped when it was stored. No
// declaration anywhere reads as null — an ordinary device.
function gkCheckinRoleForRow(presentedRaw, packageName, device) {
  const decision = gkRequestedRoleDecision(presentedRaw);
  if (decision.ok && decision.role) {
    return gkStoredRequestedRole(decision.role, packageName);
  }
  const stored =
    device && typeof device === "object" ? device.requested_role : null;
  return typeof stored === "string" && stored ? stored : null;
}
// Optional requester_email at enrollment: the address of the
// person requesting the device, when the enrolling client supplies
// one. Loose validation ONLY — a string whose trimmed form
// contains "@" and is of sane length (<= 254) is kept trimmed;
// anything else (absent, non-string, malformed, overlong) drops
// silently to null and must never reject or alter the enrollment
// outcome, unlike requested_role above.
function gkRequesterEmail(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 254 || !trimmed.includes("@")) return null;
  return trimmed;
}
// The requester_email field of a stored device record, shaped for
// the owner device-list surface ONLY (never /gatekeeper/status or
// cert payloads): the stored value, or null when never set.
function gkRequesterEmailField(device) {
  if (!device || typeof device !== "object") {
    return { requester_email: null };
  }
  return { requester_email: gkRequesterEmail(device.requester_email) };
}
// §5.1 supersede-on-activate identity (Andrew's ruling,
// Dec 17, 2026, as amended by his follow-up the same night).
// Nothing else on an enrollment record survives a re-enrollment:
// the device key is freshly generated every time (by design),
// the device name is free text, the attestation chain describes
// the new key, and Play Integrity carries no device identifier.
// The stable signal is client-supplied at enroll: device_uid,
// the lowercase hex SHA-256 of the device's ANDROID_ID, hashed
// on the phone (the raw id never leaves it; reading it needs no
// permission). ANDROID_ID is scoped per signing key + device +
// user, so the hash is stable for the same app on the same
// device across Gatekeeper re-enrollments, reinstall, and data
// clear — and changes on factory reset AND on a signing-key
// change (the scoping cuts both ways; the earlier wording of
// this comment claimed factory reset only, which the Dec 18,
// 2026 assumption audit, F10 / board 871, showed was wrong).
// After a factory reset the old record is the owner's to
// revoke by hand (the pre-existing path); after a signing-key
// change the App Set ID group signal links the lineage
// instead (gkLineageMatch). (An earlier draft of this change
// used a hash of the app's Bridge root public key; Andrew
// chose ANDROID_ID — it is the device's own app-scoped
// identifier, independent of any key the app manages.) The
// lineage match key is package identity plus a same-device
// signal (gkLineageMatch): package_name is stored from the
// server's own pinned package constant at enroll, never from
// client input.
// Shape validation is strict (exactly 64 lowercase hex chars);
// anything else drops silently to null and simply never
// matches, never a rejection.
function gkDeviceUid(raw) {
  if (typeof raw !== "string") return null;
  return /^[0-9a-f]{64}$/.test(raw) ? raw : null;
}
// The device_uid field of a stored device record, shaped for
// the owner device-list surface ONLY (never /gatekeeper/status
// or cert payloads): the stored value, or null when never set.
// It is a one-way hash of the device's ANDROID_ID — it names
// the device+app for the owner's eye (and is the §5.1 supersede
// match key) but cannot be reversed to the raw id.
function gkDeviceUidField(device) {
  if (!device || typeof device !== "object") {
    return { device_uid: null };
  }
  return { device_uid: gkDeviceUid(device.device_uid) };
}
// Board 877 composite device fingerprint (Andrew's rulings,
// Dec 18, 2026 — SPEC §14.3–14.5). device_uid says WHICH APP
// instance: the hash of the device's ANDROID_ID, which is
// scoped per signing key + device + user. The second half of
// the composite says WHICH DEVICE GROUP: the App Set ID,
// shared by every app under one developer account on one
// device — "same device, one of ours." The client hashes it
// on-device under exactly the device_uid discipline (SHA-256,
// lowercase hex; the raw App Set ID never leaves the phone) and
// it rides at enroll as app_set_id_hash. Same strict shape
// validation as the uid: anything malformed drops silently to
// null and simply never matches — a missing hash is UNKNOWN,
// never a mismatch, so pre-877 records keep their device_uid
// behavior untouched. Matching on the pair refines §5.1:
// same group + same device_uid = the same app on the same
// device (the supersede identity, see gkSupersedeCandidates);
// same group + different device_uid = a SIBLING APP on the
// same device (linked, never a supersede candidate) — UNLESS
// the package filter says it is the same app (board 871:
// a re-enrollment of THIS app under a changed signing key
// carries a different device_uid in the same group, and
// that IS a supersede candidate; the sibling-app case is
// separated from it by package identity, gkLineageMatch);
// different groups = a different device, full stop.
function gkAppSetIdHash(raw) {
  if (typeof raw !== "string") return null;
  return /^[0-9a-f]{64}$/.test(raw) ? raw : null;
}
// The app_set_id_hash field of a stored device record, shaped
// for the owner device-list surface ONLY — same discipline as
// gkDeviceUidField: it never rides /gatekeeper/status or cert
// payloads. It is a one-way hash of the device's App Set ID:
// it names the device group for the owner's eye but cannot be
// reversed to the raw id.
function gkAppSetIdHashField(device) {
  if (!device || typeof device !== "object") {
    return { app_set_id_hash: null };
  }
  return { app_set_id_hash: gkAppSetIdHash(device.app_set_id_hash) };
}
// Group membership of two records: true when both carry a
// valid app-set hash and the hashes are equal, false when both
// carry one and they differ, and null when either side lacks
// one — unknown, never a mismatch (the caller falls back to
// the pre-877 device_uid comparison).
function gkSameDeviceGroup(a, b) {
  const ha = gkAppSetIdHash(
    a && typeof a === "object" ? a.app_set_id_hash : null
  );
  const hb = gkAppSetIdHash(
    b && typeof b === "object" ? b.app_set_id_hash : null
  );
  if (ha === null || hb === null) return null;
  return ha === hb;
}
function gkRecordPackage(device) {
  if (!device || typeof device !== "object") return null;
  return typeof device.package_name === "string" && device.package_name
    ? device.package_name
    : null;
}
// Board 871 lineage filtration (assumption audit F10,
// Dec 18, 2026). The pre-871 lineage match keyed sameness
// on (package_name, device_uid) alone — but device_uid is
// the hash of ANDROID_ID, and ANDROID_ID is scoped per
// signing key + device + user, NOT one-per-device as the
// original §5.1 comment assumed. A legitimate signing-key
// change (Play App Signing rotation, a differently-signed
// build of the same app) therefore produced a different
// device_uid for the same phone running the same app: the
// re-enrollment never superseded the old ACTIVE record,
// which stayed ACTIVE and could still obtain certificates
// until the owner revoked it by hand, and sibling counts
// read 0 for a device the registry plainly held twice.
// The filtration the audit named: lineage matching ALSO
// filters on package identity — a candidate must be the
// same app, where "the same app" means the same package
// or a package in the same known-package family below
// (the Gatekeeper app's own known packages; today the
// server pins exactly one, and a future own-package
// successor joins the family here, in one place) — AND a
// same-device signal must link the records: the same
// device_uid, or the same App Set ID group (board 877's
// composite half, which is shared across the developer
// account's apps on one device and so survives exactly
// the signing-key change that breaks device_uid). A
// sibling APP in the same group (a different, unrelated
// package) is never a lineage candidate: the package
// filter is what keeps the group signal from superseding
// another app's enrollment.
const GK_KNOWN_PACKAGE_FAMILIES = [[GK_PLAY_PACKAGE]];
function gkPackagesRelated(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) {
    return false;
  }
  if (a === b) return true;
  return GK_KNOWN_PACKAGE_FAMILIES.some(
    (family) => family.includes(a) && family.includes(b)
  );
}
// Are [candidateFields] the same app's lineage on the
// same device as [activatedDevice]? Pure over stored
// record fields. Both halves are required — package
// identity (gkPackagesRelated) and a same-device signal
// (equal device_uid, or an equal App Set ID group) — and
// a missing signal is never a match: a record carrying
// neither a uid nor a group hash proves nothing about
// which device it belongs to.
function gkLineageMatch(activatedDevice, candidateFields) {
  if (!activatedDevice || typeof activatedDevice !== "object") return false;
  if (!candidateFields || typeof candidateFields !== "object") return false;
  if (!gkPackagesRelated(
    gkRecordPackage(activatedDevice), gkRecordPackage(candidateFields))) {
    return false;
  }
  const uidA = gkDeviceUid(activatedDevice.device_uid);
  const uidC = gkDeviceUid(candidateFields.device_uid);
  if (uidA !== null && uidC !== null && uidA === uidC) return true;
  return gkSameDeviceGroup(activatedDevice, candidateFields) === true;
}
// Which OTHER records an activation supersedes: ACTIVE records
// in the activated record's lineage — gkLineageMatch (board
// 871): the same app (package identity, via the known-package
// families) on the same device (device_uid, or the App Set ID
// group when a signing-key change has moved the uid). Records
// with no same-device signal never supersede and are never
// superseded — sameness cannot be proven for them. Pure over
// the { id, fields } doc shape gkListDeviceDocs returns, so
// the decision is testable without the store.
function gkSupersedeCandidates(docs, activatedId, activatedDevice) {
  if (!activatedDevice || typeof activatedDevice !== "object") return [];
  const out = [];
  for (const doc of Array.isArray(docs) ? docs : []) {
    if (!doc || doc.id === activatedId) continue;
    const fields = doc.fields && typeof doc.fields === "object" ? doc.fields : {};
    if (fields.status !== "ACTIVE") continue;
    if (!gkLineageMatch(activatedDevice, fields)) continue;
    out.push(doc.id);
  }
  return out;
}
// How many OTHER records share this record's device — the
// same-device kinship the owner surfaces report (§5.1 sibling
// reporting, Andrew's ruling, Dec 17, 2026: kinship is reported
// wherever the records are shown, never silent). Pure over the
// { id, fields } doc shape gkListDeviceDocs returns. Kinship
// is proven by EITHER same-device signal (board 871): the
// same device_uid, or the same App Set ID group — the group
// signal is what keeps kinship visible when a signing-key
// change has moved the uid (audit F10: sibling counts read
// 0 for a device the registry held twice). A record with
// neither a (valid) uid nor a group hash has no provable
// siblings and counts 0; every other record linked by either
// signal counts, whatever its status — kinship is a fact
// about the device, not about any one record's state. Unlike
// the supersede match (gkLineageMatch), package is NOT part
// of this count: the report is about the device, not about
// one app's pairing — a sibling APP's record on the same
// device is kin here and is still never a supersede
// candidate, because lineage adds the package filter.
function gkSiblingCount(docs, selfId, device) {
  const uid = gkDeviceUid(
    device && typeof device === "object" ? device.device_uid : null
  );
  const groupHash = gkAppSetIdHash(
    device && typeof device === "object" ? device.app_set_id_hash : null
  );
  if (!uid && !groupHash) return 0;
  let count = 0;
  for (const doc of Array.isArray(docs) ? docs : []) {
    if (!doc || doc.id === selfId) continue;
    const fields = doc.fields && typeof doc.fields === "object" ? doc.fields : {};
    if (uid && gkDeviceUid(fields.device_uid) === uid) {
      count++;
    } else if (gkSameDeviceGroup(device, fields) === true) {
      count++;
    }
  }
  return count;
}
// The §5 v2 payload — exact field set, exact names. devicePubKey
// is the base64 of the device key's SPKI DER (the shape §5 shows).
// The additive `role` claim rides ONLY when the device holds a
// granted role (§4); an ordinary device's payload omits the key
// entirely, so the v2 shape is otherwise unchanged.
function gkBuildCertPayload({ deviceId, userId, deviceSpkiDer, iat, exp, serial, kid, role }) {
  const payload = {
    deviceId,
    userId,
    devicePubKey: gkBytesToB64(deviceSpkiDer),
    iat,
    exp,
    serial,
    kid,
  };
  if (typeof role === "string" && role) payload.role = role;
  return payload;
}
function gkSerialFor(year, seq) {
  return `${year}-${String(seq).padStart(6, "0")}`;
}
// §4/§5.1 transitions. activate: PENDING -> ACTIVE only (a REVOKED
// device is a dead pairing; it re-enrolls as a new device row).
// revoke: ACTIVE or PENDING -> REVOKED.
function gkTransitionDecision(device, action) {
  if (!device) return { ok: false, error: "device_unknown" };
  if (action === "activate") {
    if (device.status === "ACTIVE") return { ok: false, error: "already_active" };
    if (device.status === "REVOKED") return { ok: false, error: "device_revoked_reenroll" };
    if (device.status !== "PENDING") return { ok: false, error: "device_status" };
    if (!gkDeviceVerdictOk(device)) return { ok: false, error: "device_unverified" };
    // Activation IS the grant (§4): a device that requested a role
    // is granted it in this same transition; an ordinary device
    // grants nothing (granted_role stays unset on its record).
    // Revoke never clears granted_role — it remains as history,
    // and revocation blocks issuance at the decision layer.
    return { ok: true, toStatus: "ACTIVE", granted_role: gkRoleFields(device).requested_role };
  }
  if (action === "revoke") {
    if (device.status === "REVOKED") return { ok: false, error: "already_revoked" };
    if (device.status !== "ACTIVE" && device.status !== "PENDING") {
      return { ok: false, error: "device_status" };
    }
    return { ok: true, toStatus: "REVOKED" };
  }
  return { ok: false, error: "unknown_action" };
}
// The owner device-list row (§4 step 4's owner surface): exactly
// the fields the Gatekeeper owner section renders, and nothing
// else — no public key material, no attestation or integrity
// verdict JSON. A row without an id or a status is not a device
// the page can show or act on, so it shapes to null and the leg
// drops it. siblingCount is the §5.1 sibling report — how many
// OTHER records share this record's device_uid (gkSiblingCount
// over the caller's full doc set); it is a count, never a uid or
// another record's data, and anything that is not a positive
// integer shapes to 0.
function gkDeviceListItem(deviceId, device, siblingCount) {
  if (typeof deviceId !== "string" || !deviceId) return null;
  if (!device || typeof device !== "object") return null;
  const status = typeof device.status === "string" ? device.status : "";
  if (!status) return null;
  const text = (v) => (typeof v === "string" && v ? v : null);
  return {
    device_id: deviceId,
    device_name: text(device.device_name),
    status,
    attestation_level: text(device.attestation_level),
    integrity_tier: text(device.integrity_tier),
    created_at: text(device.created_at),
    last_seen_at: text(device.last_seen_at),
    cert_expires_at: text(device.cert_expires_at),
    current_serial: text(device.current_serial),
    ...gkRoleFields(device),
    ...gkRequesterEmailField(device),
    ...gkDeviceUidField(device),
    ...gkAppSetIdHashField(device),
    sibling_count:
      Number.isInteger(siblingCount) && siblingCount > 0 ? siblingCount : 0,
  };
}

// ---------- The owner devices VIEW (Dec 22, 2026) ----------
// The Gatekeeper devices section of the owner page is a
// VIEW derived from the check-in table: the registry
// supplies the device spine (identity, registry status,
// enrollment facts — and cert_expires_at, read from the
// device record at view time, always the live value,
// never stamped onto a check-in row), and each device's
// LATEST check-in row supplies its §14.9 state, its
// last-activity time (the row's pending_datetime), its
// recorded role, and its approval outcome. A device with
// no check-in row — enrolled, never checked in — is a
// real enrollment and still appears, with every check-in
// field null (the page renders its registry facts and
// says no check-in was reported).

// The latest normalized check-in row per device, keyed by
// the registry device id the row names (device_id).
// "Latest" is the greatest pending_datetime — the stored
// datetime field, never the sender_guid's ordering (the
// GUID/datetime rule); ties break on the row id so the
// pick is total and stable across reads. Rows naming no
// device cannot be attributed to a registry device and
// are skipped.
function gkLatestCheckinByDevice(rows) {
  const out = {};
  if (!Array.isArray(rows)) return out;
  for (const r of rows) {
    if (!r || typeof r !== "object") continue;
    const deviceId = typeof r.device_id === "string" ? r.device_id : "";
    if (!deviceId) continue;
    const prev = out[deviceId];
    if (!prev) { out[deviceId] = r; continue; }
    const tNew = String(r.pending_datetime || "");
    const tPrev = String(prev.pending_datetime || "");
    if (tNew > tPrev ||
        (tNew === tPrev && String(r.id || "") > String(prev.id || ""))) {
      out[deviceId] = r;
    }
  }
  return out;
}

// One device row of the owner devices view: the registry
// shaping (gkDeviceListItem — cert_expires_at included,
// from the device record, at read time) merged with the
// device's latest check-in row's §14.9 fields. The flat
// pend_/auth_ aliases ride along so the owner page's
// check-in cells read the latest row exactly as they read
// a stored record's sections: the pending section is the
// row's own request (sender_guid + pending_datetime), the
// authorized section is the row's auth_guid with its
// paired auth_guid_ts. The old pairs are a legacy
// per-instance shape the revision rows do not carry; they
// read null here rather than being reconstructed. With no
// check-in row (an enroll-only device) every check-in
// field is null.
function gkDeviceViewItem(deviceId, device, siblingCount, latestRow) {
  const item = gkDeviceListItem(deviceId, device, siblingCount);
  if (!item) return null;
  const row = latestRow && typeof latestRow === "object" ? latestRow : null;
  return {
    ...item,
    // The owner test posture (Dec 23, 2026): whether the
    // fail-as-unauthenticated flag stands on this record.
    // The owner surfaces render it as a test posture,
    // distinct from the record's status — the status stays
    // ACTIVE while the flag stands.
    test_fail_unauthenticated:
      device.test_fail_unauthenticated === true ||
      device.test_fail_unauthenticated === "true",
    package_name: row ? row.package_name : null,
    checkin_state: row ? row.state : null,
    last_checkin_at: row ? row.pending_datetime : null,
    checkin_sender_guid: row ? row.sender_guid : null,
    checkin_role: row ? row.role : null,
    approval_outcome: row ? row.approval_outcome : null,
    approval_ts: row ? row.approval_ts : null,
    approval_how: row ? row.approval_how : null,
    pend_current_guid: row ? row.sender_guid : null,
    pend_current_ts: row ? row.pending_datetime : null,
    pend_old_guid: null,
    pend_old_ts: null,
    auth_current_guid: row ? row.auth_guid : null,
    auth_current_ts: row ? row.auth_guid_ts : null,
    auth_old_guid: null,
    auth_old_ts: null,
  };
}
// The §4 enrollment notification and the check-in
// pending-approval owner signal (Decision 9) are REMOVED
// (Andrew's ruling, Dec 28, 2026; landed Dec 30, 2026,
// board 965): the server raises no Gatekeeper alerts. A
// device waiting on enrollment or approval waits silently
// server-side; a stuck client raises its own local app
// notification. Enroll and check-in behavior is otherwise
// unchanged.
// The canonical string a device signs to authenticate a request
// (sign-cert / status). Fresh single-use challenge per request,
// so a captured signature cannot be replayed.
function gkDeviceAuthText(action, deviceId, challengeId) {
  return `gatekeeper/v1\n${action}\n${deviceId}\n${challengeId}`;
}
// The canonical string a device signs to authenticate an
// in-app Gatekeeper owner-view request (the app legs:
// app-list / app-activate / app-revoke). Like gkDeviceAuthText
// it is bound to a fresh single-use challenge, and it ALSO
// carries the TARGET device id as its own segment, so a captured
// action signature can never be retargeted at another device.
// For app-list there is no target: the segment is the empty
// string (the line is present and empty, never omitted).
function gkAppAuthText(action, callerDeviceId, targetDeviceId, challengeId) {
  return ["gatekeeper/v1", action, callerDeviceId, targetDeviceId, challengeId].join("\n");
}
// The role gate for the in-app Gatekeeper owner view: only a
// device that is ACTIVE and holds the GRANTED authenticator
// role may call the app legs at all. A requested-but-ungranted
// role counts for nothing (the grant is the owner's activation
// act, §4), and a PENDING caller therefore can never call —
// self-activation through the app legs is impossible. Every
// failure returns the ONE error name "authenticator_required":
// the caller learns nothing about which sub-condition failed.
function gkAuthenticatorDecision(device) {
  if (!device || typeof device !== "object") {
    return { ok: false, error: "authenticator_required" };
  }
  if (device.status !== "ACTIVE") {
    return { ok: false, error: "authenticator_required" };
  }
  if (gkRoleFields(device).granted_role !== "authenticator") {
    return { ok: false, error: "authenticator_required" };
  }
  return { ok: true };
}
// The app legs' scope (§4 in-app owner surface, Andrew's
// rulings, Dec 18, 2026 — refined by the board 877 composite,
// SPEC §14.5): It's Me is shown only what is DESTINED FOR ITS
// DEVICE — its own device GROUP (the App Set ID group), never
// anything outside it, so a foreign device's enrollment can
// never false-positive into its lists or its approval flow.
// Inside the group sit the caller's own lineage (records that
// share its device_uid — its old keys and its current key) AND
// its sibling apps (same group, different device_uid — linked,
// and actionable as approval targets, but never supersede
// candidates: supersede is gkLineageMatch — package identity
// plus a same-device signal — in gkSupersedeCandidates, and
// a sibling app's package is never related to the caller's).
// Other devices never
// appear in the app list and can never be its action targets;
// they are managed only from the web owner page, whose
// ticket-gated legs stay unscoped. Group comparison needs a
// valid app-set hash on BOTH records: both present and
// different settles it — out of scope even if the uids match;
// either side missing leaves the group UNKNOWN (never a
// mismatch) and the pre-877 rule decides: same (valid)
// device_uid, or nothing. A caller with neither a provable
// group nor a (valid) uid sees exactly its own record. The
// caller's own record is always in scope. Pure: records and
// ids in, boolean out.
function gkAppScopeIncludes(callerDevice, callerDeviceId, targetDeviceId, targetDevice) {
  if (typeof targetDeviceId !== "string" || !targetDeviceId) return false;
  if (targetDeviceId === callerDeviceId) return true;
  const group = gkSameDeviceGroup(callerDevice, targetDevice);
  if (group !== null) return group;
  const callerUid = gkDeviceUid(
    callerDevice && typeof callerDevice === "object" ? callerDevice.device_uid : null
  );
  if (!callerUid) return false;
  const targetUid = gkDeviceUid(
    targetDevice && typeof targetDevice === "object" ? targetDevice.device_uid : null
  );
  return targetUid !== null && targetUid === callerUid;
}
async function gkVerifyDeviceSignature(deviceSpkiDer, authText, derSigB64Url) {
  const key = await gkImportSpki(deviceSpkiDer, "1.2.840.10045.2.1", "1.2.840.10045.3.1.7");
  if (!key) return false;
  let sig;
  try {
    sig = gkB64ToBytes(String(derSigB64Url).replace(/-/g, "+").replace(/_/g, "/"));
  } catch (e) {
    return false;
  }
  const raw = gkEcdsaDerToRaw(sig, 32);
  if (!raw) return false;
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" }, key, raw,
    new TextEncoder().encode(authText));
}
// PEM armor for a DER SPKI — the registry stores public_key_pem
// (§9), and this is the canonical form the server builds from the
// attested leaf (never a client-supplied string).
function gkPemFromDer(derBytes, label) {
  const b64 = gkBytesToB64(derBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}
function gkSpkiDerFromPem(pem) {
  const body = String(pem || "")
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  if (!body) return null;
  try {
    return gkB64ToBytes(body);
  } catch (e) {
    return null;
  }
}

// ---------- §14.9 check-in transport (pure decisions) ----------
// The check-in + FCM-return transport (SPEC §14.9, board 888).
// Everything here is a decision over plain values — record
// fields in, verdicts and field patches out — so the test file
// pins the whole state machine without a store. The glue
// (Firestore records, the FCM send, the HTTP handlers) lives
// below the END marker.
//
// The record is ONE row per app instance with a pending
// section and an authorized section, four columns each:
// current GUID, current timestamp, old GUID, old timestamp.
// A new entry swaps the current pair into the old pair — it
// moves over; it is not revoked, and the old pair remains the
// previous identifier. Timestamps are raw datetimes kept
// beside the GUIDs because expiry math needs a datetime
// field, not a GUID to decode.

// The authorization window (§14.9: 12 hours). Applied at READ
// time against the stored real authorization time — never
// baked into a row as an expiry. The glue may override it
// from the GK_CHECKIN_WINDOW_HOURS config value; this is the
// default the decisions fall back to.
const GK_CHECKIN_WINDOW_MS = 12 * 3600 * 1000;
// The non-master lease of the Dec 25, 2026 morning ruling
// (GK_SIBLING_LEASE_MS / GK_SIBLING_LEASE_MINUTES) is
// GONE: the simplified model of the same day removed it —
// a non-master's code carries no validity of its own; the
// master freshness window above is the only clock. See
// the check-in decision below.
// The never-authorized authorized-section timestamp: the
// epoch, already past any freshness window, so a record that
// has never been authorized reads exactly like an expired
// one. The last-auth time is never empty (§14.9).
const GK_CHECKIN_EXPIRED_ISO = "1970-01-01T00:00:00.000Z";
// FCM data messages carry ~4 KB; an answer whose serialized
// data stays under this rides the push itself, anything
// larger goes by pickup (§14.9).
const GK_CHECKIN_FCM_INLINE_MAX = 3500;

// A time-based (time-ordered) GUID, UUIDv7-shaped: 48 bits of
// millisecond time, the version-7 and variant bits, and 62
// random bits drawn from randBytes (10 bytes; only the bits
// the layout leaves open are consumed). Creation time rides
// inside the ID, and IDs sort in creation order. Pure: the
// caller supplies both the clock and the randomness.
function gkTimeGuid(nowMs, randBytes) {
  const rand = (i) => (randBytes && randBytes[i]) || 0;
  const bytes = new Uint8Array(16);
  let t = Math.floor(nowMs);
  for (let i = 5; i >= 0; i--) {
    bytes[i] = t % 256;
    t = Math.floor(t / 256);
  }
  bytes[6] = 0x70 | (rand(0) & 0x0f);
  bytes[7] = rand(1);
  bytes[8] = 0x80 | (rand(2) & 0x3f);
  for (let i = 9; i < 16; i++) bytes[i] = rand(i - 6);
  const hex = gkBytesToHex(bytes);
  return (
    `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-` +
    `${hex.slice(16, 20)}-${hex.slice(20)}`
  );
}

// The millisecond time inside a gkTimeGuid-shaped ID, or null
// when the string is not that shape. (Shape validation and
// display only — NEVER time math: per the Dec 22, 2026,
// 03:19 ET rule, freshness / expiry / age arithmetic in the
// gate runs only on the stored datetime field paired with a
// GUID — auth_guid_ts for auth_guid — never on a value
// derived or inferred from the GUID itself. sender_guid is
// exempt from pairing and from time math alike.)
function gkTimeGuidMs(id) {
  if (typeof id !== "string") return null;
  const hex = id.replace(/-/g, "");
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  if (hex[12] !== "7") return null;
  return parseInt(hex.slice(0, 12), 16);
}

// One section swap: the current pair moves into the old pair
// and the new pair takes its place. Returns the four field
// values to store, keyed by the section's field names.
function gkSectionSwap(section, newGuid, newTsIso) {
  const s = section && typeof section === "object" ? section : {};
  return {
    current_guid: typeof newGuid === "string" && newGuid ? newGuid : null,
    current_ts: typeof newTsIso === "string" && newTsIso ? newTsIso : null,
    old_guid: typeof s.current_guid === "string" && s.current_guid ? s.current_guid : null,
    old_ts: typeof s.current_ts === "string" && s.current_ts ? s.current_ts : null,
  };
}

// Freshness at read time: the stored real time plus the
// window is still ahead of now. An absent or unparseable
// time is never fresh (fail closed).
function gkCheckinFresh(tsIso, nowMs, windowMs) {
  const ts = Date.parse(typeof tsIso === "string" ? tsIso : "");
  if (Number.isNaN(ts)) return false;
  return ts + windowMs > nowMs;
}

// Dedupe (§14.9): a request GUID the record already carries
// in its pending section — current or just-swapped-out old —
// is a repeat of a request already processed: drop it, do
// not reprocess it, send no second answer.
function gkCheckinIsDuplicate(record, requestGuid) {
  if (!record || typeof requestGuid !== "string" || !requestGuid) return false;
  return (
    record.pend_current_guid === requestGuid ||
    record.pend_old_guid === requestGuid
  );
}

// ---------- Request-ID dedupe for the device legs ----------
// The fleet request-ID contract (2026-12-21) applied to the
// gatekeeper legs that predate it — challenge, enroll, and
// status: a caller MAY present body.request_id, a time-
// sortable (UUIDv7-shaped) ID it minted for this one request.
// When it does and the receiver has seen the ID before, the
// receiver answers the request as already-received
// ({ duplicate: true }, carrying the original answer's own
// identifiers where the leg has them) and does NOT re-run
// the leg's effect. Absent or malformed IDs change nothing:
// the legs process exactly as before — presence is not
// required in this pass. The seen records live in one
// gatekeeper_state document (GK_SEEN_DOC_ID), one entry list
// per leg, each capped at the newest GK_SEEN_IDS_KEEP
// entries, FIFO — nothing unbounded.

// The newest seen entries kept per leg.
const GK_SEEN_IDS_KEEP = 500;

// The request_id a body presents, or null: trimmed, and only
// when it is exactly the time-sortable shape (the same shape
// test the check-in's own IDs pass — gkTimeGuidMs). Any other
// value — absent, non-string, a v4, free text — is null, and
// the caller processes the request exactly as it always has.
function gkRequestId(body) {
  if (!body || typeof body !== "object") return null;
  const id = typeof body.request_id === "string"
    ? body.request_id.trim() : "";
  if (!id) return null;
  return gkTimeGuidMs(id) !== null ? id : null;
}

// Coerce a stored seen-entry list into shape: entries are
// objects whose id is a time-sortable request ID; the named
// payload fields ride along as trimmed strings (capped, so a
// corrupt doc cannot smuggle a blob into a duplicate answer).
// Anything else drops. The list is capped at the newest
// GK_SEEN_IDS_KEEP entries.
function gkSeenEntriesSanitize(raw, payloadFields) {
  if (!Array.isArray(raw)) return [];
  const fields = Array.isArray(payloadFields) ? payloadFields : [];
  const out = [];
  for (const e of raw) {
    if (!e || typeof e !== "object" || Array.isArray(e)) continue;
    const id = typeof e.id === "string" ? e.id.trim() : "";
    if (!id || gkTimeGuidMs(id) === null) continue;
    const entry = { id };
    for (const field of fields) {
      entry[field] = typeof e[field] === "string"
        ? e[field].trim().slice(0, 512) : "";
    }
    out.push(entry);
  }
  return out.length > GK_SEEN_IDS_KEEP
    ? out.slice(out.length - GK_SEEN_IDS_KEEP) : out;
}

// The seen entry for one request ID, or null.
function gkSeenEntryFind(entries, requestId) {
  if (!Array.isArray(entries) || !requestId) return null;
  return entries.find((e) => e && e.id === requestId) || null;
}

// A new list with the entry recorded: an ID already present
// keeps its first entry (the original answer stands), a new
// ID appends; the list stays capped at the newest
// GK_SEEN_IDS_KEEP entries.
function gkSeenEntriesRecord(entries, entry) {
  const list = Array.isArray(entries) ? entries.slice() : [];
  if (!entry || typeof entry.id !== "string" || !entry.id) return list;
  if (list.some((e) => e && e.id === entry.id)) return list;
  list.push(entry);
  return list.length > GK_SEEN_IDS_KEEP
    ? list.slice(list.length - GK_SEEN_IDS_KEEP) : list;
}

// The material the check-in record's id is hashed from: the
// §14.9 identity triple — app (package name), App Set ID
// group (the on-device hash of it; the raw id never leaves
// the phone, §14.5), and the signing key (the enrolled device
// key's SPKI fingerprint). The same triple across a changed
// Android ID / device id is the same authorization, so the
// record survives re-enrollment of the same key.
function gkCheckinRecordKeyMaterial(packageName, appSetIdHash, signingKeyFp) {
  const part = (v) => (typeof v === "string" ? v.trim() : "");
  return [part(packageName), part(appSetIdHash), part(signingKeyFp)].join("|");
}

// ---------- §14.9 check-in protocol (Dec 22, 2026, major
// revision — Andrew, 02:59 ET) ----------
// Every check-in writes a NEW pending record (one row per
// check-in, never a mutation of the caller's previous rows):
//   sender_guid      the check-in's request GUID (its creator's
//                    time-based GUID; also the row's key)
//   app_set_id       the App Set ID group (the on-device hash;
//                    the raw id never leaves the phone)
//   android_id       the app instance's Android ID hash
//                    (device_uid — the same value, §14.4)
//   pending_datetime the real server time the check-in landed
//   device_name      descriptive only (§14.6/§14.7)
//   email            descriptive only, latest presented value
//   serial           the registry serial the device record
//                    already holds (or one the check-in itself
//                    presents) — never newly collected
//   other_ids        the other identifiers the check-in
//                    already presents (device id, signing-key
//                    fingerprint, package) — never newly
//                    collected
//   auth_guid        NULL until the row is approved/completed
//   is_master        true only for It's Me's own rows: the
//                    master package (GK_PLAY_PACKAGE,
//                    com.andrewdhorowitz.me) — the same
//                    package identity the registry's
//                    authenticator-role clamp keys on.
//   role             the role the check-in operates under:
//                    the role the check-in call declares,
//                    server-clamped exactly as at enrollment
//                    (gkCheckinRoleForRow) — NULL for an
//                    ordinary device (roles are opt-in asks;
//                    only It's Me's authenticator ask ever
//                    survives the clamp).
//   approval_outcome NULL while the row waits; on the row's
//   approval_ts      completion, the outcome ("approved" /
//   approval_how     "denied"), the time it landed, and how
//                    it completed ("owner_panel" — the owner
//                    panel's verdict; "master_freshness" —
//                    the check-in's own auto-completion).
//                    These are properties of THIS request,
//                    keyed by its sender_guid: the verdict
//                    paths and the auto-completion write them
//                    on the very row they complete, in the
//                    same patch that lands the outcome, so
//                    the row itself — not only the answers /
//                    audit side records — says what happened
//                    to it, when, and by which path. Cert
//                    expiry is deliberately NOT a row field:
//                    it is the registry's value, and the
//                    owner devices view reads it from the
//                    device record at read time (Dec 22,
//                    2026: view-generated, never stamped).
// The stored row ALSO carries the compatibility aliases the
// existing surfaces already read (app_set_id_hash for
// app_set_id, device_uid for android_id, pend_current_ts for
// pending_datetime, approval_request_id for sender_guid while
// the row waits, auth_current_guid/ts mirroring auth_guid/ts
// on completion) so the owner panel and the owner view keep
// their merged contracts unchanged.

// Normalize any stored check-in row — a Dec 22, 2026 revision
// row or a legacy per-instance record — into the revision's
// field shape. Pure: fields in, normalized row out (the row's
// document id rides along as id).
function gkCheckinRowNormalize(id, fields) {
  const f = fields && typeof fields === "object" ? fields : {};
  const str = (v) => (typeof v === "string" && v.trim() ? v.trim() : null);
  const authGuid = str(f.auth_guid) || str(f.auth_current_guid);
  return {
    id: typeof id === "string" ? id : "",
    sender_guid: str(f.sender_guid) || str(f.approval_request_id) ||
      str(f.pend_current_guid) || (typeof id === "string" ? id : ""),
    package_name: str(f.package_name),
    app_set_id: str(f.app_set_id) || str(f.app_set_id_hash),
    android_id: str(f.android_id) || str(f.device_uid),
    pending_datetime: str(f.pending_datetime) || str(f.pend_current_ts),
    device_name: str(f.device_name),
    email: str(f.email),
    serial: str(f.serial) || str(f.current_serial),
    other_ids: f.other_ids !== undefined ? f.other_ids : null,
    auth_guid: authGuid,
    auth_guid_ts: str(f.auth_guid_ts) || str(f.auth_current_ts),
    role: str(f.role),
    approval_outcome: str(f.approval_outcome),
    approval_ts: str(f.approval_ts),
    approval_how: str(f.approval_how),
    is_master: f.is_master === true || str(f.package_name) === GK_PLAY_PACKAGE,
    state: str(f.state),
    device_id: str(f.device_id),
    fcm_token: str(f.fcm_token),
    escalation_trigger: str(f.escalation_trigger),
  };
}

// The MASTER snapshot for one App Set group: the latest
// master (It's Me) row that holds an auth_guid, with the time
// that auth_guid was issued — its paired stored datetime,
// auth_guid_ts. "Latest" and freshness are both judged on
// that datetime field, never on the auth_guid's own ordering.
// The snapshot is judged on the rows as they stood when
// the check-in landed: the completion writes the NEW row
// (for It's Me, its own next presence stamp) only after
// the decision has read this one.
function gkCheckinMasterSnapshot(rows, appSetId) {
  const group = typeof appSetId === "string" ? appSetId.trim() : "";
  if (!group || !Array.isArray(rows)) return null;
  let best = null;
  for (const r of rows) {
    if (!r || !r.is_master) continue;
    // Dead rows never anchor a group (Dec 22, 2026,
    // app_set_id_missing ruling): a row in a terminal state
    // — denied (including a row marked denied at birth for
    // carrying no App Set ID) or revoked — is excluded from
    // the snapshot even if it somehow holds an auth_guid.
    if (r.state === GK_CHECKIN_STATE_DENIED ||
        r.state === GK_CHECKIN_STATE_REVOKED) continue;
    if (r.app_set_id !== group) continue;
    if (!r.auth_guid) continue;
    // Dec 22, 2026, 03:19 ET rule (general principle): every
    // GUID carries a paired datetime — auth_guid's is
    // auth_guid_ts — and ALL time math reads the paired
    // datetime, NEVER the GUID itself (not even a
    // time-sortable GUID's embedded ordering). There is no
    // fallback to pending_datetime or any other field: a
    // row whose auth_guid has no paired auth_guid_ts reads
    // as not fresh (fail closed), however recent its other
    // timestamps look. sender_guid is the sole exemption —
    // a pure identifier, no pairing required, no time math.
    const ts = r.auth_guid_ts || "";
    if (!best || String(ts) > String(best.authTs || "")) {
      best = { authGuid: r.auth_guid, authTs: ts || null, rowId: r.id };
    }
  }
  return best;
}

// The check-in decision — the SIMPLIFIED model (Andrew,
// Dec 25, 2026, later ruling; SPEC §14.9 as amended).
// This replaces the ruling-pass fork and everything that
// accreted onto it — the strict triple match, the consume
// step, the sibling vouch, and the +240-minute non-master
// lease of the same morning are all GONE. One test
// remains. Pure inputs:
//   master        — gkCheckinMasterSnapshot for the group
//   nowMs, windowMs — the read-time window inputs
//   isMaster      — the caller IS the master (It's Me)
//   liveMasterExists — a master record not denied/revoked
//                   exists for the group (the existence
//                   predicate, judged by the glue as
//                   before)
//   callerPending — the MASTER caller's registry record
//                   is PENDING. Master only: the glue
//                   passes it solely for It's Me — a
//                   non-master's registry status never
//                   reaches this fork at all.
// THE MODEL:
//   A non-master check-in presents its own credentials
//   (App Set ID + Android ID; the device key is
//   authenticated by the glue) and its previous auth
//   code. The code is RECORDED on the new row
//   (last_presented_code) and NEVER validated: no match,
//   no burn, no born-denied for a wrong or missing code.
//   The ONLY test is the master: a live master whose
//   latest auth_guid was issued within the window
//   (compiled default 12h; live configuration 24h)
//   completes the check-in — approved and timestamped, a
//   fresh auth_guid minted and delivered by the FCM
//   success broadcast, exactly as before. The row's
//   approval_how names the leg plainly:
//   "master_freshness". A first check-in (no prior row
//   for the pair) is indistinguishable from any other:
//   master fresh, it completes and issues the pair's
//   first code. No owner approval exists for a
//   non-master, ever.
//   Master stale: the verdict — denied, reason
//   master_stale — is decided in this request and
//   delivered by the §14.9 answer leg: the answer is
//   stored complete and pushed in the FCM answer
//   broadcast at once, in the denied-verdict shape the
//   panel's deny leg sends. The HTTP response is the
//   plain acknowledgment, so the client's verdict wait
//   resolves on the push (or on pickup, which reports
//   the stored answer's result) with a failure it can
//   offer Retry on — a fresh check-in, which completes
//   as soon as the master freshens. Nothing is parked
//   and nothing is consumed. No live master at all: the
//   same verdict shape, reason master_missing — and NO
//   expiry stamp: the row never held a code, and a
//   non-master row is history, not a standing that can
//   expire. Both reasons are long-standing client
//   vocabulary mapping to LocalEnding.NONE — the pairing
//   and the stored code survive, the plain server-denied
//   face shows.
//   It's Me (the master) is the ONLY record whose status
//   gates: the glue refuses a REVOKED / DENIED /
//   impossible-status master at birth (device_revoked /
//   device_denied / device_status), and a PENDING master
//   lands here as pending approval — its first code is
//   the owner's act on the owner panel, as always. An
//   ACTIVE master completes in-request: its own previous
//   code is recorded, not validated, and the completion
//   stamps the master presence (the new row's auth_guid
//   and its paired datetime) that every other app reads.
//   There is no master_stale failure for the master
//   itself: its check-in IS the refresh.
// It's Me's own check-in runs this exact decision with
// itself as the master.
// The owner test posture (Dec 23, 2026): "fail as
// unauthenticated". A per-device flag on the registry
// record (test_fail_unauthenticated), set and cleared ONLY
// by the owner from the in-app owner panel (POST
// /gatekeeper/app/test-fail) — never by the device itself,
// never by any check-in. While the flag stands, the
// check-in leg answers this device EXACTLY as it answers a
// device that is not valid: the submission is marked
// denied at birth with this reason, in this response, no
// FCM follows — the genuine server-driven unauthenticated
// refusal, through the real fail path. The record
// underneath is untouched: its status stays ACTIVE, no
// transition runs, and clearing the flag restores normal
// answers with nothing to repair. The flag can only ever
// make a device FAIL — it is a denial-only lever; no code
// path lets it authorize, complete, or pass anything.
//
// This is NOT revocation and never renders as it: a
// REVOKED record answers device_revoked (the terminal
// registry state, which ends the local pairing on the
// client); this posture answers its own reason, which the
// client maps to the plain server-denied face with the
// local pairing intact. The mark applies only to an
// ACTIVE record — a record in any other state is simply
// unmarked by the posture (the genuine marks outrank the
// posture in gkHandleCheckin's mark precedence).
const GK_TEST_FAIL_UNAUTHENTICATED_REASON = "test_fail_unauthenticated";

function gkCheckinTestFailMark(device) {
  const d = device && typeof device === "object" ? device : {};
  const flag = d.test_fail_unauthenticated;
  const on = flag === true ||
    (typeof flag === "string" && flag.trim() === "true");
  if (!on) return null;
  const status = typeof d.status === "string" ? d.status.trim() : "";
  if (status !== "ACTIVE") return null;
  return GK_TEST_FAIL_UNAUTHENTICATED_REASON;
}

function gkCheckinRowDecision(input) {
  const i = input && typeof input === "object" ? input : {};
  const isMaster = i.isMaster === true;
  const liveMasterExists = i.liveMasterExists === true;
  const callerPending = i.callerPending === true;
  const master = i.master && typeof i.master === "object" ? i.master : null;
  const masterFresh = !!(
    master && master.authGuid &&
    gkCheckinFresh(master.authTs, i.nowMs, i.windowMs)
  );
  const verdictDenied = (reason) => ({
    masterFresh, complete: false, marked: false, verdictPush: true,
    result: "denied", reason,
    state: GK_CHECKIN_STATE_DENIED, escalation: null,
    pendingKind: null,
  });
  const pendingApproval = () => ({
    masterFresh, complete: false, marked: false,
    result: "pending", reason: "no_authorization",
    state: GK_CHECKIN_STATE_PENDING_APPROVAL,
    escalation: GK_ESCALATION_FIRST_TIME,
    pendingKind: GK_CHECKIN_PENDING_KIND_APPROVAL,
  });
  const complete = () => ({
    masterFresh, complete: true, marked: false,
    result: "authorized", reason: "master_freshness",
    completionVia: "master_freshness",
    state: GK_CHECKIN_STATE_APPROVED, escalation: null,
    pendingKind: null,
  });
  if (isMaster) {
    // The master's own status gate lives in the glue
    // (device_revoked / device_denied at birth); a
    // PENDING master waits for the owner's activation
    // act — the only human approval in the system.
    if (callerPending) return pendingApproval();
    // An ACTIVE master completes in-request: the
    // completion stamps the master presence the whole
    // group reads, however stale the previous stamp was.
    return complete();
  }
  // Non-master: the master is the only test. No live
  // master — the master_missing verdict; a live but
  // stale master — the master_stale verdict. Both are
  // decided here and delivered by the answer leg's push
  // (verdictPush): neither parks, neither consumes,
  // neither expires.
  if (!liveMasterExists) return verdictDenied("master_missing");
  if (!masterFresh) return verdictDenied("master_stale");
  return complete();
}

// Build the NEW pending record one check-in writes. Pure:
// the presented/stored values in, the stored field set out.
// auth_guid starts NULL — only an approval (owner panel) or
// an auto-completion sets it. The compatibility aliases ride
// along (see the header above) so the owner panel's pending
// list and the owner view read the row unchanged.
function gkCheckinNewRow(input) {
  const i = input && typeof input === "object" ? input : {};
  const str = (v) => (typeof v === "string" && v.trim() ? v.trim() : null);
  const senderGuid = str(i.senderGuid);
  return {
    sender_guid: senderGuid,
    request_id: senderGuid,
    approval_request_id: senderGuid,
    package_name: str(i.packageName),
    device_id: str(i.deviceId),
    android_id: str(i.androidId),
    device_uid: str(i.androidId),
    app_set_id: str(i.appSetId),
    app_set_id_hash: str(i.appSetId),
    pending_datetime: str(i.pendingDatetime),
    pend_current_guid: senderGuid,
    pend_current_ts: str(i.pendingDatetime),
    device_name: str(i.deviceName),
    email: str(i.email),
    serial: str(i.serial),
    other_ids: i.otherIds !== undefined ? i.otherIds : null,
    auth_guid: null,
    auth_guid_ts: null,
    role: str(i.role),
    approval_outcome: null,
    approval_ts: null,
    approval_how: null,
    is_master: i.isMaster === true,
    state: GK_CHECKIN_STATE_PENDING_AUTHORIZATION,
    escalation_trigger: str(i.escalationTrigger),
    fcm_token: str(i.fcmToken),
    app_version: str(i.appVersion),
    signing_key_fp: str(i.signingKeyFp),
    last_presented_code: str(i.presentedCode),
    last_request_id: senderGuid,
    existence: "existing",
    created_ms: typeof i.nowMs === "number" ? i.nowMs : null,
    updated_ms: typeof i.nowMs === "number" ? i.nowMs : null,
  };
}

// The revocation swap (§14.9): the current authorization
// moves into the old pair, and a new current entry is
// installed whose EXPIRATION is now. The stored timestamp is
// the real-time field the read-time math runs on, so it is
// set one window behind now — expiry (ts + window) lands
// exactly on now, and the record reads not-authorized from
// this moment, with no separate revoked flag.
function gkCheckinRevokeSwap(record, newGuid, nowMs, windowMs) {
  const s = record && typeof record === "object" ? record : {};
  return {
    current_guid: typeof newGuid === "string" && newGuid ? newGuid : null,
    current_ts: new Date(nowMs - windowMs).toISOString(),
    old_guid: typeof s.auth_current_guid === "string" && s.auth_current_guid ? s.auth_current_guid : null,
    old_ts: typeof s.auth_current_ts === "string" && s.auth_current_ts ? s.auth_current_ts : null,
  };
}

// ---------- §14.9 check-in protocol (Dec 21, 2026) ----------
// Andrew's Dec 21, 2026 restatement of the gate protocol.
// Where it differs from the Dec 18 shape above, this governs
// (SPEC §14.9 amendment, 2026-12-21): every check-in record
// carries one of the states below; a check-in that passes
// instantly returns its answer in the check-in response
// itself — never the NEXT rolling GUID, which travels only
// in the FCM success broadcast (Dec 22, 2026 hard rule);
// one that cannot pass is answered at once with its pending
// state and rechecked when It's Me next checks in under the
// same App Set ID (Dec 22, 2026 amendment: no check-in
// request is ever held open — the flow is asynchronous);
// and a GUID mismatch or a first-ever check-in escalates to
// It's Me for approval instead of failing terminally. The
// match stays STRICT (Andrew, Dec 22, 2026): App Set ID +
// authcode only — nothing else re-authorizes, and a
// mismatch takes the approval path even from a known device
// on a fresh anchor. The pure pieces live here; the glue
// performs them.

// The record states (Andrew's labels, verbatim). "checkin"
// is a record's state from its first check-in until that
// check-in's decision lands; "pending authorization" — the
// escalation state — is distinct from plain "pending", the
// ordinary wait for the anchor's next check-in.
const GK_CHECKIN_STATE_CHECKIN = "checkin";
const GK_CHECKIN_STATE_PENDING = "pending";
const GK_CHECKIN_STATE_PENDING_AUTHORIZATION = "pending authorization";
const GK_CHECKIN_STATE_APPROVED = "approved";
// The denial outcome (Dec 22, 2026): a verdict of deny from
// either approval face — It's Me or the owner panel — lands
// the record here. It is a terminal state for that request:
// the authorized section is untouched (no code was issued),
// and the waiting app learns the failure from the verdict
// FCM, not from a later check-in.
const GK_CHECKIN_STATE_DENIED = "denied";
// The self-revocation mark (Dec 22, 2026, row-lifecycle
// rule): a check-in record the OWNING app itself marked
// revoked through the self-revoke leg. Its authorization
// reads expired from that moment (the revocation swap),
// and the record is never mutated by any later registration
// — only an approval can authorize the app again, through
// the ordinary pending path its next check-in takes.
const GK_CHECKIN_STATE_REVOKED = "revoked";

// The ruling-pass pending fork (Andrew, Dec 22, 2026 —
// SPEC §14.9 consolidated design, Decisions 3–5): the one
// "pending authorization" state splits into the only two
// pendings that exist. "pending approval" is a first-time
// MASTER check-in waiting on the owner's act (It's Me,
// first time only — the only approval that exists);
// "pending master" is a non-master check-in waiting on
// the master — its ticket decision or the freshness
// clock. Rows written before the fork carry "pending
// authorization"; gkCheckinPendingKind derives their kind
// from the row itself, so no stored row is ever mutated
// to migrate it.
const GK_CHECKIN_STATE_PENDING_APPROVAL = "pending approval";
const GK_CHECKIN_STATE_PENDING_MASTER = "pending master";
const GK_CHECKIN_PENDING_KIND_APPROVAL = "approval";
const GK_CHECKIN_PENDING_KIND_MASTER = "master";
// The App Set ID shape (SPEC §4/§14.9): a submitted App
// Set ID is a 64-char lowercase hex SHA-256. A submission
// carrying a value of any other shape is malformed —
// judged on the submission, like the missing case.
const GK_APP_SET_ID_SHAPE = /^[0-9a-f]{64}$/;

// The escalation triggers a pending row records for the
// owner panel: the presented GUID did not match, the app
// has never held a GUID (first time), or the code matched
// but the master record's auth_guid is stale/absent
// (master_stale — the row waits; only the owner panel can
// complete it, or a later check-in whose master is fresh).
const GK_ESCALATION_GUID_MISMATCH = "guid_mismatch";
const GK_ESCALATION_FIRST_TIME = "first_time";
const GK_ESCALATION_MASTER_STALE = "master_stale";

// IT'S ME APPROVAL IS DROPPED ENTIRELY (Andrew, Dec 22,
// 2026, 02:59 ET: "Lets drop its me approving or denying.
// Not worth it."). The Dec 22, 2026 (earlier) approval leg
// — the former It's Me approve/deny route, its
// approval-request FCM to It's Me, and the
// echoed-identity matching on the approval call — is
// REMOVED: no route, no push, no echo logic remains in this
// section or the glue. The ONLY approval path is the owner
// panel (GET /gatekeeper/owner/pending +
// POST /gatekeeper/owner/verdict under the one-time owner
// ticket). A pending row nothing auto-completes simply
// waits for that panel.
//
// AMENDMENT (Andrew, Dec 22, 2026, 12:57 ET): "owner
// panel for not its app never needs approve option. Only
// deny if pending or revoke if approved." APPROVE stays
// dropped — It's Me is never an approver. But DENY returns
// in scoped form: POST /gatekeeper/checkin/deny lets It's
// Me deny a PENDING row inside its own App Set group (and
// nothing else). The panel's
// action set for other apps' rows is exactly: Deny if
// pending, Revoke if approved (the pair-keyed revoke leg),
// never Approve.
//
// RULING PASS (Andrew, Dec 22, 2026, 17:44 ET +
// Decision 8): the in-app DENY leg is REMOVED with the
// rest of the in-app approval surface — the 12:57
// amendment above is superseded. It's Me's panel kept
// exactly two powers: its own-group VIEW (the entries
// leg) and the pair-keyed revoke of OTHER apps' rows
// (the revoke leg). No approve, no deny. Deny lives only
// on the owner panel.
//
// SWEEP ROUND 2 (Dec 30, 2026, board 965): the entries
// and revoke legs are themselves now REMOVED — no
// current client calls them, and under the simplified
// model the in-app panel has no powers at all. The
// owner panel (web) is the only surface.



// Is this stored check-in row a MASTER row? The row's own
// is_master flag, or its package — the same test
// gkCheckinRowNormalize applies.
function gkCheckinFieldsIsMaster(fields) {
  if (!fields || typeof fields !== "object") return false;
  return fields.is_master === true ||
    gkCheckinText(fields.package_name) === GK_PLAY_PACKAGE;
}

// A waiting row's fork kind (ruling pass, Decisions 4–5):
// "approval" — the row waits on the owner's act (a master
// row: It's Me, first time only); "master" — the row waits
// on the master (a non-master row). New rows store the
// kind the decision landed them in (pending_kind); rows
// written before the fork carry only "pending
// authorization", and their kind is DERIVED from the row
// itself — a master row was waiting on the owner, a
// non-master row on the master — so no stored row is ever
// mutated to migrate it. A row that is not waiting at all
// has no kind (null).
function gkCheckinPendingKind(fields) {
  if (!fields || typeof fields !== "object") return null;
  const state = gkCheckinText(fields.state);
  if (state !== GK_CHECKIN_STATE_PENDING_APPROVAL &&
      state !== GK_CHECKIN_STATE_PENDING_MASTER &&
      state !== GK_CHECKIN_STATE_PENDING_AUTHORIZATION) {
    return null;
  }
  const stored = gkCheckinText(fields.pending_kind);
  if (stored === GK_CHECKIN_PENDING_KIND_APPROVAL ||
      stored === GK_CHECKIN_PENDING_KIND_MASTER) {
    return stored;
  }
  return gkCheckinFieldsIsMaster(fields)
    ? GK_CHECKIN_PENDING_KIND_APPROVAL
    : GK_CHECKIN_PENDING_KIND_MASTER;
}

// Shape one record into its owner-panel pending row, or
// null when the record is not waiting for authorization.
// The panel's contract fields only: the request it waits on
// (approval_request_id — the GUID the check-in was acked
// with), the record it belongs to, the requesting app's
// identity (package, device, App Set group — as stored),
// when it was requested (the pending section's current
// timestamp), its state, and which trigger escalated it.
// The stored fcm_token and the presented code are never
// shaped out — both are live credentials, not panel data.
function gkCheckinPendingItem(id, fields) {
  if (!fields || typeof fields !== "object") return null;
  const kind = gkCheckinPendingKind(fields);
  if (!kind) return null;
  return {
    request_id: gkCheckinText(fields.approval_request_id) ||
      gkCheckinText(fields.sender_guid),
    record_id: gkCheckinText(id),
    package_name: gkCheckinText(fields.package_name),
    device_id: gkCheckinText(fields.device_id),
    device_uid: gkCheckinText(fields.device_uid) ||
      gkCheckinText(fields.android_id),
    app_set_id_hash: gkCheckinText(fields.app_set_id_hash) ||
      gkCheckinText(fields.app_set_id),
    requested_at: gkCheckinText(fields.pend_current_ts) ||
      gkCheckinText(fields.pending_datetime),
    state: gkCheckinText(fields.state),
    // The fork kind (ruling pass): "approval" rows are the
    // only rows the panel may approve; "master" rows it may
    // only deny (Decision 8). Legacy "pending authorization"
    // rows carry their derived kind here.
    pending_kind: kind,
    escalation_trigger: gkCheckinText(fields.escalation_trigger),
  };
}

// May this verdict land on this record? The owner panel
// is the only verdict face (the ruling pass removed It's
// Me's in-app deny): the verdict must be exactly "approve"
// or "deny", the record must exist and actually be waiting,
// and (when the caller names one) its waiting request must
// be the request the verdict answers. A record in any other
// state, or a request that is not the waiting one, reads as
// the one error approval_unknown — the leg does not confirm
// what is not waiting on it.
//
// THE ACTION SET (Decision 8, ruling pass): approve exists
// ONLY for a pending-approval row — a master row, It's Me,
// first time; approving a pending-master row is refused
// approve_not_available (a non-master row completes by
// re-checking-in against a fresh master, never by an owner
// approval). Deny is available on either pending kind.
// Revoke is not this function's business: the owner
// handler's revoke leg keeps its own existence-only gate,
// as it stood before the fork.
function gkCheckinVerdictDecision(input) {
  const i = input && typeof input === "object" ? input : {};
  if (i.verdict !== "approve" && i.verdict !== "deny") {
    return { ok: false, error: "bad_verdict" };
  }
  const record =
    i.record && typeof i.record === "object" ? i.record : null;
  if (!record) return { ok: false, error: "approval_unknown" };
  const waiting =
    typeof record.approval_request_id === "string"
      ? record.approval_request_id
      : "";
  const asked = typeof i.requestId === "string" ? i.requestId : "";
  if (asked && (!waiting || waiting !== asked)) {
    return { ok: false, error: "approval_unknown" };
  }
  const kind = gkCheckinPendingKind(record);
  if (!kind) {
    return { ok: false, error: "not_pending_authorization" };
  }
  if (i.verdict === "approve" &&
      kind !== GK_CHECKIN_PENDING_KIND_APPROVAL) {
    return { ok: false, error: "approve_not_available" };
  }
  return { ok: true, action: i.verdict };
}

// ---------- §14.9 check-ins: the owner view (pure) ----------
// Board 891: the check-in records had no owner read surface —
// the store carried them and the decisions ran on them, but no
// endpoint ever returned them, so the gate's activity was
// invisible to the owner. These functions shape the stored
// records for the owner view the glue below serves (a JSON read
// and an HTML page, both owner-token gated): one row per app
// instance, newest activity first, the authorization verdict
// computed at READ with the same window the decisions use
// (§14.9: timestamps stored real, window applied at read).
// The stored fcm_token is never shaped out — it is a live push
// address, not display data.

function gkCheckinText(v) {
  return typeof v === "string" && v ? v : null;
}

function gkCheckinMs(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

// Shape one stored check-in record into its owner-view row.
// id is the record's document id; fields is the stored field
// set (gkListCheckinRecords' { id, fields } shape); nowMs and
// windowMs are the read-time verdict inputs. anchorTs is the
// group's anchor timestamp (It's Me's last check-in), when
// the caller computed it: for records carrying a Dec 21,
// 2026 state, the verdict is that state read against the
// anchor's freshness (the window runs from It's Me's
// check-in — the simplified model's one test, Dec 25, 2026:
// a non-master row stands on the master's freshness alone,
// never on a lease of its own); legacy records without a
// state keep the Dec 18 read (their own authorization time
// + window). Returns null when there is no record object to
// shape. Every string field reads as null when absent or not
// a string; the millisecond fields read as null when not
// finite numbers. The stored fcm_token and the last
// presented code are never shaped out — both are live
// credentials, not display data.
function gkCheckinListItem(id, fields, nowMs, windowMs, anchorTs) {
  if (!fields || typeof fields !== "object") return null;
  const authTs = gkCheckinText(fields.auth_current_ts);
  const state = gkCheckinText(fields.state);
  const verdictTs = state ? gkCheckinText(anchorTs) || authTs : authTs;
  const verdictMs = verdictTs ? Date.parse(verdictTs) : NaN;
  return {
    id: gkCheckinText(id),
    package_name: gkCheckinText(fields.package_name),
    app_set_id_hash: gkCheckinText(fields.app_set_id_hash),
    signing_key_fp: gkCheckinText(fields.signing_key_fp),
    device_id: gkCheckinText(fields.device_id),
    device_uid: gkCheckinText(fields.device_uid),
    email: gkCheckinText(fields.email),
    app_version: gkCheckinText(fields.app_version),
    pend_current_guid: gkCheckinText(fields.pend_current_guid),
    pend_current_ts: gkCheckinText(fields.pend_current_ts),
    pend_old_guid: gkCheckinText(fields.pend_old_guid),
    pend_old_ts: gkCheckinText(fields.pend_old_ts),
    auth_current_guid: gkCheckinText(fields.auth_current_guid),
    auth_current_ts: authTs,
    auth_old_guid: gkCheckinText(fields.auth_old_guid),
    auth_old_ts: gkCheckinText(fields.auth_old_ts),
    last_answer_result: gkCheckinText(fields.last_answer_result),
    last_answer_reason: gkCheckinText(fields.last_answer_reason),
    last_answer_response_id: gkCheckinText(fields.last_answer_response_id),
    last_answer_ms: gkCheckinMs(fields.last_answer_ms),
    last_push_result: gkCheckinText(fields.last_push_result),
    last_push_ms: gkCheckinMs(fields.last_push_ms),
    created_ms: gkCheckinMs(fields.created_ms),
    updated_ms: gkCheckinMs(fields.updated_ms),
    state,
    escalation_trigger: gkCheckinText(fields.escalation_trigger),
    is_anchor: fields.package_name === GK_PLAY_PACKAGE,
    authorized: state
      ? state === GK_CHECKIN_STATE_APPROVED &&
        gkCheckinFresh(verdictTs, nowMs, windowMs)
      : gkCheckinFresh(authTs, nowMs, windowMs),
    authorized_until: Number.isNaN(verdictMs)
      ? null
      : new Date(verdictMs + windowMs).toISOString(),
  };
}
// A row's last-activity time: the latest check-in (the pending
// section's current timestamp), falling back to the record's
// updated_ms stamp, else 0 (sorts last).
function gkCheckinActivityMs(item) {
  if (!item || typeof item !== "object") return 0;
  const pend = item.pend_current_ts ? Date.parse(item.pend_current_ts) : NaN;
  if (!Number.isNaN(pend)) return pend;
  return typeof item.updated_ms === "number" ? item.updated_ms : 0;
}

// Newest activity first. Ties break on the record id so the
// order is total and stable across reads.
function gkSortCheckinsNewestFirst(items) {
  const rows = Array.isArray(items) ? items.filter(Boolean) : [];
  return rows.sort((a, b) => {
    const diff = gkCheckinActivityMs(b) - gkCheckinActivityMs(a);
    if (diff) return diff;
    return String(a.id || "").localeCompare(String(b.id || ""));
  });
}

// The presented page token: the Bearer header wins; the
// ?token= query parameter is the fallback a browser can
// actually send. (The runner owner page's rule, mirrored here
// so this section stays self-contained for its tests.)
function gkPresentedToken(authHeader, queryToken) {
  const trim = (v) => (typeof v === "string" ? v.trim() : "");
  const auth = trim(authHeader);
  if (auth.toLowerCase().startsWith("bearer ")) {
    const fromHeader = trim(auth.slice("bearer ".length));
    if (fromHeader) return fromHeader;
  }
  return trim(queryToken);
}

async function gkSha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(String(text == null ? "" : text))
  );
  return gkBytesToHex(new Uint8Array(digest));
}

function gkTimingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

// Page authorization, compared by hash: "unconfigured" while
// no token is configured (absent, empty, or whitespace-only —
// fail closed), "bad" for a missing or wrong presented token,
// "ok" for the match.
async function gkPageAuthState(configuredToken, presentedToken) {
  const trim = (v) => (typeof v === "string" ? v.trim() : "");
  const configured = trim(configuredToken);
  if (!configured) return "unconfigured";
  const presented = trim(presentedToken);
  if (!presented) return "bad";
  const [presentedHash, configuredHash] = await Promise.all([
    gkSha256Hex(presented),
    gkSha256Hex(configured),
  ]);
  return gkTimingSafeEqualHex(presentedHash, configuredHash) ? "ok" : "bad";
}

function gkEscapeHtml(value) {
  return String(value == null ? "" : value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ET rendering of a millisecond time, the owner pages' shape;
// a non-positive or unparseable time reads "never recorded".
function gkFormatEtTime(ms) {
  if (!Number.isFinite(Number(ms)) || Number(ms) <= 0) {
    return "never recorded";
  }
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/New_York",
    year: "numeric", month: "short", day: "numeric",
    hour: "numeric", minute: "2-digit", hour12: true,
  }).formatToParts(new Date(Number(ms)));
  const p = {};
  for (const part of parts) p[part.type] = part.value;
  return `${p.month} ${p.day}, ${p.year}, ${p.hour}:${p.minute} ${p.dayPeriod} ET`;
}

function gkFormatIsoEt(iso) {
  const ms = typeof iso === "string" ? Date.parse(iso) : NaN;
  return Number.isNaN(ms) ? "never recorded" : gkFormatEtTime(ms);
}

// A short form of a full identifier (GUID / hash): first 8
// characters plus an ellipsis, the full value on hover — the
// private section Gatekeeper page's short-form discipline.
function gkShortId(value) {
  return value ? String(value).slice(0, 8) + "…" : "—";
}

const GK_CHECKINS_PAGE_CSS =
  "body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;" +
  "margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1a1a1a;" +
  "background:#fff}" +
  "h1{font-size:1.35rem;margin:0 0 .25rem}" +
  "h2{font-size:1.1rem;margin:1.75rem 0 .5rem}" +
  ".sub{color:#666;margin:0 0 1.5rem;font-size:.9rem}" +
  ".hl{display:grid;grid-template-columns:repeat(auto-fit,minmax(9.5rem,1fr));" +
  "gap:.6rem;margin:.5rem 0 0}" +
  ".hl div{background:#f6f6f6;border:1px solid #e0e0e0;border-radius:6px;" +
  "padding:.55rem .7rem}" +
  ".hl .k{display:block;color:#666;font-size:.75rem;text-transform:uppercase;" +
  "letter-spacing:.04em}" +
  ".hl .v{display:block;font-weight:600;font-size:1.02rem;margin-top:.15rem}" +
  ".badge{font-size:.78rem;font-weight:700;padding:.12rem .5rem;" +
  "border-radius:999px;white-space:nowrap}" +
  ".badge.ok{background:#e2f4e5;color:#14632a}" +
  ".badge.no{background:#fbe3e3;color:#9c1c1c}" +
  ".badge.anchor{background:#e3ecfb;color:#1c4f9c}" +
  ".meta{color:#444;font-size:.92rem;margin:.35rem 0}" +
  ".empty{color:#666}" +
  ".live{font-weight:700;margin:0 0 .25rem}" +
  ".live .dot{color:#14632a}" +
  ".health{color:#444;font-size:.92rem;margin:.15rem 0}";

function gkRenderCheckinsGatePage(heading, message) {
  return "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
    "<title>" + gkEscapeHtml(heading) + " — Gatekeeper check-ins</title>" +
    "<style>" + GK_CHECKINS_PAGE_CSS + "</style></head><body>" +
    "<h1>" + gkEscapeHtml(heading) + "</h1>" +
    "<p class=\"meta\">" + gkEscapeHtml(message) + "</p>" +
    "</body></html>";
}

function gkCheckinHighlight(label, value) {
  return "<div><span class=\"k\">" + gkEscapeHtml(label) + "</span>" +
    "<span class=\"v\">" + gkEscapeHtml(value) + "</span></div>";
}

// Snapshot age for one check-in row (live-health standard pass,
// Dec 25, 2026): whole seconds/minutes/hours/days from the row's
// last check-in stamp to the page's snapshot time; an absent or
// unparseable stamp reads "never recorded", never a fabricated age.
function gkCheckinAgeText(iso, nowMs) {
  const ms = typeof iso === "string" ? Date.parse(iso) : NaN;
  if (!Number.isFinite(ms) || !Number.isFinite(Number(nowMs))) {
    return "never recorded";
  }
  const ageMs = Math.max(0, Number(nowMs) - ms);
  const sec = Math.floor(ageMs / 1000);
  if (sec < 60) return sec + "s ago";
  const min = Math.floor(sec / 60);
  if (min < 60) return min + "m ago";
  const hr = Math.floor(min / 60);
  if (hr < 48) return hr + "h " + (min % 60) + "m ago";
  return Math.floor(hr / 24) + "d " + (hr % 24) + "h ago";
}

// The check-ins page: one block per app instance, in the
// order given (the caller sorts newest first). Every field
// renders defensively — a missing value reads as a dash or
// "never recorded", never as a fabricated check-in. The
// authorization verdict is the read-time one the row carries
// (authorized / authorized_until), never recomputed here.
function gkRenderCheckinsPage(items, windowHours, nowMs) {
  const snapshotMs = Number.isFinite(Number(nowMs)) && Number(nowMs) > 0
    ? Number(nowMs) : Date.now();
  const rows = Array.isArray(items) ? items.filter(Boolean) : [];
  const windowText =
    typeof windowHours === "number" && Number.isFinite(windowHours)
      ? String(windowHours)
      : "12";
  const sections = rows.map((it) => {
    const verdict = it.authorized
      ? "<span class=\"badge ok\">Authorized</span>"
      : "<span class=\"badge no\">Not authorized</span>";
    const anchor = it.is_anchor
      ? " <span class=\"badge anchor\">It's Me — anchor</span>"
      : "";
    const answer = it.last_answer_result
      ? it.last_answer_result +
        (it.last_answer_reason ? ` (${it.last_answer_reason})` : "")
      : "no answer recorded";
    const idLine = (label, value) =>
      "<span title=\"" + gkEscapeHtml(value || "") + "\">" +
      gkEscapeHtml(label + gkShortId(value)) + "</span>";
    return "<section><h2>" +
      gkEscapeHtml(it.package_name || "unknown app") + " " + verdict + anchor +
      "</h2><div class=\"hl\">" +
      gkCheckinHighlight("Last check-in", gkFormatIsoEt(it.pend_current_ts)) +
      gkCheckinHighlight(
        "Authorized until",
        it.authorized ? gkFormatIsoEt(it.authorized_until) : "—") +
      gkCheckinHighlight("Last answer", answer) +
      gkCheckinHighlight("Last push", it.last_push_result || "—") +
      gkCheckinHighlight(
        "State",
        it.state
          ? it.state +
            (it.escalation_trigger ? ` (${it.escalation_trigger})` : "")
          : "—") +
      "</div>" +
      "<p class=\"health\">Section health: " +
      (it.authorized ? "Up \u2014 authorized" : "Down \u2014 not authorized") +
      " \u00b7 last check-in " +
      gkEscapeHtml(gkCheckinAgeText(it.pend_current_ts, snapshotMs)) + "</p>" +
      "<p class=\"meta\">Device " +
      gkEscapeHtml(it.device_uid || it.device_id || "—") +
      " · App Set group " + gkEscapeHtml(gkShortId(it.app_set_id_hash)) +
      " · " + gkEscapeHtml(it.email || "no email recorded") +
      " · version " + gkEscapeHtml(it.app_version || "—") + "</p>" +
      "<p class=\"meta\">Pending: " + idLine("current ", it.pend_current_guid) +
      " (" + gkEscapeHtml(gkFormatIsoEt(it.pend_current_ts)) + ") · " +
      idLine("previous ", it.pend_old_guid) +
      " (" + gkEscapeHtml(gkFormatIsoEt(it.pend_old_ts)) + ")</p>" +
      "<p class=\"meta\">Authorized section: " +
      idLine("current ", it.auth_current_guid) +
      " (" + gkEscapeHtml(gkFormatIsoEt(it.auth_current_ts)) + ") · " +
      idLine("previous ", it.auth_old_guid) +
      " (" + gkEscapeHtml(gkFormatIsoEt(it.auth_old_ts)) + ")</p>" +
      "</section>";
  }).join("\n");
  const list = rows.length
    ? sections
    : "<p class=\"empty\">No check-ins recorded yet.</p>";
  return "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">" +
    "<title>Gatekeeper check-ins</title><style>" + GK_CHECKINS_PAGE_CSS +
    "</style></head><body><h1>Gatekeeper check-ins</h1>" +
    "<p class=\"live\"><span class=\"dot\">\u25cf</span> LIVE \u2014 " +
    "snapshot " + gkEscapeHtml(gkFormatEtTime(snapshotMs)) +
    " \u00b7 data age <span id=\"gk-age\">0s</span></p>" +
    "<p class=\"health\">This page: Up \u2014 HTTP 200 \u00b7 expects 200 " +
    "(unauthenticated requests get HTTP 401 \u00b7 expects 401). " +
    "The page reloads itself every 60 seconds; the age above ticks " +
    "between reloads.</p>" +
    "<script>(function(){var snap=" + String(snapshotMs) + ";" +
    "var el=document.getElementById('gk-age');" +
    "function tick(){if(!el)return;var s=Math.max(0," +
    "Math.floor((Date.now()-snap)/1000));" +
    "el.textContent=s<60?(s+'s'):(Math.floor(s/60)+'m '+(s%60)+'s');}" +
    "tick();setInterval(tick,1000);" +
    "setTimeout(function(){location.reload();},60000);})();</script>" +
    "<p class=\"sub\">Every app's §14.9 check-in record — one row " +
    "per app instance, newest check-in first. The verdict is " +
    "computed at read: authorized while the authorization time " +
    "plus the " + gkEscapeHtml(windowText) + "-hour window is " +
    "still ahead. Read-only; this page changes nothing.</p>" +
    list + "</body></html>";
}

// GET /gatekeeper/checkins/view, the decision half. deps:
// { listCheckins: async () -> rows (already shaped + sorted),
//   windowHours }. Auth mirrors the runner owner page (#132):
// unconfigured refuses everything (503), a bad token is a 401,
// and only "ok" reads the store.
async function gkHandleCheckinsPage(deps, configuredToken, presentedToken) {
  const auth = await gkPageAuthState(configuredToken, presentedToken);
  if (auth === "unconfigured") {
    return {
      status: 503,
      html: gkRenderCheckinsGatePage(
        "Gatekeeper check-ins page not configured",
        "The owner status token has not been deposited yet, so " +
        "this page is closed. Nothing is served until it is."),
    };
  }
  if (auth !== "ok") {
    return {
      status: 401,
      html: gkRenderCheckinsGatePage(
        "Unauthorized",
        "This page needs the owner status token, as the token " +
        "query parameter or an Authorization: Bearer header."),
    };
  }
  const items = await deps.listCheckins();
  return { status: 200, html: gkRenderCheckinsPage(items, deps.windowHours) };
}
// === GATEKEEPER END ===


// ---------- Gatekeeper: legs (impure glue) ----------
// Store, KMS, and HTTP handlers for the pure section above.
// OPERATIONAL STORE: Firestore collections mirroring the Fleet
// Config registry tables (gatekeeper_users / gatekeeper_devices /
// gatekeeper_cert_log / gatekeeper_audit in the fleet-kit
// migration of Dec 17, 2026) field for field. The Postgres tables
// are the registry of record in shape; the signer cannot reach
// that database from a Worker today without opening its network
// posture (see the migration file's operational-store note), so
// every read/write below goes through the small gkStore* surface
// and a Postgres store can replace it without touching the
// endpoint logic. Challenges are Worker-operational only and
// have no Postgres counterpart.
//
// STORE MOVE (Dec 22, 2026): that replacement is built — the
// gate store is Cloud SQL (the fleet_config database) reached
// through Hyperdrive, selected by the GK_STORE binding, with
// the Firestore rows backfilled by /gatekeeper/admin/backfill.
// Records live in the single gk_documents table there, one row
// per document, fields identical to the Firestore shape. The
// Dec 17 Fleet Config registry tables are NOT this store; they
// stay Fleet Config's surface.

const GK_USERS_COLLECTION = "gatekeeper_users";
const GK_DEVICES_COLLECTION = "gatekeeper_devices";
const GK_CERT_LOG_COLLECTION = "gatekeeper_cert_log";
const GK_AUDIT_COLLECTION = "gatekeeper_audit";
const GK_CHALLENGES_COLLECTION = "gatekeeper_challenges";
const GK_STATE_COLLECTION = "gatekeeper_state";
// The §14.9 collections are declared here with the rest (not
// down at the check-in glue) because the store section
// enumerates every gate collection in GK_SQL_COLLECTIONS.
const GK_CHECKINS_COLLECTION = "gatekeeper_checkins";
const GK_CHECKIN_ANSWERS_COLLECTION = "gatekeeper_checkin_answers";
// The §14.10 bypass store (Dec 23, 2026): GUID-keyed verifier
// records, the current-GUID pointer, the reset session, and the
// throttle state — see the GATEKEEPER BYPASS section.
const GK_BYPASS_COLLECTION = "gatekeeper_bypass";
// The request-ID dedupe record for the device legs (see
// REQUEST-ID DEDUPE in the pure section): one gatekeeper_state
// document holding one seen-entry list per leg —
// challenge_seen / enroll_seen / status_seen.
const GK_SEEN_DOC_ID = "request_id_seen";
const GK_USER_ID = "andrew";
const GK_CURRENT_KID = "root-2026-1";
const GK_KEY_VERSION_NAME =
  "projects/family-routines-app/locations/us-east1/keyRings/gatekeeper" +
  "/cryptoKeys/root-2026-1/cryptoKeyVersions/1";
const GK_KMS_SCOPE = "https://www.googleapis.com/auth/cloudkms";
// The bypass legs' Secret Manager scope (Dec 23, 2026): the
// server-side token is minted from the Firebase service
// account, whose Secret Manager grants are per-secret roles
// on the bypass secrets only (receiver/deploy/
// gate_bypass_sm_apply.py). The client salt is the exception:
// it lives in the client-secrets project and is read with the
// dedicated reader credential (see the GATEKEEPER BYPASS
// section's Secret Manager legs).
const GK_SM_SCOPE = "https://www.googleapis.com/auth/secretmanager";
const GK_REVOCATION_URL = "https://android.googleapis.com/attestation/status";

// ---------- Gatekeeper store: Cloud SQL via Hyperdrive ----------

// === GATEKEEPER SQL STORE BEGIN ===
// The gate store's operational home moved from Firestore to
// Cloud SQL for PostgreSQL (Andrew, Dec 22, 2026): the database
// of record is the fleet_config database in project
// fleet-config-516603, reached from this Worker through the
// GK_HYPERDRIVE Hyperdrive binding (caching disabled at the
// config; pooling is Hyperdrive's). Records keep the IDENTICAL
// shape they had as Firestore documents: one row per document in
// the gk_documents table (collection, doc_id, fields jsonb), and
// every value round-trips as the same JSON value the Firestore
// converters produced, so no endpoint logic changed — only the
// gkStore* surface below knows which store answers.
//
// Selection: env.GK_STORE, trimmed — "sql" selects Cloud SQL and
// anything else (including unset) selects Firestore, which stays
// the fallback until the owner flips the binding after the
// backfill verifies. GK_STORE=sql without the GK_HYPERDRIVE
// binding fails closed (gk_sql_not_configured), never silently
// falls back: a store that cannot answer must say so.
//
// The database user is the dedicated `gatekeeper` user, whose
// only table grant is gk_documents (verified at build time: it
// cannot read, write, alter, or grant any Fleet Config table).
// Its password lives in Google Secret Manager
// (GATEKEEPER_DB_PASSWORD) as the master; the working copy sits
// inside the Hyperdrive config, deposited by
// receiver/deploy/gate_hyperdrive_apply.mjs — the same
// master/working-copy pattern as the channel's webhook secret.
//
// The Postgres client below is hand-rolled, like the Firestore
// REST glue above: this Worker ships as one dependency-free
// file, so no pg driver can ride along. It speaks the extended
// query protocol with text-format parameters and authenticates
// with SCRAM-SHA-256 (plus cleartext/MD5 fallbacks for proxies
// that ask). One store call opens one Hyperdrive connection —
// Hyperdrive pools the server side, so a logical session per
// call is the documented cheap shape at gate scale.

const GK_SQL_TABLE = "gk_documents";
const GK_SQL_COLLECTIONS = [
  GK_USERS_COLLECTION,
  GK_DEVICES_COLLECTION,
  GK_CERT_LOG_COLLECTION,
  GK_AUDIT_COLLECTION,
  GK_CHALLENGES_COLLECTION,
  GK_STATE_COLLECTION,
  GK_CHECKINS_COLLECTION,
  GK_CHECKIN_ANSWERS_COLLECTION,
  GK_BYPASS_COLLECTION,
];
const GK_PG_TIMEOUT_MS = 10000;

function gkStoreSqlSelected(env) {
  return (
    !!env &&
    typeof env.GK_STORE === "string" &&
    env.GK_STORE.trim().toLowerCase() === "sql"
  );
}

// --- byte helpers (the wire protocol is big-endian throughout) ---
function gkPgConcat(parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function gkPgU32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}
function gkPgU16(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n & 0xffff);
  return b;
}
function gkPgCString(s) {
  return gkPgConcat([new TextEncoder().encode(String(s)), new Uint8Array([0])]);
}
function gkPgMessage(type, body) {
  return gkPgConcat([
    new TextEncoder().encode(type),
    gkPgU32(body.length + 4),
    body,
  ]);
}
function gkPgReadU32(buf, off) {
  return new DataView(buf.buffer, buf.byteOffset + off, 4).getUint32(0);
}
function gkPgReadU16(buf, off) {
  return new DataView(buf.buffer, buf.byteOffset + off, 2).getUint16(0);
}

// A byte pipe over a connected socket: { write, readExact, close }.
// readExact resolves with exactly n bytes or throws
// gk_sql_conn_closed. The pipe carries no timer of its own; the
// session bounds every exchange (see gkPgWithTimeout), so no
// store call can wait unbounded.
function gkPgPipeFromSocket(socket) {
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  let buf = new Uint8Array(0);
  async function fill(n) {
    while (buf.length < n) {
      const step = await reader.read();
      if (!step || step.done) throw storeError("gk_sql_conn_closed");
      if (step.value && step.value.length) {
        buf = gkPgConcat([buf, step.value]);
      }
    }
  }
  return {
    async write(bytes) {
      await writer.write(bytes);
    },
    async readExact(n) {
      await fill(n);
      const out = buf.slice(0, n);
      buf = buf.slice(n);
      return out;
    },
    close() {
      try {
        socket.close();
      } catch (_) {
        /* already closed */
      }
    },
  };
}

async function gkPgWithTimeout(promise, timeoutMs, onTimeout) {
  let timer = null;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          if (onTimeout) {
            try {
              onTimeout();
            } catch (_) {
              /* ignore */
            }
          }
          reject(storeError("gk_sql_timeout"));
        }, timeoutMs || GK_PG_TIMEOUT_MS);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Read one backend message: { type, body }.
async function gkPgReadMessage(pipe) {
  const head = await pipe.readExact(5);
  const type = String.fromCharCode(head[0]);
  const len = gkPgReadU32(head, 1);
  if (len < 4 || len > 64 * 1024 * 1024) {
    throw storeError("gk_sql_bad_message");
  }
  const body = len > 4 ? await pipe.readExact(len - 4) : new Uint8Array(0);
  return { type, body };
}

function gkPgErrorFromBody(body) {
  const fields = {};
  let off = 0;
  const dec = new TextDecoder();
  while (off < body.length && body[off] !== 0) {
    const code = String.fromCharCode(body[off]);
    let end = off + 1;
    while (end < body.length && body[end] !== 0) end++;
    fields[code] = dec.decode(body.slice(off + 1, end));
    off = end + 1;
  }
  const sqlstate = fields.C || "unknown";
  const err = storeError(`gk_sql_${sqlstate}`);
  err.sqlstate = sqlstate;
  err.pgMessage = fields.M || "";
  err.pgSeverity = fields.S || "";
  return err;
}

// --- MD5 (RFC 1321), for the MD5 password-auth leg ---
// Hyperdrive's client-facing socket answers the startup with
// an MD5 password challenge (the password is the one in the
// binding's connectionString; Hyperdrive holds the real origin
// credentials). WebCrypto has no MD5, so the digest is computed
// here — a small, spec-transcribed implementation, pinned
// against the RFC 1321 test suite in
// gatekeeper_sql_store_test.mjs. The K table is derived from
// the sine function exactly as the RFC defines it, so there is
// no 64-entry constant table to mistype.
function gkMd5Hex(input) {
  const bytes =
    typeof input === "string" ? new TextEncoder().encode(input) : input;
  const bitLen = bytes.length * 8;
  let paddedLen = bytes.length + 1;
  while (paddedLen % 64 !== 56) paddedLen++;
  paddedLen += 8;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(paddedLen - 8, bitLen >>> 0, true);
  dv.setUint32(paddedLen - 4, Math.floor(bitLen / 4294967296), true);
  const S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
  ];
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const M = new Uint32Array(16);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let j = 0; j < 16; j++) M[j] = dv.getUint32(off + j * 4, true);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const K = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296);
      const sum = A + F + K + M[g];
      const rotated = ((sum << S[i]) | (sum >>> (32 - S[i]))) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotated) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  let hex = "";
  for (const word of [a0, b0, c0, d0]) {
    for (let i = 0; i < 4; i++) {
      hex += ((word >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
    }
  }
  return hex;
}

// --- SCRAM-SHA-256 (RFC 5802 / 7677) ---
function gkB64Encode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function gkB64DecodeToBytes(s) {
  const bin = atob(String(s || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function gkHmacSha256(keyBytes, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    typeof data === "string" ? new TextEncoder().encode(data) : data
  );
  return new Uint8Array(sig);
}
async function gkSha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
async function gkPbkdf2Sha256(password, saltBytes, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    key,
    256
  );
  return new Uint8Array(bits);
}
// The SCRAM client math, split from the transport so the test
// suite can pin it against the RFC 7677 worked example with an
// injected nonce.
async function gkScramClientFirst(user, clientNonce) {
  const bare = `n=${String(user).replace(/=/g, "=3D").replace(/,/g, "=2C")},r=${clientNonce}`;
  return { bare, message: `n,,${bare}` };
}
async function gkScramClientFinal(password, clientFirstBare, serverFirst) {
  const parts = {};
  for (const piece of String(serverFirst).split(",")) {
    const eq = piece.indexOf("=");
    if (eq > 0) parts[piece.slice(0, eq)] = piece.slice(eq + 1);
  }
  const serverNonce = parts.r || "";
  const salt = gkB64DecodeToBytes(parts.s || "");
  const iterations = Number(parts.i || "0");
  if (!serverNonce || !salt.length || !iterations) {
    throw storeError("gk_sql_scram_bad_server_first");
  }
  const salted = await gkPbkdf2Sha256(password, salt, iterations);
  const clientKey = await gkHmacSha256(salted, "Client Key");
  const storedKey = await gkSha256(clientKey);
  const withoutProof = `c=biws,r=${serverNonce}`;
  const authMessage = `${clientFirstBare},${serverFirst},${withoutProof}`;
  const signature = await gkHmacSha256(storedKey, authMessage);
  const proof = new Uint8Array(clientKey.length);
  for (let i = 0; i < clientKey.length; i++) {
    proof[i] = clientKey[i] ^ signature[i];
  }
  const serverKey = await gkHmacSha256(salted, "Server Key");
  const expectedServerSignature = gkB64Encode(
    await gkHmacSha256(serverKey, authMessage)
  );
  return {
    message: `${withoutProof},p=${gkB64Encode(proof)}`,
    expectedServerSignature,
    serverNonce,
  };
}
function gkScramRandomNonce() {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return gkB64Encode(bytes);
}

// Connect over an already-open pipe and authenticate. `auth` is
// { user, password, database }. Resolves once the server sends
// ReadyForQuery; the returned session runs extended-protocol
// queries with text parameters.
async function gkPgConnect(pipe, auth, timeoutMs) {
  return gkPgExchange(pipe, auth, timeoutMs || GK_PG_TIMEOUT_MS);
}

async function gkPgExchange(pipe, auth, timeoutMs) {
  const startup = gkPgConcat([
    gkPgU32(196608),
    gkPgCString("user"),
    gkPgCString(auth.user),
    gkPgCString("database"),
    gkPgCString(auth.database),
    gkPgCString("client_encoding"),
    gkPgCString("UTF8"),
    new Uint8Array([0]),
  ]);
  const authWrite = pipe.write(
    gkPgConcat([gkPgU32(startup.length + 4), startup])
  );
  await gkPgWithTimeout(authWrite, timeoutMs, () => pipe.close());
  let scram = null;
  let ready = false;
  while (!ready) {
    const msg = await gkPgWithTimeout(gkPgReadMessage(pipe), timeoutMs, () =>
      pipe.close()
    );
    if (msg.type === "R") {
      const code = gkPgReadU32(msg.body, 0);
      if (code === 0) {
        // AuthenticationOk — fall through to the wait for Ready.
      } else if (code === 3) {
        await pipe.write(
          gkPgMessage("p", gkPgCString(auth.password))
        );
      } else if (code === 5) {
        // MD5 password auth — what Hyperdrive's client-facing
        // socket asks for (verified live Dec 22, 2026).
        const salt = msg.body.slice(4, 8);
        const stage1 = gkMd5Hex(`${auth.password}${auth.user}`);
        const stage2 = gkMd5Hex(
          gkPgConcat([new TextEncoder().encode(stage1), salt])
        );
        await pipe.write(gkPgMessage("p", gkPgCString(`md5${stage2}`)));
      } else if (code === 10) {
        const text = new TextDecoder().decode(msg.body.slice(4));
        if (!text.split("\0").includes("SCRAM-SHA-256")) {
          throw storeError("gk_sql_scram_unavailable");
        }
        const first = await gkScramClientFirst(
          auth.user,
          gkScramRandomNonce()
        );
        scram = { firstBare: first.bare };
        const initial = gkPgConcat([
          gkPgCString("SCRAM-SHA-256"),
          gkPgU32(new TextEncoder().encode(first.message).length),
          new TextEncoder().encode(first.message),
        ]);
        await pipe.write(gkPgMessage("p", initial));
      } else if (code === 11) {
        if (!scram) throw storeError("gk_sql_scram_state");
        const serverFirst = new TextDecoder().decode(msg.body.slice(4));
        const fin = await gkScramClientFinal(
          auth.password,
          scram.firstBare,
          serverFirst
        );
        scram.expectedServerSignature = fin.expectedServerSignature;
        await pipe.write(
          gkPgMessage("p", new TextEncoder().encode(fin.message))
        );
      } else if (code === 12) {
        if (!scram) throw storeError("gk_sql_scram_state");
        const text = new TextDecoder().decode(msg.body.slice(4));
        const v = (text.split(",").find((p) => p.startsWith("v=")) || "").slice(2);
        if (v !== scram.expectedServerSignature) {
          throw storeError("gk_sql_scram_server_signature");
        }
      } else {
        throw storeError(`gk_sql_auth_${code}`);
      }
    } else if (msg.type === "E") {
      throw gkPgErrorFromBody(msg.body);
    } else if (msg.type === "Z") {
      ready = true;
    }
    // 'S' ParameterStatus and 'K' BackendKeyData need no answer.
  }

  async function query(text, values) {
    return gkPgWithTimeout(runQuery(text, values), timeoutMs, () =>
      pipe.close()
    );
  }

  async function runQuery(text, values) {
    const params = (values || []).map(gkPgEncodeParam);
    const parse = gkPgMessage(
      "P",
      gkPgConcat([
        gkPgCString(""),
        gkPgCString(text),
        gkPgU16(0),
      ])
    );
    const bindParts = [
      gkPgCString(""),
      gkPgCString(""),
      gkPgU16(1),
      gkPgU16(0),
      gkPgU16(params.length),
    ];
    for (const p of params) {
      if (p === null) {
        bindParts.push(gkPgU32(0xffffffff));
      } else {
        bindParts.push(gkPgU32(p.length), p);
      }
    }
    bindParts.push(gkPgU16(1), gkPgU16(0));
    const bind = gkPgMessage("B", gkPgConcat(bindParts));
    const describe = gkPgMessage(
      "D",
      gkPgConcat([new TextEncoder().encode("P"), gkPgCString("")])
    );
    const execute = gkPgMessage(
      "E",
      gkPgConcat([gkPgCString(""), gkPgU32(0)])
    );
    const sync = gkPgMessage("S", new Uint8Array(0));
    await pipe.write(gkPgConcat([parse, bind, describe, execute, sync]));
    const rows = [];
    let failure = null;
    let done = false;
    while (!done) {
      const msg = await gkPgReadMessage(pipe);
      if (msg.type === "D") {
        const count = gkPgReadU16(msg.body, 0);
        const row = [];
        let off = 2;
        for (let i = 0; i < count; i++) {
          const len = gkPgReadU32(msg.body, off);
          off += 4;
          if (len === 0xffffffff) {
            row.push(null);
          } else {
            row.push(new TextDecoder().decode(msg.body.slice(off, off + len)));
            off += len;
          }
        }
        rows.push(row);
      } else if (msg.type === "E") {
        failure = gkPgErrorFromBody(msg.body);
      } else if (msg.type === "Z") {
        done = true;
      }
      // '1' ParseComplete, '2' BindComplete, 'T' RowDescription,
      // 'n' NoData, 'C' CommandComplete, 'N' NoticeResponse: no
      // client action.
    }
    if (failure) throw failure;
    return rows;
  }

  return {
    query,
    close() {
      pipe.close();
    },
  };
}

function gkPgEncodeParam(value) {
  if (value === null || value === undefined) return null;
  if (typeof value === "string") return new TextEncoder().encode(value);
  if (typeof value === "number") {
    return new TextEncoder().encode(String(value));
  }
  if (typeof value === "boolean") {
    return new TextEncoder().encode(value ? "true" : "false");
  }
  return new TextEncoder().encode(JSON.stringify(value));
}

// Connection parameters for the SQL store. Hyperdrive's
// connectionString carries the origin credentials the config
// holds; the GK_SQL_* plain bindings are the fallback for direct
// (non-Hyperdrive) test rigs. A pipe factory override exists for
// the test suite's scripted server; production always uses the
// GK_HYPERDRIVE binding.
let gkSqlPipeFactoryOverride = null;
function gkSqlSetPipeFactoryForTest(factory) {
  gkSqlPipeFactoryOverride = factory;
}
function gkSqlConnParams(env) {
  const binding = env ? env.GK_HYPERDRIVE : null;
  if (binding && typeof binding.connectionString === "string") {
    try {
      const url = new URL(binding.connectionString);
      return {
        user: decodeURIComponent(url.username || ""),
        password: decodeURIComponent(url.password || ""),
        database: decodeURIComponent(
          (url.pathname || "").replace(/^\//, "")
        ),
      };
    } catch (_) {
      /* fall through to the plain bindings */
    }
  }
  const user = env && typeof env.GK_SQL_USER === "string"
    ? env.GK_SQL_USER.trim() : "";
  const password = env && typeof env.GK_SQL_PASSWORD === "string"
    ? env.GK_SQL_PASSWORD : "";
  const database = env && typeof env.GK_SQL_DB === "string"
    ? env.GK_SQL_DB.trim() : "";
  if (user && database) return { user, password, database };
  return null;
}
async function gkSqlSession(env) {
  const params = gkSqlConnParams(env);
  if (!params) throw storeError("gk_sql_not_configured");
  let pipe;
  if (gkSqlPipeFactoryOverride) {
    pipe = await gkSqlPipeFactoryOverride(env, params);
  } else {
    const binding = env ? env.GK_HYPERDRIVE : null;
    if (!binding || typeof binding.connect !== "function") {
      throw storeError("gk_sql_not_configured");
    }
    pipe = gkPgPipeFromSocket(binding.connect());
  }
  try {
    return await gkPgConnect(pipe, params, GK_PG_TIMEOUT_MS);
  } catch (err) {
    try {
      pipe.close();
    } catch (_) {
      /* ignore */
    }
    throw err;
  }
}
async function gkSqlQuery(env, text, values) {
  const session = await gkSqlSession(env);
  try {
    return await session.query(text, values);
  } finally {
    session.close();
  }
}

// --- the store surface (identical shapes to the Firestore glue) ---
const GK_SQL_GET =
  `SELECT fields FROM ${GK_SQL_TABLE} WHERE collection = $1 AND doc_id = $2`;
const GK_SQL_PATCH =
  `INSERT INTO ${GK_SQL_TABLE} (collection, doc_id, fields) ` +
  `VALUES ($1, $2, $3::jsonb) ` +
  `ON CONFLICT (collection, doc_id) DO UPDATE ` +
  `SET fields = ${GK_SQL_TABLE}.fields || EXCLUDED.fields, ` +
  `source_updated_at = NULL, updated_at = now()`;
const GK_SQL_CREATE =
  `INSERT INTO ${GK_SQL_TABLE} (collection, doc_id, fields) ` +
  `VALUES ($1, $2, $3::jsonb)`;
const GK_SQL_CREATE_ONLY =
  `INSERT INTO ${GK_SQL_TABLE} (collection, doc_id, fields) ` +
  `VALUES ($1, $2, $3::jsonb) ON CONFLICT DO NOTHING RETURNING doc_id`;
const GK_SQL_LIST =
  `SELECT fields FROM ${GK_SQL_TABLE} WHERE collection = $1 ` +
  `ORDER BY doc_id LIMIT $2`;
const GK_SQL_LIST_IDS =
  `SELECT doc_id, fields FROM ${GK_SQL_TABLE} WHERE collection = $1 ` +
  `ORDER BY doc_id LIMIT $2`;
const GK_SQL_QUERY_EQUAL =
  `SELECT fields FROM ${GK_SQL_TABLE} WHERE collection = $1 ` +
  `AND fields->>$2 = $3 ORDER BY doc_id LIMIT $4`;
const GK_SQL_COUNT =
  `SELECT count(*) FROM ${GK_SQL_TABLE} WHERE collection = $1`;
// Retention delete (Dec 22, 2026): the oldest rows of one
// collection whose store-maintained stamp is older than the
// cutoff, bounded per call, returning the deleted ids so the
// caller counts exactly what went. The stamp is updated_at —
// the column the store itself maintains on every write (the
// table default now() at insert; the patch upsert sets
// updated_at = now()). source_updated_at cannot age live rows:
// only the backfill upsert populates it, and ordinary writes
// leave it NULL (verified live against the table, Dec 22, 2026:
// updated_at is NOT NULL DEFAULT now(), source_updated_at
// nullable and backfill-only).
const GK_SQL_DELETE_OLDER =
  `DELETE FROM ${GK_SQL_TABLE} WHERE (collection, doc_id) IN (` +
  `SELECT collection, doc_id FROM ${GK_SQL_TABLE} ` +
  `WHERE collection = $1 AND updated_at < $2::timestamptz ` +
  `ORDER BY updated_at ASC LIMIT $3) RETURNING doc_id`;
// The born-denied device class trim (SPEC §9 retention
// amendment, Decision 10): device records born DENIED at
// enrollment (enroll_outcome "denied" — the missing /
// malformed App Set ID marks) join the daily trim on the
// same 14-day age. The class predicate lives in the query
// itself — status DENIED *and* the enroll outcome — so a
// device denied any other way, and every live device
// record (PENDING / ACTIVE / REVOKED), is never touched.
const GK_SQL_DELETE_BORN_DENIED_DEVICES =
  `DELETE FROM ${GK_SQL_TABLE} WHERE (collection, doc_id) IN (` +
  `SELECT collection, doc_id FROM ${GK_SQL_TABLE} ` +
  `WHERE collection = $1 AND updated_at < $2::timestamptz ` +
  `AND fields->>'status' = 'DENIED' ` +
  `AND fields->>'enroll_outcome' = 'denied' ` +
  `ORDER BY updated_at ASC LIMIT $3) RETURNING doc_id`;
const GK_SQL_BACKFILL_UPSERT =
  `INSERT INTO ${GK_SQL_TABLE} (collection, doc_id, fields, source_updated_at) ` +
  `VALUES ($1, $2, $3::jsonb, $4) ` +
  `ON CONFLICT (collection, doc_id) DO UPDATE ` +
  `SET fields = EXCLUDED.fields, ` +
  `source_updated_at = EXCLUDED.source_updated_at, updated_at = now() ` +
  `WHERE ${GK_SQL_TABLE}.source_updated_at IS NOT NULL ` +
  `AND EXCLUDED.source_updated_at >= ${GK_SQL_TABLE}.source_updated_at ` +
  `RETURNING doc_id`;

// Firestore-style auto id: 20 chars from the same alphabet
// Firestore uses, minted locally — the SQL store has no server
// id generator and the id is opaque to every caller.
function gkStoreNewId() {
  const alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  let id = "";
  for (const b of bytes) id += alphabet[b % alphabet.length];
  return id;
}

function gkStoreCleanFields(fieldsObj) {
  const clean = {};
  for (const [k, v] of Object.entries(fieldsObj || {})) {
    if (v !== undefined) clean[k] = v;
  }
  return clean;
}

async function gkStoreGetDoc(env, collection, id) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_GET, [collection, id]);
    if (!rows.length) return null;
    return JSON.parse(rows[0][0]);
  }
  return firestoreGetDoc(env, collection, id);
}

async function gkStorePatchFields(env, collection, id, fieldsObj) {
  if (gkStoreSqlSelected(env)) {
    await gkSqlQuery(env, GK_SQL_PATCH, [
      collection,
      id,
      JSON.stringify(gkStoreCleanFields(fieldsObj)),
    ]);
    return true;
  }
  return firestorePatchFields(env, collection, id, fieldsObj);
}

async function gkStoreCreateDoc(env, collection, fieldsObj) {
  if (gkStoreSqlSelected(env)) {
    const id = gkStoreNewId();
    await gkSqlQuery(env, GK_SQL_CREATE, [
      collection,
      id,
      JSON.stringify(gkStoreCleanFields(fieldsObj)),
    ]);
    return id;
  }
  return firestoreCreateDoc(env, collection, fieldsObj);
}

async function gkStoreCreateOnlyDoc(env, collection, id, fieldsObj) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_CREATE_ONLY, [
      collection,
      id,
      JSON.stringify(gkStoreCleanFields(fieldsObj)),
    ]);
    return rows.length > 0;
  }
  return firestoreCreateOnlyDoc(env, collection, id, fieldsObj);
}

async function gkStoreListDocs(env, collection, pageSize) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_LIST, [
      collection,
      pageSize || 100,
    ]);
    return rows.map((r) => JSON.parse(r[0]));
  }
  return firestoreListDocs(env, collection, pageSize);
}

async function gkStoreListDocsWithIds(env, collection, pageSize) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_LIST_IDS, [
      collection,
      pageSize || 100,
    ]);
    return rows.map((r) => ({ id: r[0], fields: JSON.parse(r[1]) }));
  }
  const token = await getAccessToken(env);
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}?pageSize=${pageSize || 100}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (!res.ok) throw storeError(`firestore_list_http_${res.status}`, res.status);
  const data = await res.json();
  return (data.documents || []).map((doc) => ({
    id: String(doc.name || "").split("/").pop(),
    fields: docToObject(doc),
  }));
}

// Single-field equality lookup — the one structured query the
// gate performs (the check-in pickup's response_id leg).
async function gkStoreQueryEqual(env, collection, field, value, limit) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_QUERY_EQUAL, [
      collection,
      field,
      value,
      limit || 1,
    ]);
    return rows.map((r) => JSON.parse(r[0]));
  }
  const rawDocs = await firestoreRunQuery(env, collection, {
    where: {
      fieldFilter: {
        field: { fieldPath: field },
        op: "EQUAL",
        value: { stringValue: value },
      },
    },
    limit: limit || 1,
  });
  return rawDocs.map(docToObject);
}

// Delete one collection's rows stamped older than the cutoff
// (see GK_SQL_DELETE_OLDER), at most `limit` of them, oldest
// first; returns the number deleted. On the Firestore store
// this returns null — not applicable: the retention sweep
// treats null as a skip, because Firestore is the pre-move
// fallback copy (frozen while SQL is selected, and the very
// copy a GK_STORE flip-back would fall back TO — trimming it
// would destroy the fallback; if the owner ever runs on it
// again, the sweep's skip is logged, never silent).
async function gkStoreDeleteOlderThan(env, collection, cutoffIso, limit) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_DELETE_OLDER, [
      collection,
      cutoffIso,
      limit,
    ]);
    return rows.length;
  }
  return null;
}

// Delete up to `limit` BORN-DENIED device records older
// than the cutoff (Decision 10's class trim — see
// GK_SQL_DELETE_BORN_DENIED_DEVICES). SQL store only, like
// the sweep itself: on the Firestore fallback it returns
// null and deletes nothing.
async function gkStoreDeleteBornDeniedDevices(env, cutoffIso, limit) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_DELETE_BORN_DENIED_DEVICES, [
      GK_DEVICES_COLLECTION,
      cutoffIso,
      limit,
    ]);
    return rows.length;
  }
  return null;
}

const GK_SQL_DELETE_ONE =
  `DELETE FROM ${GK_SQL_TABLE} WHERE collection = $1 AND doc_id = $2 ` +
  `RETURNING doc_id`;

// Delete exactly one document by id (the §14.10 bypass
// pending-reset clear). SQL store: the DELETE above; the
// Firestore fallback: firestoreDeleteDoc. Returns true when
// a document was deleted.
async function gkStoreDeleteDoc(env, collection, id) {
  if (gkStoreSqlSelected(env)) {
    const rows = await gkSqlQuery(env, GK_SQL_DELETE_ONE, [collection, id]);
    return rows.length > 0;
  }
  return firestoreDeleteDoc(env, collection, id);
}

// ---------- Gatekeeper store retention sweep ----------
// Andrew's ruling (Dec 22, 2026): "we should trim to last
// 14 days." The gate store's event-like collections —
// check-ins, check-in answers, challenges, the audit trail,
// the cert log — are history: a row per event, growing
// unbounded (the Dec 22 backfill alone carried 353 challenge
// rows). The identity/state collections (users, devices,
// state) are current-state records, not history, and are
// NEVER age-trimmed, however old their rows get — with ONE
// ruled exception (SPEC §9 retention amendment,
// Decision 10): device records BORN DENIED at enrollment
// are dead on arrival, never become current state, and
// join the trim as a class on the same 14-day age (see
// GK_SQL_DELETE_BORN_DENIED_DEVICES); live device records
// remain never-trimmed. The §14.10 bypass collection has
// its own leg of the same sweep (compliance C-S2, Dec 23,
// 2026 — see gkBypassRetentionTrim): its non-current
// verifier records trim on the same 14 days and its stale
// pending_reset records on their 30-minute TTL, while its
// current-state records (pointer, current verifier,
// throttle) are never age-trimmed.
//
// The sweep runs through the gkStore* surface like every
// other gate leg, ages rows on the store-maintained
// updated_at stamp (see GK_SQL_DELETE_OLDER), and is bounded
// three ways: at most GK_RETENTION_BATCH_PER_COLLECTION rows
// per collection per run (a larger backlog drains over
// successive runs), a ~daily cadence, and a 1-hour retry
// floor after a failure — the cadence lives in a state-doc
// next_due_ms so the every-minute cron trigger costs one
// state read per run at most (the scheduled wrapper also
// caches the due time in-isolate). A run's outcome is a
// result object, never a throw: {ran:false, skipped} when
// not due or not applicable, {ran:true, deleted, total} on
// success, {ran:true, failed:true, cls, severity,
// consecutive_failures} on failure — severity WARN for the
// first failures, CRITICAL once failures persist
// (GK_RETENTION_CRITICAL_AFTER in a row); the scheduled
// wrapper names the signal and raises the fleet event at
// CRITICAL. The failure count lives in the same state doc;
// stamping it is best-effort (a fully-down store cannot be
// stamped either, and fails loudly everywhere else first).
const GK_RETENTION_DAYS = 14;
const GK_RETENTION_INTERVAL_MS = 20 * 3600 * 1000;
const GK_RETENTION_RETRY_MS = 3600 * 1000;
const GK_RETENTION_BATCH_PER_COLLECTION = 500;
const GK_RETENTION_STATE_DOC = "retention_sweep";
const GK_RETENTION_CRITICAL_AFTER = 3;
const GK_RETENTION_EVENT_COLLECTIONS = [
  GK_CHECKINS_COLLECTION,
  GK_CHECKIN_ANSWERS_COLLECTION,
  GK_AUDIT_COLLECTION,
  GK_CERT_LOG_COLLECTION,
  GK_CHALLENGES_COLLECTION,
];

function gkRetentionCutoffIso(nowMs) {
  return new Date(nowMs - GK_RETENTION_DAYS * 24 * 3600 * 1000).toISOString();
}

async function gkRetentionSweepRun(env, nowMs) {
  if (!gkStoreSqlSelected(env)) {
    return { ran: false, skipped: "store_not_sql" };
  }
  let state = null;
  try {
    state = await gkStoreGetDoc(env, GK_STATE_COLLECTION, GK_RETENTION_STATE_DOC);
  } catch (_) {
    state = null;
  }
  const nextDueMs =
    state && Number.isFinite(Number(state.next_due_ms))
      ? Number(state.next_due_ms)
      : 0;
  if (nowMs < nextDueMs) {
    return { ran: false, skipped: "not_due", next_due_ms: nextDueMs };
  }
  const prevFailures =
    state && Number.isFinite(Number(state.consecutive_failures))
      ? Number(state.consecutive_failures)
      : 0;
  const cutoffIso = gkRetentionCutoffIso(nowMs);
  const deleted = {};
  try {
    for (const collection of GK_RETENTION_EVENT_COLLECTIONS) {
      deleted[collection] = await gkStoreDeleteOlderThan(
        env, collection, cutoffIso, GK_RETENTION_BATCH_PER_COLLECTION);
    }
    // The born-denied device class (Decision 10): its own
    // bounded leg of the same run, reported under its own
    // key so the run's record shows the class separately
    // from the (never-trimmed) devices collection.
    deleted[GK_DEVICES_COLLECTION + ":born_denied"] =
      await gkStoreDeleteBornDeniedDevices(
        env, cutoffIso, GK_RETENTION_BATCH_PER_COLLECTION);
    // The §14.10 bypass collection's own leg (compliance
    // C-S2, Dec 23, 2026): non-current verifier records on
    // the same 14-day convention, stale pending_reset
    // records past their TTL, current-state never touched.
    // The typeof guard exists for sliced test harnesses
    // that carry this section without the bypass glue
    // section; in the Worker both always ship together.
    if (typeof gkBypassRetentionTrim === "function") {
      const bypassTrim = await gkBypassRetentionTrim(env, nowMs);
      deleted[GK_BYPASS_COLLECTION + ":verifiers"] =
        bypassTrim.deleted_verifiers;
      deleted[GK_BYPASS_COLLECTION + ":pending_reset"] =
        bypassTrim.deleted_pending;
    }
  } catch (err) {
    const cls = (err && err.cls) || (err && err.name) || "unknown";
    const failures = prevFailures + 1;
    try {
      await gkStorePatchFields(env, GK_STATE_COLLECTION, GK_RETENTION_STATE_DOC, {
        consecutive_failures: failures,
        last_failure_ms: nowMs,
        last_error_class: cls,
        next_due_ms: nowMs + GK_RETENTION_RETRY_MS,
      });
    } catch (_) {
      /* best effort — see the section comment */
    }
    return {
      ran: true,
      failed: true,
      cls,
      consecutive_failures: failures,
      severity: failures >= GK_RETENTION_CRITICAL_AFTER ? "CRITICAL" : "WARN",
      next_due_ms: nowMs + GK_RETENTION_RETRY_MS,
    };
  }
  let total = 0;
  for (const n of Object.values(deleted)) total += n || 0;
  const nextDue = nowMs + GK_RETENTION_INTERVAL_MS;
  try {
    await gkStorePatchFields(env, GK_STATE_COLLECTION, GK_RETENTION_STATE_DOC, {
      last_run_ms: nowMs,
      last_cutoff: cutoffIso,
      last_deleted: deleted,
      last_deleted_total: total,
      consecutive_failures: 0,
      next_due_ms: nextDue,
    });
  } catch (_) {
    /* the deletes landed; the stamp is bookkeeping, and a
       missed stamp just re-runs an idempotent sweep */
  }
  return { ran: true, deleted, total, cutoff: cutoffIso, next_due_ms: nextDue };
}
// === GATEKEEPER SQL STORE END ===


// The retention sweep's scheduled leg (Dec 22, 2026). Fully
// self-caught, exactly like the PR-watch reconcile leg: a
// sweep fault can never disturb the Worker's other legs.
// The pass's own cadence gate (the gate-store state doc's
// next_due_ms) makes the every-minute cron trigger safe to
// ride; an in-isolate cache of that due time keeps the
// steady-state cost at zero store reads between runs.
// Surfacing, per the fleet's expected-condition rule: a
// successful run logs one structured line with the
// per-collection delete counts; a failure logs the named
// signal gk_retention_sweep_failed with its severity (WARN
// transient, CRITICAL once failures persist), and at
// CRITICAL it also lands in the fleet event log — the
// owner-reachable surface the hourly rules sweep watches.
// On the Firestore fallback store the sweep is a no-op (see
// gkStoreDeleteOlderThan); that skip is logged at most once
// an hour per isolate so a flip-back never goes unnoticed
// and never spams.
let gkRetentionNextDueCacheMs = 0;
let gkRetentionSkipLogAtMs = 0;
async function gkRetentionSweepScheduled(env) {
  try {
    if (Date.now() < gkRetentionNextDueCacheMs) return;
    const r = await gkRetentionSweepRun(env, Date.now());
    if (r && Number.isFinite(Number(r.next_due_ms))) {
      gkRetentionNextDueCacheMs = Number(r.next_due_ms);
    }
    if (!r || !r.ran) {
      if (r && r.skipped === "store_not_sql") {
        const now = Date.now();
        if (now - gkRetentionSkipLogAtMs >= 3600 * 1000) {
          gkRetentionSkipLogAtMs = now;
          console.log(
            "gk retention sweep skipped: GK_STORE is not sql — " +
            "the Firestore fallback store is not trimmed");
        }
      }
      return;
    }
    if (r.failed) {
      console.error(
        `gk_retention_sweep_failed severity=${r.severity} ` +
        `class=${r.cls} consecutive=${r.consecutive_failures}`);
      if (r.severity === "CRITICAL") {
        await recordEventSafe(env, {
          ts: new Date().toISOString(),
          path: "/scheduled/gk_retention_sweep",
          method: "CRON",
          status: 500,
          class: "server_error",
          cfRay: "",
          errName: "GkRetentionSweepFailure",
          errMsg:
            `gk_retention_sweep_failed severity=CRITICAL ` +
            `class=${r.cls} consecutive=${r.consecutive_failures}`,
        });
      }
      return;
    }
    const parts = Object.entries(r.deleted || {})
      .map(([c, n]) => `${c}=${n}`)
      .join(" ");
    console.log(
      `gk retention sweep: deleted ${r.total} rows older than ` +
      `${GK_RETENTION_DAYS}d (cutoff ${r.cutoff}) ${parts}`);
  } catch (err) {
    console.error(
      `gk retention sweep FAILED class=${(err && err.cls) || "unknown"}`);
  }
}


let gkRevocationCache = { set: null, until: 0 };

async function gkGetRevokedSerials() {
  const now = Date.now();
  if (gkRevocationCache.set && gkRevocationCache.until > now) {
    return gkRevocationCache.set;
  }
  try {
    const res = await fetch(GK_REVOCATION_URL);
    if (!res.ok) return null;
    const data = await res.json();
    const set = new Set();
    for (const [serial, info] of Object.entries(data.entries || {})) {
      if (info && (info.status === "REVOKED" || info.status === "SUSPENDED")) {
        set.add(serial.toLowerCase());
      }
    }
    gkRevocationCache = { set, until: now + 3600 * 1000 };
    return set;
  } catch (e) {
    return null;
  }
}

function gkDecodeB64Flexible(s) {
  const norm = String(s || "").replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  return gkB64ToBytes(norm);
}

// Create-only document write (fails if the doc already exists) —
// the serial log's race guard. Returns true when created, false
// when the document was already there.
async function firestoreCreateOnlyDoc(env, collection, id, fieldsObj) {
  const token = await getAccessToken(env);
  const fields = {};
  for (const [k, v] of Object.entries(fieldsObj)) {
    if (v !== undefined) fields[k] = toFirestoreValue(v);
  }
  const mask = Object.keys(fields)
    .map((p) => `updateMask.fieldPaths=${encodeURIComponent(p)}`)
    .join("&");
  const res = await fetch(
    `${gbFirestoreBase(env)}/documents/${collection}/${encodeURIComponent(id)}?${mask}&currentDocument.exists=false`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ fields }),
    }
  );
  if (res.status === 412) return false;
  if (!res.ok) throw storeError(`firestore_create_only_http_${res.status}`, res.status);
  return true;
}

// Allocate the next certificate serial and write its cert-log
// row in the same step: the create-only log write is the guard,
// so two racing signers can never share a serial — the loser
// re-reads the counter and retries.
async function gkAllocateSerial(env, deviceId, iatMs, expMs) {
  const year = new Date(iatMs).getUTCFullYear();
  for (let attempt = 0; attempt < 5; attempt++) {
    const counter = await gkStoreGetDoc(env, GK_STATE_COLLECTION, "serial_counter");
    const seq = counter && Number.isFinite(Number(counter.next_seq))
      ? Number(counter.next_seq)
      : 1;
    const serial = gkSerialFor(year, seq);
    const created = await gkStoreCreateOnlyDoc(env, GK_CERT_LOG_COLLECTION, serial, {
      device_id: deviceId,
      kid: GK_CURRENT_KID,
      issued_at: new Date(iatMs).toISOString(),
      expires_at: new Date(expMs).toISOString(),
    });
    if (created) {
      await gkStorePatchFields(env, GK_STATE_COLLECTION, "serial_counter", {
        next_seq: seq + 1,
      });
      return serial;
    }
  }
  return null;
}

// Sign a SHA-256 digest with the Gatekeeper root key in Cloud
// KMS. The key never leaves Google; the Worker authenticates with
// the dedicated signer service account (GATEKEEPER_SIGNER_SA_JSON,
// deposited by the owner — see getAccessToken's scope branch).
// KMS returns the raw R||S signature, which is exactly the JWS
// signature form for ES256.
async function gkKmsSignDigest(env, digestBytes) {
  const token = await getAccessToken(env, GK_KMS_SCOPE);
  const res = await fetch(
    `https://cloudkms.googleapis.com/v1/${GK_KEY_VERSION_NAME}:asymmetricSign`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        digest: { sha256: gkBytesToB64(digestBytes) },
      }),
    }
  );
  if (!res.ok) throw storeError(`kms_sign_http_${res.status}`, res.status);
  const data = await res.json();
  if (!data || !data.signature) throw storeError("kms_sign_no_signature");
  return gkB64ToBytes(data.signature);
}

async function gkIssueChallenge(env, purpose) {
  const raw = new Uint8Array(32);
  crypto.getRandomValues(raw);
  const id = crypto.randomUUID();
  const now = Date.now();
  await gkStorePatchFields(env, GK_CHALLENGES_COLLECTION, id, {
    challenge_b64: gkBytesToB64(raw),
    purpose,
    created_ms: now,
    expires_ms: now + GK_CHALLENGE_TTL_MS,
    used: false,
  });
  return { challenge_id: id, challenge: b64urlEncode(raw) };
}

// Consume a challenge at the START of the operation it protects,
// so a failed attempt can never be ground against the same
// challenge. Returns the challenge bytes, or null.
async function gkConsumeChallenge(env, challengeId, purpose) {
  if (typeof challengeId !== "string" || !challengeId) return null;
  const doc = await gkStoreGetDoc(env, GK_CHALLENGES_COLLECTION, challengeId);
  if (!doc || doc.used) return null;
  if (doc.purpose !== purpose) return null;
  if (!Number.isFinite(Number(doc.expires_ms)) || Number(doc.expires_ms) <= Date.now()) {
    return null;
  }
  await gkStorePatchFields(env, GK_CHALLENGES_COLLECTION, challengeId, { used: true });
  try {
    return gkB64ToBytes(doc.challenge_b64);
  } catch (e) {
    return null;
  }
}

// The payload hash an owner ticket binds to. Invite-shaped
// payloads keep the existing canonical string byte-for-byte; a
// Gatekeeper payload ({ gatekeeper_action, device_id }) hashes
// its own canonical string, so one ticket system serves both
// flows without either payload shape collapsing into the other.
function gkTicketCanonical(payload) {
  const src = payload && typeof payload === "object" ? payload : {};
  const text = (v) => (typeof v === "string" ? v.trim() : "");
  return JSON.stringify({
    gatekeeper_action: text(src.gatekeeper_action),
    device_id: text(src.device_id),
  });
}
async function ownerTicketPayloadHash(payload) {
  if (
    payload &&
    typeof payload === "object" &&
    typeof payload.gatekeeper_action === "string"
  ) {
    return ownerTicketSha256Hex(gkTicketCanonical(payload));
  }
  return ownerTicketSha256Hex(ownerTicketCanonical(payload));
}

async function gkLoadDevice(env, deviceId) {
  if (typeof deviceId !== "string" || !deviceId) return null;
  return gkStoreGetDoc(env, GK_DEVICES_COLLECTION, deviceId);
}

// ---------- Request-ID dedupe glue (device legs) ----------
// The seen record's payload fields per leg: a challenge retry
// is answered with the challenge it originally issued, an
// enroll retry with the device row it originally created; a
// status retry needs no payload (its answer is re-read from
// the device record, read-only).
const GK_SEEN_PAYLOAD_FIELDS = {
  challenge_seen: ["challenge_id", "challenge"],
  enroll_seen: ["device_id"],
  status_seen: [],
};

// The seen entry for (leg, request ID), or null. A storage
// failure reads as "not seen" — the leg then processes the
// request exactly as it always has; the dedupe is an
// optimization on top of legs whose duplicates already
// converge, never a new gate.
async function gkSeenFind(env, field, requestId) {
  if (!requestId) return null;
  try {
    const doc = await gkStoreGetDoc(env, GK_STATE_COLLECTION, GK_SEEN_DOC_ID);
    const entries = gkSeenEntriesSanitize(
      doc ? doc[field] : null, GK_SEEN_PAYLOAD_FIELDS[field]);
    return gkSeenEntryFind(entries, requestId);
  } catch (err) {
    console.error(
      `gatekeeper request-id seen read FAILED field=${field} class=${err.cls || "unknown"}`);
    return null;
  }
}

// Record one seen entry for a leg (read-modify-write of that
// leg's list on the shared seen document). Best-effort by
// design: a failed record never changes the leg's response —
// the request it belonged to already succeeded, and a retry
// that slips past an unrecorded ID meets the leg's ordinary
// convergent behavior.
async function gkSeenRecord(env, field, entry) {
  if (!entry || typeof entry.id !== "string" || !entry.id) return;
  try {
    const doc = await gkStoreGetDoc(env, GK_STATE_COLLECTION, GK_SEEN_DOC_ID);
    const entries = gkSeenEntriesSanitize(
      doc ? doc[field] : null, GK_SEEN_PAYLOAD_FIELDS[field]);
    const next = gkSeenEntriesRecord(entries, entry);
    if (next === entries || (next.length === entries.length &&
        next.every((e, i) => e === entries[i]))) return;
    await gkStorePatchFields(env, GK_STATE_COLLECTION, GK_SEEN_DOC_ID, {
      [field]: next,
    });
  } catch (err) {
    console.error(
      `gatekeeper request-id seen write FAILED field=${field} class=${err.cls || "unknown"}`);
  }
}

// Authenticate a device-signed request (sign-cert / status): the
// device's enrolled key signs the canonical auth text bound to a
// fresh single-use "sign" challenge. Returns { device } or
// { error }.
async function gkAuthenticateDevice(env, body, action) {
  const challengeBytes = await gkConsumeChallenge(env, body.challenge_id, "sign");
  if (!challengeBytes) return { error: "challenge_invalid" };
  const device = await gkLoadDevice(env, body.device_id);
  if (!device) return { error: "device_unknown" };
  const spkiDer = gkSpkiDerFromPem(device.public_key_pem);
  if (!spkiDer) return { error: "device_key_unreadable" };
  const ok = await gkVerifyDeviceSignature(
    spkiDer,
    gkDeviceAuthText(action, body.device_id, body.challenge_id),
    body.signature
  );
  if (!ok) return { error: "bad_signature" };
  return { device };
}

async function gkHandleChallenge(env, body) {
  const purpose = body.purpose;
  if (purpose !== "attest" && purpose !== "sign") {
    return json(400, { ok: false, error: "bad_purpose" });
  }
  // Request-ID dedupe: a retry of a challenge request that
  // already issued is answered with the challenge it issued —
  // no second challenge document is created.
  const requestId = gkRequestId(body);
  if (requestId) {
    const seen = await gkSeenFind(env, "challenge_seen", requestId);
    if (seen) {
      return json(200, {
        ok: true,
        duplicate: true,
        challenge_id: seen.challenge_id,
        challenge: seen.challenge,
      });
    }
  }
  const issued = await gkIssueChallenge(env, purpose);
  if (requestId) {
    await gkSeenRecord(env, "challenge_seen", {
      id: requestId,
      challenge_id: issued.challenge_id,
      challenge: issued.challenge,
    });
  }
  return json(200, {
    ok: true,
    challenge_id: issued.challenge_id,
    challenge: issued.challenge,
  });
}

/**
 * §4 app-integrity gate for Gatekeeper enrollment — the impure
 * glue around gkEnrollIntegrityDecision. Reuses the fleet's
 * shared Play Integrity path (decodeIntegrityToken with the
 * enrolling app's own package, the PLAY_INTEGRITY_SA_JSON
 * credential) — no second integrity implementation. The
 * token's nonce is the enrollment's own "attest" challenge
 * (base64url form, exactly as /gatekeeper/challenge returned
 * it), consumed by the caller before this runs. Decode is
 * attempted only when every local precondition holds; the
 * decision function owns the verdict. The resolved package
 * rides the result (gate.packageName) so the caller writes the
 * record — and the audit doc — from the validated value.
 */
async function gkCheckEnrollIntegrity(env, body, challengeBytes) {
  const token =
    body && typeof body.integrity_token === "string" && body.integrity_token
      ? body.integrity_token
      : null;
  const saConfigured = !!env.PLAY_INTEGRITY_SA_JSON || !!gbServiceConfig(env, "integrity");
  // The enrolling app names its own package (trimmed at the
  // boundary). The claim is never trusted on its own: decode
  // runs under the named package and the payload must name it
  // back (evaluateIntegrityVerdict).
  const requestedPackage =
    body && typeof body.package_name === "string"
      ? body.package_name.trim()
      : "";
  let packageName = requestedPackage || null;
  let packageAbsent = false;
  let payload = null;
  let decodeErrorCls = null;
  if (token && !packageName && saConfigured) {
    // Legacy default: It's Me's current front sends a token and
    // no package_name. Decode under It's Me's package; only a
    // payload naming that package earns the default — any other
    // outcome (a foreign token, a failed decode) is
    // package_absent, never a silent pass.
    try {
      const legacyPayload = await decodeIntegrityToken(env, token, GK_PLAY_PACKAGE);
      if (gkEnrollLegacyPackage(legacyPayload)) {
        payload = legacyPayload;
        packageName = GK_PLAY_PACKAGE;
      } else {
        packageAbsent = true;
      }
    } catch (_) {
      packageAbsent = true;
    }
  }
  const entry = packageName ? gkEnrollPackageEntry(packageName) : null;
  if (token && saConfigured && packageName && entry && !payload) {
    // A pinned entry whose digest is unconfigured fails closed
    // in the decision; don't spend a decode on it.
    const pinUnconfigured = entry.certDigest !== null && !entry.certDigest;
    if (!pinUnconfigured) {
      try {
        payload = await decodeIntegrityToken(env, token, packageName);
      } catch (err) {
        decodeErrorCls = err.cls || "decode_failed";
      }
    }
  }
  const decision = gkEnrollIntegrityDecision({
    tokenPresent: !!token,
    saConfigured,
    packageName,
    // No package claimed and no legacy outcome (e.g. the
    // decoder credential is absent): don't blame the package —
    // the decision's own config checks name the real failure.
    packageKnown: packageName ? !!entry : true,
    packageAbsent,
    certDigest: entry ? entry.certDigest : null,
    certPinRequired: entry ? entry.certDigest !== null : false,
    decodeErrorCls,
    payload,
    challengeNonce: b64urlEncode(challengeBytes),
    nowMs: Date.now(),
  });
  return { ...decision, packageName: packageName || null };
}

// APP SET ID REQUIRED AT SUBMISSION — ENROLL (Andrew,
// Dec 22, 2026: "Yes enroll too. Ie first time with no auth
// code."): the §14.9 check-in ruling extends to the FIRST
// step. An enrollment whose SUBMISSION carries no
// app_set_id_hash (absent, or empty after the boundary
// trim) is still accepted and the device record IS
// written — but the record is born marked DENIED with the
// reason app_set_id_missing, and the enroll response
// itself carries that failure at once (the denied status
// and its reason; no pending state, no FCM anything). A
// submission without an App Set ID comes from a
// mis-installed app — Play services returned per-app
// scope, so the app has no group hash to send; the cure
// is a reinstall from the Play listing. Until this ruling
// enroll treated the field as optional and wrote such
// records as ordinary PENDING enrollments of unknown
// group — the group-less device records the check-in
// group adoption and the group scopes then had to work
// around originated here. The marked record is dead: its
// status is terminal (DENIED is neither PENDING nor
// ACTIVE, so the transition decision refuses activation
// and every status-gated leg refuses it), it carries no
// group (app_set_id_hash null), so it can never source a
// group for a later flow, and no owner enrollment alert
// fires for it. The judgment is on the SUBMISSION, in
// exactly the §14.9 form: what this request itself
// carried, trimmed at the boundary.
//
// MALFORMED HASH AT SUBMISSION — ENROLL (Andrew, Dec 22,
// 2026, 16:54 ET: "How do we know malformed? But yes."):
// a submission that DOES carry a value — a string,
// non-empty after the boundary trim — whose shape fails
// the gkAppSetIdHash discipline (exactly 64 lowercase
// hex characters) is the same at-birth case with its own
// reason: the record is born marked DENIED with the
// reason app_set_id_malformed, the response carries the
// failure at once, and no owner alert fires. We know it
// is malformed because the shape test is exact — the
// value arrived and is not a hash. Until this ruling a
// malformed hash kept the older discipline — stored
// null, unmarked, an ordinary PENDING enrollment of
// unknown group — the same hole the missing case closed,
// one shape over.
async function gkHandleEnroll(env, body) {
  // §4 role request validation comes FIRST — immediately after
  // the body parse, before the challenge is consumed, before any
  // integrity/attestation processing, before anything is stored:
  // an unrecognized requested_role rejects the enrollment outright
  // and leaves no device row (and no enrollment alert). A
  // recognized ask (the one defined value, "authenticator")
  // never rejects — which packages' asks take effect is settled
  // at storage time, on the integrity-validated package, by
  // gkStoredRequestedRole below.
  const roleCheck = gkRequestedRoleDecision(body.requested_role);
  if (!roleCheck.ok) return json(400, { ok: false, error: "bad_requested_role" });
  let requestedRole = roleCheck.role;
  // Request-ID dedupe (after the role validation, before the
  // challenge is consumed): a retry of an enrollment that
  // already landed is answered with the device row it created
  // — no second challenge is burned, no second integrity
  // decode runs, and no second PENDING row or owner alert is
  // created. The ID is recorded only once the row has landed
  // (below), so a failed attempt's retry still re-executes.
  const requestId = gkRequestId(body);
  if (requestId) {
    const seen = await gkSeenFind(env, "enroll_seen", requestId);
    if (seen) {
      // The status is the row's CURRENT one, read back
      // read-only — the enrollment may have been activated
      // since it landed; PENDING is only the fallback for a
      // row that cannot be read.
      const prior = await gkLoadDevice(env, seen.device_id);
      return json(200, {
        ok: true,
        duplicate: true,
        device_id: seen.device_id,
        status: prior && typeof prior.status === "string"
          ? prior.status : "PENDING",
      });
    }
  }
  // Optional requester_email: loose validation only — a malformed
  // or absent value drops silently to null and never rejects or
  // alters the enrollment (see gkRequesterEmail).
  const requesterEmail = gkRequesterEmail(body.requester_email);
  // Optional device_uid (§5.1 supersede identity): strict
  // shape, silently null otherwise — a missing or malformed uid
  // never rejects the enrollment; the record simply can never
  // supersede or be superseded. package_name is stored from the
  // request's own value as validated by the integrity gate
  // (the decoded payload must name exactly that package), never
  // from unvalidated client input.
  const deviceUid = gkDeviceUid(body.device_uid);
  // Optional app_set_id_hash (board 877 composite, SPEC
  // §14.4): the device-group half of the fingerprint, under
  // exactly the device_uid discipline — strict shape, silently
  // null otherwise. A record without one never counts as a
  // group mismatch (gkSameDeviceGroup). Since the Dec 22,
  // 2026 rulings (see the handler header), a SUBMISSION that
  // carries no value at all is no longer "simply of unknown
  // group": the record is born marked DENIED
  // (appSetIdMissing, judged below) — and a submission that
  // carries a value of the wrong shape is born marked the
  // same way under its own reason (appSetIdMalformed).
  const appSetIdHash = gkAppSetIdHash(body.app_set_id_hash);
  // The at-birth marks are judged on the SUBMISSION (Dec 22,
  // 2026 rulings, mirroring §14.9): absent, or empty after
  // the boundary trim, is missing; a present non-empty
  // value that fails the shape test is malformed. Judged
  // here, from the raw body value, before any storage
  // discipline normalizes it.
  const appSetIdMissing =
    !(typeof body.app_set_id_hash === "string" && body.app_set_id_hash.trim());
  const appSetIdMalformed = !appSetIdMissing && appSetIdHash === null;
  const appSetIdBornDenyReason = appSetIdMissing
    ? "app_set_id_missing"
    : appSetIdMalformed ? "app_set_id_malformed" : null;
  const deviceName = typeof body.device_name === "string" ? body.device_name.trim() : "";
  if (!deviceName) return json(400, { ok: false, error: "bad_device_name" });
  if (!Array.isArray(body.chain) || !body.chain.length) {
    return json(400, { ok: false, error: "bad_chain" });
  }
  const challengeBytes = await gkConsumeChallenge(env, body.challenge_id, "attest");
  if (!challengeBytes) return json(200, { ok: false, error: "challenge_invalid" });
  // §4 app-integrity gate (Dec 17, 2026 ruling; per-package
  // Dec 21, 2026): the enrolling app must prove it is the
  // genuine article for its own package (Play Integrity)
  // BEFORE the attestation chain is even looked at. A failure
  // writes no device row — the rejection lives in the audit log
  // instead — and the audit write can never change the answer.
  const gate = await gkCheckEnrollIntegrity(env, body, challengeBytes);
  if (!gate.ok) {
    try {
      await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
        device_id: "",
        actor: "",
        action: "enroll_integrity_rejected",
        package_name: gate.packageName || "",
        from_status: "",
        to_status: "",
        reason: gate.reason || "unknown",
        detail_json: JSON.stringify(gate.diag || {}),
        created_ms: Date.now(),
      });
    } catch (_) {
      /* the audit trail must never change the enroll response */
    }
    return json(200, {
      ok: false,
      error: gate.error || "enroll_integrity_failed",
      reason: gate.reason || "unknown",
      integrity: gate.diag || {},
    });
  }
  // §4 stored-role clamp, authoritative pass: the integrity
  // gate has now VALIDATED the enrolling package, so the ask
  // is settled on that word. Only It's Me's ask is stored as a
  // request; any other package's authenticator ask (the gate
  // 0.1.9 front sent it from every app) is stored as an
  // ordinary enrollment. The enrollment itself is never refused
  // for asking — the ask grants nothing, and with the stored
  // ask clamped, the owner's activation can never confer the
  // role on a non-It's-Me record either.
  requestedRole = gkStoredRequestedRole(requestedRole, gate.packageName);
  let chainDers;
  try {
    chainDers = body.chain.map((c) => gkDecodeB64Flexible(c));
  } catch (e) {
    return json(400, { ok: false, error: "bad_chain_encoding" });
  }
  const rootSpkiDers = GK_ROOT_SPKI_B64.map((s) => gkB64ToBytes(s));
  const revokedSerials = await gkGetRevokedSerials();
  const result = await gkVerifyAttestationChain(chainDers, {
    challengeBytes,
    nowMs: Date.now(),
    rootSpkiDers,
    revokedSerials,
  });
  if (!result.ok) {
    return json(200, {
      ok: false,
      error: result.verdict.reason || "attestation_failed",
      verdict: result.verdict,
    });
  }
  // The stored key is the attested leaf's key, built by the
  // server from the chain — the client-submitted PEM is only a
  // cross-check, never the record.
  const submittedDer = gkSpkiDerFromPem(body.public_key_pem);
  if (!submittedDer || !gkBytesEqual(submittedDer, result.leafSpkiDer)) {
    return json(200, { ok: false, error: "public_key_mismatch" });
  }
  const deviceId = crypto.randomUUID();
  const nowIso = new Date().toISOString();
  await gkStorePatchFields(env, GK_USERS_COLLECTION, GK_USER_ID, {
    created_at: nowIso,
  });
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, deviceId, {
    user_id: GK_USER_ID,
    device_name: deviceName,
    public_key_pem: gkPemFromDer(result.leafSpkiDer, "PUBLIC KEY"),
    attestation_level: result.level,
    attestation_verdict: JSON.stringify(result.verdict),
    integrity_tier: gate.tier,
    // §14.6 first-class fields: the verdict snapshot carries
    // no identity element — the package it verified rides as
    // the record's own package_name field below, never packed
    // inside this blob.
    integrity_verdict: JSON.stringify({
      result: "ok",
      tier: gate.tier,
      cert_digest_pinned: gate.certPinned === true,
      verified_at: nowIso,
    }),
    // Born marked (Dec 22, 2026 rulings): a submission that
    // carried no App Set ID — or one whose hash is
    // malformed — lands DENIED, never PENDING, with the
    // at-birth decision recorded on the record itself —
    // outcome, reason, and the decision's moment, the
    // enroll-side mirror of the marked check-in row's
    // approval_outcome / last_answer_reason / approval_ts.
    // An unmarked enrollment writes none of these fields:
    // its record is exactly the pre-ruling shape.
    status: appSetIdBornDenyReason ? "DENIED" : "PENDING",
    ...(appSetIdBornDenyReason
      ? {
          enroll_outcome: "denied",
          enroll_reason: appSetIdBornDenyReason,
          enroll_ts: nowIso,
        }
      : {}),
    requested_role: requestedRole,
    requester_email: requesterEmail,
    device_uid: deviceUid,
    app_set_id_hash: appSetIdHash,
    package_name: gate.packageName,
    created_at: nowIso,
  });
  // The row has landed: record the request ID (best-effort —
  // gkSeenRecord never throws) so a retry of THIS enrollment
  // is answered as a duplicate above instead of landing a
  // second row.
  if (requestId) {
    await gkSeenRecord(env, "enroll_seen", {
      id: requestId,
      device_id: deviceId,
    });
  }
  if (appSetIdBornDenyReason) {
    // Marked at birth (Dec 22, 2026 rulings): the named
    // signal (expected-condition rule — the reason name +
    // the enrollment's own identifiers, never any code
    // value) and the audit entry land, and the failure is
    // answered in THIS response: the denied status and its
    // reason, so the client is never left believing the
    // enrollment succeeded or is pending. No owner
    // enrollment alert fires for a marked record — there
    // is no pending enrollment to act on — and no FCM
    // anything rides this path. A retry under the same
    // request ID is answered by the dedupe above with the
    // record's status, which reads DENIED.
    console.error(
      `gatekeeper enroll ${appSetIdBornDenyReason} device=${deviceId} package=${gate.packageName || "unknown"} request=${requestId || "none"}`);
    await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
      device_id: deviceId,
      actor: "enroll",
      action: `enroll_${appSetIdBornDenyReason}`,
      created_ms: Date.now(),
    }).catch(() => {});
    return json(200, {
      ok: true,
      device_id: deviceId,
      status: "DENIED",
      result: "denied",
      reason: appSetIdBornDenyReason,
    });
  }
  // No owner alert fires on enrollment (board 965,
  // Dec 30, 2026): the row landing PENDING is the whole
  // outcome; the owner sees it on the panel when they look.
  return json(200, { ok: true, device_id: deviceId, status: "PENDING" });
}

// Owner-ticket-gated status transitions (§4 step 5, §5.1). The
// ticket was minted by the owner page after owner sign-in and is
// bound to exactly this device + action; redemption burns it in
// the same step that honors the transition, and the transition
// itself is audit-logged.
async function gkHandleTransition(env, body, action) {
  const ticket = typeof body.ticket === "string" ? body.ticket : "";
  if (!ownerTicketFormatOk(ticket)) {
    return json(200, { ok: false, error: "bad_ticket_format" }, OWNER_TICKET_CORS);
  }
  const deviceId = typeof body.device_id === "string" ? body.device_id : "";
  const docId = await ownerTicketSha256Hex(ticket);
  const doc = await firestoreGetDoc(env, OWNER_TICKETS_COLLECTION, docId);
  const presentedHash = await ownerTicketPayloadHash({
    gatekeeper_action: action,
    device_id: deviceId,
  });
  const redeem = ownerTicketRedeemDecision(doc, presentedHash, Date.now());
  if (!redeem.ok) return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
  const device = await gkLoadDevice(env, deviceId);
  const transition = gkTransitionDecision(device, action);
  if (!transition.ok) return json(200, { ok: false, error: transition.error }, OWNER_TICKET_CORS);
  await firestorePatchFields(env, OWNER_TICKETS_COLLECTION, docId, {
    used: true,
    redeemed_ms: Date.now(),
  });
  const transitionPatch = { status: transition.toStatus };
  // The activation grant rides the SAME transition patch (§4):
  // activating a requesting device writes granted_role with the
  // status flip; an ordinary activation writes no grant, and
  // revoke never touches granted_role (history).
  if (action === "activate" && transition.granted_role) {
    transitionPatch.granted_role = transition.granted_role;
  }
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, deviceId, transitionPatch);
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: deviceId,
    actor: redeem.owner_email || "",
    action,
    from_status: device.status,
    to_status: transition.toStatus,
    created_ms: Date.now(),
  });
  // §5.1 supersede-on-activate: activation is the moment the new
  // enrollment takes over, so in this same operation every OTHER
  // ACTIVE record of the same device+app (same package_name +
  // device_uid) is revoked — until this moment the old enrollment
  // stayed fully valid, and enrolling alone revoked nothing. The sweep
  // is best-effort per record: the activation itself has already
  // succeeded and stands; a failed supersede is logged, never
  // silently claimed.
  let superseded = [];
  if (action === "activate") {
    superseded = await gkSupersedePrevious(
      env, deviceId, device, redeem.owner_email || "");
  }
  if (action === "revoke") {
    // §14.9: the check-in record's authorization swaps to an
    // entry expiring now, in the same operation.
    await gkCheckinRecordExpire(env, deviceId, device);
  }
  const response = { ok: true, device_id: deviceId, status: transition.toStatus };
  if (action === "activate") response.superseded = superseded;
  return json(200, response, OWNER_TICKET_CORS);
}

// The impure half of §5.1 supersede-on-activate: patch each
// candidate gkSupersedeCandidates names to REVOKED and write its
// audit entry — action "revoke_superseded", carrying
// superseded_by, so an automatic supersede is always
// distinguishable from an owner's manual revoke. The superseded
// record's certs die by the existing path: gkSignCertDecision
// refuses a REVOKED device, and relying parties see the status
// change on their next check. Returns the ids actually revoked.
async function gkSupersedePrevious(env, activatedId, activatedDevice, actor) {
  const done = [];
  let docs;
  try {
    docs = await gkListDeviceDocs(env);
  } catch (err) {
    console.error(
      `gatekeeper supersede list FAILED class=${err.cls || "storage_unknown"}`);
    return done;
  }
  for (const oldId of gkSupersedeCandidates(docs, activatedId, activatedDevice)) {
    try {
      await gkStorePatchFields(env, GK_DEVICES_COLLECTION, oldId, {
        status: "REVOKED",
      });
      await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
        device_id: oldId,
        actor,
        action: "revoke_superseded",
        from_status: "ACTIVE",
        to_status: "REVOKED",
        superseded_by: activatedId,
        created_ms: Date.now(),
      });
      // §14.9: a supersede is a revocation — the superseded
      // record's check-in authorization expires with it.
      const oldDoc = docs.find((d) => d.id === oldId);
      if (oldDoc) await gkCheckinRecordExpire(env, oldDoc.id, oldDoc.fields);
      done.push(oldId);
    } catch (err) {
      console.error(
        `gatekeeper supersede of ${oldId} FAILED class=${err.cls || "storage_unknown"}`);
    }
  }
  return done;
}

// List the device collection WITH document ids — firestoreListDocs
// shapes through docToObject, which drops the document name, and
// the owner list needs each row's id (the id IS the device id).
async function gkListDeviceDocs(env) {
  return gkStoreListDocsWithIds(env, GK_DEVICES_COLLECTION, 100);
}

// Owner-ticket-gated device list (§4 step 4's owner surface — the
// Gatekeeper section of the private section). The ticket is bound
// to exactly { gatekeeper_action: "list", device_id: "" } through
// the same payload hash the transitions use, and redemption burns
// it in the same step that honors the read: a list ticket can
// never be replayed, and its hash can never match a transition's,
// so it can never be repurposed to activate or revoke. The
// response carries the shaped rows only — gkDeviceViewItem
// decides what a row may contain: since Dec 22, 2026 the list is
// a VIEW derived from the check-in table (each device's latest
// check-in row supplies its §14.9 state, last-activity time,
// role, and approval outcome) over the registry spine
// (gkDeviceListItem's fields, cert_expires_at among them, read
// from the device record at this moment — never from a row).
async function gkHandleDevices(env, body) {
  const ticket = typeof body.ticket === "string" ? body.ticket : "";
  if (!ownerTicketFormatOk(ticket)) {
    return json(200, { ok: false, error: "bad_ticket_format" }, OWNER_TICKET_CORS);
  }
  const docId = await ownerTicketSha256Hex(ticket);
  const doc = await firestoreGetDoc(env, OWNER_TICKETS_COLLECTION, docId);
  const presentedHash = await ownerTicketPayloadHash({
    gatekeeper_action: "list",
    device_id: "",
  });
  const redeem = ownerTicketRedeemDecision(doc, presentedHash, Date.now());
  if (!redeem.ok) return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
  await firestorePatchFields(env, OWNER_TICKETS_COLLECTION, docId, {
    used: true,
    redeemed_ms: Date.now(),
  });
  const docs = await gkListDeviceDocs(env);
  // The view's check-in half: every stored check-in row,
  // normalized, reduced to the latest row per device. A
  // failed list read degrades the view to registry-only
  // rows (every check-in field null) rather than failing
  // the owner's device list outright — the same posture
  // the check-in handler takes toward its row list.
  let latestByDevice = {};
  try {
    const checkinDocs = await gkListCheckinRecords(env);
    latestByDevice = gkLatestCheckinByDevice(
      (Array.isArray(checkinDocs) ? checkinDocs : [])
        .map((r) => gkCheckinRowNormalize(r.id, r.fields)));
  } catch (err) {
    console.error(
      `gatekeeper devices view checkin list FAILED class=${err.cls || "storage_unknown"}`);
    latestByDevice = {};
  }
  const devices = [];
  for (const d of docs) {
    const item = gkDeviceViewItem(
      d.id, d.fields, gkSiblingCount(docs, d.id, d.fields),
      latestByDevice[d.id] || null);
    if (item) devices.push(item);
  }
  devices.sort((a, b) =>
    String(a.created_at || "").localeCompare(String(b.created_at || ""))
  );
  return json(200, { ok: true, devices }, OWNER_TICKET_CORS);
}

// Authenticate an in-app Gatekeeper owner-view request (the
// app legs below): the CALLER device's enrolled key signs
// gkAppAuthText bound to a fresh single-use "sign" challenge and
// to the target device id, and the caller must then pass the
// authenticator role gate (gkAuthenticatorDecision). Mirrors
// gkAuthenticateDevice, including consuming the challenge FIRST
// so a failed attempt burns it. Returns { device } (the caller
// record) or { error }.
async function gkAuthenticateAppDevice(env, body, action, targetDeviceId) {
  const challengeBytes = await gkConsumeChallenge(env, body.challenge_id, "sign");
  if (!challengeBytes) return { error: "challenge_invalid" };
  const device = await gkLoadDevice(env, body.device_id);
  if (!device) return { error: "device_unknown" };
  const spkiDer = gkSpkiDerFromPem(device.public_key_pem);
  if (!spkiDer) return { error: "device_key_unreadable" };
  const target = typeof targetDeviceId === "string" ? targetDeviceId : "";
  const ok = await gkVerifyDeviceSignature(
    spkiDer,
    gkAppAuthText(action, body.device_id, target, body.challenge_id),
    body.signature
  );
  if (!ok) return { error: "bad_signature" };
  const gate = gkAuthenticatorDecision(device);
  if (!gate.ok) return { error: gate.error };
  return { device };
}

// In-app Gatekeeper owner view — device list (POST
// /gatekeeper/app/devices). App-native: no CORS, no owner
// ticket, no bearer token; the caller's device-key signature
// over a single-use "sign" challenge plus the server-side
// authenticator role gate (gkAuthenticateAppDevice) is the
// whole credential. The rows are built exactly like the
// ticket-gated page leg (gkHandleDevices): same store read,
// same created_at sort, and — since the Dec 22, 2026 panel
// amendment — the same VIEW shaping (gkDeviceViewItem):
// each row carries its latest check-in row's §14.9 state
// and sender_guid beside the registry spine, because the
// in-app panel's action set is keyed on that state (Deny
// if the sibling's check-in is pending, Revoke if it is
// approved). A failed check-in list read degrades to
// registry-only rows, exactly as the page leg degrades.
// The one difference is scope (§4, Dec 18, 2026; §14.5, board
// 877): the app list returns ONLY what is destined for the
// caller's own device — its device group (gkAppScopeIncludes)
// — other devices' records never appear here; the full list
// lives on the web owner page alone.
// sibling_count still counts over the full doc set, exactly
// as the page leg computes it.
async function gkHandleAppDevices(env, body) {
  const auth = await gkAuthenticateAppDevice(env, body, "app-list", "");
  if (auth.error) return json(200, { ok: false, error: auth.error });
  const docs = await gkListDeviceDocs(env);
  let latestByDevice = {};
  try {
    const checkinDocs = await gkListCheckinRecords(env);
    latestByDevice = gkLatestCheckinByDevice(
      (Array.isArray(checkinDocs) ? checkinDocs : [])
        .map((r) => gkCheckinRowNormalize(r.id, r.fields)));
  } catch (err) {
    console.error(
      `gatekeeper app devices view checkin list FAILED class=${err.cls || "storage_unknown"}`);
    latestByDevice = {};
  }
  const devices = [];
  for (const d of docs) {
    if (!gkAppScopeIncludes(auth.device, body.device_id, d.id, d.fields)) continue;
    const item = gkDeviceViewItem(
      d.id, d.fields, gkSiblingCount(docs, d.id, d.fields),
      latestByDevice[d.id] || null);
    if (item) devices.push(item);
  }
  devices.sort((a, b) =>
    String(a.created_at || "").localeCompare(String(b.created_at || ""))
  );
  return json(200, { ok: true, devices });
}

// In-app Gatekeeper owner view — status transitions (POST
// /gatekeeper/app/activate, POST /gatekeeper/app/revoke). Same
// authentication as the app list leg, with the signed text
// additionally bound to the target device id. The transition
// itself is the SAME gkTransitionDecision the owner-ticket legs
// run, with the same patch and audit shape; the audit actor is
// exactly `authenticator:<caller_device_id>`, which is how app
// actions are distinguished from owner-ticket actions (whose
// actor is the owner email). An ACTIVE authenticator revoking
// ITSELF is allowed — it is the owner's own device; after the
// patch its own role gate fails on the next call — so there is
// deliberately no self-revoke special case here. The target
// must also sit inside the caller's same-device scope
// (gkAppScopeIncludes, §4): an out-of-scope target is nulled
// before the decision, so it answers with the decision's
// device_unknown — byte-identical to a target that does not
// exist, and the caller learns nothing about whether the
// target is real.
async function gkHandleAppTransition(env, body, action) {
  const callerDeviceId = typeof body.device_id === "string" ? body.device_id : "";
  const targetDeviceId =
    typeof body.target_device_id === "string" ? body.target_device_id : "";
  const auth = await gkAuthenticateAppDevice(
    env, body, action === "activate" ? "app-activate" : "app-revoke", targetDeviceId);
  if (auth.error) return json(200, { ok: false, error: auth.error });
  let targetDevice = await gkLoadDevice(env, targetDeviceId);
  if (targetDevice &&
      !gkAppScopeIncludes(auth.device, callerDeviceId, targetDeviceId, targetDevice)) {
    targetDevice = null;
  }
  const transition = gkTransitionDecision(targetDevice, action);
  if (!transition.ok) return json(200, { ok: false, error: transition.error });
  const transitionPatch = { status: transition.toStatus };
  // The activation grant rides the SAME transition patch (§4),
  // exactly as in gkHandleTransition.
  if (action === "activate" && transition.granted_role) {
    transitionPatch.granted_role = transition.granted_role;
  }
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, targetDeviceId, transitionPatch);
  const actor = `authenticator:${callerDeviceId}`;
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: targetDeviceId,
    actor,
    action,
    from_status: targetDevice.status,
    to_status: transition.toStatus,
    created_ms: Date.now(),
  });
  let superseded = [];
  if (action === "activate") {
    superseded = await gkSupersedePrevious(
      env, targetDeviceId, targetDevice, actor);
  }
  if (action === "revoke") {
    // §14.9: the check-in record's authorization swaps to an
    // entry expiring now, in the same operation.
    await gkCheckinRecordExpire(env, targetDeviceId, targetDevice);
  }
  const response = { ok: true, device_id: targetDeviceId, status: transition.toStatus };
  if (action === "activate") response.superseded = superseded;
  return json(200, response);
}

// In-app Gatekeeper owner view — the test posture toggle
// (POST /gatekeeper/app/test-fail). The owner sets or
// clears the fail-as-unauthenticated flag on a device
// record (gkCheckinTestFailMark): while it stands, the
// record's check-ins are answered as if the device were
// not valid — a genuine server-driven unauthenticated
// refusal through the real fail path — while the record
// itself stays ACTIVE and untouched. This is NOT a status
// transition: gkTransitionDecision is not consulted, the
// status never moves, and clearing the flag restores
// normal answers with nothing to repair. The flag is a
// denial-only lever — it can only ever make a device
// fail, never pass — which is why owner control of it is
// safe.
//
// Same authentication as the app transition legs, with
// the signed action binding the DIRECTION as well as the
// target: the caller signs "app-test-fail-set" or
// "app-test-fail-clear" (derived from the body's enabled
// value), so a captured signature can never be replayed
// to flip the flag the other way. Same-device scope
// (gkAppScopeIncludes) exactly as the transitions: an
// out-of-scope target is nulled before any decision, so
// it answers device_unknown — byte-identical to a target
// that does not exist. Every set and clear is audited;
// the audit row's from_status and to_status are the
// record's (unchanged) status, because the lifecycle
// never moves — the flag is the only thing that changed.
async function gkHandleAppTestFail(env, body) {
  const callerDeviceId = typeof body.device_id === "string" ? body.device_id : "";
  const targetDeviceId =
    typeof body.target_device_id === "string" ? body.target_device_id : "";
  const rawEnabled = body.enabled;
  const enabled = rawEnabled === true ||
    (typeof rawEnabled === "string" && rawEnabled.trim() === "true");
  const disabled = rawEnabled === false ||
    (typeof rawEnabled === "string" && rawEnabled.trim() === "false");
  if (!enabled && !disabled) {
    return json(200, { ok: false, error: "enabled_required" });
  }
  const auth = await gkAuthenticateAppDevice(
    env, body, enabled ? "app-test-fail-set" : "app-test-fail-clear", targetDeviceId);
  if (auth.error) return json(200, { ok: false, error: auth.error });
  let targetDevice = await gkLoadDevice(env, targetDeviceId);
  if (targetDevice &&
      !gkAppScopeIncludes(auth.device, callerDeviceId, targetDeviceId, targetDevice)) {
    targetDevice = null;
  }
  if (!targetDevice) return json(200, { ok: false, error: "device_unknown" });
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, targetDeviceId, {
    test_fail_unauthenticated: enabled,
  });
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: targetDeviceId,
    actor: `authenticator:${callerDeviceId}`,
    action: enabled
      ? "test_fail_unauthenticated_set"
      : "test_fail_unauthenticated_clear",
    from_status: targetDevice.status,
    to_status: targetDevice.status,
    test_fail_unauthenticated: enabled,
    created_ms: Date.now(),
  });
  return json(200, {
    ok: true,
    device_id: targetDeviceId,
    status: targetDevice.status,
    test_fail_unauthenticated: enabled,
  });
}

async function gkHandleSignCert(env, body) {
  const auth = await gkAuthenticateDevice(env, body, "sign-cert");
  if (auth.error) return json(200, { ok: false, error: auth.error });
  const device = auth.device;
  const decision = gkSignCertDecision(device);
  if (!decision.ok) return json(200, { ok: false, error: decision.error });
  const nowMs = Date.now();
  const { iat, exp } = gkCertTimes(nowMs);
  const serial = await gkAllocateSerial(env, body.device_id, iat * 1000, exp * 1000);
  if (!serial) return json(502, { ok: false, error: "serial_unavailable" });
  const payload = gkBuildCertPayload({
    deviceId: body.device_id,
    userId: device.user_id || GK_USER_ID,
    deviceSpkiDer: gkSpkiDerFromPem(device.public_key_pem),
    iat,
    exp,
    serial,
    kid: GK_CURRENT_KID,
    role: gkRoleFields(device).granted_role,
  });
  const header = { alg: "ES256", kid: GK_CURRENT_KID };
  const signingInput =
    b64urlEncode(new TextEncoder().encode(JSON.stringify(header))) +
    "." +
    b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(signingInput)
  );
  let signature;
  try {
    signature = await gkKmsSignDigest(env, new Uint8Array(digest));
  } catch (err) {
    const cls = err.cls || "kms_unknown";
    console.error(`gatekeeper sign FAILED class=${cls}`);
    return json(502, { ok: false, error: "signer_unavailable", error_class: cls });
  }
  const cert = `${signingInput}.${b64urlEncode(signature)}`;
  const expiresIso = new Date(exp * 1000).toISOString();
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, body.device_id, {
    current_serial: serial,
    current_kid: GK_CURRENT_KID,
    cert_expires_at: expiresIso,
    last_seen_at: new Date(nowMs).toISOString(),
  });
  return json(200, {
    ok: true,
    cert,
    expires_at: expiresIso,
    server_time: new Date(nowMs).toISOString(),
  });
}

async function gkHandleStatus(env, body) {
  // Request-ID dedupe, BEFORE authentication: the device auth
  // consumes the caller's single-use "sign" challenge, so a
  // retry carrying the same challenge could never re-
  // authenticate — the seen check is what lets a genuine
  // retry be answered at all. The answer is read-only (the
  // device record's current status; last_seen_at is NOT
  // bumped and no challenge is consumed). An ID the receiver
  // has not seen, or a device it cannot read, falls through
  // to the ordinary authenticated path unchanged.
  const requestId = gkRequestId(body);
  if (requestId) {
    const seen = await gkSeenFind(env, "status_seen", requestId);
    if (seen) {
      const device = await gkLoadDevice(env, body.device_id);
      if (device) {
        return json(200, {
          ok: true,
          duplicate: true,
          status: device.status,
          cert_expires_at: device.cert_expires_at || null,
          ...gkRoleFields(device),
        });
      }
    }
  }
  const auth = await gkAuthenticateDevice(env, body, "status");
  if (auth.error) return json(200, { ok: false, error: auth.error });
  const device = auth.device;
  const nowIso = new Date().toISOString();
  await gkStorePatchFields(env, GK_DEVICES_COLLECTION, body.device_id, {
    last_seen_at: nowIso,
  });
  // The §5.1 sibling report on this leg was REMOVED
  // Dec 25, 2026 (Andrew's removal ruling): /status no longer
  // computes or returns a sibling count. The owner device
  // list legs keep their sibling_count — the GATEKEEPER
  // OWNER page is a separate surface, untouched by the pass.
  // The status check has been answered: record the request
  // ID (best-effort) so a retry is answered as a duplicate
  // above instead of burning a second challenge.
  if (requestId) {
    await gkSeenRecord(env, "status_seen", { id: requestId });
  }
  return json(200, {
    ok: true,
    status: device.status,
    server_time: nowIso,
    cert_expires_at: device.cert_expires_at || null,
    ...gkRoleFields(device),
  });
}

async function handleGatekeeper(request, env, path) {
  // The owner legs (devices / activate / revoke) are called from
  // the browser by the private section's Gatekeeper page, so they
  // carry the owner-ticket CORS for that origin and answer its
  // preflight — the same headers the /owner-ticket legs use. The
  // device legs (challenge / enroll / sign-cert / status) and
  // the in-app owner-view legs (/gatekeeper/app/*) are called by
  // the app natively and carry no CORS, as before.
  const ownerLeg =
    path === "/gatekeeper/devices" ||
    path === "/gatekeeper/activate" ||
    path === "/gatekeeper/revoke" ||
    path === "/gatekeeper/bypass/reset/begin" ||
    path === "/gatekeeper/bypass/reset/commit";
  if (ownerLeg && request.method === "OPTIONS") {
    return ownerTicketPreflight();
  }
  if (request.method !== "POST") {
    return json(
      405,
      { ok: false, error: "method_not_allowed" },
      ownerLeg ? { Allow: "POST", ...OWNER_TICKET_CORS } : { Allow: "POST" }
    );
  }
  let body = null;
  try {
    body = JSON.parse(await request.text());
  } catch (_) {
    // handled below as bad_request
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(
      400,
      { ok: false, error: "bad_request" },
      ownerLeg ? OWNER_TICKET_CORS : undefined
    );
  }
  try {
    if (path === "/gatekeeper/challenge") return await gkHandleChallenge(env, body);
    if (path === "/gatekeeper/enroll") return await gkHandleEnroll(env, body);
    if (path === "/gatekeeper/devices") return await gkHandleDevices(env, body);
    if (path === "/gatekeeper/activate") return await gkHandleTransition(env, body, "activate");
    if (path === "/gatekeeper/revoke") return await gkHandleTransition(env, body, "revoke");
    if (path === "/gatekeeper/app/devices") return await gkHandleAppDevices(env, body);
    if (path === "/gatekeeper/app/activate") return await gkHandleAppTransition(env, body, "activate");
    if (path === "/gatekeeper/app/revoke") return await gkHandleAppTransition(env, body, "revoke");
    if (path === "/gatekeeper/app/test-fail") return await gkHandleAppTestFail(env, body);
    if (path === "/gatekeeper/sign-cert") return await gkHandleSignCert(env, body);
    if (path === "/gatekeeper/status") return await gkHandleStatus(env, body);
    if (path === "/gatekeeper/checkin") return await gkHandleCheckin(env, body);
    if (path === "/gatekeeper/checkin/pickup") return await gkHandleCheckinPickup(env, body);
    if (path === "/gatekeeper/bypass/params") return await gkHandleBypassParams(env, body);
    if (path === "/gatekeeper/bypass/validate") return await gkHandleBypassValidate(env, body);
    if (path === "/gatekeeper/bypass/reset/begin") return await gkHandleBypassResetBegin(env, body);
    if (path === "/gatekeeper/bypass/reset/commit") return await gkHandleBypassResetCommit(env, body);
    return json(404, { ok: false, error: "not_found" });
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(
      `gatekeeper ${path} FAILED class=${cls}${err.httpStatus ? ` http=${err.httpStatus}` : ""}`
    );
    return json(
      502,
      { ok: false, error: "storage_unavailable", error_class: cls },
      ownerLeg ? OWNER_TICKET_CORS : undefined
    );
  }
}

// ---------- Gatekeeper §14.9: check-in transport (glue) ----------
// The check-in + FCM-return transport (SPEC §14.9, board 888).
// Records live in the gate store (see "Gatekeeper store: Cloud
// SQL via Hyperdrive" above) — Cloud SQL through the
// GK_HYPERDRIVE binding once GK_STORE=sql, Firestore until
// then — one record per app instance in gatekeeper_checkins,
// and one record per answer in gatekeeper_checkin_answers
// (keyed by the request GUID, which dedupe makes unique per
// check-in).
// The decisions are the pure section's; this glue only loads,
// stores, pushes, and answers HTTP.
//
// The answer paths (SPEC §14.9 as amended Dec 21, 2026;
// hold removed Dec 22, 2026; code channel ruled Dec 22,
// 2026): a check-in that passes instantly returns its
// answer in the check-in response itself — but NEVER the
// next rolling code: the code travels exclusively in the
// FCM success broadcast keyed to the request, on the
// instant path and on every completion alike (Andrew's
// hard rule: only success via FCM ever returns a next
// authcode). One that cannot pass is answered in the same
// response with the pending state, answered again by FCM
// when it completes, and stored for pickup — pickup reports
// state only, never the code — for payloads too large for
// the push and for pushes that never land. An app that
// missed the FCM recovers by checking in again, which
// issues and broadcasts a fresh code. No response ever
// waits on a completion: the flow is asynchronous end to
// end.

// (GK_CHECKINS_COLLECTION / GK_CHECKIN_ANSWERS_COLLECTION are
// declared with the other gate collections at the top of the
// legs section.)

// The authorization window: the GK_CHECKIN_WINDOW_HOURS
// config value when it parses to a positive number of hours,
// else the §14.9 default. Read per call so a config change
// needs no deploy and no row ever carries the window.
function gkCheckinWindowMs(env) {
  const raw =
    env && typeof env.GK_CHECKIN_WINDOW_HOURS === "string"
      ? env.GK_CHECKIN_WINDOW_HOURS.trim()
      : "";
  const hours = raw ? Number(raw) : NaN;
  return Number.isFinite(hours) && hours > 0
    ? hours * 3600 * 1000
    : GK_CHECKIN_WINDOW_MS;
}

// The signing-key half of the §14.9 identity triple: SHA-256
// of the enrolled device key's SPKI, hex. Null when the
// stored key is unreadable (the record then cannot be keyed
// and the check-in is refused, fail closed).
async function gkSigningKeyFingerprint(device) {
  const der = device ? gkSpkiDerFromPem(device.public_key_pem) : null;
  if (!der) return null;
  const digest = await crypto.subtle.digest("SHA-256", der);
  return gkBytesToHex(new Uint8Array(digest));
}

async function gkCheckinRecordId(device, signingKeyFp) {
  const material = gkCheckinRecordKeyMaterial(
    device ? device.package_name : "",
    device ? device.app_set_id_hash : "",
    signingKeyFp || ""
  );
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(material)
  );
  return gkBytesToHex(new Uint8Array(digest));
}

// List the check-in records (fleet scale: Andrew's devices —
// the same pageSize discipline as gkListDeviceDocs).
async function gkListCheckinRecords(env) {
  return gkStoreListDocsWithIds(env, GK_CHECKINS_COLLECTION, 100);
}

// It's Me's check-in record in the caller's own App Set
// group — the anchor row (§14.9). Returns its fields or null.
async function gkFindAnchorRecord(env, appSetIdHash) {
  if (typeof appSetIdHash !== "string" || !appSetIdHash) return null;
  const records = await gkListCheckinRecords(env);
  for (const r of records) {
    if (
      r.fields &&
      r.fields.package_name === GK_PLAY_PACKAGE &&
      r.fields.app_set_id_hash === appSetIdHash
    ) {
      return r.fields;
    }
  }
  return null;
}

// Send one §14.9 answer as an FCM data message, through the
// same service-account machinery as the Text Bridge tickle
// (getAccessToken with the messaging scope, the v1 send
// endpoint). Returns the outcome string; never throws — a
// push failure never fails the check-in, because the answer
// is stored for pickup regardless.
async function gkSendCheckinAnswerPush(env, token, data) {
  if (!token) return "no_token";
  let accessToken;
  try {
    accessToken = await getAccessToken(env, FCM_SCOPE);
  } catch (err) {
    console.error(`gatekeeper checkin fcm oauth FAILED class=${err.cls || "unknown"}`);
    return "oauth_failed";
  }
  try {
    const res = await fetch(gbFcmUrl(env), {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        message: { token, data, android: { priority: "HIGH" } },
      }),
    });
    if (res.ok) return "sent";
    const errData = await res.json().catch(() => null);
    const errObj = errData && errData.error ? errData.error : {};
    const detailCode =
      Array.isArray(errObj.details) && errObj.details[0] && errObj.details[0].errorCode
        ? String(errObj.details[0].errorCode)
        : "";
    const statusStr = typeof errObj.status === "string" ? errObj.status : "";
    if (statusStr === "UNREGISTERED" || detailCode === "UNREGISTERED") {
      return "unregistered";
    }
    console.error(
      `gatekeeper checkin fcm FAILED http=${res.status} status=${statusStr || "none"}`
    );
    return `http_${res.status}`;
  } catch (err) {
    console.error(`gatekeeper checkin fcm FAILED class=${err.cls || "unknown"}`);
    return "exception";
  }
}

// Complete a waiting check-in with an authorization
// (Dec 21, 2026): the authorized section swaps and the new
// current GUID is the next rolling code; the stored answer
// for the waiting request is rewritten as the completion
// (same request ID, a fresh response ID, completed_ms set —
// the waiting app reads its completion from this document
// by pickup or on its next check-in pass);
// the answer is pushed to the waiting app; the record lands
// in the approved state. Shared by the two completers: the
// It's Me recheck and the authenticator approval. Returns
// { newCode, responseId, pushResult }.
async function gkCompleteCheckinAnswer(env, ctx) {
  const { recordId, record, requestId, reason, auditAction, nowMs, nowIso } =
    ctx;
  const rand = new Uint8Array(10);
  crypto.getRandomValues(rand);
  const newCode = gkTimeGuid(nowMs, rand);
  const authSwap = gkSectionSwap(
    {
      current_guid: record.auth_current_guid,
      current_ts: record.auth_current_ts,
    },
    newCode,
    nowIso
  );
  await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, recordId, {
    auth_current_guid: authSwap.current_guid,
    auth_current_ts: authSwap.current_ts,
    auth_old_guid: authSwap.old_guid,
    auth_old_ts: authSwap.old_ts,
  });
  const respRand = new Uint8Array(10);
  crypto.getRandomValues(respRand);
  const responseId = gkTimeGuid(nowMs, respRand);
  const answer = {
    request_id: requestId,
    response_id: responseId,
    result: "authorized",
    reason,
    code: newCode,
    state: GK_CHECKIN_STATE_APPROVED,
    server_time: nowIso,
  };
  await gkStorePatchFields(env, GK_CHECKIN_ANSWERS_COLLECTION, requestId, {
    request_id: requestId,
    response_id: responseId,
    record_id: recordId,
    device_id: record.device_id ?? null,
    result: "authorized",
    reason,
    code: newCode,
    state: GK_CHECKIN_STATE_APPROVED,
    created_ms: nowMs,
    completed_ms: nowMs,
    payload_json: JSON.stringify(answer),
  });
  const senderGuid =
    (record && (record.sender_guid || record.approval_request_id)) || requestId;
  const fullData = {
    type: "gatekeeper_checkin_answer",
    request_id: requestId,
    sender_guid: senderGuid,
    response_id: responseId,
    result: "authorized",
    reason,
    code: newCode,
    auth_guid: newCode,
    state: GK_CHECKIN_STATE_APPROVED,
    pickup: "0",
  };
  const inline = JSON.stringify(fullData).length <= GK_CHECKIN_FCM_INLINE_MAX;
  const pushData = inline
    ? fullData
    : {
        type: "gatekeeper_checkin_answer",
        request_id: requestId,
        response_id: responseId,
        pickup: "1",
      };
  const pushResult = await gkSendCheckinAnswerPush(
    env,
    record.fcm_token,
    pushData
  );
  // Minted together (Dec 22, 2026, 03:20 ET): newCode and
  // its paired datetimes (auth_guid_ts here, the section
  // swap's auth_current_ts above) all carry this
  // completion's nowIso — never one without the other,
  // never a datetime carried from an earlier row/moment.
  const patch = {
    auth_guid: newCode,
    auth_guid_ts: nowIso,
    state: GK_CHECKIN_STATE_APPROVED,
    escalation_trigger: null,
    approval_request_id: null,
    // The row's own approval record (Dec 22, 2026): the
    // approval time is this completion's nowIso — minted
    // together with the auth_guid above. The default face
    // is the owner panel; another completing face (the
    // §14.10 bypass) names itself through ctx.approvalHow.
    approval_outcome: "approved",
    approval_ts: nowIso,
    approval_how: ctx.approvalHow || "owner_panel",
    last_answer_result: "authorized",
    last_answer_reason: reason,
    last_answer_response_id: responseId,
    last_answer_ms: nowMs,
    last_push_result: pushResult,
    last_push_ms: nowMs,
    updated_ms: nowMs,
  };
  if (pushResult === "unregistered") patch.fcm_token = null;
  await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, recordId, patch);
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: record.device_id ?? null,
    actor: ctx.actor || "checkin",
    action: auditAction,
    // Optional caller-supplied context (the §14.10 bypass
    // names the completed app); absent for every other face.
    ...(ctx.auditFields || {}),
    created_ms: nowMs,
  }).catch(() => {});
  return { newCode, responseId, pushResult };
}

// Complete a waiting check-in with a DENIAL (Dec 22, 2026):
// the mirror of gkCompleteCheckinAnswer. The authorized
// section is NOT swapped and no code exists to carry — the
// stored answer for the waiting request is rewritten as the
// denial (same request ID, a fresh response ID, completed_ms
// set), an explicit failure verdict is pushed to the waiting
// app keyed to that same request, and the record lands in
// the denied state. Until this leg existed a denial was only
// recorded server-side and the app learned of it, if ever,
// on its next check-in; the verdict FCM is the delivery.
// Returns { responseId, pushResult }.
async function gkDenyCheckinAnswer(env, ctx) {
  const { recordId, record, requestId, reason, auditAction, nowMs, nowIso } =
    ctx;
  // Which face decided: the owner panel is the only deny
  // face (the ruling pass removed It's Me's in-app deny
  // leg), so the row's approval record says "owner_panel"
  // unless a caller names its face explicitly.
  const approvalHow = ctx.approvalHow || "owner_panel";
  const respRand = new Uint8Array(10);
  crypto.getRandomValues(respRand);
  const responseId = gkTimeGuid(nowMs, respRand);
  const answer = {
    request_id: requestId,
    response_id: responseId,
    result: "denied",
    reason,
    code: null,
    state: GK_CHECKIN_STATE_DENIED,
    server_time: nowIso,
  };
  await gkStorePatchFields(env, GK_CHECKIN_ANSWERS_COLLECTION, requestId, {
    request_id: requestId,
    response_id: responseId,
    record_id: recordId,
    device_id: record.device_id ?? null,
    result: "denied",
    reason,
    code: null,
    state: GK_CHECKIN_STATE_DENIED,
    created_ms: nowMs,
    completed_ms: nowMs,
    payload_json: JSON.stringify(answer),
  });
  const fullData = {
    type: "gatekeeper_checkin_answer",
    request_id: requestId,
    sender_guid:
      (record && (record.sender_guid || record.approval_request_id)) || requestId,
    response_id: responseId,
    result: "denied",
    reason,
    code: "",
    auth_guid: "",
    state: GK_CHECKIN_STATE_DENIED,
    pickup: "0",
  };
  const inline = JSON.stringify(fullData).length <= GK_CHECKIN_FCM_INLINE_MAX;
  const pushData = inline
    ? fullData
    : {
        type: "gatekeeper_checkin_answer",
        request_id: requestId,
        response_id: responseId,
        pickup: "1",
      };
  const pushResult = await gkSendCheckinAnswerPush(
    env,
    record.fcm_token,
    pushData
  );
  const patch = {
    state: GK_CHECKIN_STATE_DENIED,
    escalation_trigger: null,
    approval_request_id: null,
    // The row's own approval record (Dec 22, 2026): a
    // denial is this request's outcome too — not approved,
    // landed by the deciding face at this moment.
    approval_outcome: "denied",
    approval_ts: nowIso,
    approval_how: approvalHow,
    last_answer_result: "denied",
    last_answer_reason: reason,
    last_answer_response_id: responseId,
    last_answer_ms: nowMs,
    last_push_result: pushResult,
    last_push_ms: nowMs,
    updated_ms: nowMs,
  };
  if (pushResult === "unregistered") patch.fcm_token = null;
  await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, recordId, patch);
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: record.device_id ?? null,
    actor: "checkin",
    action: auditAction,
    created_ms: nowMs,
  }).catch(() => {});
  return { responseId, pushResult };
}

// ---------- Gatekeeper §14.10: password-backed bypass (glue) ----------
// The bypass server leg (SPEC §14.10, Dec 23, 2026; Security
// review B1/B2/S1–S6 applied). Four POST legs, routed in
// handleGatekeeper like the other gate legs:
//   POST /gatekeeper/bypass/params        the live credential's
//                                         public parameters
//   POST /gatekeeper/bypass/validate      present guid + client
//                                         hash, complete the
//                                         pending check-in
//   POST /gatekeeper/bypass/reset/begin   owner-ticket staged
//                                         reset (phase one)
//   POST /gatekeeper/bypass/reset/commit  owner-ticket flip
//                                         (phase two)
// Construction (pinned): the client leg is scrypt over
// pre = HMAC-SHA-256(server_salt, code) with the client salt
// (N=32768, r=8, p=1, dkLen=32) and runs on the device; the
// hash it produces is presented here and the server leg is
// blob_verifier = HMAC-SHA-256(pepper, client_hash), compared
// in constant time. Salts and the pepper are 32 raw random
// bytes, transported and stored HEX everywhere in this leg.
// The pepper lives only in Secret Manager and is read only
// here; it is never returned to any client and is not a
// client-leg input (B2). The presented hash is a credential:
// it is never logged, never put in a URL, an error message,
// or a fleet-event payload — reason names only (S1).
// Secret Manager's own versioning IS the salt versioning:
// params and validate read the CURRENT enabled versions at
// request time (never a pinned version, never a long-lived
// cache), so changing a salt version is a kill lever whose
// lag is that read (S2). The single source of truth for
// "current" is the gate store's current-GUID pointer doc;
// validate accepts ONLY that GUID (N2). Reset is two-phase
// (B1): begin stages everything in the pending-reset doc and
// NOTHING validates against staged material — the Secret
// Manager version adds happen at COMMIT, so validate reading
// current SM versions never sees staged material either; the
// old credential keeps working until the flip, and an
// abandoned reset changes nothing. Resets are single-flight.
// The morning single-blob secret (GATE_BYPASS_VERIFIER) is
// not read by any leg here (S6: exactly one bypass credential
// verifies at a time; its enabled version is disabled at
// go-live by the owner, outside this code).

const GK_BYPASS_SM_PROJECT = "fleet-config-516603";
// The client salt's own project (Dec 23, 2026, the client-
// project split): client-reachable material lives apart from
// the server secrets, in fleet-config-client, and is read
// with the dedicated reader service account
// (gate-client-reader@fleet-config-client) whose only grants
// are per-secret roles on the client salt there. The server
// salt and the pepper stay in GK_BYPASS_SM_PROJECT and keep
// being read with the Firebase service account as before.
const GK_BYPASS_CLIENT_SM_PROJECT = "fleet-config-client";
const GK_BYPASS_CLIENT_SALT_SECRET = "GATE_BYPASS_CLIENT_SALT";
const GK_BYPASS_SERVER_SALT_SECRET = "GATE_BYPASS_SERVER_SALT";
const GK_BYPASS_PEPPER_SECRET = "GATE_BYPASS_PEPPER";
const GK_BYPASS_KDF = { algo: "scrypt", N: 32768, r: 8, p: 1, key_len: 32 };
const GK_BYPASS_CURRENT_DOC = "current";
const GK_BYPASS_PENDING_DOC = "pending_reset";
const GK_BYPASS_THROTTLE_DOC = "throttle";
const GK_BYPASS_RESET_TTL_MS = 30 * 60 * 1000;
const GK_BYPASS_DUMMY_TARGET = 300;
const GK_BYPASS_ALERT_FIRST_FAILURES = 3;
const GK_BYPASS_BURST_FAILURES = 8;
// Burst alerts aggregate (Trust & Safety B2, Dec 23, 2026):
// one unmissable burst event at the threshold crossing and
// at most one per window after that, however many failures
// follow — the CRITICAL channel stays rare enough to mean
// something. In-window burst failures still record routine
// events, so no rung of the ladder is silent.
const GK_BYPASS_BURST_ALERT_WINDOW_MS = 3600 * 1000;
// The delivery-gap marker doc (Trust & Safety S4): when an
// unmissable bypass event's fleet-event write fails even
// after one retry, the loss is stamped here — in the gate
// store, a different backend from the Firestore fleet-event
// log — and the next unmissable event that DOES land
// carries the gap in its detail and clears the marker.
const GK_BYPASS_EVENT_DELIVERY_DOC = "event_delivery";
// The bypass mode setting (SPEC §14.10, module 0.1.22's
// client leg; this server leg Dec 23, 2026): the Fleet
// Config setting gate_bypass_mode lives as a document in
// this same collection — the gatekeeper's store of record
// in the fleet_config database — holding one field,
// gate_bypass_mode. Only "simple" and "real" are ever
// served; an absent document, an absent field, or an
// unrecognized value serves "simple", the ship default —
// the read fails toward the default, never toward a third
// state, and a store failure here must never fail params.
const GK_BYPASS_SETTINGS_DOC = "settings";

function gkBypassTrim(v) {
  return typeof v === "string" ? v.trim() : "";
}
function gkBypassHexToBytes(hex) {
  const s = gkBypassTrim(hex).toLowerCase();
  if (!s || s.length % 2 !== 0 || !/^[0-9a-f]+$/.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function gkBypassSaltHexOk(v) {
  const b = gkBypassHexToBytes(v);
  return !!b && b.length === 32;
}
function gkBypassRandomHex(byteLen) {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return gkBytesToHex(bytes);
}

// --- Secret Manager legs (the bypass secrets only) ---
// Routing (the client-project split, Dec 23, 2026): the
// client salt is served from the client-secrets project
// (fleet-config-client) under the dedicated reader credential
// below; the server salt and the pepper stay in the fleet
// project under the Firebase service account. Every bypass SM
// call goes through this one routing decision, so a secret's
// home and credential can never drift apart per call site.
function gkBypassSmRoute(secretId) {
  return secretId === GK_BYPASS_CLIENT_SALT_SECRET
    ? { project: GK_BYPASS_CLIENT_SM_PROJECT, client: true }
    : { project: GK_BYPASS_SM_PROJECT, client: false };
}

// The client salt's reader credential: a self-contained twin
// of getAccessToken (the getHomeGraphToken pattern) for the
// dedicated reader service account in the client-secrets
// project. Its key JSON is the GATE_CLIENT_READER_SA_JSON
// secret_text binding — the working copy of the Secret
// Manager master of the same name in the fleet project. The
// reader's only grants are per-secret roles on the client
// salt itself, so this token can read (and, at reset commit,
// deposit versions of) exactly one secret in exactly one
// project. A missing or malformed binding fails closed with a
// named error — there is NO fallback to the server-side
// credential, which holds no grant in the client project.
const gkBypassClientOauthCache = { token: null, expiresAtMs: 0 };

async function gkBypassClientReaderToken(env) {
  if (gkBypassClientOauthCache.token &&
      Date.now() < gkBypassClientOauthCache.expiresAtMs - 60000) {
    return gkBypassClientOauthCache.token;
  }
  const saRaw = env.GATE_CLIENT_READER_SA_JSON;
  if (!saRaw) throw storeError("bypass_client_reader_unconfigured");
  let sa;
  try {
    sa = JSON.parse(saRaw);
  } catch (_) {
    throw storeError("bypass_client_reader_parse_failed");
  }
  if (!sa.client_email || !sa.private_key) {
    throw storeError("bypass_client_reader_parse_failed");
  }
  let signingKey;
  try {
    signingKey = await crypto.subtle.importKey(
      "pkcs8",
      pemToDer(sa.private_key),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"]
    );
  } catch (_) {
    throw storeError("bypass_client_reader_key_import_failed");
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64urlText(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64urlText(
    JSON.stringify({
      iss: sa.client_email,
      sub: sa.client_email,
      aud: TOKEN_URL,
      iat: nowSec,
      exp: nowSec + 3600,
      scope: GK_SM_SCOPE,
    })
  );
  const signingInput = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    signingKey,
    new TextEncoder().encode(signingInput)
  );
  const assertion = `${signingInput}.${b64urlEncode(signature)}`;
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=${encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion=${encodeURIComponent(assertion)}`,
  });
  if (!res.ok) {
    throw storeError("bypass_client_reader_oauth_failed", res.status);
  }
  const data = await res.json();
  if (!data.access_token) {
    throw storeError("bypass_client_reader_oauth_failed", res.status);
  }
  gkBypassClientOauthCache.token = data.access_token;
  gkBypassClientOauthCache.expiresAtMs =
    Date.now() + (data.expires_in || 3600) * 1000;
  return gkBypassClientOauthCache.token;
}

async function gkBypassSmToken(env, secretId) {
  return gkBypassSmRoute(secretId).client
    ? gkBypassClientReaderToken(env)
    : getAccessToken(env, GK_SM_SCOPE);
}

// The bypass SM URL, paired with gkBypassSmToken's routing: the
// client salt always goes direct to Google (its own reader
// credential, its own project — never the bridge); the server-route
// secrets go through gb-firebase when the bridge is configured
// (Class B), where the route table pins exactly those two secret
// names in fleet-config-516603.
function gkBypassSmUrl(env, secretId, resource) {
  const direct = `https://secretmanager.googleapis.com/v1/${resource}`;
  if (gkBypassSmRoute(secretId).client) return direct;
  return gbRewriteUrl(env, "firebase", "/secretmanager", direct);
}

// Read the CURRENT enabled version of one bypass secret and
// return its raw bytes. Payloads are the hex text of the raw
// bytes (the encoding this leg uses consistently); a payload
// that is not hex text is taken as raw bytes as-is. Returns
// null when the secret or version does not exist.
async function gkBypassSmReadLatest(env, secretId) {
  const token = await gkBypassSmToken(env, secretId);
  const name =
    `projects/${gkBypassSmRoute(secretId).project}/secrets/${secretId}/versions/latest`;
  const res = await fetch(
    gkBypassSmUrl(env, secretId, `${name}:access`),
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (res.status === 404) return null;
  if (!res.ok) throw storeError(`bypass_sm_read_http_${res.status}`, res.status);
  const data = await res.json();
  const b64 = data && data.payload && data.payload.data;
  if (typeof b64 !== "string" || !b64) return null;
  const raw = gkB64ToBytes(b64);
  const text = new TextDecoder().decode(raw).trim();
  const hexBytes = gkBypassHexToBytes(text);
  return hexBytes || raw;
}

// Deposit the next version of one bypass secret (the reset
// commit's flip for the two salts; versions.add rides the
// same routing as reads — the reader credential deposits the
// client salt's next version in the client project, the
// Firebase account the server salt's in the fleet project;
// neither credential can deposit the pepper). The value is
// never logged. Returns the new version's resource name.
async function gkBypassSmAddVersion(env, secretId, bytes) {
  const token = await gkBypassSmToken(env, secretId);
  const parent = `projects/${gkBypassSmRoute(secretId).project}/secrets/${secretId}`;
  const res = await fetch(
    gkBypassSmUrl(env, secretId, `${parent}:addVersion`),
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        payload: { data: gkB64Encode(new TextEncoder().encode(gkBytesToHex(bytes))) },
      }),
    }
  );
  if (!res.ok) throw storeError(`bypass_sm_add_http_${res.status}`, res.status);
  const data = await res.json();
  return (data && data.name) || "";
}

// The server leg: HMAC-SHA-256 keyed by the pepper over the
// presented client hash. The pepper is read live from Secret
// Manager on every call (S2) and never leaves this function.
async function gkBypassServerLeg(env, clientHashBytes) {
  const pepper = await gkBypassSmReadLatest(env, GK_BYPASS_PEPPER_SECRET);
  if (!pepper || !pepper.length) {
    throw storeError("bypass_pepper_unconfigured");
  }
  return gkHmacSha256(pepper, clientHashBytes);
}

// One bypass fact as a fleet_events record (storeFleetEvent's
// shape, the runner-controller severity mapping): routine
// facts are status 200 / class ok; the unmissable variant is
// status 500 / class server_error, the shape the hourly
// event-rules sweep alerts on. Reason names and identifiers
// only — never a hash, a salt, or a pepper value.
//
// Delivery (Trust & Safety S4, Dec 23, 2026): the alert
// stream is this design's only human safeguard, so a failed
// write is never just a console line. The write is retried
// once; if it still fails, the failure is named on the
// console AND — for an unmissable event — stamped in the
// gate store's event-delivery marker doc (a different
// backend from the Firestore event log). The next unmissable
// event that lands carries the gap in its own detail and
// clears the marker, so the loss becomes visible in the very
// channel the owner reads. The leg that raised the event
// never blocks on any of this — failing the owner's own
// fallback because logging broke would be its own harm.
// Returns true when the event landed.
async function gkBypassFleetEvent(env, reason, opts) {
  const o = opts || {};
  const unmissable = o.unmissable === true;
  let detail = o.detail || "";
  let gapMarker = null;
  if (unmissable) {
    try {
      const marker = await gkStoreGetDoc(
        env, GK_BYPASS_COLLECTION, GK_BYPASS_EVENT_DELIVERY_DOC);
      if (marker && Number(marker.failed_total) > 0) {
        gapMarker = marker;
        detail = (detail ? `${detail} ` : "") +
          `event_delivery_gap reason=${gkBypassTrim(marker.last_failed_reason) || "unknown"}` +
          ` count=${Number(marker.failed_total)}`;
      }
    } catch (_) {
      /* the event itself still goes out */
    }
  }
  const event = {
    ts: new Date().toISOString(),
    path: `/internal/gatekeeper-bypass/${reason}`,
    method: "EVENT",
    status: unmissable ? 500 : 200,
    class: unmissable ? "server_error" : "ok",
    errName: "GatekeeperBypass",
    errMsg: (
      `${unmissable ? "CRITICAL" : "INFO"} gatekeeper_${reason}` +
      (detail ? ` ${detail}` : "")
    ).slice(0, 300),
  };
  let written = false;
  let lastErr = null;
  for (let attempt = 0; attempt < 2 && !written; attempt++) {
    try {
      await storeFleetEvent(env, event);
      written = true;
    } catch (err) {
      lastErr = err;
    }
  }
  if (written) {
    if (gapMarker) {
      try {
        await gkStorePatchFields(
          env, GK_BYPASS_COLLECTION, GK_BYPASS_EVENT_DELIVERY_DOC, {
            kind: "event_delivery",
            failed_total: 0,
            cleared_ms: Date.now(),
          });
      } catch (_) {
        /* the gap was carried in the event that just landed */
      }
    }
    return true;
  }
  console.error(
    `gatekeeper bypass fleet event FAILED reason=${reason} class=${(lastErr && lastErr.cls) || "unknown"}`);
  if (unmissable) {
    try {
      const prev = await gkStoreGetDoc(
        env, GK_BYPASS_COLLECTION, GK_BYPASS_EVENT_DELIVERY_DOC);
      await gkStorePatchFields(
        env, GK_BYPASS_COLLECTION, GK_BYPASS_EVENT_DELIVERY_DOC, {
          kind: "event_delivery",
          last_failed_reason: reason,
          last_failed_ms: Date.now(),
          failed_total: (Number(prev && prev.failed_total) || 0) + 1,
        });
    } catch (_) {
      /* the console line above is the floor, never silent */
    }
  }
  return false;
}

// The escalating failure delay (S4): doubling per consecutive
// failure, capped — never a hard lockout, so failure spam
// cannot deny the owner the fallback itself.
function gkBypassFailureDelayMs(failures) {
  const n = Math.max(1, Math.floor(Number(failures) || 1));
  return Math.min(250 * Math.pow(2, Math.min(n - 1, 5)), 8000);
}
async function gkBypassSleep(ms) {
  if (!(ms > 0)) return;
  await new Promise((resolve) => setTimeout(resolve, ms));
}

// The served bypass mode for one raw stored value: only
// the two named modes exist, and anything else — unset,
// missing, unrecognized — resolves to "simple".
function gkBypassModeResolve(raw) {
  return gkBypassTrim(raw) === "real" ? "real" : "simple";
}

// Read the mode live from the settings document. A failed
// read logs its class and serves the default: the mode
// channel degrades to "simple", params never fails over it.
async function gkBypassMode(env) {
  try {
    const doc = await gkStoreGetDoc(
      env, GK_BYPASS_COLLECTION, GK_BYPASS_SETTINGS_DOC);
    return gkBypassModeResolve(doc && doc.gate_bypass_mode);
  } catch (err) {
    console.error(
      `gatekeeper bypass mode read FAILED class=${(err && err.cls) || "unknown"} - serving simple`);
    return "simple";
  }
}

// POST /gatekeeper/bypass/params — the live credential's
// public parameters, read live: the current-GUID pointer,
// the current Secret Manager versions of both salts, and the
// KDF parameters the current blob self-describes. The salts
// are salts, not secrets (the client leg needs both). When
// no credential exists yet the answer is the designed blank
// start, { configured:false } — plus the bypass mode, which
// rides EVERY params answer: the client resolves its mode
// from params whether or not a credential exists yet, so
// the field is never gated on configured state. Both
// answers carry ok:true (gate 0.1.29, Dec 25, 2026): the
// blank start is a SUCCESSFUL "no credential exists"
// answer, not a failure — the client reads `ok` from the
// body to recognize a params answer at all, so a missing
// ok made the blank start (and, in the same shape, the
// configured answer) unreadable as one: the mode field
// the SPEC serves on every params shape could not be
// read, and an unconfigured REAL-mode submit had no
// truthful client-side state to land on.
async function gkHandleBypassParams(env, body) {
  const gate_bypass_mode = await gkBypassMode(env);
  const pointer = await gkStoreGetDoc(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_CURRENT_DOC);
  const guid = pointer && gkBypassTrim(pointer.guid);
  if (!guid) return json(200, { ok: true, configured: false, gate_bypass_mode });
  const clientSalt = await gkBypassSmReadLatest(
    env, GK_BYPASS_CLIENT_SALT_SECRET);
  const serverSalt = await gkBypassSmReadLatest(
    env, GK_BYPASS_SERVER_SALT_SECRET);
  if (!clientSalt || !serverSalt) {
    throw storeError("bypass_salts_unconfigured");
  }
  const blob = await gkStoreGetDoc(env, GK_BYPASS_COLLECTION, guid);
  const kdf = {
    algo: "scrypt",
    N: Number(blob && blob.kdf_N) || GK_BYPASS_KDF.N,
    r: Number(blob && blob.kdf_r) || GK_BYPASS_KDF.r,
    p: Number(blob && blob.kdf_p) || GK_BYPASS_KDF.p,
    key_len: Number(blob && blob.kdf_key_len) || GK_BYPASS_KDF.key_len,
  };
  return json(200, {
    ok: true,
    configured: true,
    gate_bypass_mode,
    guid,
    client_salt: gkBytesToHex(clientSalt),
    server_salt: gkBytesToHex(serverSalt),
    kdf,
  });
}

// Record one validate failure in the throttle doc, raise the
// owner alerts, wait out the escalating delay, and answer the
// one uniform failure. The presented hash appears nowhere in
// this path.
//
// The alert ladder (SPEC §14.10 as corrected Dec 23, 2026 —
// Trust & Safety B2): failures 1–3 each raise an UNMISSABLE
// event (the SPEC's "the first few failures raise an owner
// alert" is alert-grade, not a routine record); failures 4–7
// record routine events, so no rung is silent; from failure
// 8 the burst alert aggregates — one unmissable event at the
// crossing and at most one per GK_BYPASS_BURST_ALERT_WINDOW_MS
// after that, each carrying the running counts, with routine
// events in between. Failure and burst details carry the
// presented device/request context (identifiers only), so a
// household guessing episode and an internet spray are
// distinguishable at a glance.
//
// Counter semantics: `failures` is the CONSECUTIVE count —
// it drives the escalating delay and the ladder, and a
// success resets it. `total_failures` is the lifetime count
// and is NEVER reset by a success: a burst followed by a
// success must not read as a burst that failed. The success
// path stamps failures_at_last_success with the consecutive
// count that stood just before it.
async function gkBypassValidateFailure(env, nowMs, ctx) {
  const c = ctx || {};
  let failures = 1;
  let totalFailures = 1;
  let burstAlertMs = 0;
  let burstAlerts = 0;
  try {
    const doc = await gkStoreGetDoc(
      env, GK_BYPASS_COLLECTION, GK_BYPASS_THROTTLE_DOC);
    failures = (Number(doc && doc.failures) || 0) + 1;
    totalFailures = (Number(doc && doc.total_failures) || 0) + 1;
    burstAlertMs = Number(doc && doc.last_burst_alert_ms) || 0;
    burstAlerts = Number(doc && doc.burst_alerts) || 0;
    await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_THROTTLE_DOC, {
      kind: "throttle",
      failures,
      total_failures: totalFailures,
      last_failure_ms: nowMs,
    });
  } catch (err) {
    console.error(
      `gatekeeper bypass throttle FAILED class=${err.cls || "storage_unknown"}`);
  }
  const context =
    `device=${gkBypassTrim(c.deviceId) || "none"}` +
    ` request=${gkBypassTrim(c.requestId) || "none"}` +
    ` guid_current=${c.guidCurrent ? "yes" : "no"}` +
    // The coarse cause rides the event detail only — never
    // the response (cause recording, Dec 25, 2026). The leg
    // error's class rides beside a leg_error cause, the same
    // class the console line names.
    (c.cause ? ` cause=${c.cause}` : "") +
    (c.cause === "leg_error"
      ? ` leg_class=${gkBypassTrim(c.legClass) || "unknown"}` : "");
  const counts = `failures=${failures} total_failures=${totalFailures}`;
  if (failures <= GK_BYPASS_ALERT_FIRST_FAILURES) {
    await gkBypassFleetEvent(env, "bypass_failure", {
      unmissable: true,
      detail: `${counts} ${context}`,
    });
  } else if (failures >= GK_BYPASS_BURST_FAILURES) {
    if (!burstAlertMs ||
        nowMs - burstAlertMs >= GK_BYPASS_BURST_ALERT_WINDOW_MS) {
      // Stamp the window BEFORE firing, so a burst in flight
      // cannot re-fire on the next failure even if the event
      // write itself is slow or fails (a failed write is
      // carried by the S4 delivery-gap marker instead).
      try {
        await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_THROTTLE_DOC, {
          kind: "throttle",
          last_burst_alert_ms: nowMs,
          burst_alerts: burstAlerts + 1,
        });
      } catch (_) {
        /* the alert still goes out */
      }
      await gkBypassFleetEvent(env, "bypass_failure_burst", {
        unmissable: true,
        detail: `${counts} ${context}`,
      });
    } else {
      await gkBypassFleetEvent(env, "bypass_failure", {
        detail: `${counts} burst_alert=suppressed_window ${context}`,
      });
    }
  } else {
    await gkBypassFleetEvent(env, "bypass_failure", {
      detail: `${counts} ${context}`,
    });
  }
  await gkBypassSleep(gkBypassFailureDelayMs(failures));
  return json(200, { ok: false, error: "bypass_failed" });
}

// POST /gatekeeper/bypass/validate — present { guid, hash }
// plus the gate context identifying the pending check-in to
// complete (request_id, as the owner verdict names it, or
// device_id). On a match the pending check-in completes
// through gkCompleteCheckinAnswer exactly like an owner
// approval — approval_how "bypass", the audit row naming the
// bypass — and the response mirrors the owner verdict's
// successful shape; the new code rides only the completion's
// FCM broadcast, never this response. Every failure — unknown
// GUID, wrong hash, no credential, no pending check-in — is
// the same { ok:false, error:"bypass_failed" }, and the
// unknown-GUID path runs the same server-leg HMAC against a
// dummy verifier so timing does not separate it (S5). The
// fleet event the failure path writes is owner-side only,
// so it names the coarse cause (mismatch / leg_error /
// no_pending / bad_hash, plus the leg's error class) —
// S5 blinds the client, never the owner's own records
// (cause recording, Dec 25, 2026).
async function gkHandleBypassValidate(env, body) {
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const guid = gkBypassTrim(body.guid);
  const presentedHash = gkBypassTrim(body.hash);
  const clientHashBytes = gkBypassHexToBytes(presentedHash);
  const pointer = await gkStoreGetDoc(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_CURRENT_DOC);
  const currentGuid = pointer && gkBypassTrim(pointer.guid);
  const guidIsCurrent = !!guid && !!currentGuid && guid === currentGuid;
  const blob = guidIsCurrent
    ? await gkStoreGetDoc(env, GK_BYPASS_COLLECTION, guid)
    : null;
  // The server leg runs on EVERY path (S5): against the real
  // blob's verifier when the GUID is current, against a dummy
  // verifier of the same shape when it is not.
  let computed = null;
  let legFailed = false;
  let legErrorClass = "";
  try {
    computed = await gkBypassServerLeg(
      env, clientHashBytes || new Uint8Array(32));
  } catch (err) {
    legFailed = true;
    legErrorClass = err.cls || "unknown";
    console.error(
      `gatekeeper bypass server leg FAILED class=${legErrorClass}`);
  }
  const expectedBytes = blob && blob.blob_verifier
    ? gkBypassHexToBytes(blob.blob_verifier)
    : new Uint8Array(32);
  const matched =
    !legFailed &&
    guidIsCurrent &&
    !!blob &&
    !!clientHashBytes &&
    clientHashBytes.length === 32 &&
    !!expectedBytes &&
    gkBytesEqual(computed, expectedBytes);
  const failureCtx = {
    deviceId: gkBypassTrim(body.device_id),
    requestId: gkBypassTrim(body.request_id),
    guidCurrent: guidIsCurrent,
  };
  // The coarse failure cause, recorded in the owner-side
  // fleet event ONLY (cause recording, Dec 25, 2026): the
  // client response stays the uniform bypass_failed on
  // every branch (S5), but the owner's own records name
  // which branch fired — a server-leg fault first (the leg
  // runs on every path and its failure poisons any hash),
  // then a malformed presented hash, then the plain
  // mismatch (wrong hash, unknown GUID, no credential —
  // one name for all three, as on the client side).
  if (!matched) {
    failureCtx.cause = legFailed
      ? "leg_error"
      : (!clientHashBytes || clientHashBytes.length !== 32)
        ? "bad_hash"
        : "mismatch";
    if (legFailed) failureCtx.legClass = legErrorClass;
    return gkBypassValidateFailure(env, nowMs, failureCtx);
  }
  // The pending check-in this bypass completes: named by
  // request_id (approval_request_id / sender_guid / doc id,
  // the owner verdict's finder) or, failing that, the named
  // device's waiting row. No waiting row, no completion —
  // the uniform failure, so a match cannot be probed apart
  // from a miss by response shape.
  const records = await gkListCheckinRecords(env);
  const rows = Array.isArray(records) ? records : [];
  const requestId = gkBypassTrim(body.request_id);
  const deviceId = gkBypassTrim(body.device_id);
  let found = null;
  if (requestId) {
    found =
      rows.find((r) => r.fields && r.fields.approval_request_id === requestId) ||
      rows.find((r) => r.fields && r.fields.sender_guid === requestId) ||
      rows.find((r) => r.id === requestId) ||
      null;
  }
  if (!found && deviceId) {
    const waiting = rows.filter(
      (r) => r.fields && r.fields.device_id === deviceId &&
        gkCheckinPendingKind(r.fields) !== null);
    waiting.sort((a, b) =>
      String((b.fields && b.fields.pending_datetime) || "")
        .localeCompare(String((a.fields && a.fields.pending_datetime) || "")));
    found = waiting[0] || null;
  }
  if (!found || gkCheckinPendingKind(found.fields) === null) {
    // The hash matched; there was simply nothing waiting
    // for it to complete. Named owner-side as its own
    // cause, so a correct password tried after the gate
    // already passed is not read as a wrong password.
    failureCtx.cause = "no_pending";
    return gkBypassValidateFailure(env, nowMs, failureCtx);
  }
  const record = found.fields;
  const completionRequestId =
    gkBypassTrim(record.approval_request_id) ||
    gkBypassTrim(record.sender_guid) ||
    found.id;
  // S1's unmissable case: a bypass completing the gate for a
  // device record that has never been ACTIVE — no ACTIVE
  // registry record and no earlier approved row for it. The
  // device record's self-reported label is captured here too
  // (Trust & Safety S2): the success event must say WHICH
  // app and WHAT device, not just an opaque device id, so
  // the owner can judge it in one look.
  let everActive = false;
  let deviceLabel = "";
  if (record.device_id) {
    try {
      const device = await gkLoadDevice(env, record.device_id);
      everActive = !!device && device.status === "ACTIVE";
      deviceLabel = gkBypassTrim(device && device.device_name);
    } catch (_) {
      everActive = false;
    }
    if (!everActive) {
      everActive = rows.some(
        (r) => r.id !== found.id && r.fields &&
          r.fields.device_id === record.device_id &&
          r.fields.approval_outcome === "approved");
    }
  }
  const done = await gkCompleteCheckinAnswer(env, {
    recordId: found.id,
    record,
    requestId: completionRequestId,
    reason: "approved_by_bypass",
    auditAction: "checkin_bypass",
    approvalHow: "bypass",
    actor: "bypass",
    // The audit row carries the app beside the bypass mark
    // (Trust & Safety S2) — which app was completed is part
    // of judging the completion later.
    auditFields: {
      package_name: gkBypassTrim(record.package_name) || null,
    },
    nowMs,
    nowIso,
  });
  // The consecutive counter resets (the delay ladder starts
  // over), but the evidence does not: total_failures is
  // never reset, and the count that stood at this success is
  // stamped and carried in the success event (T&S B2/N4).
  let priorFailures = 0;
  try {
    const throttle = await gkStoreGetDoc(
      env, GK_BYPASS_COLLECTION, GK_BYPASS_THROTTLE_DOC);
    priorFailures = Number(throttle && throttle.failures) || 0;
    await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_THROTTLE_DOC, {
      kind: "throttle",
      failures: 0,
      failures_at_last_success: priorFailures,
      last_success_ms: nowMs,
    });
  } catch (_) {
    /* the completion stands; the throttle stamp is bookkeeping */
  }
  await gkBypassFleetEvent(
    env,
    everActive ? "bypass_success" : "bypass_success_never_active",
    {
      unmissable: !everActive,
      detail:
        `device=${gkBypassTrim(record.device_id) || "unknown"}` +
        ` app=${gkBypassTrim(record.package_name) || "unknown"}` +
        ` device_name=${deviceLabel || "unknown"}` +
        (priorFailures > 0 ? ` prior_failures=${priorFailures}` : ""),
    });
  return json(200, {
    ok: true,
    request_id: completionRequestId,
    result: "authorized",
    reason: "approved_by_bypass",
    response_id: done.responseId,
    state: GK_CHECKIN_STATE_APPROVED,
    push_result: done.pushResult,
    server_time: nowIso,
  });
}

// POST /gatekeeper/bypass/reset/begin — phase one (B1): the
// owner ticket (gatekeeper_action "bypass_reset_begin") is
// the authorization; the new client salt arrives from the
// owner UI, the new server salt and GUID are generated here,
// and everything is STAGED in the pending-reset doc. Nothing
// flips: no Secret Manager write, no pointer move, and the
// old credential keeps working. Single-flight: a reset
// already in progress fails closed and alerts, and the
// refusal is decided before the ticket is burned.
async function gkHandleBypassResetBegin(env, body) {
  const clientSalt = gkBypassTrim(body.client_salt).toLowerCase();
  if (!gkBypassSaltHexOk(clientSalt)) {
    return json(200, { ok: false, error: "bad_client_salt" }, OWNER_TICKET_CORS);
  }
  const nowMs = Date.now();
  const existing = await gkStoreGetDoc(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC);
  if (existing && existing.kind === "pending_reset" &&
      nowMs - (Number(existing.created_ms) || 0) < GK_BYPASS_RESET_TTL_MS) {
    // The block is decided before the ticket is checked, so
    // any caller can trigger it — it therefore alerts
    // unmissably at most ONCE per pending reset (Trust &
    // Safety B2); repeats during the same staged reset
    // record routine events only.
    const alreadyAlerted =
      existing.block_alert_reset_id === existing.reset_id;
    if (!alreadyAlerted) {
      try {
        await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC, {
          block_alert_reset_id: existing.reset_id,
        });
      } catch (_) {
        /* the refusal and its event still go out */
      }
    }
    await gkBypassFleetEvent(env, "bypass_reset_blocked_single_flight", {
      unmissable: !alreadyAlerted,
      detail: `reset=${existing.reset_id}`,
    });
    return json(200, { ok: false, error: "reset_in_progress" }, OWNER_TICKET_CORS);
  }
  const ticket = gkBypassTrim(body.ticket);
  const redeem = await gkRedeemOwnerTicket(env, ticket, "bypass_reset_begin", "");
  if (!redeem.ok) {
    return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
  }
  const guid = crypto.randomUUID();
  const resetId = crypto.randomUUID();
  const serverSalt = gkBypassRandomHex(32);
  await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC, {
    kind: "pending_reset",
    reset_id: resetId,
    guid,
    client_salt: clientSalt,
    server_salt: serverSalt,
    created_ms: nowMs,
    owner_email: redeem.owner_email || "",
  });
  // Initiation is unmissable (Trust & Safety B1): a reset
  // the owner did not start is the loudest signal this
  // subsystem can make, graded with the never-ACTIVE
  // success — not as a routine log line.
  await gkBypassFleetEvent(env, "bypass_reset_initiated", {
    unmissable: true,
    detail: `reset=${resetId}`,
  });
  return json(200, {
    ok: true,
    reset_id: resetId,
    guid,
    server_salt: serverSalt,
    // Contract amendment (Dec 23, 2026, coordinator — Part B
    // surfaced the gap): the staged credential's own KDF
    // parameters ride the begin response, so the client leg
    // at commit runs under the staged credential's params,
    // not the live credential's (params-endpoint) ones. Same
    // values and shape the params endpoint serves.
    kdf: {
      algo: GK_BYPASS_KDF.algo,
      N: GK_BYPASS_KDF.N,
      r: GK_BYPASS_KDF.r,
      p: GK_BYPASS_KDF.p,
      key_len: GK_BYPASS_KDF.key_len,
    },
  }, OWNER_TICKET_CORS);
}

// POST /gatekeeper/bypass/reset/commit — phase two (B1):
// the owner ticket (gatekeeper_action "bypass_reset_commit")
// plus { reset_id, guid, hash }, where hash is the client leg
// over the new code under the STAGED salts. The server leg
// runs over it, the blob lands under the new GUID, the two
// salts are deposited as the next Secret Manager versions
// (the flip — staged material is never visible to validate
// before this moment), the current-GUID pointer flips with
// the blob store, and the pending reset clears. Any refusal
// before the ticket burn (bad shape, unknown reset) leaves
// the ticket and the staged reset untouched — except the
// expired-reset refusal (C-S2), which leaves the ticket
// unburned but deletes the stale staged record.
async function gkHandleBypassResetCommit(env, body) {
  const resetId = gkBypassTrim(body.reset_id);
  const guid = gkBypassTrim(body.guid);
  const presentedHash = gkBypassTrim(body.hash);
  const clientHashBytes = gkBypassHexToBytes(presentedHash);
  if (!resetId || !guid || !clientHashBytes || clientHashBytes.length !== 32) {
    return json(200, { ok: false, error: "bad_reset" }, OWNER_TICKET_CORS);
  }
  const pending = await gkStoreGetDoc(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC);
  if (!pending || pending.kind !== "pending_reset" ||
      pending.reset_id !== resetId || pending.guid !== guid) {
    return json(200, { ok: false, error: "reset_not_found" }, OWNER_TICKET_CORS);
  }
  // The staged reset's TTL is enforced HERE (compliance
  // C-S2): a reset staged past its 30 minutes can no longer
  // be committed. The refusal lands before the ticket is
  // redeemed — the ticket stays unburned — and the stale
  // staged record is deleted, so nothing of it lingers.
  const stagedMs = Number(pending.created_ms);
  if (!Number.isFinite(stagedMs) ||
      Date.now() - stagedMs > GK_BYPASS_RESET_TTL_MS) {
    await gkStoreDeleteDoc(env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC);
    await gkBypassFleetEvent(env, "bypass_reset_expired", {
      detail: `reset=${resetId}`,
    });
    return json(200, { ok: false, error: "reset_expired" }, OWNER_TICKET_CORS);
  }
  const ticket = gkBypassTrim(body.ticket);
  const redeem = await gkRedeemOwnerTicket(env, ticket, "bypass_reset_commit", "");
  if (!redeem.ok) {
    return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
  }
  const nowMs = Date.now();
  const blobVerifier = await gkBypassServerLeg(env, clientHashBytes);
  await gkStorePatchFields(env, GK_BYPASS_COLLECTION, guid, {
    kind: "verifier",
    guid,
    blob_verifier: gkBytesToHex(blobVerifier),
    kdf_algo: GK_BYPASS_KDF.algo,
    kdf_N: GK_BYPASS_KDF.N,
    kdf_r: GK_BYPASS_KDF.r,
    kdf_p: GK_BYPASS_KDF.p,
    kdf_key_len: GK_BYPASS_KDF.key_len,
    created_ms: nowMs,
  });
  // The flip: both salts become the current SM versions, and
  // only then does the pointer move. (Secret Manager and the
  // gate store cannot transact together; the blob-first,
  // pointer-last order means a failure mid-flip leaves the
  // pointer on the old GUID and the staged reset in place
  // for a retry, never a half-moved "current".)
  await gkBypassSmAddVersion(
    env, GK_BYPASS_CLIENT_SALT_SECRET,
    gkBypassHexToBytes(pending.client_salt));
  await gkBypassSmAddVersion(
    env, GK_BYPASS_SERVER_SALT_SECRET,
    gkBypassHexToBytes(pending.server_salt));
  await gkStorePatchFields(env, GK_BYPASS_COLLECTION, GK_BYPASS_CURRENT_DOC, {
    kind: "current",
    guid,
    updated_ms: nowMs,
  });
  await gkStoreDeleteDoc(env, GK_BYPASS_COLLECTION, GK_BYPASS_PENDING_DOC);
  // Completion is unmissable (Trust & Safety B1) and says
  // what happened in one look: the credential was REPLACED,
  // under this reset id. A reset the owner did not perform
  // must be the loudest event this subsystem can make.
  await gkBypassFleetEvent(env, "bypass_reset_completed", {
    unmissable: true,
    detail: `credential_replaced reset=${resetId}`,
  });
  // Obscurity only (SPEC N1 — never a control): keep the
  // store blended after a flip that adds a real record.
  try {
    await gkBypassBackfillDummies(env);
  } catch (err) {
    console.error(
      `gatekeeper bypass dummy backfill FAILED class=${err.cls || "storage_unknown"}`);
  }
  return json(200, { ok: true, reset_id: resetId, guid }, OWNER_TICKET_CORS);
}

// Dummy backfill (SPEC §14.10, N1): fill the bypass store
// with dummy GUID-keyed verifier records — same shape, same
// field sizes, generated with the same server-leg
// construction over random material — until the verifier
// count reaches GK_BYPASS_DUMMY_TARGET. A dummy can never
// validate: validate only ever checks the presented GUID
// against the current-GUID pointer, and a dummy is never the
// pointer's GUID. This buys obscurity in a leaked store
// only; it is not a security property and is counted as
// none. Invoked from the reset commit path; a pepper or
// store failure stops the fill and is named by the caller.
async function gkBypassBackfillDummies(env) {
  const docs = await gkStoreListDocsWithIds(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_DUMMY_TARGET + 100);
  const verifiers = (Array.isArray(docs) ? docs : [])
    .filter((d) => d.fields && d.fields.kind === "verifier");
  let added = 0;
  for (let i = verifiers.length; i < GK_BYPASS_DUMMY_TARGET; i++) {
    const guid = crypto.randomUUID();
    const randomHash = new Uint8Array(32);
    crypto.getRandomValues(randomHash);
    const verifier = await gkBypassServerLeg(env, randomHash);
    const created = await gkStoreCreateOnlyDoc(env, GK_BYPASS_COLLECTION, guid, {
      kind: "verifier",
      guid,
      blob_verifier: gkBytesToHex(verifier),
      kdf_algo: GK_BYPASS_KDF.algo,
      kdf_N: GK_BYPASS_KDF.N,
      kdf_r: GK_BYPASS_KDF.r,
      kdf_p: GK_BYPASS_KDF.p,
      kdf_key_len: GK_BYPASS_KDF.key_len,
      created_ms: Date.now(),
    });
    if (created) added++;
  }
  return { added, total: verifiers.length + added };
}

// The bypass collection's retention leg (compliance C-S2,
// Dec 23, 2026), run by the gate store's daily retention
// sweep (gkRetentionSweepRun). The collection holds BOTH
// kinds of record, and they are treated differently:
//   - Current-state — the current-GUID pointer, the current
//     credential's verifier record, and the throttle doc —
//     is NEVER age-trimmed, however old it gets.
//   - History — every OTHER verifier record (superseded real
//     records and dummies alike; they are field-identical,
//     so the trim does not need to tell them apart) — is
//     trimmed on the gate store's same 14-day convention.
//     The dummy backfill then tops the store back up to its
//     target with FRESH records, so the blend is maintained
//     with rotating records instead of the same 300 forever.
//   - A staged pending_reset is deleted once it is older
//     than its 30-minute TTL (commit also refuses one —
//     this is the leg that clears it when no commit or new
//     begin ever comes).
// Bounded like the sweep's other legs: one listing (the
// backfill's own window) and at most
// GK_RETENTION_BATCH_PER_COLLECTION verifier deletions per
// run; a larger backlog drains over successive runs.
async function gkBypassRetentionTrim(env, nowMs) {
  const cutoffMs = nowMs - GK_RETENTION_DAYS * 24 * 3600 * 1000;
  const pointer = await gkStoreGetDoc(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_CURRENT_DOC);
  const currentGuid = pointer && gkBypassTrim(pointer.guid);
  const docs = await gkStoreListDocsWithIds(
    env, GK_BYPASS_COLLECTION, GK_BYPASS_DUMMY_TARGET + 100);
  let deletedVerifiers = 0;
  let deletedPending = 0;
  for (const d of Array.isArray(docs) ? docs : []) {
    const fields = (d && d.fields) || {};
    const created = Number(fields.created_ms);
    if (d.id === GK_BYPASS_PENDING_DOC || fields.kind === "pending_reset") {
      if (Number.isFinite(created) &&
          nowMs - created > GK_BYPASS_RESET_TTL_MS) {
        if (await gkStoreDeleteDoc(env, GK_BYPASS_COLLECTION, d.id)) {
          deletedPending++;
        }
      }
      continue;
    }
    if (fields.kind !== "verifier") continue;
    if (currentGuid && d.id === currentGuid) continue;
    if (!Number.isFinite(created) || created >= cutoffMs) continue;
    if (deletedVerifiers >= GK_RETENTION_BATCH_PER_COLLECTION) continue;
    if (await gkStoreDeleteDoc(env, GK_BYPASS_COLLECTION, d.id)) {
      deletedVerifiers++;
    }
  }
  let toppedUp = 0;
  if (deletedVerifiers > 0) {
    const fill = await gkBypassBackfillDummies(env);
    toppedUp = (fill && Number(fill.added)) || 0;
  }
  return {
    deleted_verifiers: deletedVerifiers,
    deleted_pending: deletedPending,
    topped_up: toppedUp,
  };
}


// POST /gatekeeper/checkin — the §14.9 check-in. Device-key
// authenticated exactly like /gatekeeper/status (a fresh
// "sign" challenge, action "checkin"). The body carries the
// §14.9 payload: request_id (the client's time-based GUID —
// the new row's sender_guid), client_ts, app_set_id_hash,
// presented_code, email, app_version, fcm_token. Every string
// is trimmed at this boundary; a whitespace-only value is
// empty.
//
// THE DEC 22, 2026 MAJOR REVISION (Andrew, 02:59 ET) runs
// here: every check-in writes a NEW pending record (see
// gkCheckinNewRow) and never mutates the caller's prior rows
// beyond the supersede fence. THE SIMPLIFIED MODEL
// (Andrew, Dec 25, 2026) then decides it: the presented
// code is recorded on the new row and never validated;
// the master-freshness snapshot (It's Me's latest
// auth_guid, inside the configured window) is the only
// test — see gkCheckinRowDecision. Completion issues a
// NEW auth_guid on the NEW row and delivers it ONLY in the
// FCM success broadcast carrying sender_guid + auth_guid —
// no HTTP response ever carries a code. A non-master that
// cannot complete gets its failure verdict by the same
// answer leg's push, and NOTHING else happens
// automatically: no approval-request FCM (the It's
// Me approval leg is removed entirely), no recheck, no held
// connection. The only approval path is the owner panel,
// and it exists only for a first-time master.
//
// APP SET ID REQUIRED AT SUBMISSION (Andrew, Dec 22, 2026,
// revised ruling): a check-in whose SUBMISSION carries no
// app_set_id_hash (absent, or empty after the boundary
// trim) is still accepted and recorded — but the new row
// is marked DENIED AT BIRTH with the reason
// app_set_id_missing, and the check-in response itself
// carries that failure at once (state only, no code; no
// FCM verdict follows). A submission without an App Set
// ID comes from a mis-installed app — Play services
// returned per-app scope, so the app has no group hash to
// send; the cure is a reinstall from Play, proven on
// device Dec 22, 2026. Recording such rows as ordinary
// pendings silently degraded matching to android_id +
// code. The marked row is dead: its state is terminal, so
// the shared verdict decision refuses every completion
// face, it never appears on the pending list, and the
// matcher + master snapshot skip dead rows outright — it
// can never be approved, auto-completed, matched, or
// anchor a group.
async function gkHandleCheckin(env, body) {
  const auth = await gkAuthenticateDevice(env, body, "checkin");
  if (auth.error) return json(200, { ok: false, error: auth.error });
  const device = auth.device;
  const trim = (v) => (typeof v === "string" ? v.trim() : "");
  const requestId = trim(body.request_id);
  if (!requestId) return json(200, { ok: false, error: "request_id_required" });
  // Identity coherence: a payload naming a different App Set
  // group than the enrolled record is inconsistent, and an
  // inconsistent request is rejected — it never reaches the
  // answer path (§14.9: the ack means nothing was
  // inconsistent).
  const payloadGroup = trim(body.app_set_id_hash);
  const storedGroup = trim(device.app_set_id_hash);
  // The marks are judged on the SUBMISSION (Dec 22, 2026
  // ruling): what this check-in itself carried. A group
  // the device record happens to hold from an earlier
  // enrollment does not rescue a submission that carries
  // none — the app making this call could not obtain its
  // App Set ID, which is exactly the mis-installed case.
  const appSetIdMissing = !payloadGroup;
  // The malformed mark (ruling pass, Decision 7 / defect
  // B3): a submission carrying a value that is not a
  // 64-char lowercase hex App Set ID is born denied with
  // reason app_set_id_malformed, exactly like the missing
  // case — and the malformed value is never used as a
  // group: no identity comparison, no adoption, no
  // backfill, no anchor lookup keys on it.
  const appSetIdMalformed =
    !!payloadGroup && !GK_APP_SET_ID_SHAPE.test(payloadGroup);
  const groupMark = appSetIdMissing
    ? "app_set_id_missing"
    : appSetIdMalformed
      ? "app_set_id_malformed"
      : null;
  if (!appSetIdMalformed && payloadGroup && storedGroup &&
      payloadGroup !== storedGroup) {
    return json(200, { ok: false, error: "identity_mismatch" });
  }
  // The registry-status gate (ruling pass, Decision 2 /
  // defect B1) — MASTER ONLY since the simplified model
  // (Andrew, Dec 25, 2026): It's Me is the only record
  // whose status gates anything. A REVOKED or DENIED
  // master is refused at birth — a row is recorded, the
  // failure is answered in this response, no FCM follows;
  // any other non-ACTIVE, non-PENDING master status is a
  // record that should not exist and fails closed the
  // same way. A PENDING master is not refused: it lands
  // in pending approval, because its activation act is
  // what its check-in waits on. A NON-master's registry
  // status is never consulted here at all: its record is
  // history and validation log, and its check-in stands
  // or falls on the master's freshness alone (the device
  // key itself was still authenticated above — status is
  // not authentication).
  const deviceStatus = trim(device.status);
  const callerIsMaster = trim(device.package_name) === GK_PLAY_PACKAGE;
  const deviceMark = !callerIsMaster
    ? null
    : deviceStatus === "REVOKED" ? "device_revoked"
    : deviceStatus === "DENIED" ? "device_denied"
    : deviceStatus === "ACTIVE" || deviceStatus === "PENDING"
      ? null
      : "device_status";
  const callerPending = callerIsMaster && deviceStatus === "PENDING";
  // Mark precedence: the genuine marks govern first — a
  // malformed submission and a non-ACTIVE master record
  // answer as themselves. The owner test posture (fail as
  // unauthenticated) marks only what would otherwise
  // proceed: an ACTIVE record with a well-formed
  // submission (gkCheckinTestFailMark).
  const markReason = groupMark || deviceMark || gkCheckinTestFailMark(device);
  // Group adoption (Dec 21, 2026): a device record enrolled
  // before enrollments carried the App Set group stores no
  // group, and every group-anchored leg keys on it — so when
  // the record carries none, the presented group is adopted
  // for this request and backfilled onto the device record,
  // best-effort. The mismatch check above still refuses any
  // group that contradicts a stored one. A malformed
  // submission is never adopted (the B3 fix): the effective
  // group is the stored one or nothing.
  const effectiveGroup = appSetIdMalformed
    ? storedGroup
    : storedGroup || payloadGroup;
  if (!storedGroup && payloadGroup && !appSetIdMalformed) {
    try {
      await gkStorePatchFields(env, GK_DEVICES_COLLECTION, body.device_id, {
        app_set_id_hash: payloadGroup,
      });
    } catch (err) {
      console.error(
        `gatekeeper checkin group backfill FAILED class=${err.cls || "storage_unknown"}`);
    }
  }
  const signingKeyFp = await gkSigningKeyFingerprint(device);
  if (!signingKeyFp) return json(200, { ok: false, error: "device_key_unreadable" });
  const recordId = await gkCheckinRecordId(device, signingKeyFp);
  // Dedupe (§14.9): a repeat of a request already processed
  // is dropped, not reprocessed, no second answer, no second
  // row. The revision row is keyed by its sender_guid; the
  // legacy per-instance record's pending GUIDs dedupe too.
  const priorRow = await gkStoreGetDoc(env, GK_CHECKINS_COLLECTION, requestId);
  if (priorRow && trim(priorRow.sender_guid) === requestId) {
    return json(200, { ok: true, accepted: true, request_id: requestId, duplicate: true });
  }
  const existing = await gkStoreGetDoc(env, GK_CHECKINS_COLLECTION, recordId);
  if (gkCheckinIsDuplicate(existing, requestId)) {
    return json(200, { ok: true, accepted: true, request_id: requestId, duplicate: true });
  }
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const windowMs = gkCheckinWindowMs(env);
  const packageName = trim(device.package_name);
  const isItsMe = packageName === GK_PLAY_PACKAGE;
  const presentedCode = trim(body.presented_code) || trim(body.auth_guid);
  const androidId = trim(body.device_uid) || trim(device.device_uid);
  // The stored rows for the group: the revision rows plus,
  // when the list is unavailable or predates the revision,
  // the caller's legacy per-instance record synthesized as a
  // row — and It's Me's anchor record as the master source
  // of last resort (gkFindAnchorRecord is the pre-revision
  // lookup for exactly that row).
  let storedRows = [];
  try {
    storedRows = await gkListCheckinRecords(env);
  } catch (err) {
    console.error(
      `gatekeeper checkin row list FAILED class=${err.cls || "storage_unknown"}`);
    storedRows = [];
  }
  const normalized = (Array.isArray(storedRows) ? storedRows : [])
    .map((r) => gkCheckinRowNormalize(r.id, r.fields));
  if (existing && !normalized.some((r) => r.id === recordId)) {
    normalized.push(gkCheckinRowNormalize(recordId, existing));
  }
  let anchorRecord = null;
  try {
    anchorRecord = await gkFindAnchorRecord(env, effectiveGroup);
  } catch (err) {
    console.error(
      `gatekeeper checkin anchor read FAILED class=${err.cls || "storage_unknown"}`);
    anchorRecord = null;
  }
  if (anchorRecord && effectiveGroup) {
    normalized.push(gkCheckinRowNormalize("anchor", {
      ...anchorRecord,
      package_name: GK_PLAY_PACKAGE,
      app_set_id_hash: effectiveGroup,
      is_master: true,
    }));
  }
  // The decision's existence input, judged on the rows as
  // they stand at discovery: a live master is a master ROW
  // not denied/revoked whose device record — when it can
  // be loaded — is not DENIED or REVOKED either (a device
  // that cannot be loaded does not disprove the master;
  // only a positively dead record does). It names the
  // stale answer: no live master is master_missing; a
  // live but stale one is master_stale.
  let liveMasterExists = false;
  {
    const seenDeviceIds = new Set();
    for (const r of normalized) {
      if (!r || !r.is_master) continue;
      if (r.state === GK_CHECKIN_STATE_DENIED ||
          r.state === GK_CHECKIN_STATE_REVOKED) continue;
      const did = r.device_id;
      if (!did) { liveMasterExists = true; break; }
      if (seenDeviceIds.has(did)) continue;
      seenDeviceIds.add(did);
      let masterDevice = null;
      try {
        masterDevice = await gkLoadDevice(env, did);
      } catch (_) {
        masterDevice = null;
      }
      if (!masterDevice) { liveMasterExists = true; break; }
      const st = trim(masterDevice.status);
      if (st !== "DENIED" && st !== "REVOKED") {
        liveMasterExists = true;
        break;
      }
    }
  }
  // The master snapshot (see gkCheckinMasterSnapshot) is
  // what the decision reads — the master record's auth_guid
  // as it stood when this check-in landed. A marked
  // submission (no App Set ID carried) never reaches the
  // decision at all: no snapshot, no completion — its
  // decision is the at-birth denial. A PENDING master never
  // reaches it either: no snapshot is taken for it, and the
  // decision lands it in pending approval by kind.
  const master = markReason || callerPending
    ? null
    : gkCheckinMasterSnapshot(normalized, effectiveGroup);
  const decision = markReason
    ? {
        masterFresh: false,
        complete: false, marked: true, result: "denied",
        reason: markReason,
        state: GK_CHECKIN_STATE_DENIED, escalation: null,
        pendingKind: null,
      }
    : gkCheckinRowDecision({
        master,
        nowMs,
        windowMs,
        isMaster: isItsMe,
        liveMasterExists,
        callerPending,
      });
  if (markReason) {
    // The named signal (expected-condition rule): the
    // reason name + the request's own identifiers — never
    // any code value.
    console.error(
      `gatekeeper checkin ${markReason} device=${trim(body.device_id) || "unknown"} package=${packageName || "unknown"} request=${requestId}`);
  }
  if (!markReason && decision.reason === "master_missing") {
    // The missing-master failure is likewise a named
    // signal: a check-in discovered there is no live
    // master for its group at all.
    console.error(
      `gatekeeper checkin master_missing device=${trim(body.device_id) || "unknown"} package=${packageName || "unknown"} request=${requestId}`);
  }
  const stateFor = { state: decision.state, escalation: decision.escalation };
  const answerResult = decision.result;
  // The NEW pending record. Its descriptive/identity fields
  // come only from what this check-in presented and what the
  // registry already holds for the device: device_name and
  // serial from the device record (serial falls back to a
  // serial the check-in itself presents), other_ids from the
  // check-in's own presented identifiers — nothing is newly
  // collected for this row.
  const rowFields = gkCheckinNewRow({
    senderGuid: requestId,
    packageName,
    deviceId: body.device_id,
    androidId,
    // A group-marked row records the group its SUBMISSION
    // carried — none — never a group borrowed from the
    // device record (Dec 22, 2026 ruling), and never the
    // malformed value itself (ruling pass, B3).
    appSetId: groupMark ? "" : effectiveGroup,
    pendingDatetime: nowIso,
    deviceName: trim(device.device_name) || trim(body.device_name),
    email: trim(body.email),
    serial: trim(body.serial) || trim(device.current_serial),
    otherIds: body.other_ids !== undefined && body.other_ids !== null
      ? body.other_ids
      : {
          device_id: trim(body.device_id) || null,
          signing_key_fp: signingKeyFp,
          package_name: packageName || null,
        },
    isMaster: isItsMe,
    role: gkCheckinRoleForRow(body.requested_role, packageName, device),
    escalationTrigger: decision.escalation,
    fcmToken: trim(body.fcm_token) || (existing && existing.fcm_token) || null,
    appVersion: trim(body.app_version),
    signingKeyFp,
    presentedCode,
    nowMs,
  });
  await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, requestId, {
    ...rowFields,
    app_set_id_hash: groupMark ? null : effectiveGroup || null,
  });
  // Supersede at discovery (ruling pass, Decision 5): this
  // new check-in replaces the pair's earlier ACTIVE pending
  // row as the pair's one live request — the earlier row is
  // closed as superseded below, once the new row stands, so
  // "one active pending row per pair" holds at every
  // discovery. The anchor synthesis is not a stored row and
  // is never a target.
  const supersedeIds = normalized
    .filter((r) => r && r.id !== "anchor" && r.id !== requestId &&
      r.app_set_id === effectiveGroup && r.android_id === androidId &&
      gkCheckinPendingKind(r) !== null)
    .map((r) => r.id);
  // No consume step (simplified model, Dec 25, 2026): the
  // presented code was recorded on the new row
  // (last_presented_code) and is never validated, so there
  // is nothing to retire — prior rows' codes stand as
  // history. The supersede below is now the ONLY mutation
  // a check-in ever makes to a prior row.
  // Auto-completion: a fresh auth_guid of now on the NEW
  // row, delivered ONLY in the FCM success broadcast
  // carrying sender_guid + the new auth_guid. Minted
  // together (Dec 22, 2026, 03:20 ET): the auth_guid and
  // its paired auth_guid_ts / auth_current_ts are written
  // in this same patch, all from this check-in's nowIso —
  // never one without the other, never a carried-over or
  // backdated datetime.
  let newCode = null;
  let pushResult = "not_sent";
  const respRand = new Uint8Array(10);
  crypto.getRandomValues(respRand);
  const responseId = gkTimeGuid(nowMs, respRand);
  if (decision.complete) {
    const rand = new Uint8Array(10);
    crypto.getRandomValues(rand);
    newCode = gkTimeGuid(nowMs, rand);
    await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, requestId, {
      auth_guid: newCode,
      auth_guid_ts: nowIso,
      auth_current_guid: newCode,
      auth_current_ts: nowIso,
    });
    const fullData = {
      type: "gatekeeper_checkin_answer",
      request_id: requestId,
      sender_guid: requestId,
      response_id: responseId,
      result: "authorized",
      reason: decision.reason,
      code: newCode,
      auth_guid: newCode,
      state: GK_CHECKIN_STATE_APPROVED,
      pickup: "0",
    };
    const inline = JSON.stringify(fullData).length <= GK_CHECKIN_FCM_INLINE_MAX;
    const pushData = inline
      ? fullData
      : {
          type: "gatekeeper_checkin_answer",
          request_id: requestId,
          sender_guid: requestId,
          response_id: responseId,
          pickup: "1",
        };
    pushResult = await gkSendCheckinAnswerPush(env, rowFields.fcm_token, pushData);
  }
  if (decision.verdictPush) {
    // The master-test verdict (simplified model, Dec 25,
    // 2026): decided in this request, delivered by the
    // §14.9 answer leg — this push carries the denial in
    // the same shape the panel's deny leg sends
    // (gkDenyCheckinAnswer), keyed to this request, and
    // the stored answer below is written complete. The
    // HTTP response is the plain acknowledgment: the
    // client's verdict wait resolves on this push (or on
    // pickup, which reports the stored answer's result)
    // with a failure it can offer Retry on. A push failure
    // never fails the check-in — the stored answer stands
    // for pickup, and the next check-in is a fresh attempt
    // regardless.
    const fullData = {
      type: "gatekeeper_checkin_answer",
      request_id: requestId,
      sender_guid: requestId,
      response_id: responseId,
      result: "denied",
      reason: decision.reason,
      code: "",
      auth_guid: "",
      state: GK_CHECKIN_STATE_DENIED,
      pickup: "0",
    };
    const inline = JSON.stringify(fullData).length <= GK_CHECKIN_FCM_INLINE_MAX;
    const pushData = inline
      ? fullData
      : {
          type: "gatekeeper_checkin_answer",
          request_id: requestId,
          sender_guid: requestId,
          response_id: responseId,
          pickup: "1",
        };
    pushResult = await gkSendCheckinAnswerPush(env, rowFields.fcm_token, pushData);
  }
  // The stored answer (pickup reports its STATE only, never
  // the code — the Dec 22, 2026 FCM-only rule stands).
  const answer = {
    request_id: requestId,
    response_id: responseId,
    result: answerResult,
    reason: decision.reason,
    code: newCode,
    state: stateFor.state,
    server_time: nowIso,
  };
  await gkStorePatchFields(env, GK_CHECKIN_ANSWERS_COLLECTION, requestId, {
    request_id: requestId,
    response_id: responseId,
    record_id: requestId,
    device_id: body.device_id,
    result: answerResult,
    reason: decision.reason,
    code: newCode,
    state: stateFor.state,
    created_ms: nowMs,
    // A marked row's answer is complete at birth too: the
    // failure was decided in this call, nothing is awaited.
    // A verdictPush answer is likewise complete at birth —
    // decided in this call and pushed above; only its
    // delivery rides the push, never its decision.
    completed_ms: decision.complete || decision.marked || decision.verdictPush
      ? nowMs
      : null,
    payload_json: JSON.stringify(answer),
  });
  const answerPatch = {
    state: stateFor.state,
    escalation_trigger: stateFor.escalation,
    // The fork kind the decision landed in (ruling pass);
    // null on every non-pending row.
    pending_kind: decision.pendingKind || null,
    // A marked row is nobody's waiting request: like a
    // completion, it carries no approval_request_id, so no
    // panel surface can ever pick it up as pending. A
    // verdictPush row is decided too — never a waiting
    // request either.
    approval_request_id: decision.complete || decision.marked ||
        decision.verdictPush
      ? null
      : requestId,
    last_answer_result: answerResult,
    last_answer_reason: decision.reason,
    last_answer_response_id: responseId,
    last_answer_ms: nowMs,
    last_push_result: pushResult,
    last_push_ms: nowMs,
    updated_ms: nowMs,
  };
  if (decision.complete) {
    // The row's own approval record (Dec 22, 2026): an
    // auto-completion IS this request's approval, landed
    // by the completing leg at this moment — the approval
    // time is this completion's nowIso, the same instant
    // minted together with the auth_guid above.
    answerPatch.approval_outcome = "approved";
    answerPatch.approval_ts = nowIso;
    // The how names the one leg that carries every
    // auto-completion under the simplified model
    // (Dec 25, 2026): master_freshness — the master's
    // presence inside the window, never an owner act.
    answerPatch.approval_how = decision.completionVia || "master_freshness";
  }
  if (decision.marked || decision.verdictPush) {
    // The decided row's own decision record (Dec 22,
    // 2026): a denial decided by the check-in leg itself —
    // a born-denied mark, or the master-test verdict —
    // records its outcome and moment on the row like any
    // other decision. approval_how stays null: no approval
    // face was ever involved; the why is the answer's
    // reason (app_set_id_missing, master_stale, …).
    answerPatch.approval_outcome = "denied";
    answerPatch.approval_ts = nowIso;
  }
  if (pushResult === "unregistered") {
    // The registration is dead; clear it so the row reads
    // honestly — the app re-registers on its next refresh.
    answerPatch.fcm_token = null;
  }
  await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, requestId, answerPatch);
  // Supersede at discovery (Decision 5): the pair's earlier
  // active pending rows close as superseded — terminal,
  // outcome recorded, no longer the pair's waiting request.
  for (const oldId of supersedeIds) {
    await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, oldId, {
      state: GK_CHECKIN_STATE_DENIED,
      approval_outcome: "superseded",
      approval_how: "superseded",
      approval_ts: nowIso,
      approval_request_id: null,
      escalation_trigger: null,
      pending_kind: null,
      updated_ms: nowMs,
    });
  }
  // No owner signal fires when a master row enters
  // pending-approval (Decision 9 retired, board 965,
  // Dec 30, 2026): the row waits for the owner panel
  // silently.
  await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
    device_id: body.device_id,
    actor: "checkin",
    action: decision.marked && markReason
      ? `checkin_${markReason}`
      : `checkin_${decision.result}`,
    created_ms: nowMs,
  }).catch(() => {});
  // Instant pass (Dec 21, 2026; code channel Dec 22, 2026):
  // the response returns the success itself — result, state,
  // response ID — and code: null, ALWAYS. The new auth_guid
  // went out only in the FCM success broadcast above, keyed
  // to this request's sender_guid; no HTTP response ever
  // carries it.
  if (decision.complete) {
    return json(200, {
      ok: true,
      accepted: true,
      request_id: requestId,
      result: "authorized",
      reason: decision.reason,
      code: null,
      response_id: responseId,
      state: stateFor.state,
      server_time: nowIso,
    });
  }
  // Marked at birth (Dec 22, 2026 ruling): the failure is
  // answered in THIS response — the denied state and its
  // reason, state only, code null — and no FCM verdict
  // follows (none was sent). The client is never left
  // waiting on a row that can never complete. A
  // verdictPush denial is NOT answered here: its verdict
  // already rode the FCM push above, and this request
  // ends at the plain acknowledgment below.
  if (answerResult === "denied" && !decision.verdictPush) {
    return json(200, {
      ok: true,
      accepted: true,
      request_id: requestId,
      result: "denied",
      reason: decision.reason,
      code: null,
      response_id: responseId,
      state: stateFor.state,
      server_time: nowIso,
    });
  }
  // Pending (Dec 22, 2026 revision): the new row stays
  // pending authorization — locked, "Pending authorization"
  // — and nothing else happens automatically. The response
  // is the pending state itself; the completion, when the
  // owner panel approves the row, reaches the app by the
  // verdict FCM. Nothing is held open.
  if (answerResult === "pending") {
    return json(200, {
      ok: true,
      accepted: true,
      request_id: requestId,
      result: "pending",
      reason: decision.reason,
      code: null,
      response_id: responseId,
      state: stateFor.state,
      server_time: nowIso,
    });
  }
  return json(200, { ok: true, accepted: true, request_id: requestId });
}

// POST /gatekeeper/checkin/pickup — collect a stored answer
// by presenting its ID (§14.9: the pickup call for payloads
// too large for the push). Device-key authenticated (action
// "pickup"); the answer is returned only to the device it
// was answered to — any other caller, and any unknown ID,
// gets the one error answer_unknown. STATE ONLY (Dec 22,
// 2026): pickup reports what the answer WAS — its result and
// state — and never the authcode value, even though the
// stored payload carries it for the record: the code travels
// exclusively in the FCM success broadcast, and an app that
// missed the push recovers by checking in again (a fresh
// check-in issues and broadcasts a fresh code), never by
// reading the code back over HTTP.
async function gkHandleCheckinPickup(env, body) {
  const auth = await gkAuthenticateDevice(env, body, "pickup");
  if (auth.error) return json(200, { ok: false, error: auth.error });
  const trim = (v) => (typeof v === "string" ? v.trim() : "");
  const responseId = trim(body.response_id);
  const requestId = trim(body.request_id);
  let doc = null;
  if (requestId) {
    doc = await gkStoreGetDoc(env, GK_CHECKIN_ANSWERS_COLLECTION, requestId);
  } else if (responseId) {
    const docs = await gkStoreQueryEqual(
      env, GK_CHECKIN_ANSWERS_COLLECTION, "response_id", responseId, 1);
    doc = docs.length ? docs[0] : null;
  }
  if (!doc || doc.device_id !== body.device_id) {
    return json(200, { ok: false, error: "answer_unknown" });
  }
  let payload = null;
  try {
    payload = JSON.parse(doc.payload_json || "");
  } catch (_) {
    payload = null;
  }
  if (!payload) return json(200, { ok: false, error: "answer_unknown" });
  // The code is stripped here, at the one HTTP read of a
  // stored answer (Dec 22, 2026) — see the header above.
  return json(200, { ok: true, ...payload, code: null });
}

// POST /gatekeeper/checkin/entries and
// POST /gatekeeper/checkin/revoke are REMOVED
// (Dec 30, 2026, board 965): It's Me's in-app panel legs
// from the Dec 22, 2026 panel split — no current client
// calls either, and the simplified model gives the
// in-app panel no powers. The owner panel (web) is the
// only surface. No routes, no handlers remain.


// POST /gatekeeper/checkin/deny — REMOVED (ruling pass,
// Andrew, Dec 22, 2026, 17:44 ET + Decision 8). The
// 12:57 ET amendment that returned a scoped in-app deny
// is superseded: It's Me's panel is its own-group view
// (checkin/entries) plus the pair-keyed revoke of other
// apps' rows (checkin/revoke) — no approve, no deny. The
// deny verdict lives only on the owner panel
// (POST /gatekeeper/owner/verdict). No route, no handler,
// and no in-app deny auth action remains.



// ---------- Gatekeeper §14.9: the owner view (glue) ----------
// Board 891: the read surface for the check-in records above.
// Two legs, both owner-only and read-only (neither ever
// writes):
//   GET /gatekeeper/checkins       the records as JSON
//   GET /gatekeeper/checkins/view  the records as an HTML page
// Both are gated by the runner status token — the fleet's
// owner token for this Worker's read surfaces — exactly as
// the runner owner page and status endpoints are (#132):
// the JSON leg uses rcStatusAuthorized (Bearer or
// X-Runner-Status-Token header), the page leg the page rule
// (Bearer or ?token=). Fail-closed in both directions: while
// the binding is unconfigured both refuse everything.

// The shaped, sorted owner rows for the current store state.
// Each group's anchor (It's Me's last check-in) is computed
// in the same pass and handed to the row shaper: a record
// carrying a Dec 21, 2026 state reads its verdict against
// the anchor's freshness.
async function gkLoadCheckinItems(env) {
  const nowMs = Date.now();
  const windowMs = gkCheckinWindowMs(env);
  const records = await gkListCheckinRecords(env);
  const anchors = new Map();
  for (const r of records) {
    const f = r.fields || {};
    if (f.package_name === GK_PLAY_PACKAGE && f.app_set_id_hash) {
      anchors.set(
        f.app_set_id_hash,
        f.pend_current_ts || f.auth_current_ts || null
      );
    }
  }
  return gkSortCheckinsNewestFirst(
    records
      .map((r) =>
        gkCheckinListItem(
          r.id,
          r.fields,
          nowMs,
          windowMs,
          r.fields ? anchors.get(r.fields.app_set_id_hash) || null : null
        )
      )
      .filter(Boolean)
  );
}

async function gkHandleCheckinsOwner(request, env) {
  if (request.method !== "GET") {
    return json(405, { ok: false, error: "method_not_allowed" }, { Allow: "GET" });
  }
  const auth = await rcStatusAuthorized(request, env);
  if (auth === "unconfigured") {
    return json(503, { ok: false, error: "checkins_unconfigured" });
  }
  if (auth !== "ok") return json(401, { ok: false, error: "unauthorized" });
  try {
    const checkins = await gkLoadCheckinItems(env);
    return json(200, {
      ok: true,
      window_hours: gkCheckinWindowMs(env) / 3600000,
      checkins,
    });
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(
      `gatekeeper checkins FAILED class=${cls}${err.httpStatus ? ` http=${err.httpStatus}` : ""}`
    );
    return json(502, { ok: false, error: "storage_unavailable", error_class: cls });
  }
}

async function gkHandleCheckinsPageRequest(request, env) {
  if (request.method !== "GET") {
    return json(405, { ok: false, error: "method_not_allowed" }, { Allow: "GET" });
  }
  const configuredToken = rcBinding(env, RUNNER_BINDING_STATUS_TOKEN);
  const url = new URL(request.url);
  const presentedToken = gkPresentedToken(
    request.headers.get("Authorization"), url.searchParams.get("token"));
  const deps = {
    windowHours: gkCheckinWindowMs(env) / 3600000,
    listCheckins: () => gkLoadCheckinItems(env),
  };
  const pageHeaders = {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex",
  };
  try {
    const result = await gkHandleCheckinsPage(deps, configuredToken, presentedToken);
    return new Response(result.html, { status: result.status, headers: pageHeaders });
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(`gatekeeper checkins page FAILED class=${cls}`);
    return new Response(
      gkRenderCheckinsGatePage(
        "Gatekeeper check-ins unavailable",
        "Something failed building the page. Try again shortly."),
      { status: 500, headers: pageHeaders });
  }
}

// ---------- Gatekeeper store backfill (Firestore -> Cloud SQL) ----------
// POST /gatekeeper/admin/backfill — the migration leg for the
// Dec 22, 2026 store move, gated by the runner status token
// exactly like the check-ins page (503 while the token is
// unconfigured, 401 on a bad one). Body: {"mode": "copy"} or
// {"mode": "verify"}; verify is the default and changes nothing.
//
// Copy reads every Firestore document in the eight gate
// collections (ids + fields + updateTime) and upserts it into
// gk_documents stamped with that updateTime. The upsert only
// lands when the SQL row is absent or is itself a backfill row
// whose stamp is not newer (see GK_SQL_BACKFILL_UPSERT), and
// every live SQL write clears the stamp — so a copy run can be
// repeated before or after the GK_STORE flip and can never
// overwrite a row the live store has touched. Verify reports
// per-collection counts from both stores and deep-compares a
// sample of rows field for field; it names mismatching document
// ids only, never field values.

async function gkFirestoreListRaw(env, collection) {
  const token = await getAccessToken(env);
  const out = [];
  let pageToken = null;
  for (let page = 0; page < 20; page++) {
    const url =
      `${gbFirestoreBase(env)}/documents/${collection}?pageSize=300` +
      (pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : "");
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!res.ok) {
      throw storeError(`firestore_list_http_${res.status}`, res.status);
    }
    const data = await res.json();
    for (const doc of data.documents || []) {
      out.push({
        id: String(doc.name || "").split("/").pop(),
        fields: docToObject(doc),
        updateTime: doc.updateTime || null,
      });
    }
    pageToken = data.nextPageToken || null;
    if (!pageToken) break;
  }
  return out;
}

function gkCanonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(gkCanonicalJson).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((k) => `${JSON.stringify(k)}:${gkCanonicalJson(value[k])}`)
    .join(",")}}`;
}

async function gkBackfillCopy(env) {
  const session = await gkSqlSession(env);
  const collections = {};
  try {
    for (const collection of GK_SQL_COLLECTIONS) {
      const docs = await gkFirestoreListRaw(env, collection);
      let written = 0;
      let skipped = 0;
      for (const doc of docs) {
        const rows = await session.query(GK_SQL_BACKFILL_UPSERT, [
          collection,
          doc.id,
          JSON.stringify(doc.fields),
          doc.updateTime,
        ]);
        if (rows.length) written++;
        else skipped++;
      }
      const countRows = await session.query(GK_SQL_COUNT, [collection]);
      collections[collection] = {
        firestore: docs.length,
        written,
        skipped,
        sql: Number(countRows[0][0]),
      };
    }
  } finally {
    session.close();
  }
  return collections;
}

async function gkBackfillVerify(env) {
  const collections = {};
  for (const collection of GK_SQL_COLLECTIONS) {
    const docs = await gkFirestoreListRaw(env, collection);
    const byId = new Map(docs.map((d) => [d.id, d.fields]));
    const countRows = await gkSqlQuery(env, GK_SQL_COUNT, [collection]);
    const sample = await gkSqlQuery(env, GK_SQL_LIST_IDS, [collection, 3]);
    const mismatches = [];
    for (const [id, fieldsJson] of sample) {
      const fsFields = byId.get(id);
      if (!fsFields) {
        mismatches.push(id);
        continue;
      }
      if (gkCanonicalJson(JSON.parse(fieldsJson)) !== gkCanonicalJson(fsFields)) {
        mismatches.push(id);
      }
    }
    collections[collection] = {
      firestore: docs.length,
      sql: Number(countRows[0][0]),
      counts_match: docs.length === Number(countRows[0][0]),
      spot_checked: sample.length,
      spot_mismatches: mismatches,
    };
  }
  return collections;
}

async function gkHandleAdminBackfill(request, env) {
  if (request.method !== "POST") {
    return json(405, { ok: false, error: "method_not_allowed" }, { Allow: "POST" });
  }
  const configuredToken = rcBinding(env, RUNNER_BINDING_STATUS_TOKEN);
  const url = new URL(request.url);
  const presentedToken = gkPresentedToken(
    request.headers.get("Authorization"),
    url.searchParams.get("token")
  );
  const auth = await gkPageAuthState(configuredToken, presentedToken);
  if (auth === "unconfigured") {
    return json(503, { ok: false, error: "not_configured" });
  }
  if (auth !== "ok") {
    return json(401, { ok: false, error: "unauthorized" });
  }
  let body = null;
  try {
    body = JSON.parse(await request.text());
  } catch (_) {
    body = null;
  }
  const mode =
    body && typeof body.mode === "string" ? body.mode.trim().toLowerCase() : "";
  try {
    if (mode === "copy") {
      const collections = await gkBackfillCopy(env);
      return json(200, {
        ok: true,
        mode: "copy",
        store_selected: gkStoreSqlSelected(env) ? "sql" : "firestore",
        collections,
      });
    }
    const collections = await gkBackfillVerify(env);
    return json(200, {
      ok: true,
      mode: "verify",
      store_selected: gkStoreSqlSelected(env) ? "sql" : "firestore",
      collections,
    });
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(
      `gatekeeper admin backfill FAILED class=${cls}` +
        `${err.httpStatus ? ` http=${err.httpStatus}` : ""}`
    );
    return json(502, { ok: false, error: "storage_unavailable", error_class: cls });
  }
}

async function handleGatekeeperCheckins(request, env, path) {
  if (path === "/gatekeeper/checkins") return gkHandleCheckinsOwner(request, env);
  if (path === "/gatekeeper/checkins/view") {
    return gkHandleCheckinsPageRequest(request, env);
  }
  return json(404, { ok: false, error: "not_found" });
}

// ---------- Gatekeeper §14.9: the owner panel legs (glue) ----------
// The second verdict face (Dec 22, 2026): the Gatekeeper
// owner page in the private section (web-private-section
// #107) approves or denies a waiting check-in without It's
// Me in the loop.
//   GET  /gatekeeper/owner/pending  the waiting requests
//   POST /gatekeeper/owner/verdict  { ticket, request_id, verdict }
// Auth is the owner surface's EXISTING owner authentication
// — the one-time owner ticket, exactly as the Gatekeeper
// owner page's other legs redeem it (gkHandleDevices /
// gkHandleTransition): the page steps up with a forced-fresh
// owner sign-in (verified at /owner-ticket/verify), mints a
// fresh ticket per exact request via /owner-ticket, and the
// ticket's canonical payload binds it to exactly one act:
//   pending list: { gatekeeper_action: "pending", device_id: "" }
//   verdict:      { gatekeeper_action: <the verdict>, device_id: <request_id> }
// Redemption here is the same machinery those legs use —
// format check, ticket document by the ticket's SHA-256,
// payload-hash comparison (ownerTicketRedeemDecision), and
// the burn (used: true) in the same step that honors the
// act — so a ticket can never be replayed, and a verdict
// ticket minted for one request or one verdict can never
// land on another: any binding mismatch is the redeem
// decision's payload_mismatch and nothing is written. The
// list leg takes the ticket from the Authorization: Bearer
// header first, with the ?ticket= query parameter as the
// GET fallback (gkPresentedToken, the receiver's presented-
// token precedent); the verdict leg takes it from the JSON
// body and the Authorization header, body first. Never a
// device key, never a standing token, never unauthenticated.
// The verdict runs through the SAME completers the It's Me
// leg runs — gkCompleteCheckinAnswer / gkDenyCheckinAnswer —
// so the record write, the stored answer, and the verdict
// FCM are identical whichever face decided; only the
// recorded reason names the face (approved_by_owner /
// denied_by_owner). Neither response carries the authcode:
// it travels only in the FCM success broadcast (Dec 22,
// 2026). Both legs carry the owner-ticket CORS for the
// private-section origin, like the other browser-called
// Gatekeeper owner legs, and answer in those legs' shape:
// HTTP 200 with { ok, ... } / { ok: false, error }.

// Redeem one owner ticket for exactly { action, deviceId }:
// format, lookup, payload decision, burn. Returns
// { ok: true, owner_email } or { ok: false, error } with the
// redeem vocabulary of the other owner legs (bad_ticket_format,
// not_found, used, expired, payload_mismatch). A failed
// redemption writes nothing; a successful one writes only
// the burn.
async function gkRedeemOwnerTicket(env, ticket, action, deviceId) {
  if (!ownerTicketFormatOk(ticket)) {
    return { ok: false, error: "bad_ticket_format" };
  }
  const docId = await ownerTicketSha256Hex(ticket);
  const doc = await firestoreGetDoc(env, OWNER_TICKETS_COLLECTION, docId);
  const presentedHash = await ownerTicketPayloadHash({
    gatekeeper_action: action,
    device_id: deviceId,
  });
  const redeem = ownerTicketRedeemDecision(doc, presentedHash, Date.now());
  if (!redeem.ok) return { ok: false, error: redeem.error };
  await firestorePatchFields(env, OWNER_TICKETS_COLLECTION, docId, {
    used: true,
    redeemed_ms: Date.now(),
  });
  return { ok: true, owner_email: redeem.owner_email || "" };
}

async function gkHandleOwnerPending(request, env) {
  if (request.method !== "GET") {
    return json(405, { ok: false, error: "method_not_allowed" },
      { Allow: "GET", ...OWNER_TICKET_CORS });
  }
  try {
    const url = new URL(request.url);
    const ticket = gkPresentedToken(
      request.headers.get("Authorization"), url.searchParams.get("ticket"));
    const redeem = await gkRedeemOwnerTicket(env, ticket, "pending", "");
    if (!redeem.ok) {
      return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
    }
    const records = await gkListCheckinRecords(env);
    const pending = records
      .map((r) => gkCheckinPendingItem(r.id, r.fields))
      .filter(Boolean)
      .sort((a, b) => {
        const diff =
          Date.parse(b.requested_at || "") - Date.parse(a.requested_at || "");
        if (diff) return diff;
        return String(a.record_id || "").localeCompare(String(b.record_id || ""));
      });
    return json(200, { ok: true, pending }, OWNER_TICKET_CORS);
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(`gatekeeper owner pending FAILED class=${cls}`);
    return json(502, { ok: false, error: "storage_unavailable", error_class: cls },
      OWNER_TICKET_CORS);
  }
}

async function gkHandleOwnerVerdict(request, env) {
  if (request.method !== "POST") {
    return json(405, { ok: false, error: "method_not_allowed" },
      { Allow: "POST", ...OWNER_TICKET_CORS });
  }
  let body = null;
  try {
    body = JSON.parse(await request.text());
  } catch (_) {
    // handled below as bad_request
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(400, { ok: false, error: "bad_request" }, OWNER_TICKET_CORS);
  }
  const trim = (v) => (typeof v === "string" ? v.trim() : "");
  const requestId = trim(body.request_id);
  const askedVerdict = trim(body.verdict);
  if (!requestId) {
    return json(200, { ok: false, error: "approval_unknown" }, OWNER_TICKET_CORS);
  }
  if (askedVerdict !== "approve" && askedVerdict !== "deny" &&
      askedVerdict !== "revoke") {
    return json(200, { ok: false, error: "bad_verdict" }, OWNER_TICKET_CORS);
  }
  try {
    const records = await gkListCheckinRecords(env);
    // The target row: a waiting request is found by its
    // approval_request_id (the merged page's contract); ANY
    // row — the revoke action's whole scope — is also found
    // by its sender_guid or its document id, in any state,
    // any app, any App Set group (owner panel revoke-all,
    // Dec 22, 2026).
    const found =
      records.find(
        (r) => r.fields && r.fields.approval_request_id === requestId
      ) ||
      records.find(
        (r) => r.fields && r.fields.sender_guid === requestId
      ) ||
      records.find((r) => r.id === requestId) || null;
    // Approve/deny run the shared verdict decision (the row
    // must be waiting). Revoke has no state gate: the owner
    // panel can revoke ALL row entries; only existence is
    // required, checked here — before the ticket is burned —
    // so an unknown target never burns a ticket.
    const decision = askedVerdict === "revoke"
      ? (found ? { ok: true, action: "revoke" }
               : { ok: false, error: "approval_unknown" })
      : gkCheckinVerdictDecision({
          verdict: askedVerdict,
          record: found ? found.fields : null,
          requestId: found && found.fields &&
            found.fields.approval_request_id === requestId ? requestId : "",
        });
    if (!decision.ok) {
      return json(200, { ok: false, error: decision.error }, OWNER_TICKET_CORS);
    }
    // The Dec 23, 2026 one-approval rule: approving a
    // first-time It's Me pending-approval row is ONE owner
    // act that also activates the device record (PENDING →
    // ACTIVE, with the granted role when one was requested)
    // and completes the pending check-in together — neither
    // act alone leaves the other outstanding. The activation
    // is DECIDED here, before the ticket is burned, so a
    // device that cannot activate refuses the whole verdict
    // with both halves still outstanding; the write itself
    // lands after the completion below, and §5.1
    // supersede-on-activate rides the same act.
    let activation = null;
    let activationDeviceId = "";
    let activationDevice = null;
    if (decision.action === "approve" &&
        gkCheckinPendingKind(found.fields) ===
          GK_CHECKIN_PENDING_KIND_APPROVAL) {
      activationDeviceId = trim(found.fields.device_id);
      activationDevice = activationDeviceId
        ? await gkLoadDevice(env, activationDeviceId)
        : null;
      if (activationDevice &&
          (activationDevice.status === "REVOKED" ||
           activationDevice.status === "DENIED")) {
        return json(200, { ok: false, error: "device_not_active" },
          OWNER_TICKET_CORS);
      }
      if (activationDevice && activationDevice.status === "PENDING") {
        const t = gkTransitionDecision(activationDevice, "activate");
        if (!t.ok) {
          return json(200, { ok: false, error: t.error }, OWNER_TICKET_CORS);
        }
        activation = t;
      }
    }
    // The ticket binds this exact act — gatekeeper_action is
    // the verdict itself, device_id is the request it answers
    // (the interop contract the merged owner page mints
    // against). The presented hash is computed from the
    // BODY's verdict + request_id, so a ticket minted for a
    // different verdict or a different request mismatches
    // here and is refused before anything is written.
    const presented = gkPresentedToken(
      request.headers.get("Authorization"), null);
    const ticket = trim(body.ticket) || presented;
    const redeem = await gkRedeemOwnerTicket(
      env, ticket, askedVerdict, requestId);
    if (!redeem.ok) {
      return json(200, { ok: false, error: redeem.error }, OWNER_TICKET_CORS);
    }
    const recordId = found.id;
    const record = found.fields;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    if (decision.action === "revoke") {
      // Owner-panel revoke (Dec 22, 2026): the row's
      // authorization is swapped to an entry expiring now,
      // its auth_guid is nulled, and it lands revoked. No
      // code is issued and no verdict FCM is sent — the
      // registry-revocation shape (§5) applied to a row.
      const revokeRand = new Uint8Array(10);
      crypto.getRandomValues(revokeRand);
      const swap = gkCheckinRevokeSwap(
        record, gkTimeGuid(nowMs, revokeRand), nowMs,
        gkCheckinWindowMs(env));
      await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, recordId, {
        auth_guid: null,
        auth_current_guid: swap.current_guid,
        auth_current_ts: swap.current_ts,
        auth_old_guid: swap.old_guid,
        auth_old_ts: swap.old_ts,
        state: GK_CHECKIN_STATE_REVOKED,
        escalation_trigger: null,
        approval_request_id: null,
        updated_ms: nowMs,
      });
      await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
        device_id: record.device_id ?? null,
        actor: "owner",
        action: "checkin_revoked_by_owner",
        created_ms: nowMs,
      }).catch(() => {});
      return json(200, {
        ok: true,
        request_id: requestId,
        result: "revoked",
        reason: "revoked_by_owner",
        state: GK_CHECKIN_STATE_REVOKED,
        server_time: nowIso,
      }, OWNER_TICKET_CORS);
    }
    if (decision.action === "deny") {
      const denied = await gkDenyCheckinAnswer(env, {
        recordId,
        record,
        requestId,
        reason: "denied_by_owner",
        auditAction: "checkin_denied",
        nowMs,
        nowIso,
      });
      return json(200, {
        ok: true,
        request_id: requestId,
        result: "denied",
        reason: "denied_by_owner",
        response_id: denied.responseId,
        state: GK_CHECKIN_STATE_DENIED,
        push_result: denied.pushResult,
        server_time: nowIso,
      }, OWNER_TICKET_CORS);
    }
    const done = await gkCompleteCheckinAnswer(env, {
      recordId,
      record,
      requestId,
      reason: "approved_by_owner",
      auditAction: "checkin_approved",
      nowMs,
      nowIso,
    });
    if (activation) {
      // The second half of the one act (Dec 23, 2026): the
      // completion above landed, so the device record
      // activates in the same verdict. A failure here is a
      // named CRITICAL-class signal, never silent — the
      // check-in stands completed and the owner can finish
      // the activation from the devices surface.
      try {
        const activationPatch = { status: activation.toStatus };
        if (activation.granted_role) {
          activationPatch.granted_role = activation.granted_role;
        }
        await gkStorePatchFields(
          env, GK_DEVICES_COLLECTION, activationDeviceId, activationPatch);
        await gkStoreCreateDoc(env, GK_AUDIT_COLLECTION, {
          device_id: activationDeviceId,
          actor: "owner",
          action: "activate_with_checkin_approval",
          from_status: "PENDING",
          to_status: activation.toStatus,
          created_ms: nowMs,
        }).catch(() => {});
        await gkSupersedePrevious(
          env, activationDeviceId, activationDevice, "owner");
      } catch (err) {
        console.error(
          `gatekeeper checkin-approval activation FAILED class=${err.cls || "storage_unknown"} device=${activationDeviceId}`);
      }
    }
    return json(200, {
      ok: true,
      request_id: requestId,
      result: "authorized",
      reason: "approved_by_owner",
      response_id: done.responseId,
      state: GK_CHECKIN_STATE_APPROVED,
      push_result: done.pushResult,
      server_time: nowIso,
    }, OWNER_TICKET_CORS);
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(`gatekeeper owner verdict FAILED class=${cls}`);
    return json(502, { ok: false, error: "storage_unavailable", error_class: cls },
      OWNER_TICKET_CORS);
  }
}

async function handleGatekeeperOwner(request, env, path) {
  if (request.method === "OPTIONS") {
    return ownerTicketPreflight();
  }
  if (path === "/gatekeeper/owner/pending") {
    return gkHandleOwnerPending(request, env);
  }
  if (path === "/gatekeeper/owner/verdict") {
    return gkHandleOwnerVerdict(request, env);
  }
  return json(404, { ok: false, error: "not_found" }, OWNER_TICKET_CORS);
}

// The §14.9 half of a registry revocation: retire the
// device's check-in rows' authorization, pair-keyed (§5).
// Best-effort by design — the registry transition has already
// succeeded and stands; a failure here logs and is retried by
// nothing, but the registry status itself still refuses the
// device on every other leg, and It's Me's anchor reads the
// registry too. Called from both transition handlers and the
// supersede sweep.
//
// The device is named by its registry ID, passed explicitly
// (ruling pass, defect B1): device records carry no
// device_id FIELD — the id is the document id — so keying
// the row filter on the record's own fields never matched
// a revision row and the retirement silently did nothing.
// The retirement itself is pair-keyed (§5): the row's
// auth_guid is nulled AND its paired auth_guid_ts is
// swapped to expired-now (one window behind now), and the
// same for the current pair — a nulled guid read against a
// still-fresh paired datetime would keep anchoring the
// group and matching. The retired values move to the old
// pair as history; nothing live remains on the row.
async function gkCheckinRecordExpire(env, deviceId, device) {
  try {
    const nowMs = Date.now();
    const windowMs = gkCheckinWindowMs(env);
    const expiredIso = new Date(nowMs - windowMs).toISOString();
    let rows = [];
    try {
      rows = await gkListCheckinRecords(env);
    } catch (_) {
      rows = [];
    }
    const targets = (Array.isArray(rows) ? rows : []).filter(
      (r) => r.fields && deviceId && r.fields.device_id === deviceId);
    if (!targets.length) {
      // Legacy fallback: the pre-revision per-instance record.
      const signingKeyFp = await gkSigningKeyFingerprint(device);
      if (!signingKeyFp) return;
      const recordId = await gkCheckinRecordId(device, signingKeyFp);
      const record = await gkStoreGetDoc(env, GK_CHECKINS_COLLECTION, recordId);
      if (record) targets.push({ id: recordId, fields: record });
    }
    for (const t of targets) {
      const f = t.fields || {};
      await gkStorePatchFields(env, GK_CHECKINS_COLLECTION, t.id, {
        auth_guid: null,
        auth_guid_ts: expiredIso,
        auth_current_guid: null,
        auth_current_ts: expiredIso,
        auth_old_guid:
          (typeof f.auth_guid === "string" && f.auth_guid) ||
          (typeof f.auth_current_guid === "string" && f.auth_current_guid) ||
          null,
        auth_old_ts:
          (typeof f.auth_guid_ts === "string" && f.auth_guid_ts) ||
          (typeof f.auth_current_ts === "string" && f.auth_current_ts) ||
          null,
        updated_ms: nowMs,
      });
    }
  } catch (err) {
    console.error(
      `gatekeeper checkin expire FAILED class=${err.cls || "storage_unknown"}`);
  }
}

// ---------- Owner one-time tickets: legs ----------
// POST /owner-ticket/verify, POST /owner-ticket (mint), and
// POST /owner-ticket/redeem. The two page legs take a Google ID
// token in the body and verify it live — the same
// verifyGoogleIdToken the Home Helper enrollment legs use — and
// the verified email must be a tenant owner identity. The redeem
// leg is server-to-server for the Invite Bridge processor, gated
// by the operator token; it burns the ticket in the same write
// that honors it. All three legs carry CORS for the
// private-section origin (the owner page's home); the redeem leg
// is never called by a browser, but the headers are harmless
// there.

const OWNER_TICKETS_COLLECTION = "owner_tickets";
const OWNER_TICKET_TTL_MS = 30 * 60 * 1000;
const OWNER_TICKET_CORS = {
  "Access-Control-Allow-Origin":
    "https://private.andrewlabresearchstudio.com",
};

function ownerTicketPreflight() {
  return new Response(null, {
    status: 204,
    headers: {
      ...OWNER_TICKET_CORS,
      "Access-Control-Allow-Methods": "POST",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    },
  });
}

/**
 * The owner identity behind an ID token: the token must verify
 * (verifyGoogleIdToken — audience-bound to the fleet's web
 * clients) and the verified email must be one of the tenant
 * registry's users (the owner identities; the registry's
 * owner_email when it carries no users list). Returns the
 * verified email, or null when either check fails — the handler
 * re-runs the token leg alone to tell a bad token (401) from a
 * verified stranger (403).
 */
async function verifyOwnerIdToken(env, idToken) {
  const verified = await verifyGoogleIdToken(env, idToken, {
    acceptFirebaseWebToken: true,
  });
  if (!verified) return null;
  const registry = await loadTenantRegistry(env);
  const users =
    Array.isArray(registry.users) && registry.users.length
      ? registry.users
      : [registry.owner_email];
  const decision = ownerTicketMintDecision(verified.email, users);
  return decision.ok ? verified.email : null;
}

async function handleOwnerTicket(request, env, path) {
  if (request.method === "OPTIONS") {
    return ownerTicketPreflight();
  }
  if (request.method !== "POST") {
    return json(
      405,
      { ok: false, error: "method_not_allowed" },
      { Allow: "POST", ...OWNER_TICKET_CORS }
    );
  }
  if (path === "/owner-ticket/redeem") {
    return ownerTicketRedeem(request, env);
  }
  let body = null;
  try {
    body = JSON.parse(await request.text());
  } catch (_) {
    // handled below as bad_request
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(400, { ok: false, error: "bad_request" }, OWNER_TICKET_CORS);
  }
  const email = await verifyOwnerIdToken(env, body.id_token);
  if (!email) {
    const verified = await verifyGoogleIdToken(env, body.id_token, {
      acceptFirebaseWebToken: true,
    });
    return verified
      ? json(403, { ok: false, error: "not_owner" }, OWNER_TICKET_CORS)
      : json(401, { ok: false, error: "bad_token" }, OWNER_TICKET_CORS);
  }
  if (path === "/owner-ticket/verify") {
    return json(200, { ok: true, email }, OWNER_TICKET_CORS);
  }
  // path === "/owner-ticket" — mint, bound to the exact payload.
  try {
    const now = Date.now();
    const payloadHash = await ownerTicketPayloadHash(body.payload);
    const raw = new Uint8Array(24);
    crypto.getRandomValues(raw);
    const ticket =
      "ot1." +
      [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
    const expiresMs = now + OWNER_TICKET_TTL_MS;
    await firestorePatchFields(
      env,
      OWNER_TICKETS_COLLECTION,
      await ownerTicketSha256Hex(ticket),
      {
        payload_hash: payloadHash,
        owner_email: email,
        created_ms: now,
        expires_ms: expiresMs,
        used: false,
      }
    );
    return json(
      200,
      { ok: true, ticket, expires_at: new Date(expiresMs).toISOString() },
      OWNER_TICKET_CORS
    );
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(
      `owner ticket mint FAILED class=${cls}${err.httpStatus ? ` http=${err.httpStatus}` : ""}`
    );
    return json(
      502,
      { ok: false, error: "storage_unavailable", error_class: cls },
      OWNER_TICKET_CORS
    );
  }
}

/**
 * POST /owner-ticket/redeem — the Invite Bridge processor leg.
 * Gated by the operator token (the same TEXT_BRIDGE_OPERATOR_TOKEN
 * the capture-config publish leg uses). Decision failures answer
 * 200 { ok: false, error } — the processor treats any non-ok as
 * not verified, and the outcomes are not distinguished beyond
 * what the operator caller needs. A successful redemption burns
 * the ticket before answering, so a replayed form response can
 * never redeem twice.
 */
async function ownerTicketRedeem(request, env) {
  if (!(await tokenOk(env, request, "TEXT_BRIDGE_OPERATOR_TOKEN"))) {
    return json(
      401,
      { ok: false, error: "bad_operator_token" },
      OWNER_TICKET_CORS
    );
  }
  let body = null;
  try {
    body = JSON.parse(await request.text());
  } catch (_) {
    // handled below as bad_request
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return json(400, { ok: false, error: "bad_request" }, OWNER_TICKET_CORS);
  }
  const ticket = typeof body.ticket === "string" ? body.ticket : "";
  if (!ownerTicketFormatOk(ticket)) {
    return json(
      200,
      { ok: false, error: "bad_ticket_format" },
      OWNER_TICKET_CORS
    );
  }
  try {
    const docId = await ownerTicketSha256Hex(ticket);
    const doc = await firestoreGetDoc(env, OWNER_TICKETS_COLLECTION, docId);
    const presentedHash = await ownerTicketPayloadHash(body.payload);
    const decision = ownerTicketRedeemDecision(doc, presentedHash, Date.now());
    if (!decision.ok) {
      return json(200, { ok: false, error: decision.error }, OWNER_TICKET_CORS);
    }
    await firestorePatchFields(env, OWNER_TICKETS_COLLECTION, docId, {
      used: true,
      redeemed_ms: Date.now(),
    });
    return json(
      200,
      { ok: true, owner_email: decision.owner_email },
      OWNER_TICKET_CORS
    );
  } catch (err) {
    const cls = err.cls || "storage_unknown";
    console.error(
      `owner ticket redeem FAILED class=${cls}${err.httpStatus ? ` http=${err.httpStatus}` : ""}`
    );
    return json(
      502,
      { ok: false, error: "storage_unavailable", error_class: cls },
      OWNER_TICKET_CORS
    );
  }
}


const REMOTE_CONFIG_SCOPE =
  "https://www.googleapis.com/auth/firebase.remoteconfig";

const RUNNER_BINDING_STATUS_TOKEN = "RUNNER_STATUS_TOKEN";

function rcTrim(value) {
  return typeof value === "string" ? value.trim() : "";
}

function rcBinding(env, name) {
  if (!env || typeof env !== "object") return null;
  const v = rcTrim(env[name]);
  return v === "" ? null : v;
}

const RUNNER_COMPUTE_SCOPE = "https://www.googleapis.com/auth/compute";

// Fleet event log (pattern 37 monitoring model, layer 1, 2026-11-22).
// The fetch wrapper at the bottom of this file sends every request
// through dispatchFetch, then records one structured event per request
// in the fleet_events collection via ctx.waitUntil — logging never
// delays the response. A logging failure never reaches the request
// path either, but since 2026-12-15 (item 838) it is no longer
// swallowed silently: recordEventSafe counts it, stamps it, and
// emits it at console.error (see RECEIVER RESILIENCE below).
// Fields are technical metadata ONLY: ts, host (the serving host of
// a request-served event, since 2026-12-15 — see fleetEventHost),
// pathname (never the query string — some callbacks carry secrets
// there), method, status, class, cf-ray, and for a thrown handler
// err_name / err_msg (≤ 300 chars).
// Volume guard: every non-ok outcome is written; ok outcomes are
// sampled 1-in-10 (module-scope counter), because this Worker serves
// app polling and an event per poll would flood the Firestore free
// tier. GET /fleet-events is the owner read (layer 2's raw material),
// gated by the same BOARD_TOKEN check as /board-config.

function fleetEventClass(status) {
  if (status === 401 || status === 403) return "auth_refused";
  if (status === 404) return "not_found";
  if (status >= 200 && status < 400) return "ok";
  if (status >= 400 && status < 500) return "client_error";
  return "server_error";
}

let fleetOkSampleCounter = 0;

// Host attribution (2026-12-15 — the old-host blind-spot closer,
// board item 816's residual gap): a request-served event carries the
// host it was served on, taken from the request URL at write time,
// so receiver-served traffic can be separated by host (old host vs
// hooks) the way the lockdown shell's log already attributes by
// arrival host. Internal entries with no request (CRON / EVENT /
// PILOT methods) have no serving host and stay hostless, exactly
// like events written before this field existed; readers pass every
// stored field through, so consumers see host only where it exists.
// === FLEET EVENT HOST BEGIN ===
function fleetEventHost(request) {
  try {
    return new URL(request.url).hostname || "";
  } catch (_) {
    return "";
  }
}
// === FLEET EVENT HOST END ===

async function storeFleetEvent(env, event) {
  const token = await getAccessToken(env);
  const fields = {
    ts: { timestampValue: event.ts },
    path: { stringValue: event.path },
    method: { stringValue: event.method },
    status: { integerValue: String(event.status) },
    class: { stringValue: event.class },
  };
  if (event.host) fields.host = { stringValue: event.host };
  if (event.cfRay) fields.cf_ray = { stringValue: event.cfRay };
  if (event.errName) fields.err_name = { stringValue: event.errName };
  if (event.errMsg) fields.err_msg = { stringValue: event.errMsg };
  const res = await fetch(`${gbFirestoreBase(env)}/documents/${FLEET_EVENTS_COLLECTION}`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ fields }),
  });
  if (!res.ok) throw storeError(`firestore_http_${res.status}`, res.status);
}

function recordFleetEvent(request, env, ctx, status, err) {
  const cls = err ? "server_error" : fleetEventClass(status);
  if (cls === "ok") {
    fleetOkSampleCounter = (fleetOkSampleCounter + 1) % 10;
    if (fleetOkSampleCounter !== 0) return;
  }
  let pathname = "";
  try {
    pathname = new URL(request.url).pathname;
  } catch (_) {
    pathname = "";
  }
  const event = {
    ts: new Date().toISOString(),
    path: pathname,
    method: request.method,
    status: err ? 500 : status,
    class: cls,
    cfRay: request.headers.get("cf-ray") || "",
  };
  const host = fleetEventHost(request);
  if (host) event.host = host;
  if (err) {
    event.errName = String((err && err.name) || "Error").slice(0, 100);
    event.errMsg = String((err && err.message) || err).slice(0, 300);
  }
  const written = recordEventSafe(env, event);
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(written);
  }
}

async function fleetFetch(request, env, ctx) {
  let response;
  try {
    response = await HANDLERS.dispatchFetch(request, env, ctx);
  } catch (err) {
    try {
      recordFleetEvent(request, env, ctx, 500, err);
    } catch (_) {}
    throw err;
  }
  try {
    recordFleetEvent(request, env, ctx, response.status, null);
  } catch (_) {}
  return response;
}
// The unsilenceable fleet-event write: a failure is counted,
// stamped, and emitted at error level — never swallowed. (In
// fleet-hooks these counters live on the resilience leg's isolate
// state; this service keeps the same fields on a local object.)
const eventWriteHealth = {
  eventWriteFailures: 0,
  eventWriteLastFailureAt: "",
  eventWriteLastErrorClass: "",
};

async function recordEventSafe(env, event) {
  try {
    await storeFleetEvent(env, event);
  } catch (err) {
    eventWriteHealth.eventWriteFailures += 1;
    eventWriteHealth.eventWriteLastFailureAt = new Date().toISOString();
    eventWriteHealth.eventWriteLastErrorClass = String(
      (err && err.cls) || (err && err.name) || "unknown"
    ).slice(0, 80);
    console.error(
      `fleet event write FAILED class=${eventWriteHealth.eventWriteLastErrorClass}`);
  }
}


// ---------- Extraction adaptations (Step 1) ----------
// rcStatusAuthorized is the B4 owner-face gate. In fleet-hooks it
// reads the runner controller's status token (the plan's
// coupling #7 — a naming accident). Here it keeps the same name,
// signature, and tri-state contract ("ok" / "unauthorized" /
// "unconfigured") so the B4/B6 code above is verbatim, but the
// token it reads is this service's own GK_OWNER_TOKEN. Absent,
// empty, or whitespace-only is UNCONFIGURED and the faces fail
// closed, exactly as before.
async function rcStatusAuthorized(request, env) {
  const expected = rcBinding(env, "GK_OWNER_TOKEN");
  if (!expected) return "unconfigured";
  const auth = rcTrim(request.headers.get("Authorization"));
  const presented = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice("bearer ".length).trim()
    : rcTrim(request.headers.get("X-GK-Owner-Token"));
  if (!presented) return "unauthorized";
  const a = await sha256Hex(presented);
  const b = await sha256Hex(expected);
  return gkTimingSafeEqualHex(a, b) ? "ok" : "unauthorized";
}

// ---------- Internal leg: gate-pass / gate-bind candidates ----------
// fleet-hooks' Home Helper / Bridge enrollment legs (plan legs
// C2/A3) used to read the gate device collection in-process
// (findGatePassDeviceId / findGateBindDeviceId over
// gkListDeviceDocs). After this extraction those legs call THIS
// leg through the GATEKEEPER service binding instead: it returns
// the same per-device reductions the in-process code built —
// the signing-key fingerprint for the gate-pass basis and the
// SPKI base64 for the gate-bind basis — and fleet-hooks keeps
// its pure matchers (gatePassEnrollMatch / gateBindMatch)
// unchanged. The leg is token-gated by GK_INTERNAL_TOKEN
// (fail-closed when unconfigured) and is reachable in practice
// only through the binding: no public route points here.
async function gkHandleDeviceCandidates(request, env) {
  const expected = rcBinding(env, "GK_INTERNAL_TOKEN");
  if (!expected) {
    return json(503, { ok: false, error: "internal_unconfigured" });
  }
  const presented = rcTrim(request.headers.get("X-GK-Internal-Token"));
  if (!presented) {
    return json(401, { ok: false, error: "unauthorized" });
  }
  const a = await sha256Hex(presented);
  const b = await sha256Hex(expected);
  if (!gkTimingSafeEqualHex(a, b)) {
    return json(401, { ok: false, error: "unauthorized" });
  }
  let rows;
  try {
    rows = await gkListDeviceDocs(env);
  } catch (err) {
    console.error(
      `gatekeeper device-candidates FAILED class=${err.cls || "storage_unknown"}`);
    return json(502, { ok: false, error: "storage_unavailable" });
  }
  const candidates = [];
  for (const row of rows || []) {
    const fields =
      row && row.fields && typeof row.fields === "object" ? row.fields : null;
    if (!fields) continue;
    const der = gkSpkiDerFromPem(fields.public_key_pem);
    candidates.push({
      device_id: typeof row.id === "string" ? row.id : null,
      status: typeof fields.status === "string" ? fields.status : null,
      package_name:
        typeof fields.package_name === "string" ? fields.package_name : null,
      signing_key_fp: await gkSigningKeyFingerprint(fields),
      public_key_b64: der ? gkBytesToB64(der) : null,
    });
  }
  return json(200, { ok: true, candidates });
}

const HANDLERS = {
  async dispatchFetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    if (
      path === "/owner-ticket" ||
      path === "/owner-ticket/verify" ||
      path === "/owner-ticket/redeem"
    ) {
      return handleOwnerTicket(request, env, path);
    }
    if (
      path === "/gatekeeper/challenge" ||
      path === "/gatekeeper/enroll" ||
      path === "/gatekeeper/devices" ||
      path === "/gatekeeper/activate" ||
      path === "/gatekeeper/revoke" ||
      path === "/gatekeeper/app/devices" ||
      path === "/gatekeeper/app/activate" ||
      path === "/gatekeeper/app/revoke" ||
      path === "/gatekeeper/app/test-fail" ||
      path === "/gatekeeper/sign-cert" ||
      path === "/gatekeeper/status" ||
      path === "/gatekeeper/checkin" ||
      path === "/gatekeeper/checkin/pickup" ||
      path === "/gatekeeper/bypass/params" ||
      path === "/gatekeeper/bypass/validate" ||
      path === "/gatekeeper/bypass/reset/begin" ||
      path === "/gatekeeper/bypass/reset/commit"
    ) {
      return handleGatekeeper(request, env, path);
    }
    // The §14.9 owner view: GET-only, owner-token gated,
    // read-only — its own handler, not the POST gatekeeper
    // handler above.
    if (path === "/gatekeeper/checkins" || path === "/gatekeeper/checkins/view") {
      return handleGatekeeperCheckins(request, env, path);
    }
    // The §14.9 owner panel legs: owner-token gated (see
    // rcStatusAuthorized above), the second verdict face.
    if (path === "/gatekeeper/owner/pending" || path === "/gatekeeper/owner/verdict") {
      return handleGatekeeperOwner(request, env, path);
    }
    // The store-move migration leg: POST-only, owner-token
    // gated like the owner view above.
    if (path === "/gatekeeper/admin/backfill") {
      return gkHandleAdminBackfill(request, env);
    }
    if (path === "/internal/device-candidates") {
      return gkHandleDeviceCandidates(request, env);
    }
    return json(404, { ok: false, error: "not_found" });
  },
  // Gatekeeper retention sweep: rides this Worker's cron
  // trigger; its ~daily cadence gate lives in the pass (the
  // gate-store state doc's next_due_ms), so a */15 trigger
  // costs it at most one state read per run. Fully self-caught,
  // exactly as in fleet-hooks.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(
      gkRetentionSweepScheduled(env).catch((err) =>
        console.error(
          `gk retention sweep FAILED class=${(err && err.cls) || "unknown"}`))
    );
  },
};

export default {
  // Every fetch goes through the fleet event-log wrapper (layer 1):
  // the response is produced by HANDLERS.dispatchFetch exactly as
  // before, and one sampled/filtered event per request is recorded
  // via ctx.waitUntil. A thrown handler is recorded as a server_error
  // event and rethrown, so the runtime's own 500 behavior is unchanged.
  fetch(request, env, ctx) {
    return fleetFetch(request, env, ctx);
  },
  scheduled(event, env, ctx) {
    return HANDLERS.scheduled(event, env, ctx);
  },
};
