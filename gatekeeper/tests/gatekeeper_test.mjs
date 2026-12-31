// gatekeeper_test.mjs — unit tests for the Gatekeeper pure
// section of receiver/worker.js (spec: gatekeeper/SPEC.md §§4–5).
// Plain node, like the other receiver tests:
//   node receiver/gatekeeper_test.mjs receiver/worker.js
// The fixture builder below mints real X.509 attestation chains
// (DER encoder + node crypto) so the verifier runs against real
// signatures, real KeyDescription extensions, and the real pinned
// production roots (fingerprint-checked, test group 6).
import { readFileSync } from "node:fs";
import {
  generateKeyPairSync, createSign, createHash, createPublicKey,
  scryptSync, createHmac,
} from "node:crypto";

const workerPath = process.argv[2];
if (!workerPath) {
  console.error("usage: node gatekeeper_test.mjs <path-to-worker.js>");
  process.exit(2);
}
const src = readFileSync(workerPath, "utf8");
const begin = src.indexOf("// === GATEKEEPER BEGIN ===");
const end = src.indexOf("// === GATEKEEPER END ===");
if (begin < 0 || end < 0 || end <= begin) {
  console.error("FAIL: GATEKEEPER markers not found in " + workerPath);
  process.exit(1);
}
const gbBegin = src.indexOf("// === GOOGLE BRIDGE BEGIN ===");
const gbEnd = src.indexOf("// ---------- Service-account OAuth");
if (gbBegin < 0 || gbEnd < 0 || gbEnd <= gbBegin) {
  console.error("FAIL: GOOGLE BRIDGE region not found in " + workerPath);
  process.exit(1);
}
// The gatekeeper glue composes over storage/FCM helpers that route
// through the Class B google-bridge helpers (worker.js's GOOGLE
// BRIDGE region, wrappers included); carry that region into the
// section so every composition sees one scope, exactly as worker.js
// itself has them.
const section = src.slice(begin, end) + "\n" + src.slice(gbBegin, gbEnd);
// The §4 app-integrity gate decision composes over the shared
// evaluateIntegrityVerdict (INTEGRITY VERIFY section) — extract
// that slice too and put both in one scope, exactly as worker.js
// itself has them.
const iBegin = src.indexOf("// === INTEGRITY VERIFY BEGIN ===");
const iEnd = src.indexOf("// === INTEGRITY VERIFY END ===");
if (iBegin < 0 || iEnd < 0 || iEnd <= iBegin) {
  console.error("FAIL: INTEGRITY VERIFY markers not found in " + workerPath);
  process.exit(1);
}
const integritySection = src.slice(iBegin, iEnd);
const GK = new Function(
  integritySection +
  "\n" +
  section +
  `; return {
    GK_ROOT_SPKI_B64, GK_CERT_TTL_MS,
    GK_PLAY_PACKAGE, GK_PLAY_CERT_SHA256_DIGEST,
    GK_ENROLL_PACKAGE_TABLE, gkEnrollPackageEntry, gkEnrollLegacyPackage,
    gkVerifyAttestationChain, gkSignCertDecision, gkCertTimes,
    gkBuildCertPayload, gkSerialFor, gkTransitionDecision,
    gkDeviceListItem, gkRequestedRoleDecision, gkStoredRequestedRole, gkRoleFields,
    gkRequesterEmail, gkRequesterEmailField,
    gkDeviceUid, gkDeviceUidField, gkSupersedeCandidates, gkSiblingCount,
    gkPackagesRelated, gkLineageMatch,
    gkAppSetIdHash, gkAppSetIdHashField, gkSameDeviceGroup,
    GK_REQUESTABLE_ROLES,
    gkDeviceAuthText, gkAppAuthText, gkAuthenticatorDecision,
    gkAppScopeIncludes,
    gkVerifyDeviceSignature,
    gkPemFromDer, gkSpkiDerFromPem, gkB64ToBytes, gkBytesToB64,
    gkImportSpki, gkEnrollIntegrityDecision,
    GK_CHECKIN_WINDOW_MS,
    GK_CHECKIN_EXPIRED_ISO, GK_CHECKIN_FCM_INLINE_MAX,
    gkTimeGuid, gkTimeGuidMs, gkSectionSwap, gkCheckinFresh,
    gkCheckinIsDuplicate, gkCheckinRecordKeyMaterial,
    gkCheckinRevokeSwap,
    gkCheckinRowNormalize, gkCheckinMasterSnapshot,
    gkCheckinRowDecision, gkCheckinNewRow,
    GK_TEST_FAIL_UNAUTHENTICATED_REASON, gkCheckinTestFailMark,
    gkCheckinRoleForRow, gkLatestCheckinByDevice, gkDeviceViewItem,
    GK_ESCALATION_MASTER_STALE,
    GK_CHECKIN_STATE_CHECKIN, GK_CHECKIN_STATE_PENDING,
    GK_CHECKIN_STATE_PENDING_AUTHORIZATION, GK_CHECKIN_STATE_APPROVED,
    GK_CHECKIN_STATE_DENIED, GK_CHECKIN_STATE_REVOKED,
    GK_CHECKIN_STATE_PENDING_APPROVAL, GK_CHECKIN_STATE_PENDING_MASTER,
    GK_CHECKIN_PENDING_KIND_APPROVAL, GK_CHECKIN_PENDING_KIND_MASTER,
    GK_APP_SET_ID_SHAPE, gkCheckinPendingKind, gkCheckinFieldsIsMaster,
    gkCheckinPendingItem, gkCheckinVerdictDecision,
    GK_ESCALATION_GUID_MISMATCH, GK_ESCALATION_FIRST_TIME,
    gkCheckinListItem, gkCheckinActivityMs, gkSortCheckinsNewestFirst,
    gkPresentedToken, gkPageAuthState, gkEscapeHtml, gkFormatEtTime,
    gkRenderCheckinsPage, gkRenderCheckinsGatePage, gkHandleCheckinsPage, gkCheckinAgeText,
    GK_SEEN_IDS_KEEP, gkRequestId, gkSeenEntriesSanitize,
    gkSeenEntryFind, gkSeenEntriesRecord,
  };`
)();

// ---------- tiny DER encoder (fixtures only) ----------
function derLen(n) {
  if (n < 128) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tagByte, content) {
  return Buffer.concat([Buffer.from([tagByte]), derLen(content.length), content]);
}
function tlvTag(tagBytes, content) {
  return Buffer.concat([tagBytes, derLen(content.length), content]);
}
function base128(n) {
  const out = [n & 0x7f];
  n >>= 7;
  while (n > 0) { out.unshift((n & 0x7f) | 0x80); n >>= 7; }
  return out;
}
function ctxTag(n, constructed = true) {
  const base = 0x80 | (constructed ? 0x20 : 0x00);
  if (n < 31) return Buffer.from([base | n]);
  return Buffer.from([base | 0x1f, ...base128(n)]);
}
const seq = (...kids) => tlv(0x30, Buffer.concat(kids));
const setOf = (...kids) => tlv(0x31, Buffer.concat(kids));
function derInt(n) {
  const bytes = [];
  let v = n;
  do { bytes.unshift(v & 0xff); v >>= 8; } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
}
const derEnum = (n) => {
  const bytes = [];
  let v = n;
  do { bytes.unshift(v & 0xff); v >>= 8; } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x0a, Buffer.from(bytes));
};
const derOct = (b) => tlv(0x04, Buffer.from(b));
const derNull = () => Buffer.from([0x05, 0x00]);
const derBool = (b) => tlv(0x01, Buffer.from([b ? 0xff : 0x00]));
function derOid(str) {
  const parts = str.split(".").map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const p of parts.slice(2)) bytes.push(...base128(p));
  return tlv(0x06, Buffer.from(bytes));
}
function derUtc(date) {
  const p = (x) => String(x).padStart(2, "0");
  const s = `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, "ascii"));
}
const spkiDer = (keyObj) => keyObj.export({ format: "der", type: "spki" });

// ---------- certificate fixture builder ----------
const EC_SIG_ALG = seq(derOid("1.2.840.10045.4.3.2"));
const RSA_SIG_ALG = seq(derOid("1.2.840.113549.1.1.11"), derNull());
function buildCert({ subjectKey, issuerKey, issuerIsRsa, serial, notBefore, notAfter, kdBytes }) {
  const algId = issuerIsRsa ? RSA_SIG_ALG : EC_SIG_ALG;
  const exts = [];
  if (kdBytes) {
    exts.push(seq(derOid("1.3.6.1.4.1.11129.2.1.17"), derOct(kdBytes)));
  }
  const tbsKids = [
    tlvTag(ctxTag(0), derInt(2)),
    derInt(serial),
    algId,
    seq(), // issuer name (fixtures use an empty Name; the verifier
           // anchors on keys, not DNs — as does Google's)
    seq(derUtc(notBefore), derUtc(notAfter)),
    seq(), // subject name
    spkiDer(subjectKey),
  ];
  if (exts.length) tbsKids.push(tlvTag(ctxTag(3), seq(...exts)));
  const tbs = seq(...tbsKids);
  const signer = createSign("SHA256");
  signer.update(tbs);
  const sig = issuerIsRsa
    ? signer.sign(issuerKey)
    : signer.sign({ key: issuerKey, dsaEncoding: "der" });
  const bitStr = tlv(0x03, Buffer.concat([Buffer.from([0]), sig]));
  return seq(tbs, algId, bitStr);
}

// ---------- KeyDescription fixture builder ----------
function authEntry(tag, valueTlv) {
  return tlvTag(ctxTag(tag), valueTlv);
}
function buildKD({
  challenge, attLevel = 1, keyLevel = 1, algorithm = 3,
  digests = [4, 6], noAuth = false, userAuthType = 2, authTimeout = 900,
  withRot = true,
} = {}) {
  const tee = [
    authEntry(1, setOf(derInt(2))), // PURPOSE: SIGN
    authEntry(2, derInt(algorithm)),
    authEntry(5, setOf(...digests.map(derInt))),
  ];
  if (withRot) {
    tee.push(authEntry(704, seq(
      derOct(Buffer.alloc(32, 7)), derBool(true), derEnum(0),
      derOct(Buffer.alloc(32, 9)))));
  }
  if (noAuth) tee.push(authEntry(503, derNull()));
  if (userAuthType !== null) tee.push(authEntry(504, derInt(userAuthType)));
  if (authTimeout !== null) tee.push(authEntry(505, derInt(authTimeout)));
  const software = [];
  return seq(
    derInt(300), derEnum(attLevel), derInt(300), derEnum(keyLevel),
    derOct(challenge), derOct(Buffer.alloc(0)),
    seq(...software), seq(...tee));
}

// ---------- shared fixtures ----------
const NOW = Date.UTC(2026, 0, 1, 12, 0, 0);
const BEFORE = new Date(Date.UTC(2025, 0, 1));
const AFTER = new Date(Date.UTC(2027, 0, 1));
const CHALLENGE = Buffer.alloc(32, 42);

const rootEc = generateKeyPairSync("ec", { namedCurve: "P-384" });
const interEc = generateKeyPairSync("ec", { namedCurve: "P-256" });
const leafEc = generateKeyPairSync("ec", { namedCurve: "P-256" });
const rootRsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const strangerEc = generateKeyPairSync("ec", { namedCurve: "P-384" });

function makeChain({ root = rootEc, rootIsRsa = false, kd = null, leafSerial = 0x1234,
                     leafNotAfter = AFTER, signLeafWith = null } = {}) {
  const rootCert = buildCert({
    subjectKey: root.publicKey, issuerKey: root.privateKey,
    issuerIsRsa: rootIsRsa, serial: 1, notBefore: BEFORE, notAfter: AFTER,
  });
  const interCert = buildCert({
    subjectKey: interEc.publicKey, issuerKey: root.privateKey,
    issuerIsRsa: rootIsRsa, serial: 2, notBefore: BEFORE, notAfter: AFTER,
  });
  const leafCert = buildCert({
    subjectKey: leafEc.publicKey,
    issuerKey: (signLeafWith || interEc).privateKey,
    issuerIsRsa: false, serial: leafSerial,
    notBefore: BEFORE, notAfter: leafNotAfter, kdBytes: kd,
  });
  return [leafCert, interCert, rootCert];
}
const goodKD = () => buildKD({ challenge: CHALLENGE });
const ecRoots = () => [new Uint8Array(spkiDer(rootEc.publicKey))];
const verify = (chain, extra = {}) =>
  GK.gkVerifyAttestationChain(chain.map((c) => new Uint8Array(c)), {
    challengeBytes: new Uint8Array(CHALLENGE),
    nowMs: NOW, rootSpkiDers: ecRoots(), revokedSerials: new Set(), ...extra,
  });

// ---------- test harness ----------
let pass = 0, fail = 0;
function check(name, cond, extra = "") {
  if (cond) { pass++; console.log("  ok  " + name); }
  else { fail++; console.log("FAIL  " + name + (extra ? " — " + extra : "")); }
}

// 1. Chain verification — the §4 step 3 checks.
{
  const r = await verify(makeChain({ kd: goodKD() }));
  check("valid TEE chain accepted", r.ok === true && r.level === "TEE",
    JSON.stringify(r.verdict));
  check("verdict records boot state",
    r.verdict && r.verdict.verifiedBootState === 0 && r.verdict.deviceLocked === true);
  check("verdict records revocation check", r.verdict.revocationChecked === true);
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, keyLevel: 2, attLevel: 2 }) }));
  check("StrongBox chain accepted as STRONGBOX", r.ok === true && r.level === "STRONGBOX",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, keyLevel: 0, attLevel: 0 }) }));
  check("software-level key rejected", r.ok === false && r.verdict.reason === "attestation_level_software",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: Buffer.alloc(32, 1) }) }));
  check("wrong challenge rejected", r.ok === false && r.verdict.reason === "challenge_mismatch");
}
{
  const r = await verify(makeChain({ kd: goodKD(), leafNotAfter: new Date(Date.UTC(2025, 6, 1)) }));
  check("expired leaf rejected", r.ok === false && r.verdict.reason === "cert_validity");
}
{
  const chain = makeChain({ kd: goodKD() });
  const r = await GK.gkVerifyAttestationChain(chain.map((c) => new Uint8Array(c)), {
    challengeBytes: new Uint8Array(CHALLENGE), nowMs: NOW,
    rootSpkiDers: [new Uint8Array(spkiDer(strangerEc.publicKey))],
    revokedSerials: new Set(),
  });
  check("unanchored chain rejected", r.ok === false && r.verdict.reason === "chain_unanchored",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: goodKD(), signLeafWith: strangerEc }));
  check("leaf signed by wrong key rejected", r.ok === false && r.verdict.reason === "chain_signature",
    JSON.stringify(r.verdict));
}
{
  const chain = makeChain({ root: rootRsa, rootIsRsa: true, kd: goodKD() });
  const r = await GK.gkVerifyAttestationChain(chain.map((c) => new Uint8Array(c)), {
    challengeBytes: new Uint8Array(CHALLENGE), nowMs: NOW,
    rootSpkiDers: [new Uint8Array(spkiDer(rootRsa.publicKey))],
    revokedSerials: new Set(),
  });
  check("RSA-rooted chain accepted", r.ok === true, JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, noAuth: true }) }));
  check("NO_AUTH_REQUIRED key rejected", r.ok === false && r.verdict.reason === "key_no_auth_required_flag",
    JSON.stringify(r.verdict));
}
{
  // Window key (Dec 17, 2026 ruling): 504 present with the
  // biometric bit set (2) + 505 AUTH_TIMEOUT exactly 900 passes.
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, userAuthType: 2, authTimeout: 900 }) }));
  check("window key (504 biometric + 505=900) accepted", r.ok === true &&
    r.verdict.userAuthType === 2 && r.verdict.authTimeout === 900,
    JSON.stringify(r.verdict));
}
{
  // Board 883 (Dec 18, 2026): the device-credential fallback
  // key — 504 value 3 (biometric bit 2 + credential bit 1) —
  // passes the SAME verifier with no server change: the rule
  // requires the biometric BIT, not the exact value 2. The
  // 900s window is unchanged.
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, userAuthType: 3, authTimeout: 900 }) }));
  check("credential-fallback key (504=3, biometric bit set + 505=900) accepted", r.ok === true &&
    r.verdict.userAuthType === 3 && r.verdict.authTimeout === 900,
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, authTimeout: null }) }));
  check("AUTH_TIMEOUT missing rejected", r.ok === false && r.verdict.reason === "key_auth_timeout_invalid",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, authTimeout: 300 }) }));
  check("AUTH_TIMEOUT != 900 rejected", r.ok === false && r.verdict.reason === "key_auth_timeout_invalid",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, userAuthType: 1 }) }));
  check("USER_AUTH_TYPE password-only rejected", r.ok === false && r.verdict.reason === "key_user_auth_type_invalid",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, userAuthType: null }) }));
  check("USER_AUTH_TYPE missing rejected", r.ok === false && r.verdict.reason === "key_user_auth_type_invalid",
    JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, algorithm: 1 }) }));
  check("non-EC key rejected", r.ok === false && r.verdict.reason === "key_algorithm");
}
{
  const r = await verify(makeChain({ kd: buildKD({ challenge: CHALLENGE, digests: [6] }) }));
  check("key without SHA-256 digest rejected", r.ok === false && r.verdict.reason === "key_digest_no_sha256");
}
{
  const r = await verify(makeChain({ kd: goodKD() }), { revokedSerials: new Set(["1234"]) });
  check("revoked leaf serial rejected", r.ok === false && r.verdict.reason === "cert_revoked");
}
{
  const r = await verify(makeChain({ kd: goodKD() }), { revokedSerials: null });
  check("unfetchable revocation list recorded, not fatal",
    r.ok === true && r.verdict.revocationChecked === false, JSON.stringify(r.verdict));
}
{
  const r = await verify(makeChain({ kd: null }));
  check("chain without attestation extension rejected",
    r.ok === false && r.verdict.reason === "no_attestation_extension");
}

// 2. §5 issuance decisions.
const OKV = JSON.stringify({ result: "ok", keySecurityLevel: 1 });
{
  check("sign-cert: unknown device refused",
    GK.gkSignCertDecision(null).error === "device_unknown");
  check("sign-cert: PENDING refused",
    GK.gkSignCertDecision({ status: "PENDING", attestation_verdict: OKV }).error === "device_pending");
  check("sign-cert: REVOKED refused",
    GK.gkSignCertDecision({ status: "REVOKED", attestation_verdict: OKV }).error === "device_revoked");
  check("sign-cert: ACTIVE with failed verdict refused",
    GK.gkSignCertDecision({ status: "ACTIVE", attestation_verdict: JSON.stringify({ result: "rejected" }) }).error === "device_unverified");
  check("sign-cert: ACTIVE with ok verdict allowed",
    GK.gkSignCertDecision({ status: "ACTIVE", attestation_verdict: OKV }).ok === true);
}
{
  const { iat, exp } = GK.gkCertTimes(NOW);
  check("cert TTL is exactly 12 hours", exp - iat === 43200, `${exp - iat}`);
  check("GK_CERT_TTL_MS is 12h", GK.GK_CERT_TTL_MS === 12 * 3600 * 1000);
}
{
  const spki = new Uint8Array(spkiDer(leafEc.publicKey));
  const payload = GK.gkBuildCertPayload({
    deviceId: "dev-1", userId: "andrew", deviceSpkiDer: spki,
    iat: 100, exp: 43300, serial: "2026-000001", kid: "root-2026-1",
  });
  check("payload field set is exactly §5 v2",
    JSON.stringify(Object.keys(payload)) ===
    JSON.stringify(["deviceId", "userId", "devicePubKey", "iat", "exp", "serial", "kid"]),
    JSON.stringify(Object.keys(payload)));
  check("payload devicePubKey is the SPKI base64",
    GK.gkBytesToB64(GK.gkB64ToBytes(payload.devicePubKey)) === payload.devicePubKey &&
    GK.gkB64ToBytes(payload.devicePubKey).length === spki.length);
  check("serial format YYYY-NNNNNN", GK.gkSerialFor(2026, 42) === "2026-000042");
}

// 3. §4/§5.1 transitions.
{
  const pend = { status: "PENDING", attestation_verdict: OKV };
  const act = { status: "ACTIVE", attestation_verdict: OKV };
  const rev = { status: "REVOKED", attestation_verdict: OKV };
  check("activate PENDING -> ACTIVE",
    GK.gkTransitionDecision(pend, "activate").toStatus === "ACTIVE");
  check("activate ACTIVE refused (already)",
    GK.gkTransitionDecision(act, "activate").error === "already_active");
  check("activate REVOKED refused — re-enrollment is the path (§5.1)",
    GK.gkTransitionDecision(rev, "activate").error === "device_revoked_reenroll");
  check("activate with failed verdict refused",
    GK.gkTransitionDecision({ status: "PENDING", attestation_verdict: "{}" }, "activate").error === "device_unverified");
  check("revoke ACTIVE -> REVOKED",
    GK.gkTransitionDecision(act, "revoke").toStatus === "REVOKED");
  check("revoke PENDING -> REVOKED",
    GK.gkTransitionDecision(pend, "revoke").toStatus === "REVOKED");
  check("revoke REVOKED refused (already)",
    GK.gkTransitionDecision(rev, "revoke").error === "already_revoked");
  check("unknown device refused",
    GK.gkTransitionDecision(null, "activate").error === "device_unknown");
}

// 4. Device request authentication (sign-cert / status).
{
  const spki = new Uint8Array(spkiDer(leafEc.publicKey));
  const text = GK.gkDeviceAuthText("sign-cert", "dev-1", "chal-1");
  const signer = createSign("SHA256");
  signer.update(text);
  const sigDer = signer.sign({ key: leafEc.privateKey, dsaEncoding: "der" });
  const sigB64Url = Buffer.from(sigDer).toString("base64url");
  check("device signature verifies",
    await GK.gkVerifyDeviceSignature(spki, text, sigB64Url) === true);
  check("device signature over different text refused",
    await GK.gkVerifyDeviceSignature(spki, GK.gkDeviceAuthText("status", "dev-1", "chal-1"), sigB64Url) === false);
  check("device signature with replayed challenge refused",
    await GK.gkVerifyDeviceSignature(spki, GK.gkDeviceAuthText("sign-cert", "dev-1", "chal-2"), sigB64Url) === false);
}

// 5. PEM round-trip (the registry stores public_key_pem, §9).
{
  const spki = new Uint8Array(spkiDer(leafEc.publicKey));
  const pem = GK.gkPemFromDer(spki, "PUBLIC KEY");
  const back = GK.gkSpkiDerFromPem(pem);
  check("PEM round-trips the SPKI",
    back !== null && Buffer.from(back).equals(Buffer.from(spki)));
  check("PEM carries the PUBLIC KEY label", pem.startsWith("-----BEGIN PUBLIC KEY-----"));
}

// 6. The pinned production roots are the validated Google roots.
//    Fingerprints cross-checked 2026-12-17 against Google's
//    canonical roots file and independent tooling prints.
{
  const expect = ["feb2ea7551ee316e", "3ee44512a1af2beb"];
  check("two production roots pinned", GK.GK_ROOT_SPKI_B64.length === 2);
  for (let i = 0; i < GK.GK_ROOT_SPKI_B64.length; i++) {
    const der = GK.gkB64ToBytes(GK.GK_ROOT_SPKI_B64[i]);
    const fp = createHash("sha256").update(Buffer.from(der)).digest("hex");
    check(`root ${i} SPKI fingerprint matches the validated Google root`,
      fp.startsWith(expect[i]), fp);
    const keyObj = createPublicKey({ key: Buffer.from(der), format: "der", type: "spki" });
    check(`root ${i} SPKI is a loadable public key`, !!keyObj);
  }
  const rsaKey = await GK.gkImportSpki(
    GK.gkB64ToBytes(GK.GK_ROOT_SPKI_B64[0]), "1.2.840.113549.1.1.1", null);
  const ecKey = await GK.gkImportSpki(
    GK.gkB64ToBytes(GK.GK_ROOT_SPKI_B64[1]), "1.2.840.10045.2.1", "1.3.132.0.34");
  check("production roots import into WebCrypto", !!rsaKey && !!ecKey);
}

// 7. §4 app-integrity gate (Dec 17, 2026 ruling): the enrolling
//    app must be the genuine It's Me. Fixtures follow the fleet's
//    integrity test style (integrity_shape_test.mjs payloads).
//    The handler runs this gate BEFORE gkVerifyAttestationChain,
//    so a passing gate + the group-1 chain checks together are
//    "enroll proceeds"; every failing gate below writes nothing.
{
  const CHALLENGE_B64URL = Buffer.from(CHALLENGE).toString("base64url");
  const DIGEST = Buffer.alloc(32, 7).toString("base64");
  const OTHER_DIGEST = Buffer.alloc(32, 9).toString("base64");
  const gkPayload = (overrides = {}) => {
    const base = {
      requestDetails: {
        requestPackageName: GK.GK_PLAY_PACKAGE,
        nonce: CHALLENGE_B64URL,
        timestampMillis: String(NOW - 30 * 1000),
      },
      appIntegrity: {
        packageName: GK.GK_PLAY_PACKAGE,
        appRecognitionVerdict: "PLAY_RECOGNIZED",
        certificateSha256Digest: [DIGEST],
      },
      deviceIntegrity: {
        deviceRecognitionVerdict: ["MEETS_STRONG_INTEGRITY", "MEETS_DEVICE_INTEGRITY"],
      },
    };
    return {
      ...base,
      ...overrides,
      requestDetails: { ...base.requestDetails, ...(overrides.requestDetails || {}) },
      appIntegrity: { ...base.appIntegrity, ...(overrides.appIntegrity || {}) },
      deviceIntegrity: { ...base.deviceIntegrity, ...(overrides.deviceIntegrity || {}) },
    };
  };
  const gateInput = (overrides = {}) => ({
    tokenPresent: true,
    saConfigured: true,
    certDigest: DIGEST,
    decodeErrorCls: null,
    payload: gkPayload(),
    challengeNonce: CHALLENGE_B64URL,
    nowMs: NOW,
    ...overrides,
  });
  check("gate package is itsme's real applicationId",
    GK.GK_PLAY_PACKAGE === "com.andrewdhorowitz.me", GK.GK_PLAY_PACKAGE);
  check("gate: missing token rejected",
    GK.gkEnrollIntegrityDecision(gateInput({ tokenPresent: false })).reason === "token_absent");
  check("gate: decoder credential absent rejected",
    GK.gkEnrollIntegrityDecision(gateInput({ saConfigured: false })).reason === "sa_secret_absent");
  check("gate: unconfigured cert digest fails closed",
    GK.gkEnrollIntegrityDecision(gateInput({ certDigest: "" })).reason === "cert_digest_unconfigured");
  check("gate: decode failure rejected with its class",
    GK.gkEnrollIntegrityDecision(gateInput({ decodeErrorCls: "integrity_decode_http_403", payload: null })).reason === "integrity_decode_http_403");
  check("gate: wrong package rejected",
    GK.gkEnrollIntegrityDecision(gateInput({
      payload: gkPayload({ appIntegrity: { packageName: "com.example.fake" } }),
    })).reason === "package_mismatch");
  check("gate: unrecognized app rejected",
    GK.gkEnrollIntegrityDecision(gateInput({
      payload: gkPayload({ appIntegrity: { appRecognitionVerdict: "UNRECOGNIZED_VERSION" } }),
    })).reason === "app_not_recognized");
  check("gate: wrong signing cert rejected",
    GK.gkEnrollIntegrityDecision(gateInput({
      payload: gkPayload({ appIntegrity: { certificateSha256Digest: [OTHER_DIGEST] } }),
    })).reason === "cert_digest_mismatch");
  check("gate: token bound to a different challenge rejected",
    GK.gkEnrollIntegrityDecision(gateInput({
      payload: gkPayload({
        requestDetails: { nonce: Buffer.alloc(32, 1).toString("base64url") },
      }),
    })).reason === "nonce_mismatch");
  check("gate: weak device verdict rejected",
    GK.gkEnrollIntegrityDecision(gateInput({
      payload: gkPayload({
        deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_BASIC_INTEGRITY"] },
      }),
    })).reason === "device_verdict_insufficient");
  const good = GK.gkEnrollIntegrityDecision(gateInput());
  check("gate: genuine app passes at strong tier (enroll proceeds to attestation)",
    good.ok === true && good.tier === "strong", JSON.stringify(good));
  console.log(
    "  info  GK_PLAY_CERT_SHA256_DIGEST is " +
    (GK.GK_PLAY_CERT_SHA256_DIGEST
      ? "configured"
      : "EMPTY (placeholder — gate fails closed until Andrew supplies the Play App Signing digest)")
  );
}

// 7b. §4 app-integrity gate, per-package (Dec 21, 2026): the
//     request's own package drives the verdict. A pinned entry
//     binds its cert digest; an unpinned entry runs on
//     PLAY_RECOGNIZED alone; an unknown package rejects; a
//     token with no package name earns only the legacy It's Me
//     default, and only when its payload names It's Me.
{
  const CHALLENGE_B64URL = Buffer.from(CHALLENGE).toString("base64url");
  const DIGEST = Buffer.alloc(32, 7).toString("base64");
  const OTHER_DIGEST = Buffer.alloc(32, 9).toString("base64");
  const FH = "com.andrewlabresearchstudio.fleethub";
  const FB = "com.andrewlabresearchstudio.familyboard";
  const UB = "com.andrewdhorowitz.bridge";
  const pkgPayload = (pkg, overrides = {}) => {
    const base = {
      requestDetails: {
        requestPackageName: pkg,
        nonce: CHALLENGE_B64URL,
        timestampMillis: String(NOW - 30 * 1000),
      },
      appIntegrity: {
        packageName: pkg,
        appRecognitionVerdict: "PLAY_RECOGNIZED",
        certificateSha256Digest: [OTHER_DIGEST],
      },
      deviceIntegrity: {
        deviceRecognitionVerdict: ["MEETS_STRONG_INTEGRITY"],
      },
    };
    return {
      ...base,
      ...overrides,
      requestDetails: { ...base.requestDetails, ...(overrides.requestDetails || {}) },
      appIntegrity: { ...base.appIntegrity, ...(overrides.appIntegrity || {}) },
      deviceIntegrity: { ...base.deviceIntegrity, ...(overrides.deviceIntegrity || {}) },
    };
  };
  const pkgInput = (pkg, entry, overrides = {}) => ({
    tokenPresent: true,
    saConfigured: true,
    packageName: pkg,
    packageKnown: !!entry,
    packageAbsent: false,
    certDigest: entry ? entry.certDigest : null,
    certPinRequired: entry ? entry.certDigest !== null : false,
    decodeErrorCls: null,
    payload: pkgPayload(pkg),
    challengeNonce: CHALLENGE_B64URL,
    nowMs: NOW,
    ...overrides,
  });
  check("per-package: the table carries all fourteen gate packages",
    Object.keys(GK.GK_ENROLL_PACKAGE_TABLE).length === 14);
  check("per-package: It's Me's entry is the pinned production digest",
    GK.gkEnrollPackageEntry(GK.GK_PLAY_PACKAGE) !== null &&
    GK.gkEnrollPackageEntry(GK.GK_PLAY_PACKAGE).certDigest === GK.GK_PLAY_CERT_SHA256_DIGEST);
  const rcEntry = GK.gkEnrollPackageEntry("com.andrewlabresearchstudio.routinesandstreaks");
  check("per-package: Routines Clarity's org entry is pinned to its Dec 24, 2026 Play signing digest",
    rcEntry !== null && rcEntry.certDigest === "PrJwtB6QOHeUGzyPkVpioZATPugB5HHNpvOQrzeBdQ4=");
  check("per-package: every entry is pinned (org pins Dec 21, 2026; personal pins + Family Board personal entry + org Status Board re-key Dec 23, 2026)",
    ["com.andrewlabresearchstudio.fleethub",
     "com.andrewlabresearchstudio.homehelper",
     "com.andrewdhorowitz.quillsend.priv",
     "com.andrewdhorowitz.bridge.org",
     "com.andrewlabresearchstudio.homeworkclarity",
     "com.andrewlabresearchstudio.familyboard"].every((pkg) => {
      const e = GK.gkEnrollPackageEntry(pkg);
      return e !== null && typeof e.certDigest === "string" && e.certDigest.length > 0;
    }) &&
    [["com.andrewdhorowitz.statusboard.org", "J+hMmMgTlcf+9pgEF7iBSxSWc9BQIKgquxQxtwbAlCA="],
     ["com.andrewdhorowitz.familyboard", "pHFb6dqcfpk8tn9e9mmwnnIIxAdTXXfFvrUWa537o7I="],
     ["com.andrewdhorowitz.statusboard", "4GnHwDKH0ebWNssXV7lJbrardJJyHG0V7vJ67W+eegs="],
     ["com.andrewdhorowitz.quillsend", "ncLCiH6YADH/rrt7dFTR5+7e2vcAL/+rK7poWmXFGTo="],
     ["com.andrewdhorowitz.homehelper", "xglCvsOH2oVdOlFvIw1GKg1yddUI876Y34zqujcrlaU="],
     ["com.andrewdhorowitz.bridge", "5zLKg9WIaWte/YJZwbrekXwXCHJROwl3eavqTx3hxi4="]].every(([pkg, digest]) => {
      const e = GK.gkEnrollPackageEntry(pkg);
      return e !== null && e.certDigest === digest;
    }) &&
    GK.gkEnrollPackageEntry("com.andrewlabresearchstudio.statusboard.org") === null);
  check("per-package: unknown packages have no entry",
    GK.gkEnrollPackageEntry("com.example.fake") === null &&
    GK.gkEnrollPackageEntry(undefined) === null);
  const fhEntry = GK.gkEnrollPackageEntry(FH);
  const fhGood = GK.gkEnrollIntegrityDecision(pkgInput(FH, fhEntry, {
    payload: pkgPayload(FH, { appIntegrity: { certificateSha256Digest: [fhEntry.certDigest] } }),
  }));
  check("per-package: a pinned org package passes with its pin in the digest list",
    fhGood.ok === true && fhGood.certPinned === true && fhGood.packageName === FH,
    JSON.stringify(fhGood));
  check("per-package: a pinned org package rejects a foreign signing cert",
    GK.gkEnrollIntegrityDecision(pkgInput(FH, fhEntry)).reason === "cert_digest_mismatch");
  // No table entry is unpinned anymore (Dec 23, 2026), so the
  // unpinned decision path is exercised with a synthetic entry.
  const ubEntry = { certDigest: null };
  const ubGood = GK.gkEnrollIntegrityDecision(pkgInput(UB, ubEntry));
  check("per-package: unpinned package passes on PLAY_RECOGNIZED alone (foreign cert ignored)",
    ubGood.ok === true && ubGood.certPinned === false && ubGood.packageName === UB,
    JSON.stringify(ubGood));
  check("per-package: unpinned package passes with no cert digests reported at all",
    GK.gkEnrollIntegrityDecision(pkgInput(UB, ubEntry, {
      payload: pkgPayload(UB, { appIntegrity: { certificateSha256Digest: [] } }),
    })).ok === true);
  check("per-package: unpinned package still requires a recognized app",
    GK.gkEnrollIntegrityDecision(pkgInput(UB, ubEntry, {
      payload: pkgPayload(UB, { appIntegrity: { appRecognitionVerdict: "UNRECOGNIZED_VERSION" } }),
    })).reason === "app_not_recognized");
  const fbEntry = GK.gkEnrollPackageEntry(FB);
  check("per-package: payload naming a different package than requested rejected",
    GK.gkEnrollIntegrityDecision(pkgInput(FB, fbEntry, {
      payload: pkgPayload(GK.GK_PLAY_PACKAGE),
    })).reason === "package_mismatch");
  check("per-package: verdict failure diag names the requested package",
    GK.gkEnrollIntegrityDecision(pkgInput(FB, fbEntry, {
      payload: pkgPayload(FB, {
        deviceIntegrity: { deviceRecognitionVerdict: ["MEETS_BASIC_INTEGRITY"] },
      }),
    })).diag.requested_package === FB);
  const meEntry = GK.gkEnrollPackageEntry(GK.GK_PLAY_PACKAGE);
  const meGood = GK.gkEnrollIntegrityDecision(pkgInput(GK.GK_PLAY_PACKAGE, meEntry, {
    certDigest: DIGEST,
    payload: pkgPayload(GK.GK_PLAY_PACKAGE, {
      appIntegrity: { certificateSha256Digest: [DIGEST] },
    }),
  }));
  check("per-package: pinned package passes with its pin in the digest list",
    meGood.ok === true && meGood.certPinned === true, JSON.stringify(meGood));
  check("per-package: pinned package rejects a foreign signing cert",
    GK.gkEnrollIntegrityDecision(pkgInput(GK.GK_PLAY_PACKAGE, meEntry, {
      certDigest: DIGEST,
    })).reason === "cert_digest_mismatch");
  check("per-package: pinned entry with an unconfigured digest fails closed",
    GK.gkEnrollIntegrityDecision(pkgInput(GK.GK_PLAY_PACKAGE, meEntry, {
      certDigest: "",
    })).reason === "cert_digest_unconfigured");
  check("per-package: unknown package rejected before any verdict",
    GK.gkEnrollIntegrityDecision(pkgInput("com.example.fake", null)).reason === "package_not_recognized");
  check("per-package: token without a package and no legacy default rejected package_absent",
    GK.gkEnrollIntegrityDecision(pkgInput(null, null, { packageAbsent: true })).reason === "package_absent");
  check("per-package: token_absent still outranks every package failure",
    GK.gkEnrollIntegrityDecision(pkgInput("com.example.fake", null, {
      tokenPresent: false, packageAbsent: true,
    })).reason === "token_absent");
  check("legacy default: a payload naming It's Me earns it, anything else earns nothing",
    GK.gkEnrollLegacyPackage(pkgPayload(GK.GK_PLAY_PACKAGE)) === GK.GK_PLAY_PACKAGE &&
    GK.gkEnrollLegacyPackage(pkgPayload(FH)) === null &&
    GK.gkEnrollLegacyPackage(null) === null);
}

// 8. §4 step 4 owner surface — the device-list row shaping behind
// POST /gatekeeper/devices. The row carries exactly the fields the
// owner page renders; key material and verdict JSON never ride it.
{
  const full = {
    user_id: "andrew",
    device_name: "Galaxy S26 Ultra",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
    attestation_level: "strongbox",
    attestation_verdict: "{\"ok\":true}",
    integrity_tier: "strong",
    integrity_verdict: "{\"result\":\"ok\"}",
    status: "PENDING",
    created_at: "2026-12-17T22:00:00.000Z",
    last_seen_at: "2026-12-17T22:05:00.000Z",
    cert_expires_at: null,
    current_serial: null,
  };
  const item = GK.gkDeviceListItem("dev-uuid-1", full);
  check("list row field set is exactly the owner-surface fields",
    JSON.stringify(Object.keys(item)) ===
    JSON.stringify(["device_id", "device_name", "status", "attestation_level",
      "integrity_tier", "created_at", "last_seen_at", "cert_expires_at",
      "current_serial", "requested_role", "granted_role", "requester_email",
      "device_uid", "app_set_id_hash", "sibling_count"]),
    JSON.stringify(Object.keys(item || {})));
  check("list row carries id, name, status, timestamps",
    item.device_id === "dev-uuid-1" &&
    item.device_name === "Galaxy S26 Ultra" &&
    item.status === "PENDING" &&
    item.created_at === "2026-12-17T22:00:00.000Z" &&
    item.last_seen_at === "2026-12-17T22:05:00.000Z");
  check("list row never carries the public key or verdict JSON",
    !("public_key_pem" in item) &&
    !("attestation_verdict" in item) &&
    !("integrity_verdict" in item) &&
    !("user_id" in item));
  check("list row nulls absent optional fields instead of inventing them",
    item.cert_expires_at === null && item.current_serial === null);
  check("list row passes an ACTIVE row's cert fields through",
    GK.gkDeviceListItem("dev-2", {
      status: "ACTIVE", device_name: "Pixel",
      cert_expires_at: "2026-12-18T10:00:00.000Z",
      current_serial: "2026-000123",
    }).current_serial === "2026-000123");
  check("list row drops a device with no status",
    GK.gkDeviceListItem("dev-3", { device_name: "Ghost" }) === null);
  check("list row drops a device with no id",
    GK.gkDeviceListItem("", { status: "PENDING" }) === null &&
    GK.gkDeviceListItem(null, { status: "PENDING" }) === null);
  check("list row drops a non-object device",
    GK.gkDeviceListItem("dev-4", null) === null &&
    GK.gkDeviceListItem("dev-4", "PENDING") === null);
}

// 9. §4 authenticator role (Andrew's ruling, Dec 17, 2026):
//    requested_role at enrollment (closed set, grants nothing),
//    granted_role at activation, the §5 role claim, both role
//    fields on the owner surfaces.
{
  // Enroll validation — the decision gkHandleEnroll runs first,
  // before the challenge is consumed or anything is stored.
  check("role: absent requested_role is an ordinary device",
    GK.gkRequestedRoleDecision(undefined).ok === true &&
    GK.gkRequestedRoleDecision(undefined).role === null &&
    GK.gkRequestedRoleDecision(null).role === null);
  check("role: 'authenticator' is the one requestable role",
    GK.gkRequestedRoleDecision("authenticator").ok === true &&
    GK.gkRequestedRoleDecision("authenticator").role === "authenticator" &&
    JSON.stringify(GK.GK_REQUESTABLE_ROLES) === JSON.stringify(["authenticator"]));
  check("role: unknown requested_role rejects with bad_requested_role",
    GK.gkRequestedRoleDecision("admin").ok === false &&
    GK.gkRequestedRoleDecision("admin").error === "bad_requested_role");
  check("role: empty / non-string requested_role rejects",
    GK.gkRequestedRoleDecision("").error === "bad_requested_role" &&
    GK.gkRequestedRoleDecision(42).error === "bad_requested_role" &&
    GK.gkRequestedRoleDecision({ role: "authenticator" }).error === "bad_requested_role");
  // The stored-role clamp (SPEC §4: only It's Me enrolls
  // requesting authenticator; other devices enroll ordinary):
  // the VALUE decision above never rejects a recognized ask —
  // what an ask may become is settled at storage time on the
  // integrity-VALIDATED package. Only It's Me's ask is stored
  // as a request; any other package's ask — the gate 0.1.9
  // front sent "authenticator" from EVERY app — is stored as
  // an ordinary enrollment, so the enrollment is never refused
  // for asking and activation (which grants the stored ask
  // verbatim, below) can never confer the role elsewhere. An
  // unvalidated package fails closed to ordinary.
  check("stored role: It's Me's validated ask is stored as a request",
    GK.gkStoredRequestedRole("authenticator", "com.andrewdhorowitz.me") === "authenticator");
  check("stored role: another package's ask is stored as ordinary",
    GK.gkStoredRequestedRole("authenticator", "com.andrewlabresearchstudio.fleethub") === null &&
    GK.gkStoredRequestedRole("authenticator", "com.andrewlabresearchstudio.homehelper") === null &&
    GK.gkStoredRequestedRole("authenticator", "com.andrewdhorowitz.bridge") === null);
  check("stored role: an unvalidated package fails closed to ordinary",
    GK.gkStoredRequestedRole("authenticator", null) === null &&
    GK.gkStoredRequestedRole("authenticator", undefined) === null &&
    GK.gkStoredRequestedRole("authenticator", "") === null);
  check("stored role: no ask stays no ask, whatever the package",
    GK.gkStoredRequestedRole(null, "com.andrewdhorowitz.me") === null &&
    GK.gkStoredRequestedRole(null, "com.andrewlabresearchstudio.fleethub") === null);
  // The handler's ordering is the "writes nothing" guarantee: the
  // role rejection must sit before the challenge consumption and
  // before the device-row write in gkHandleEnroll's source.
  // (The harness extracts pure code only, so the handler glue
  // is pinned structurally here.)
  const enrollSrc = src.slice(
    src.indexOf("async function gkHandleEnroll("),
    src.indexOf("async function gkHandleTransition("));
  const iRole = enrollSrc.indexOf("bad_requested_role");
  const iConsume = enrollSrc.indexOf("gkConsumeChallenge");
  const iStore = enrollSrc.indexOf("GK_DEVICES_COLLECTION, deviceId");
  check("role: rejection precedes challenge consumption and any store",
    iRole >= 0 && iConsume > iRole && iStore > iRole,
    `role=${iRole} consume=${iConsume} store=${iStore}`);
  // The stored-role clamp: the ask is settled on the
  // integrity-VALIDATED package (gate.packageName), after the
  // gate call and before the device-row write — so the stored
  // requested_role can only ever be It's Me's own ask, and the
  // write below carries the clamped value, never the raw one.
  const iGate = enrollSrc.indexOf("gkCheckEnrollIntegrity");
  const iRoleGate = enrollSrc.indexOf(
    "gkStoredRequestedRole(requestedRole, gate.packageName)");
  check("role: stored-role clamp sits after the integrity gate, before any store",
    iGate >= 0 && iRoleGate > iGate && iStore > iRoleGate,
    `gate=${iGate} clamp=${iRoleGate} store=${iStore}`);
  check("role: a requesting device's stored record carries requested_role",
    enrollSrc.includes("requested_role: requestedRole"));
  check("alert: the enroll handler fires NO owner alert — the builder and the fire are gone (board 965)",
    !enrollSrc.includes("gkBuildEnrollAlert") && !enrollSrc.includes("upsertAlertDoc"));

  // Activation grant.
  const pendReq = { status: "PENDING", attestation_verdict: OKV, requested_role: "authenticator" };
  const pendOrd = { status: "PENDING", attestation_verdict: OKV };
  check("grant: activating a requesting device grants its requested role",
    GK.gkTransitionDecision(pendReq, "activate").granted_role === "authenticator");
  check("grant: activating an ordinary device grants nothing",
    GK.gkTransitionDecision(pendOrd, "activate").granted_role === null);
  check("grant: revoke carries no grant change (granted_role stays as history)",
    !("granted_role" in GK.gkTransitionDecision(
      { status: "ACTIVE", attestation_verdict: OKV, granted_role: "authenticator" }, "revoke")));

  // Role fields shaping (list row + /gatekeeper/status share
  // gkRoleFields).
  check("roles: both fields pass through from the record",
    GK.gkRoleFields({ requested_role: "authenticator", granted_role: "authenticator" }).requested_role === "authenticator" &&
    GK.gkRoleFields({ requested_role: "authenticator", granted_role: "authenticator" }).granted_role === "authenticator");
  check("roles: unset fields shape to null, never invented",
    GK.gkRoleFields({}).requested_role === null &&
    GK.gkRoleFields({}).granted_role === null &&
    GK.gkRoleFields(null).granted_role === null);
  const rowReq = GK.gkDeviceListItem("dev-9", {
    status: "PENDING", device_name: "Phone",
    requested_role: "authenticator",
  });
  check("roles: list row carries the request on a PENDING device",
    rowReq.requested_role === "authenticator" && rowReq.granted_role === null);
  const rowAct = GK.gkDeviceListItem("dev-10", {
    status: "ACTIVE", device_name: "Phone",
    requested_role: "authenticator", granted_role: "authenticator",
  });
  check("roles: list row carries the grant on an ACTIVE device",
    rowAct.requested_role === "authenticator" && rowAct.granted_role === "authenticator");

  // §5 cert claim: present iff granted.
  const spki = new Uint8Array(spkiDer(leafEc.publicKey));
  const base = {
    deviceId: "dev-1", userId: "andrew", deviceSpkiDer: spki,
    iat: 100, exp: 43300, serial: "2026-000001", kid: "root-2026-1",
  };
  const withRole = GK.gkBuildCertPayload({ ...base, role: "authenticator" });
  check("cert: granted role rides as the role claim, last field",
    withRole.role === "authenticator" &&
    JSON.stringify(Object.keys(withRole)) ===
    JSON.stringify(["deviceId", "userId", "devicePubKey", "iat", "exp", "serial", "kid", "role"]),
    JSON.stringify(Object.keys(withRole)));
  const noRole = GK.gkBuildCertPayload({ ...base, role: null });
  check("cert: ordinary device omits the role claim entirely",
    !("role" in noRole) &&
    JSON.stringify(Object.keys(noRole)) ===
    JSON.stringify(["deviceId", "userId", "devicePubKey", "iat", "exp", "serial", "kid"]));


}

// 9b. Enroll, exercised through the real router + handler
//     (regression, Dec 22, 2026): fleet-hooks #189 refused
//     requested_role "authenticator" from any named package
//     other than It's Me with HTTP 400 bad_requested_role —
//     and the gate 0.1.9 front sends that ask from EVERY app,
//     so Fleet Hub / Home Helper enrollments died at the first
//     validation step (reproduced live against the Worker).
//     The pure-decision checks above cannot see a handler
//     wiring fault like that (the #188 lesson), so this group
//     loads the impure glue too — router, handler, the works —
//     with only the storage / integrity-decode / attestation
//     dependencies stubbed, and drives POST /gatekeeper/enroll
//     with the exact body shapes the fronts send.
{
  const glueBegin = src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------");
  const glueEnd = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  check("handler harness: glue slice located",
    glueBegin > 0 && glueEnd > glueBegin,
    `begin=${glueBegin} end=${glueEnd}`);
  const glueSection = src.slice(glueBegin, glueEnd);
  const GKH = new Function(
    integritySection +
    "\n" +
    section +
    "\n" +
    glueSection +
    `
    // Stubs (declared after the glue, so they win): the
    // handler runs for real; only its storage, challenge,
    // integrity and attestation dependencies are faked.
    const __h = { writes: [], creates: [], alerts: [], gate: null, pem: "", consumed: 0 };
    function json(status, obj) { return { __status: status, __body: obj }; }
    async function gkConsumeChallenge(env, id, purpose) { __h.consumed++; return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkCheckEnrollIntegrity(env, body, challengeBytes) { return __h.gate; }
    async function gkVerifyAttestationChain(ders, opts) {
      return { ok: true, level: "TEE", leafSpkiDer: gkSpkiDerFromPem(__h.pem), verdict: { result: "ok" } };
    }
    async function gkGetRevokedSerials() { return new Set(); }
    async function firestorePatchFields(env, collection, id, fields) { __h.writes.push({ collection, id, fields }); return true; }
    async function firestoreCreateDoc(env, collection, fields) { __h.creates.push({ collection, fields }); return "audit-id"; }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) { __h.alerts.push({ id, fields }); }
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __h };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const HEX64 = "0123456789abcdef".repeat(4);
  const enrollRequest = (body) => ({
    method: "POST",
    text: async () => JSON.stringify(body),
  });
  const frontBody = (pkg, withRole) => {
    const body = {
      device_name: "Google Pixel 10 Pro",
      public_key_pem: pem,
      chain: ["AAAA"],
      challenge_id: "challenge-fixture",
      device_uid: HEX64,
      app_set_id_hash: HEX64,
      package_name: pkg,
      integrity_token: "fixture-token",
    };
    if (withRole) body.requested_role = "authenticator";
    return body;
  };
  const runEnroll = async (body, validatedPackage) => {
    GKH.__h.writes.length = 0;
    GKH.__h.creates.length = 0;
    GKH.__h.alerts.length = 0;
    GKH.__h.consumed = 0;
    GKH.__h.pem = pem;
    GKH.__h.gate = {
      ok: true, packageName: validatedPackage,
      tier: "PLAY_RECOGNIZED", certPinned: false, diag: {},
    };
    return GKH.handleGatekeeper(enrollRequest(body), {}, "/gatekeeper/enroll");
  };
  const deviceWrite = () =>
    GKH.__h.writes.find((w) => w.collection === "gatekeeper_devices");

  // (a) The 0.1.9 shape from Fleet Hub's org package: the ask
  //     rides along — the enrollment must LAND (200, PENDING),
  //     stored as an ordinary device (requested_role null).
  const resA = await runEnroll(
    frontBody("com.andrewlabresearchstudio.fleethub", true),
    "com.andrewlabresearchstudio.fleethub");
  check("handler: 0.1.9-shaped enroll (authenticator ask, Fleet Hub) is NOT refused",
    resA.__status === 200 && resA.__body.ok === true && resA.__body.status === "PENDING",
    JSON.stringify(resA.__body));
  check("handler: Fleet Hub's ask is stored as ordinary (requested_role null)",
    !!deviceWrite() &&
    deviceWrite().fields.requested_role === null &&
    deviceWrite().fields.package_name === "com.andrewlabresearchstudio.fleethub",
    JSON.stringify(deviceWrite() && deviceWrite().fields));
  // (b) The same shape from Home Helper's org package.
  const resB = await runEnroll(
    frontBody("com.andrewlabresearchstudio.homehelper", true),
    "com.andrewlabresearchstudio.homehelper");
  check("handler: 0.1.9-shaped enroll (authenticator ask, Home Helper) lands, stored ordinary",
    resB.__status === 200 && resB.__body.ok === true &&
    !!deviceWrite() && deviceWrite().fields.requested_role === null,
    JSON.stringify(resB.__body));
  // (c) It's Me's own shape: the ask is stored as a request —
  //     its enroll contract is untouched.
  const resC = await runEnroll(
    frontBody("com.andrewdhorowitz.me", true),
    "com.andrewdhorowitz.me");
  check("handler: It's Me's ask is stored as requested_role authenticator",
    resC.__status === 200 && resC.__body.ok === true &&
    !!deviceWrite() && deviceWrite().fields.requested_role === "authenticator",
    JSON.stringify(resC.__body));
  // (d) The 0.1.10 shape (no ask) from an org package lands
  //     ordinary, exactly as before.
  const resD = await runEnroll(
    frontBody("com.andrewlabresearchstudio.fleethub", false),
    "com.andrewlabresearchstudio.fleethub");
  check("handler: 0.1.10-shaped enroll (no ask) lands, stored ordinary",
    resD.__status === 200 && resD.__body.ok === true &&
    !!deviceWrite() && deviceWrite().fields.requested_role === null,
    JSON.stringify(resD.__body));
  // (e) An unrecognized role value still rejects outright —
  //     400, before the challenge is consumed, nothing stored.
  const resE = await runEnroll(
    { ...frontBody("com.andrewlabresearchstudio.fleethub", false), requested_role: "admin" },
    "com.andrewlabresearchstudio.fleethub");
  check("handler: unrecognized requested_role rejects 400 before any consumption or store",
    resE.__status === 400 && resE.__body.error === "bad_requested_role" &&
    GKH.__h.consumed === 0 && !deviceWrite(),
    JSON.stringify(resE.__body));
  // (f) APP SET ID REQUIRED AT SUBMISSION — ENROLL
  //     (Andrew, Dec 22, 2026: "Yes enroll too"): an
  //     enrollment whose SUBMISSION carries no
  //     app_set_id_hash is accepted and the device record
  //     IS written — but born DENIED with the reason on the
  //     record, the response carries the failure at once,
  //     the audit names the signal, and no owner enrollment
  //     alert fires (no FCM anything on this path).
  const noGroupBody = frontBody("com.andrewlabresearchstudio.fleethub", false);
  delete noGroupBody.app_set_id_hash;
  const resF = await runEnroll(noGroupBody, "com.andrewlabresearchstudio.fleethub");
  check("handler: enroll with NO app_set_id is answered AT ONCE with the failure — status DENIED, result denied, reason named, device_id of the written record",
    resF.__status === 200 && resF.__body.ok === true &&
    resF.__body.status === "DENIED" &&
    resF.__body.result === "denied" &&
    resF.__body.reason === "app_set_id_missing" &&
    typeof resF.__body.device_id === "string" && !!resF.__body.device_id,
    JSON.stringify(resF.__body));
  check("handler: the marked enroll record IS written — status DENIED, group null, the at-birth decision on the record (outcome / reason / ts)",
    !!deviceWrite() &&
    deviceWrite().id === resF.__body.device_id &&
    deviceWrite().fields.status === "DENIED" &&
    deviceWrite().fields.app_set_id_hash === null &&
    deviceWrite().fields.enroll_outcome === "denied" &&
    deviceWrite().fields.enroll_reason === "app_set_id_missing" &&
    typeof deviceWrite().fields.enroll_ts === "string",
    JSON.stringify(deviceWrite() && deviceWrite().fields));
  check("handler: the marked enroll lands the audit signal and fires NO owner enrollment alert",
    GKH.__h.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "enroll_app_set_id_missing" &&
      c.fields.device_id === resF.__body.device_id) &&
    GKH.__h.alerts.length === 0,
    JSON.stringify({ creates: GKH.__h.creates, alerts: GKH.__h.alerts }));
  // (g) A whitespace-only app_set_id_hash trims to empty
  //     at the boundary — the same mark.
  const resG = await runEnroll(
    { ...frontBody("com.andrewlabresearchstudio.fleethub", false), app_set_id_hash: "   " },
    "com.andrewlabresearchstudio.fleethub");
  check("handler: whitespace-only app_set_id marks the enroll exactly the same",
    resG.__status === 200 && resG.__body.status === "DENIED" &&
    resG.__body.result === "denied" &&
    resG.__body.reason === "app_set_id_missing" &&
    !!deviceWrite() && deviceWrite().fields.status === "DENIED" &&
    deviceWrite().fields.app_set_id_hash === null &&
    deviceWrite().fields.enroll_reason === "app_set_id_missing",
    JSON.stringify(resG.__body));
  // (h) An enroll WITH a valid app_set_id is completely
  //     unchanged: PENDING, the group stored, NO mark
  //     fields on the record, no result/reason on the
  //     response, and NO owner enrollment alert fires
  //     (removed Dec 30, 2026, board 965).
  const resH = await runEnroll(
    frontBody("com.andrewlabresearchstudio.fleethub", false),
    "com.andrewlabresearchstudio.fleethub");
  check("handler: enroll WITH a valid app_set_id is unchanged — PENDING, group stored, no mark fields, NO owner alert fires (board 965)",
    resH.__status === 200 && resH.__body.ok === true &&
    resH.__body.status === "PENDING" &&
    !("result" in resH.__body) && !("reason" in resH.__body) &&
    !!deviceWrite() && deviceWrite().fields.status === "PENDING" &&
    deviceWrite().fields.app_set_id_hash === HEX64 &&
    !("enroll_outcome" in deviceWrite().fields) &&
    !("enroll_reason" in deviceWrite().fields) &&
    !("enroll_ts" in deviceWrite().fields) &&
    GKH.__h.alerts.length === 0,
    JSON.stringify({ body: resH.__body, fields: deviceWrite() && deviceWrite().fields }));
  // (i) The marked record is DEAD to the registry's own
  //     decisions (pure pins): DENIED is neither PENDING
  //     nor ACTIVE, so activation refuses it and sign-cert
  //     refuses it; and a group-less record is never a
  //     group source — same-group reads unknown (null),
  //     never a match, in either direction.
  check("app_set_id_missing enroll: a DENIED record can never be activated or sign — the transition and sign-cert decisions refuse it as device_status",
    GK.gkTransitionDecision({ status: "DENIED" }, "activate").error === "device_status" &&
    GK.gkTransitionDecision({ status: "DENIED" }, "revoke").error === "device_status" &&
    GK.gkSignCertDecision({ status: "DENIED" }).error === "device_status");
  check("app_set_id_missing enroll: a group-less record is never a group source — same-group is null against grouped and group-less alike",
    GK.gkSameDeviceGroup({ app_set_id_hash: null }, { app_set_id_hash: HEX64 }) === null &&
    GK.gkSameDeviceGroup({ app_set_id_hash: HEX64 }, { app_set_id_hash: null }) === null &&
    GK.gkSameDeviceGroup({ app_set_id_hash: null }, { app_set_id_hash: null }) === null);
  // (j) Source shape: the handler judges the submission,
  //     and the at-birth mark + named signal + audit
  //     action are in the handler.
  const enrollMarkSrc = src.slice(
    src.indexOf("async function gkHandleEnroll("),
    src.indexOf("async function gkHandleTransition("));
  check("app_set_id_missing enroll (Dec 22, 2026): the enroll handler judges the SUBMISSION — the at-birth DENIED status, the named log signal, and the audit action are in the handler",
    enrollMarkSrc.includes("const appSetIdMissing =") &&
    enrollMarkSrc.includes('appSetIdBornDenyReason ? "DENIED" : "PENDING"') &&
    enrollMarkSrc.includes("gatekeeper enroll ${appSetIdBornDenyReason}") &&
    enrollMarkSrc.includes('action: `enroll_${appSetIdBornDenyReason}`') &&
    enrollMarkSrc.includes('"app_set_id_missing"'));
  // (k) MALFORMED HASH AT SUBMISSION — ENROLL (Andrew,
  //     Dec 22, 2026, 16:54 ET): a submission that DOES
  //     carry a value whose shape fails the 64-lowercase-
  //     hex discipline is born DENIED under its own
  //     reason, app_set_id_malformed — the record IS
  //     written with the at-birth decision on it (group
  //     stored null, never the junk value), the response
  //     carries the failure at once, the audit names the
  //     signal, and no owner enrollment alert fires.
  const resK = await runEnroll(
    { ...frontBody("com.andrewlabresearchstudio.fleethub", false), app_set_id_hash: "z".repeat(64) },
    "com.andrewlabresearchstudio.fleethub");
  check("handler: enroll with a MALFORMED app_set_id (64 non-hex chars) is born DENIED — reason app_set_id_malformed, device_id of the written record",
    resK.__status === 200 && resK.__body.ok === true &&
    resK.__body.status === "DENIED" &&
    resK.__body.result === "denied" &&
    resK.__body.reason === "app_set_id_malformed" &&
    typeof resK.__body.device_id === "string" && !!resK.__body.device_id,
    JSON.stringify(resK.__body));
  check("handler: the malformed-marked record IS written — status DENIED, group null (the junk value is never stored), the at-birth decision on the record",
    !!deviceWrite() &&
    deviceWrite().id === resK.__body.device_id &&
    deviceWrite().fields.status === "DENIED" &&
    deviceWrite().fields.app_set_id_hash === null &&
    deviceWrite().fields.enroll_outcome === "denied" &&
    deviceWrite().fields.enroll_reason === "app_set_id_malformed" &&
    typeof deviceWrite().fields.enroll_ts === "string",
    JSON.stringify(deviceWrite() && deviceWrite().fields));
  check("handler: the malformed-marked enroll lands the audit signal and fires NO owner enrollment alert",
    GKH.__h.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "enroll_app_set_id_malformed" &&
      c.fields.device_id === resK.__body.device_id) &&
    GKH.__h.alerts.length === 0,
    JSON.stringify({ creates: GKH.__h.creates, alerts: GKH.__h.alerts }));
  // (l) Other malformed shapes mark the same: a short
  //     value, and an UPPERCASE hash (the discipline is
  //     lowercase-only, so case alone makes it malformed,
  //     never a stored group).
  const resL1 = await runEnroll(
    { ...frontBody("com.andrewlabresearchstudio.fleethub", false), app_set_id_hash: "abc123" },
    "com.andrewlabresearchstudio.fleethub");
  const resL2 = await runEnroll(
    { ...frontBody("com.andrewlabresearchstudio.fleethub", false), app_set_id_hash: HEX64.toUpperCase() },
    "com.andrewlabresearchstudio.fleethub");
  check("handler: short and uppercase app_set_id values mark the enroll exactly the same — DENIED, app_set_id_malformed, group null",
    resL1.__status === 200 && resL1.__body.status === "DENIED" &&
    resL1.__body.reason === "app_set_id_malformed" &&
    resL2.__status === 200 && resL2.__body.status === "DENIED" &&
    resL2.__body.reason === "app_set_id_malformed" &&
    !!deviceWrite() && deviceWrite().fields.app_set_id_hash === null &&
    deviceWrite().fields.enroll_reason === "app_set_id_malformed",
    JSON.stringify({ short: resL1.__body, upper: resL2.__body }));
  // (m) Source shape: the malformed judgment and its
  //     reason are in the handler, judged on the
  //     submission next to the missing judgment.
  check("app_set_id_malformed enroll (Dec 22, 2026): the enroll handler judges the SUBMISSION — the malformed judgment and its reason are in the handler",
    enrollMarkSrc.includes("const appSetIdMalformed =") &&
    enrollMarkSrc.includes("!appSetIdMissing && appSetIdHash === null") &&
    enrollMarkSrc.includes('"app_set_id_malformed"'));
}

// 9c. Check-in with NO live master in the system. Andrew
//     revoked his It's Me enrollment, so until It's Me
//     re-registers there is no authenticator and no master
//     record at all. The Dec 22, 2026 standard for that state
//     (check-ins wait in pending authorization) was superseded
//     by the ruling pass (Decision 3: fail master_missing in
//     the request, record expires at discovery), and the
//     SIMPLIFIED model (Dec 25, 2026) supersedes that in
//     turn: the verdict — denied, master_missing — is
//     decided in that request and delivered by the answer
//     leg's FCM push as a NORMAL flow (never an error,
//     never a failed call); the HTTP response is the plain
//     acknowledgment; the record does NOT expire (the
//     expire stamp is gone — the row is history). No
//     rolling code is ever issued. This group drives the
//     real router + check-in handler with the anchor
//     lookup returning null (zero anchor records)
//     throughout.
{
  const ciBegin = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEnd = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  check("no-anchor harness: check-in glue slice located",
    ciBegin > 0 && ciEnd > ciBegin,
    `begin=${ciBegin} end=${ciEnd}`);
  const legsGlue = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const GKC = new Function(
    integritySection +
    "\n" +
    section +
    "\n" +
    legsGlue +
    "\n" +
    src.slice(ciBegin, ciEnd) +
    `
    // Stubs (declared after the glue, so they win): the
    // handler runs for real; storage is captured, device auth
    // returns a fixture enrolled device, the anchor lookup
    // finds NOTHING (zero anchor records), pushes are faked.
    const __c = { writes: [], creates: [], device: null, existingCheckin: null, anchorCalls: 0 };
    function json(status, obj) { return { __status: status, __body: obj }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __c.device }; }
    async function gkFindAnchorRecord(env, group) { __c.anchorCalls++; return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return collection === "gatekeeper_checkins" ? __c.existingCheckin : null;
    }
    async function firestorePatchFields(env, collection, id, fields) { __c.writes.push({ collection, id, fields }); return true; }
    async function firestoreCreateDoc(env, collection, fields) { __c.creates.push({ collection, fields }); return "audit-id"; }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __c };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const HEX64 = "0123456789abcdef".repeat(4);
  const REQ_ID = "01941f2a-7b3c-7000-8000-0000000000aa";
  GKC.__c.device = {
    device_id: "device-fixture-1",
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE",
    app_set_id_hash: HEX64,
    public_key_pem: pem,
  };
  const checkinBody = (presentedCode) => ({
    device_id: "device-fixture-1",
    challenge_id: "challenge-fixture",
    signature: "fixture-signature",
    request_id: REQ_ID,
    client_ts: new Date().toISOString(),
    presented_code: presentedCode,
    app_set_id_hash: HEX64,
    email: "",
    app_version: "1.0.21",
    fcm_token: "fixture-token",
    device_uid: HEX64,
  });
  const runCheckin = async (presentedCode) => {
    GKC.__c.writes.length = 0;
    GKC.__c.creates.length = 0;
    GKC.__c.anchorCalls = 0;
    const res = await GKC.handleGatekeeper(
      { method: "POST", text: async () => JSON.stringify(checkinBody(presentedCode)) },
      {},
      "/gatekeeper/checkin");
    return res;
  };
  // The handler writes the check-in record twice: the record
  // patch (state "checkin") and then the answer patch (the
  // decision's state + answer fields). The answer patch is
  // the one carrying last_answer_result.
  const recordWrite = () =>
    GKC.__c.writes.filter((w) =>
      w.collection === "gatekeeper_checkins" && "last_answer_result" in w.fields).pop();
  const answerWrite = () =>
    GKC.__c.writes.find((w) => w.collection === "gatekeeper_checkin_answers");

  // (a) First-time check-in, zero anchors: a normal 200
  //     acceptance — no error anywhere — answered DENIED
  //     master_missing at once, with the anchor lookup
  //     actually consulted and finding nothing.
  GKC.__c.existingCheckin = null;
  const resA = await runCheckin("");
  check("no-master: first-time check-in is a normal acceptance, never an error — the response is the plain ack (no result in it); the master_missing verdict rides the answer leg's push",
    resA.__status === 200 && resA.__body.ok === true &&
    resA.__body.accepted === true && !("error" in resA.__body) &&
    !("result" in resA.__body) && !("code" in resA.__body),
    JSON.stringify(resA.__body));
  check("no-master: the anchor lookup ran and found zero anchor records",
    GKC.__c.anchorCalls === 1);
  check("no-master: the check-in is recorded as a NEW record landed DENIED at discovery — no pending state, no approval request, and the verdict push WAS sent (last_push_result sent)",
    !!recordWrite() &&
    recordWrite().fields.state === "denied" &&
    recordWrite().fields.escalation_trigger === null &&
    recordWrite().fields.pending_kind === null &&
    recordWrite().fields.approval_request_id === null &&
    !("approval_push_result" in recordWrite().fields) &&
    recordWrite().fields.last_answer_result === "denied" &&
    recordWrite().fields.last_answer_reason === "master_missing" &&
    recordWrite().fields.last_push_result === "sent",
    JSON.stringify(recordWrite() && recordWrite().fields));
  check("no-master: the NEW record carries the revision shape — sender_guid is the request, auth_guid NULL, is_master false",
    (() => { const w = GKC.__c.writes.find(
      (x) => x.collection === "gatekeeper_checkins" && x.id === REQ_ID &&
        "sender_guid" in x.fields);
      return !!w && w.fields.sender_guid === REQ_ID &&
        w.fields.auth_guid === null && w.fields.is_master === false &&
        w.fields.app_set_id === HEX64 && w.fields.android_id === HEX64 &&
        typeof w.fields.pending_datetime === "string"; })(),
    JSON.stringify(GKC.__c.writes.map((x) => x.id)));
  check("no-master: the record does NOT expire — no write stamps the authorization pair with the expired epoch or any one-window-behind time (the Decision 3 expire stamp is removed, Dec 25, 2026)",
    GKC.__c.writes.every((w) =>
      typeof w.fields.auth_current_ts !== "string" ||
      Date.parse(w.fields.auth_current_ts) > Date.now() - 11 * 3600 * 1000),
    JSON.stringify(GKC.__c.writes.map((x) => x.fields)));
  check("no-master: the stored answer is the denial itself — completed at birth, NO code (the gate stays locked)",
    !!answerWrite() &&
    answerWrite().fields.result === "denied" &&
    answerWrite().fields.reason === "master_missing" &&
    answerWrite().fields.code === null &&
    typeof answerWrite().fields.completed_ms === "number",
    JSON.stringify(answerWrite() && answerWrite().fields));

  // (b) The locked half, with a held code: the presented code
  //     matches the record exactly, but with no live master
  //     there is nothing to wait on — the check-in fails
  //     master_missing and still no next code is issued. A
  //     pass here would be the anchor-free authorization the
  //     ruling forbids.
  const HELD_CODE = "01941f2a-7b3c-7000-8000-0000000000bb";
  GKC.__c.existingCheckin = {
    pend_current_guid: "older-request",
    pend_current_ts: new Date(Date.now() - 60000).toISOString(),
    auth_current_guid: HELD_CODE,
    auth_current_ts: new Date(Date.now() - 60000).toISOString(),
    auth_old_guid: null,
    auth_old_ts: null,
    last_request_id: "an-earlier-request",
    fcm_token: "fixture-token",
  };
  const resB = await runCheckin(HELD_CODE);
  check("no-master: a matching code still does NOT pass — denied master_missing, no next code issued",
    resB.__status === 200 && resB.__body.ok === true && !("error" in resB.__body) &&
    !!answerWrite() &&
    answerWrite().fields.result === "denied" &&
    answerWrite().fields.reason === "master_missing" &&
    answerWrite().fields.code === null &&
    typeof answerWrite().fields.completed_ms === "number",
    JSON.stringify(answerWrite() && answerWrite().fields));
  check("no-master: no write in either scenario ever carried an authorized result or a code",
    GKC.__c.writes.every((w) =>
      w.fields.result !== "authorized" && !w.fields.code));
}

// 9d. The asynchronous check-in shape + the Dec 22, 2026
//     MAJOR REVISION loop (Andrew, 02:59 ET): no check-in
//     connection is ever held open; a check-in writes a NEW
//     pending record and answers IMMEDIATELY with its pending
//     state; the OWNER PANEL — the only approval path —
//     completes the record (auth_guid set, verdict FCM to the
//     requester carrying sender_guid + auth_guid); the app's
//     next check-in presents that auth_guid, triple-matches,
//     consumes it, and auto-completes against a fresh master
//     record with a NEW auth_guid via FCM.
//     RULING PASS (Dec 22, 2026): the loop's approval half
//     now runs on the only row that can be approved — a
//     first-time MASTER (It's Me) check-in, landed in
//     pending approval. (A non-master first-timer lands in
//     pending master instead and is never owner-approved.)
//     And a replay of the consumed code no longer waits: a
//     presented code that matches nothing FAILS at once
//     (denied, code_mismatch — Decision 4).
{
  const ciBegin = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEnd = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  const ovEnd = src.indexOf("// The §14.9 half of a registry revocation");
  const legsGlue = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSlice = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  const GKD = new Function(
    integritySection +
    "\n" +
    otSlice +
    "\n" +
    section +
    "\n" +
    legsGlue +
    "\n" +
    src.slice(ciBegin, ovEnd) +
    `
    // Stubs (declared after the glue, so they win): the
    // handlers run for real; the store stub APPLIES patches
    // to an in-memory doc map so later reads see earlier
    // writes, exactly as the real store composes them.
    const __d = { writes: [], creates: [], docs: {}, device: null, anchor: null, pushes: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __d.device }; }
    async function gkFindAnchorRecord(env, group) { return __d.anchor; }
    async function gkSendCheckinAnswerPush(env, token, data) { __d.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __d.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      __d.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __d.docs[key] = { ...(__d.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __d.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__d.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, handleGatekeeperOwner, __d,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const HEX64 = "0123456789abcdef".repeat(4);
  const REQ1 = "01941f2a-7b3c-7000-8000-0000000000c1";
  const REQ2 = "01941f2a-7b3c-7000-8000-0000000000c2";
  const REQ3 = "01941f2a-7b3c-7000-8000-0000000000c3";
  const itsmeDevice = {
    device_id: "device-fixture-1",
    package_name: "com.andrewdhorowitz.me",
    status: "ACTIVE",
    app_set_id_hash: HEX64,
    device_uid: HEX64,
    public_key_pem: pem,
  };
  GKD.__d.device = itsmeDevice;
  GKD.__d.anchor = null;
  let ticketSeqD = 0;
  const makeTicketD = async (action, deviceId) => {
    ticketSeqD += 1;
    const ticket = "ot1." + ticketSeqD.toString(16).padStart(48, "0");
    const docId = await GKD.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKD.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: deviceId });
    GKD.__d.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return ticket;
  };
  const post = (path, body) => GKD.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  const postVerdictD = async (body) => GKD.handleGatekeeperOwner(
    { method: "POST", headers: { get: () => null },
      text: async () => JSON.stringify(body) },
    {}, "/gatekeeper/owner/verdict");
  const checkinBody = (requestId, presentedCode) => ({
    device_id: "device-fixture-1",
    challenge_id: "challenge-fixture",
    signature: "fixture-signature",
    request_id: requestId,
    client_ts: new Date().toISOString(),
    presented_code: presentedCode,
    app_set_id_hash: HEX64,
    email: "",
    app_version: "1.0.21",
    fcm_token: "tok-app",
    device_uid: HEX64,
  });

  // Phase 1: a first-enrollment MASTER check-in (It's Me
  // itself, registry record PENDING, no code). It must
  // come back at once with the pending state — pending
  // APPROVAL, the fork's owner-facing kind — as a NEW
  // record in the revision shape, and NO FCM at all.
  // (Under the simplified model the registry status is
  // the gate: an ACTIVE master would complete in-request.)
  GKD.__d.device = { ...itsmeDevice, status: "PENDING" };
  const t0 = Date.now();
  const res1 = await post("/gatekeeper/checkin", checkinBody(REQ1, ""));
  const elapsed1 = Date.now() - t0;
  check("async: a check-in needing approval answers IMMEDIATELY with the pending state (no held connection)",
    res1.__status === 200 && elapsed1 < 2000 &&
    res1.__body.ok === true && res1.__body.result === "pending" &&
    res1.__body.reason === "no_authorization" &&
    res1.__body.state === "pending approval" &&
    res1.__body.code === null,
    `elapsed=${elapsed1}ms body=${JSON.stringify(res1.__body)}`);
  const row1 = GKD.__d.docs["gatekeeper_checkins/" + REQ1];
  check("async: the pending request is REGISTERED as a NEW record — sender_guid is the request, auth_guid NULL, approval keyed by the request, fork kind approval",
    !!row1 &&
    row1.sender_guid === REQ1 &&
    row1.auth_guid === null &&
    row1.is_master === true &&
    row1.state === "pending approval" &&
    row1.pending_kind === "approval" &&
    row1.approval_request_id === REQ1 &&
    row1.escalation_trigger === "first_time",
    JSON.stringify(row1 && { sender_guid: row1.sender_guid, state: row1.state }));
  check("async: a pending check-in sends NO FCM — no success, and no approval request to It's Me (that leg is removed)",
    GKD.__d.pushes.length === 0,
    JSON.stringify(GKD.__d.pushes));

  // Phase 2: the OWNER PANEL approves the record — the only
  // approval path. The completion FCM to the requester
  // carries sender_guid + the new auth_guid; the approve
  // leg's own HTTP response carries NO code.
  GKD.__d.pushes.length = 0;
  const res2 = await postVerdictD({
    ticket: await makeTicketD("approve", REQ1),
    request_id: REQ1, verdict: "approve" });
  const approvalPush = GKD.__d.pushes.find(
    (x) => x.data && x.data.request_id === REQ1 && x.data.result === "authorized");
  const issuedCode = approvalPush && approvalPush.data.code;
  check("async: the owner-panel approval's FCM carries sender_guid + auth_guid to the requester — and its HTTP response carries NO authcode",
    res2.__status === 200 && res2.__body.ok === true &&
    !!approvalPush && approvalPush.token === "tok-app" &&
    approvalPush.data.sender_guid === REQ1 &&
    approvalPush.data.auth_guid === issuedCode &&
    typeof issuedCode === "string" && issuedCode !== "" &&
    !("code" in res2.__body) &&
    !JSON.stringify(res2.__body).includes(String(issuedCode || "no-code-issued")),
    JSON.stringify(res2.__body));
  check("async: the approval completes THE record — auth_guid set to the pushed code, state approved",
    GKD.__d.docs["gatekeeper_checkins/" + REQ1].auth_guid === issuedCode &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ1].state === "approved" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ1].approval_request_id === null,
    JSON.stringify(GKD.__d.docs["gatekeeper_checkins/" + REQ1]));

  // The approval activated the record: the master runs
  // ACTIVE from here.
  GKD.__d.device = itsmeDevice;
  // Phase 3: a fresh MASTER record exists (It's Me holds an
  // auth_guid issued now). The app's next check-in presents
  // the approved code: under the simplified model the code
  // is recorded, never validated — the fresh master alone
  // auto-completes it, with a NEW auth_guid via FCM only.
  GKD.__d.docs["gatekeeper_checkins/master-row"] = {
    package_name: "com.andrewdhorowitz.me",
    is_master: true,
    app_set_id_hash: HEX64, app_set_id: HEX64,
    device_uid: "master-uid", android_id: "master-uid",
    sender_guid: "master-req",
    auth_guid: "master-code",
    auth_guid_ts: new Date().toISOString(),
    auth_current_guid: "master-code",
    auth_current_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-anchor",
  };
  GKD.__d.pushes.length = 0;
  const res3 = await post("/gatekeeper/checkin", checkinBody(REQ2, issuedCode));
  const rollPush = GKD.__d.pushes.find(
    (x) => x.data && x.data.request_id === REQ2 && x.data.result === "authorized");
  check("async: the next check-in auto-completes on the fresh master (reason master_freshness) — new auth_guid via FCM carrying sender_guid + auth_guid, none in the response",
    res3.__status === 200 && res3.__body.ok === true &&
    res3.__body.result === "authorized" &&
    res3.__body.reason === "master_freshness" &&
    res3.__body.code === null &&
    !!rollPush && rollPush.data.sender_guid === REQ2 &&
    typeof rollPush.data.auth_guid === "string" &&
    rollPush.data.auth_guid !== "" &&
    rollPush.data.auth_guid !== issuedCode &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ2].auth_guid === rollPush.data.auth_guid,
    JSON.stringify(res3.__body));
  check("async: the presented code is NOT consumed — the prior row keeps its auth_guid as history (codes are recorded, never burned, Dec 25, 2026)",
    GKD.__d.docs["gatekeeper_checkins/" + REQ1].auth_guid === issuedCode &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ1].auth_current_guid === issuedCode &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ2].last_presented_code === issuedCode,
    JSON.stringify(GKD.__d.docs["gatekeeper_checkins/" + REQ1].auth_guid));
  GKD.__d.pushes.length = 0;
  const res4 = await post("/gatekeeper/checkin", checkinBody(REQ3, issuedCode));
  const rollPush4 = GKD.__d.pushes.find(
    (x) => x.data && x.data.request_id === REQ3 && x.data.result === "authorized");
  check("async: replaying the SAME code completes AGAIN — codes are recorded, never validated or burned; the master is still fresh, so a fresh code rides the FCM (simplified model, Dec 25, 2026)",
    res4.__status === 200 && res4.__body.result === "authorized" &&
    res4.__body.reason === "master_freshness" &&
    res4.__body.state === "approved" &&
    !!rollPush4 && typeof rollPush4.data.auth_guid === "string" &&
    rollPush4.data.auth_guid !== "" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ3].auth_guid === rollPush4.data.auth_guid &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ3].state === "approved" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ3].last_presented_code === issuedCode,
    JSON.stringify(res4.__body));

  // Phase 4: APP SET ID REQUIRED AT SUBMISSION (Andrew,
  // Dec 22, 2026, revised ruling). A check-in whose
  // SUBMISSION carries no app_set_id_hash is accepted and
  // recorded — but the row is marked DENIED AT BIRTH with
  // the reason app_set_id_missing, the response itself
  // carries the failure at once (state only, no code), and
  // no FCM verdict follows. Note the fixture device record
  // DOES carry a group: the mark is judged on the
  // submission, and a stored group does not rescue it.
  const REQ4 = "01941f2a-7b3c-7000-8000-0000000000c4";
  const REQ5 = "01941f2a-7b3c-7000-8000-0000000000c5";
  GKD.__d.pushes.length = 0;
  const markedBody = checkinBody(REQ4, "");
  delete markedBody.app_set_id_hash;
  const resM = await post("/gatekeeper/checkin", markedBody);
  check("app_set_id_missing: a check-in carrying NO app_set_id is answered AT ONCE with the failure state — denied, reason named, code null, never left waiting",
    resM.__status === 200 && resM.__body.ok === true &&
    resM.__body.accepted === true && !("error" in resM.__body) &&
    resM.__body.result === "denied" &&
    resM.__body.reason === "app_set_id_missing" &&
    resM.__body.state === "denied" &&
    resM.__body.code === null,
    JSON.stringify(resM.__body));
  const rowM = GKD.__d.docs["gatekeeper_checkins/" + REQ4];
  check("app_set_id_missing: the row IS written — marked denied at birth, group fields null, auth_guid null, no approval request, the decision recorded on the row",
    !!rowM &&
    rowM.state === "denied" &&
    rowM.app_set_id === null && rowM.app_set_id_hash === null &&
    rowM.auth_guid === null &&
    rowM.approval_request_id === null &&
    rowM.approval_outcome === "denied" &&
    typeof rowM.approval_ts === "string" &&
    rowM.last_answer_result === "denied" &&
    rowM.last_answer_reason === "app_set_id_missing" &&
    rowM.last_push_result === "not_sent" &&
    rowM.escalation_trigger === null,
    JSON.stringify(rowM));
  check("app_set_id_missing: the stored answer is the denial itself — completed at birth, no code — and NO FCM verdict is sent for a marked row",
    !!GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4] &&
    GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4].result === "denied" &&
    GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4].reason === "app_set_id_missing" &&
    GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4].code === null &&
    GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4].state === "denied" &&
    typeof GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4].completed_ms === "number" &&
    GKD.__d.pushes.length === 0,
    JSON.stringify(GKD.__d.docs["gatekeeper_checkin_answers/" + REQ4]));
  check("app_set_id_missing: the audit trail names the signal",
    GKD.__d.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "checkin_app_set_id_missing"),
    JSON.stringify(GKD.__d.creates.map((c) => c.fields && c.fields.action)));

  // Phase 5: whitespace-only app_set_id_hash trims to
  // empty at the boundary — the same mark.
  const wsBody = checkinBody(REQ5, "");
  wsBody.app_set_id_hash = "   ";
  const resW = await post("/gatekeeper/checkin", wsBody);
  check("app_set_id_missing: a whitespace-only app_set_id marks the row exactly the same",
    resW.__status === 200 && resW.__body.result === "denied" &&
    resW.__body.reason === "app_set_id_missing" &&
    resW.__body.state === "denied" && resW.__body.code === null &&
    !!GKD.__d.docs["gatekeeper_checkins/" + REQ5] &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ5].state === "denied" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ5].app_set_id_hash === null &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ5].auth_guid === null,
    JSON.stringify(resW.__body));

  // Phase 6: the marked row is DEAD to the approval faces.
  // The owner panel's verdict decision refuses it — the
  // row is not waiting — for approve AND for deny, and the
  // row is untouched by the attempts.
  GKD.__d.pushes.length = 0;
  const resV = await postVerdictD({
    ticket: await makeTicketD("approve", REQ4),
    request_id: REQ4, verdict: "approve" });
  const resVd = await postVerdictD({
    ticket: await makeTicketD("deny", REQ4),
    request_id: REQ4, verdict: "deny" });
  check("app_set_id_missing: the owner panel can NEVER complete a marked row — approve and deny both refuse not_pending_authorization, the row stays denied with auth_guid null, no push",
    resV.__status === 200 && resV.__body.ok === false &&
    resV.__body.error === "not_pending_authorization" &&
    resVd.__status === 200 && resVd.__body.ok === false &&
    resVd.__body.error === "not_pending_authorization" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ4].state === "denied" &&
    GKD.__d.docs["gatekeeper_checkins/" + REQ4].auth_guid === null &&
    GKD.__d.pushes.length === 0,
    JSON.stringify({ approve: resV.__body, deny: resVd.__body }));
}

// 9e. Pass 1 (Dec 22, 2026): verdict FCM as THE delivery
//     channel, the owner-panel verdict face, the FCM-only
//     authcode rule, and the STRICT match. Andrew's rules:
//     (i) approval AND denial both reach the waiting app as
//     an FCM verdict keyed to the request — denial is no
//     longer a server-side-only record; (ii) the Gatekeeper
//     owner page gets a pending list + verdict leg gated by
//     the existing owner token (rcStatusAuthorized, the same
//     gate as GET /gatekeeper/checkins), running the SAME
//     completers as the It's Me leg; (iii) the next authcode
//     travels EXCLUSIVELY in the FCM success broadcast — no
//     HTTP response carries it, pickup included (pickup
//     reports state only); (iv) the match WAS strict —
//     SIMPLIFIED (Dec 25, 2026): there is no match at all;
//     the presented code is recorded, never validated, and
//     the master's freshness alone completes a check-in.
//     RULING PASS: the approval half of this section runs
//     on a first-time MASTER row (the only approvable row,
//     Decision 8); under the simplified model a stale code
//     after a missed push completes again like any other.
{
  const ciBeginE = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEndE = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  const ovEndE = src.indexOf("// The §14.9 half of a registry revocation");
  const legsGlueE = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  check("owner harness: slices located",
    ciBeginE > 0 && ciEndE > ciBeginE && ovEndE > ciEndE,
    `ci=${ciBeginE}..${ciEndE} ovEnd=${ovEndE}`);
  const otSlice = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  const GKE = new Function(
    integritySection +
    "\n" +
    otSlice +
    "\n" +
    section +
    "\n" +
    legsGlueE +
    "\n" +
    src.slice(ciBeginE, ovEndE) +
    `
    // Stubs (declared after the glue, so they win): handlers
    // run for real; the store stub APPLIES patches to an
    // in-memory doc map; pushes are captured; the owner-token
    // gate reads its verdict from the env fixture.
    const __e = { writes: [], creates: [], docs: {}, device: null, anchor: null, pushes: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __e.device }; }
    async function gkFindAnchorRecord(env, group) { return __e.anchor; }
    async function gkSendCheckinAnswerPush(env, token, data) { __e.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __e.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      __e.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __e.docs[key] = { ...(__e.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __e.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__e.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, handleGatekeeperOwner, __e,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash, ownerTicketFormatOk } };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemE = publicKey.export({ type: "spki", format: "pem" });
  const HEXE = "0123456789abcdef".repeat(4);
  const fleethubDeviceE = {
    device_id: "device-fixture-1",
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE",
    app_set_id_hash: HEXE,
    device_uid: HEXE,
    public_key_pem: pemE,
  };
  const itsmeDeviceE = {
    device_id: "device-itsme",
    package_name: "com.andrewdhorowitz.me",
    status: "ACTIVE",
    app_set_id_hash: HEXE,
    public_key_pem: pemE,
  };
  const OWNER_OK = {};
  // Mint a one-time owner ticket exactly as the owner page
  // does: a fresh ticket string, its document keyed by the
  // ticket's SHA-256, its payload hash bound to exactly
  // { gatekeeper_action, device_id }.
  let ticketSeq = 0;
  const makeTicket = async (action, deviceId, opts) => {
    ticketSeq += 1;
    const ticket = "ot1." + ticketSeq.toString(16).padStart(48, "0");
    const docId = await GKE.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKE.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: deviceId });
    GKE.__e.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + (opts && opts.expired ? -1000 : 30 * 60 * 1000),
      used: false,
      owner_email: "andrew@example.com",
    };
    return ticket;
  };
  const resetCapture = () => {
    GKE.__e.writes.length = 0;
    GKE.__e.creates.length = 0;
    GKE.__e.pushes.length = 0;
  };
  // The waiting row is a first-time MASTER row in pending
  // approval (ruling pass): the only row an owner approve
  // may land on (Decision 8). Deny coverage for a
  // non-master row lives in the pure pins below and in 9j.
  const seedWaiting = (recordId, reqId) => {
    GKE.__e.docs["gatekeeper_checkins/" + recordId] = {
      package_name: "com.andrewdhorowitz.me",
      app_set_id_hash: HEXE,
      signing_key_fp: "fp-fixture",
      device_id: "device-itsme",
      device_uid: HEXE,
      email: null,
      app_version: "1.0.21",
      fcm_token: "tok-waiting",
      pend_current_guid: reqId,
      pend_current_ts: new Date().toISOString(),
      pend_old_guid: null,
      pend_old_ts: null,
      auth_current_guid: null,
      auth_current_ts: GK.GK_CHECKIN_EXPIRED_ISO,
      auth_old_guid: null,
      auth_old_ts: null,
      last_presented_code: "",
      sender_guid: reqId,
      auth_guid: null,
      auth_guid_ts: null,
      is_master: true,
      last_request_id: reqId,
      existence: "existing",
      state: "pending approval",
      pending_kind: "approval",
      escalation_trigger: "first_time",
      approval_request_id: reqId,
      updated_ms: Date.now(),
    };
    GKE.__e.docs["gatekeeper_checkin_answers/" + reqId] = {
      request_id: reqId,
      response_id: "resp-seed",
      record_id: recordId,
      device_id: "device-itsme",
      result: "pending",
      reason: "no_authorization",
      code: null,
      state: "pending approval",
      created_ms: Date.now(),
      completed_ms: null,
      payload_json: JSON.stringify({
        request_id: reqId, response_id: "resp-seed", result: "pending",
        reason: "no_authorization", code: null,
        state: "pending approval", server_time: new Date().toISOString(),
      }),
    };
  };
  const getPending = (ticket, viaQuery) => GKE.handleGatekeeperOwner(
    { method: "GET",
      url: "https://hooks.example/gatekeeper/owner/pending" +
        (viaQuery ? "?ticket=" + encodeURIComponent(ticket || "") : ""),
      headers: { get: (name) => (!viaQuery && ticket && name === "Authorization")
        ? "Bearer " + ticket : null } },
    OWNER_OK, "/gatekeeper/owner/pending");
  const postVerdict = (ticket, body) => GKE.handleGatekeeperOwner(
    { method: "POST", headers: { get: () => null },
      text: async () => JSON.stringify(ticket ? { ticket, ...body } : body) },
    OWNER_OK, "/gatekeeper/owner/verdict");
  const pushFor = (reqId, result) => GKE.__e.pushes.find(
    (x) => x.data && x.data.request_id === reqId && x.data.result === result);

  // Pure shapes first: the denied state, the panel row, the
  // shared verdict decision.
  check("owner pure: the denied state label exists beside the four",
    GK.GK_CHECKIN_STATE_DENIED === "denied");
  const pendItem = GK.gkCheckinPendingItem("rec-p", {
    state: "pending authorization", approval_request_id: "req-p",
    package_name: "com.example.app", device_id: "dev-p", device_uid: "uid-p",
    app_set_id_hash: "grp-p", pend_current_ts: "2026-12-22T05:00:00.000Z",
    escalation_trigger: "guid_mismatch", fcm_token: "tok-secret",
    last_presented_code: "code-secret",
  });
  check("owner pure: a waiting record shapes to the panel contract — and never carries credentials",
    !!pendItem && pendItem.request_id === "req-p" && pendItem.record_id === "rec-p" &&
    pendItem.package_name === "com.example.app" && pendItem.device_id === "dev-p" &&
    pendItem.app_set_id_hash === "grp-p" &&
    pendItem.requested_at === "2026-12-22T05:00:00.000Z" &&
    pendItem.state === "pending authorization" &&
    !JSON.stringify(pendItem).includes("tok-secret") &&
    !JSON.stringify(pendItem).includes("code-secret"));
  check("owner pure: a legacy non-master row derives fork kind master; a legacy master row derives approval (no stored row is mutated to migrate)",
    pendItem.pending_kind === "master" &&
    GK.gkCheckinPendingItem("rec-m", {
      state: "pending authorization", approval_request_id: "req-m",
      package_name: "com.andrewdhorowitz.me", is_master: true,
    }).pending_kind === "approval" &&
    GK.gkCheckinPendingItem("rec-n", {
      state: "pending master", approval_request_id: "req-n",
      package_name: "com.example.app",
    }).pending_kind === "master");
  check("owner pure: a record that is not waiting shapes to null",
    GK.gkCheckinPendingItem("rec-p", { state: "approved" }) === null &&
    GK.gkCheckinPendingItem("rec-p", null) === null);
  check("owner pure: the verdict decision — approve lands ONLY on a pending-approval (master) row; deny lands on either kind; anything else, an unknown request, or a settled record refuses (Decision 8)",
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "pending approval", pending_kind: "approval", is_master: true, package_name: "com.andrewdhorowitz.me", approval_request_id: "r1" }, requestId: "r1" }).ok === true &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "pending authorization", approval_request_id: "r1", package_name: "com.andrewdhorowitz.me", is_master: true }, requestId: "r1" }).ok === true &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "pending master", pending_kind: "master", approval_request_id: "r1" }, requestId: "r1" }).error === "approve_not_available" &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "pending authorization", approval_request_id: "r1" }, requestId: "r1" }).error === "approve_not_available" &&
    GK.gkCheckinVerdictDecision({ verdict: "deny", record: { state: "pending master", pending_kind: "master", approval_request_id: "r1" }, requestId: "r1" }).action === "deny" &&
    GK.gkCheckinVerdictDecision({ verdict: "deny", record: { state: "pending authorization", approval_request_id: "r1" }, requestId: "r1" }).action === "deny" &&
    GK.gkCheckinVerdictDecision({ verdict: "maybe", record: { state: "pending approval", pending_kind: "approval", is_master: true, approval_request_id: "r1" }, requestId: "r1" }).error === "bad_verdict" &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: null, requestId: "r1" }).error === "approval_unknown" &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "pending approval", pending_kind: "approval", is_master: true, approval_request_id: "r1" }, requestId: "rX" }).error === "approval_unknown" &&
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "approved", approval_request_id: "r1" }, requestId: "r1" }).error === "not_pending_authorization");

  // The pending list, owner-token gated.
  const REQ_A = "01941f2a-7b3c-7000-8000-0000000000a1";
  seedWaiting("rec-a", REQ_A);
  resetCapture();
  const pendRes = await getPending(await makeTicket("pending", ""));
  check("owner pending: the waiting request is listed with the contract fields, token and code nowhere in the payload",
    pendRes.__status === 200 && pendRes.__body.ok === true &&
    Array.isArray(pendRes.__body.pending) && pendRes.__body.pending.length === 1 &&
    pendRes.__body.pending[0].request_id === REQ_A &&
    pendRes.__body.pending[0].record_id === "rec-a" &&
    pendRes.__body.pending[0].package_name === "com.andrewdhorowitz.me" &&
    pendRes.__body.pending[0].state === "pending approval" &&
    pendRes.__body.pending[0].pending_kind === "approval" &&
    typeof pendRes.__body.pending[0].requested_at === "string" &&
    !JSON.stringify(pendRes.__body).includes("tok-waiting"),
    JSON.stringify(pendRes.__body));

  // The query-parameter fallback: the same list, ticket in
  // ?ticket= instead of the header.
  const pendResQ = await getPending(await makeTicket("pending", ""), true);
  check("owner pending: the ticket is also accepted from the ?ticket= query fallback",
    pendResQ.__status === 200 && pendResQ.__body.ok === true &&
    pendResQ.__body.pending.length === 1,
    JSON.stringify(pendResQ.__body));

  // Refusals write nothing to the check-in store and push
  // nothing: no ticket at all, a ticket minted for a
  // different binding, an expired ticket, a replayed
  // (already burned) ticket.
  const checkinSnapshot = () => JSON.stringify(
    Object.entries(GKE.__e.docs).filter(([k]) => k.startsWith("gatekeeper_checkins")));
  const snapshotA = checkinSnapshot();
  resetCapture();
  const noTicket = await getPending(null);
  const wrongBind = await getPending(await makeTicket("approve", REQ_A));
  const expiredT = await getPending(await makeTicket("pending", "", { expired: true }));
  const replayTicket = await makeTicket("pending", "");
  await getPending(replayTicket);
  const replayed = await getPending(replayTicket);
  check("owner auth: no ticket, a wrongly-bound ticket, an expired ticket, and a replayed ticket are all refused",
    noTicket.__body.ok === false && noTicket.__body.error === "bad_ticket_format" &&
    wrongBind.__body.ok === false && wrongBind.__body.error === "payload_mismatch" &&
    expiredT.__body.ok === false && expiredT.__body.error === "expired" &&
    replayed.__body.ok === false && replayed.__body.error === "used",
    `no=${noTicket.__body.error} bind=${wrongBind.__body.error} exp=${expiredT.__body.error} replay=${replayed.__body.error}`);
  check("owner auth: a refused call writes nothing to the check-in store and pushes nothing",
    GKE.__e.writes.every((w) => w.collection !== "gatekeeper_checkins") &&
    GKE.__e.pushes.length === 0 &&
    checkinSnapshot() === snapshotA);

  // Binding mismatches on the verdict leg: a ticket minted
  // for the OTHER verdict, or for a DIFFERENT request, is
  // refused before anything is written — and a bad verdict
  // or an unknown request never even burns its ticket.
  resetCapture();
  const wrongVerdictT = await postVerdict(await makeTicket("deny", REQ_A),
    { request_id: REQ_A, verdict: "approve" });
  const wrongRequestT = await postVerdict(await makeTicket("approve", "some-other-request"),
    { request_id: REQ_A, verdict: "approve" });
  check("owner verdict: a ticket bound to another verdict or another request is refused (payload_mismatch), nothing written",
    wrongVerdictT.__body.ok === false && wrongVerdictT.__body.error === "payload_mismatch" &&
    wrongRequestT.__body.ok === false && wrongRequestT.__body.error === "payload_mismatch" &&
    GKE.__e.writes.every((w) => w.collection !== "gatekeeper_checkins") &&
    GKE.__e.pushes.length === 0 &&
    GKE.__e.docs["gatekeeper_checkins/rec-a"].state === "pending approval",
    `verdict=${wrongVerdictT.__body.error} request=${wrongRequestT.__body.error}`);
  resetCapture();
  const badVT = await makeTicket("maybe", REQ_A);
  const badVerdict = await postVerdict(badVT,
    { request_id: REQ_A, verdict: "maybe" });
  const unknownReq = await postVerdict(await makeTicket("approve", "no-such-request"),
    { request_id: "no-such-request", verdict: "approve" });
  const badVTDoc = GKE.__e.docs[
    "owner_tickets/" + (await GKE.__ot.ownerTicketSha256Hex(badVT))];
  check("owner verdict: a bad verdict and an unknown request are refused — and neither burns its ticket",
    badVerdict.__body.ok === false && badVerdict.__body.error === "bad_verdict" &&
    unknownReq.__body.ok === false && unknownReq.__body.error === "approval_unknown" &&
    GKE.__e.writes.length === 0 && GKE.__e.pushes.length === 0 &&
    !!badVTDoc && badVTDoc.used === false &&
    GKE.__e.docs["gatekeeper_checkins/rec-a"].state === "pending approval",
    `bad=${badVerdict.__body.error} unknown=${unknownReq.__body.error}`);

  // Owner-panel approve: the SAME completion as the It's Me
  // leg — record approved, code issued, verdict FCM keyed to
  // the request carrying success + the new code — and the
  // HTTP response itself carries no code.
  resetCapture();
  const apprRes = await postVerdict(await makeTicket("approve", REQ_A),
    { request_id: REQ_A, verdict: "approve" });
  const apprPush = pushFor(REQ_A, "authorized");
  const recA = GKE.__e.docs["gatekeeper_checkins/rec-a"];
  check("owner approve: the verdict FCM goes to the waiting device keyed to the request, carrying success + the new code",
    apprRes.__status === 200 && apprRes.__body.ok === true &&
    apprRes.__body.result === "authorized" &&
    !!apprPush && apprPush.token === "tok-waiting" &&
    apprPush.data.type === "gatekeeper_checkin_answer" &&
    typeof apprPush.data.code === "string" && apprPush.data.code !== "",
    JSON.stringify(apprRes.__body));
  check("owner approve: the verdict FCM carries sender_guid + auth_guid (the same code, both names)",
    apprPush.data.sender_guid === REQ_A &&
    apprPush.data.auth_guid === apprPush.data.code,
    JSON.stringify(apprPush && apprPush.data));
  check("owner approve: the record lands approved with the pushed code as its current GUID — and the HTTP response carries NO authcode",
    recA.state === "approved" && recA.auth_current_guid === apprPush.data.code &&
    recA.auth_guid === apprPush.data.code &&
    recA.approval_request_id === null && recA.last_answer_result === "authorized" &&
    recA.last_answer_reason === "approved_by_owner" &&
    !("code" in apprRes.__body) &&
    !JSON.stringify(apprRes.__body).includes(apprPush.data.code),
    JSON.stringify(recA));

  // REMOVED (Dec 22, 2026 revision): the It's Me approve
  // leg, its deny face, and the echoed-approval matching.
  // What was parity/echo coverage is now ABSENCE coverage:
  // the route is not dispatched (404 from the handler), no
  // record is written by a POST to it, and no push is sent.
  const REQ_B = "01941f2a-7b3c-7000-8000-0000000000b1";
  seedWaiting("rec-b", REQ_B);
  GKE.__e.device = itsmeDeviceE;
  resetCapture();
  const goneRes = await GKE.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify({
        device_id: "device-itsme", challenge_id: "c", signature: "s",
        request_id: REQ_B, record_id: "rec-b", verdict: "approve",
        echo: {
          package_name: "com.andrewlabresearchstudio.fleethub",
          app_set_id_hash: HEXE, device_uid: HEXE,
          device_id: "device-fixture-1",
        } }) },
    {}, "/gatekeeper/checkin/approve");
  check("itsme approve dropped: POST /gatekeeper/checkin/approve is NOT routed — 404, the waiting record untouched, no push",
    goneRes.__status === 404 && goneRes.__body.ok === false &&
    goneRes.__body.error === "not_found" &&
    GKE.__e.docs["gatekeeper_checkins/rec-b"].state === "pending approval" &&
    GKE.__e.writes.every((w) => w.collection !== "gatekeeper_checkins") &&
    GKE.__e.pushes.length === 0,
    JSON.stringify(goneRes.__body));
  check("itsme approve dropped: the worker source carries no approve route, no approval handler, no approval-request FCM type, no echo matching",
    !src.includes('"/gatekeeper/checkin/approve"') &&
    !src.includes("gkHandleCheckin" + "Approve") &&
    !src.includes("gatekeeper_approval" + "_request") &&
    !src.includes("gkCheckinApproval" + "Decision") &&
    !src.includes("gkSendApproval" + "Request"));

  // Pickup reports STATE only: after the owner approval
  // above, the stored answer's payload carries the issued
  // code server-side — the pickup response must not.
  GKE.__e.device = itsmeDeviceE;
  const pickupRes = await GKE.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify({
        device_id: "device-itsme", challenge_id: "c", signature: "s",
        request_id: REQ_A }) },
    {}, "/gatekeeper/checkin/pickup");
  check("pickup: a stored answer reports its state over HTTP with NO authcode — the code is never read back",
    pickupRes.__status === 200 && pickupRes.__body.ok === true &&
    pickupRes.__body.result === "authorized" &&
    pickupRes.__body.state === "approved" &&
    pickupRes.__body.code === null &&
    !JSON.stringify(pickupRes.__body).includes(apprPush.data.code),
    JSON.stringify(pickupRes.__body));

  // The loop, end to end (Andrew, Dec 22, 2026;
  // ruling-pass fork applied; simplified Dec 25, 2026):
  // check-in → ack without code → approval → FCM success
  // with code → the next check-in re-authorizes on the
  // fresh master (new code via FCM) → the SAME code again
  // after that roll (a missed push) completes AGAIN —
  // codes are recorded, never validated. The loop runs on
  // It's Me itself: the only first-time row an owner
  // approval can complete is a master's, and the master
  // anchors on its own completed row for the
  // re-authorization.
  const postE = (path, body) => GKE.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  // The loop runs on its OWN pair (a distinct Android ID):
  // the doc map is shared with the phases above, whose
  // approved master row sits on the HEXE pair — a codeless
  // master check-in on THAT pair would correctly read as
  // not-first-time under the fork.
  const LOOP_UID = "abcdef0123456789".repeat(4);
  const checkinBodyE = (requestId, presentedCode) => ({
    device_id: "device-itsme",
    challenge_id: "challenge-fixture",
    signature: "fixture-signature",
    request_id: requestId,
    client_ts: new Date().toISOString(),
    presented_code: presentedCode,
    app_set_id_hash: HEXE,
    email: "",
    app_version: "1.0.21",
    fcm_token: "tok-waiting",
    device_uid: LOOP_UID,
  });
  const REQ_H1 = "01941f2a-7b3c-7000-8000-0000000000e1";
  const REQ_H2 = "01941f2a-7b3c-7000-8000-0000000000e2";
  const REQ_H3 = "01941f2a-7b3c-7000-8000-0000000000e3";
  GKE.__e.device = { ...itsmeDeviceE, status: "PENDING" };
  GKE.__e.anchor = null;
  resetCapture();
  const resH1 = await postE("/gatekeeper/checkin", checkinBodyE(REQ_H1, ""));
  check("loop: a first-enrollment (PENDING master) check-in acks immediately as pending approval, with no code in the response",
    resH1.__status === 200 && resH1.__body.result === "pending" &&
    resH1.__body.state === "pending approval" && resH1.__body.code === null,
    JSON.stringify(resH1.__body));
  check("loop: the pending check-in sent NO FCM at all — no approval request to It's Me exists anymore",
    GKE.__e.pushes.length === 0,
    JSON.stringify(GKE.__e.pushes));
  resetCapture();
  const apprH = await postVerdict(await makeTicket("approve", REQ_H1),
    { request_id: REQ_H1, verdict: "approve" });
  // The approval activated the record: ACTIVE from here.
  GKE.__e.device = itsmeDeviceE;
  const pushH1 = pushFor(REQ_H1, "authorized");
  check("loop: the approval completes by FCM success carrying the code (the response carries none)",
    apprH.__status === 200 && !!pushH1 &&
    typeof pushH1.data.code === "string" && pushH1.data.code !== "" &&
    !JSON.stringify(apprH.__body).includes(pushH1.data.code),
    JSON.stringify(apprH.__body));
  resetCapture();
  const resH2 = await postE("/gatekeeper/checkin", checkinBodyE(REQ_H2, pushH1.data.code));
  const pushH2 = pushFor(REQ_H2, "authorized");
  check("loop (simplified): a presented code + a FRESH MASTER record (its own completed row) re-authorizes — reason master_freshness, new code via FCM only, none in the response",
    resH2.__status === 200 && resH2.__body.result === "authorized" &&
    resH2.__body.reason === "master_freshness" && resH2.__body.code === null &&
    !!pushH2 && typeof pushH2.data.code === "string" &&
    pushH2.data.code !== pushH1.data.code &&
    !JSON.stringify(resH2.__body).includes(pushH2.data.code),
    JSON.stringify(resH2.__body));
  // The H2 push is now "missed": the app still holds H1's code.
  resetCapture();
  const resH3 = await postE("/gatekeeper/checkin", checkinBodyE(REQ_H3, pushH1.data.code));
  const pushH3 = pushFor(REQ_H3, "authorized");
  const recH = Object.values(GKE.__e.docs).find(
    (d) => d && d.last_request_id === REQ_H3);
  check("loop (simplified, Dec 25, 2026): a STALE code after a missed push completes AGAIN — the code is recorded, never validated; the master is fresh, so a new code rides the FCM and the row lands approved",
    resH3.__status === 200 && resH3.__body.result === "authorized" &&
    resH3.__body.reason === "master_freshness" &&
    resH3.__body.state === "approved" &&
    resH3.__body.code === null &&
    !!pushH3 && typeof pushH3.data.code === "string" &&
    pushH3.data.code !== pushH1.data.code &&
    !!recH && recH.approval_request_id === null &&
    recH.state === "approved" &&
    recH.last_presented_code === pushH1.data.code,
    JSON.stringify(resH3.__body));
  // An Android ID with no prior row in the group: under
  // the simplified model there is no pair selection to
  // fail — the device-key authentication is the identity,
  // the master is fresh, and the check-in completes,
  // creating the pair's first record.
  const REQ_H4 = "01941f2a-7b3c-7000-8000-0000000000e4";
  resetCapture();
  const resH4 = await postE("/gatekeeper/checkin",
    { ...checkinBodyE(REQ_H4, pushH2.data.code), device_uid: "uid-no-such-device" });
  const pushH4 = pushFor(REQ_H4, "authorized");
  check("loop (simplified): an Android ID with NO prior row in the group + fresh master COMPLETES — first check-in creates its record; there is no pair match to fail",
    resH4.__status === 200 && resH4.__body.result === "authorized" &&
    resH4.__body.reason === "master_freshness" &&
    resH4.__body.state === "approved" &&
    !!pushH4 && typeof pushH4.data.code === "string" && pushH4.data.code !== "",
    JSON.stringify(resH4.__body));
}

// 9f. Row lifecycle (Andrew, Dec 22, 2026): a new
//     registration leaves prior rows alone; the only
//     revocation-by-call is the OWNING app revoking its own
//     rows for its App Set ID.
//     (1) A second registration for the same app + App Set
//         ID leaves the first row byte-identical.
//     (2) A self-revoke call from the same app marks its
//         rows revoked for that App Set ID.
//     (3) A revoke call from a DIFFERENT app cannot mark
//         those rows.
{
  const ciBeginF = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEndF = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  const legsGlueF = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const GKF = new Function(
    integritySection +
    "\n" +
    section +
    "\n" +
    legsGlueF +
    "\n" +
    src.slice(ciBeginF, ciEndF) +
    `
    const __f = { writes: [], creates: [], docs: {}, device: null, anchor: null, pushes: [] };
    function json(status, obj) { return { __status: status, __body: obj }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __f.device }; }
    async function gkFindAnchorRecord(env, group) { return __f.anchor; }
    async function gkSendCheckinAnswerPush(env, token, data) { __f.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __f.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      __f.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __f.docs[key] = { ...(__f.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __f.creates.push({ collection, fields }); return "audit-id"; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__f.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __f };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemF = publicKey.export({ type: "spki", format: "pem" });
  const HEXF = "0123456789abcdef".repeat(4);
  const OTHER_GROUP = "fedcba9876543210".repeat(4);
  const UID2 = "aaaa5555aaaa5555".repeat(4);
  const fleethubDeviceF = {
    device_id: "device-fixture-1",
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE",
    app_set_id_hash: HEXF,
    device_uid: HEXF,
    public_key_pem: pemF,
  };
  const homehelperDeviceF = {
    device_id: "device-homehelper",
    package_name: "com.andrewlabresearchstudio.homehelper",
    status: "ACTIVE",
    app_set_id_hash: HEXF,
    device_uid: UID2,
    public_key_pem: pemF,
  };
  const baseRow = (over) => ({
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXF,
    signing_key_fp: "fp-old",
    device_id: "device-fixture-1",
    device_uid: HEXF,
    fcm_token: "tok-row",
    pend_current_guid: "req-old",
    pend_current_ts: new Date(Date.now() - 3600000).toISOString(),
    auth_current_guid: "code-old",
    auth_current_ts: new Date(Date.now() - 3600000).toISOString(),
    auth_old_guid: null,
    auth_old_ts: null,
    state: "approved",
    approval_request_id: null,
    escalation_trigger: null,
    updated_ms: Date.now() - 3600000,
    ...over,
  });
  const postF = (path, body) => GKF.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  const checkinBodyF = (requestId, presentedCode) => ({
    device_id: "device-fixture-1",
    challenge_id: "challenge-fixture",
    signature: "fixture-signature",
    request_id: requestId,
    client_ts: new Date().toISOString(),
    presented_code: presentedCode,
    app_set_id_hash: HEXF,
    email: "",
    app_version: "1.0.21",
    fcm_token: "tok-row",
    device_uid: HEXF,
  });

  // (1) The prior row (an earlier registration of the same
  //     app + group, under its own record id) is seeded; a
  //     NEW registration (a fresh check-in landing the
  //     caller's current row) runs; the prior row must be
  //     byte-identical afterwards — no deletion, no
  //     revocation, no supersede, no "latest wins" mutation.
  GKF.__f.docs["gatekeeper_checkins/rec-prior"] = baseRow({});
  const priorBefore = JSON.stringify(GKF.__f.docs["gatekeeper_checkins/rec-prior"]);
  GKF.__f.device = fleethubDeviceF;
  GKF.__f.anchor = null;
  const regRes = await postF("/gatekeeper/checkin",
    checkinBodyF("01941f2a-7b3c-7000-8000-0000000000f1", ""));
  check("row lifecycle: a new registration leaves the app's prior row byte-identical",
    regRes.__status === 200 && regRes.__body.ok === true &&
    JSON.stringify(GKF.__f.docs["gatekeeper_checkins/rec-prior"]) === priorBefore &&
    GKF.__f.docs["gatekeeper_checkins/rec-prior"].state === "approved",
    JSON.stringify(regRes.__body));
}

// 10. Optional requester_email at enrollment: loose validation
//     only (kept trimmed when it looks like an address, dropped
//     silently to null otherwise — never a rejection), stored on
//     the device record, and carried only by the owner device-list
//     row (never /gatekeeper/status or cert payloads).
{
  const enrollSrc = src.slice(
    src.indexOf("async function gkHandleEnroll("),
    src.indexOf("async function gkHandleTransition("));
  // (a) Valid requester_email: stored, and the list row carries it.
  check("requester_email: valid value is kept, trimmed",
    GK.gkRequesterEmail("  person@example.org ") === "person@example.org");
  check("requester_email: enroll stores the validated value on the device record",
    enrollSrc.includes("const requesterEmail = gkRequesterEmail(body.requester_email);") &&
    enrollSrc.includes("requester_email: requesterEmail"));
  check("requester_email: devices-list row carries a stored valid email",
    GK.gkDeviceListItem("dev-20", {
      status: "PENDING", device_name: "Phone",
      requester_email: GK.gkRequesterEmail("person@example.org"),
    }).requester_email === "person@example.org");
  // (b) Malformed requester_email (no "@"): enrollment still
  //     succeeds — the value drops to null, with no rejection path.
  check("requester_email: malformed value (no @) drops to null",
    GK.gkRequesterEmail("not-an-email") === null);
  check("requester_email: malformed value never rejects the enrollment",
    !enrollSrc.includes("bad_requester_email"));
  check("requester_email: malformed enroll's list row is null",
    GK.gkDeviceListItem("dev-21", {
      status: "PENDING", device_name: "Phone",
      requester_email: GK.gkRequesterEmail("not-an-email"),
    }).requester_email === null);
  // (c) No requester_email at enroll: the row's field is null.
  check("requester_email: absent field drops to null",
    GK.gkRequesterEmail(undefined) === null &&
    GK.gkRequesterEmail(null) === null);
  check("requester_email: enroll without the field — list row is null",
    GK.gkDeviceListItem("dev-22", {
      status: "PENDING", device_name: "Phone",
    }).requester_email === null &&
    GK.gkDeviceListItem("dev-22", {
      status: "PENDING", device_name: "Phone",
      requester_email: GK.gkRequesterEmail(undefined),
    }).requester_email === null);
  check("requester_email: non-string / overlong values drop to null",
    GK.gkRequesterEmail(42) === null &&
    GK.gkRequesterEmail({}) === null &&
    GK.gkRequesterEmail("a".repeat(250) + "@example.org") === null);
  // List surface only: the shaped field exists for the list row,
  // and the status handler (which shares gkRoleFields) never
  // mentions requester_email.
  const statusSrc = src.slice(
    src.indexOf("async function gkHandleStatus("),
    src.indexOf("async function handleGatekeeper("));
  check("requester_email: shaped field nulls an unset / non-object record",
    GK.gkRequesterEmailField({}).requester_email === null &&
    GK.gkRequesterEmailField(null).requester_email === null);
  check("requester_email: status surface does not carry it",
    !statusSrc.includes("requester_email") &&
    !("requester_email" in GK.gkRoleFields({ requester_email: "person@example.org" })));
}

// 11. §5.1 supersede-on-activate: enroll carries a device_uid
//     (lowercase hex SHA-256 of the device's ANDROID_ID, hashed
//     on the phone — the raw id never leaves it); enrolling
//     alone revokes nothing; ACTIVATION revokes every other
//     ACTIVE record with the same (package_name, device_uid),
//     audit-logged as revoke_superseded — a different device's
//     or a different app's records and the manual revoke path
//     are untouched.
{
  const UID_A = "a".repeat(64);
  const UID_B = "b".repeat(64);
  const PKG = "com.andrewdhorowitz.me";
  check("device_uid: a 64-char lowercase hex string is kept",
    GK.gkDeviceUid(UID_A) === UID_A);
  check("device_uid: anything else drops silently to null",
    GK.gkDeviceUid(undefined) === null &&
    GK.gkDeviceUid(null) === null &&
    GK.gkDeviceUid(42) === null &&
    GK.gkDeviceUid("A".repeat(64)) === null &&
    GK.gkDeviceUid("a".repeat(63)) === null &&
    GK.gkDeviceUid("g".repeat(64)) === null);
  const enrollSrc = src.slice(
    src.indexOf("async function gkHandleEnroll("),
    src.indexOf("async function gkHandleTransition("));
  check("device_uid: enroll validates and stores it, with the gate-validated package",
    enrollSrc.includes("const deviceUid = gkDeviceUid(body.device_uid);") &&
    enrollSrc.includes("device_uid: deviceUid") &&
    enrollSrc.includes("package_name: gate.packageName"));
  check("device_uid: enrolling alone revokes nothing",
    !enrollSrc.includes("gkSupersedeCandidates") &&
    !enrollSrc.includes("gkSupersedePrevious") &&
    !enrollSrc.includes("revoke_superseded"));
  const docs = [
    { id: "new-1", fields: { status: "PENDING", device_uid: UID_A, package_name: PKG } },
    { id: "old-1", fields: { status: "ACTIVE", device_uid: UID_A, package_name: PKG } },
    { id: "old-2", fields: { status: "ACTIVE", device_uid: UID_A, package_name: PKG } },
    { id: "old-pending", fields: { status: "PENDING", device_uid: UID_A, package_name: PKG } },
    { id: "old-revoked", fields: { status: "REVOKED", device_uid: UID_A, package_name: PKG } },
    { id: "other-device", fields: { status: "ACTIVE", device_uid: UID_B, package_name: PKG } },
    { id: "other-app", fields: { status: "ACTIVE", device_uid: UID_A, package_name: "com.example.other" } },
    { id: "no-uid", fields: { status: "ACTIVE", package_name: PKG } },
  ];
  const activated = { status: "ACTIVE", device_uid: UID_A, package_name: PKG };
  check("supersede: activation revokes the same device+app ACTIVE records only",
    JSON.stringify(GK.gkSupersedeCandidates(docs, "new-1", activated)) ===
    JSON.stringify(["old-1", "old-2"]));
  check("supersede: a different device's record is never a candidate",
    !GK.gkSupersedeCandidates(docs, "new-1", activated).includes("other-device"));
  check("supersede: same uid but a different app is never a candidate",
    !GK.gkSupersedeCandidates(docs, "new-1", activated).includes("other-app"));
  check("supersede: an activated record without a uid supersedes nothing",
    GK.gkSupersedeCandidates(docs, "no-uid",
      { status: "ACTIVE", package_name: PKG }).length === 0 &&
    GK.gkSupersedeCandidates(docs, "new-1", null).length === 0);
  check("supersede: the activated record never supersedes itself",
    !GK.gkSupersedeCandidates(docs, "old-1", activated).includes("old-1"));
  const transitionSrc = src.slice(
    src.indexOf("async function gkHandleTransition("),
    src.indexOf("async function gkListDeviceDocs("));
  check("supersede: the sweep runs inside the activate transition only",
    transitionSrc.includes('if (action === "activate")') &&
    transitionSrc.includes("gkSupersedePrevious(") &&
    transitionSrc.includes('"revoke_superseded"') &&
    transitionSrc.includes("superseded_by: activatedId"));
  check("supersede: manual revoke behavior unchanged — no sweep on revoke (the call sites are the activate transition, the Dec 23 one-approval activation in the verdict handler, and one more activate-path caller — the Dec 23 sibling-vouch activation call site is GONE with the vouch, Dec 25, 2026)",
    (src.match(/gkSupersedePrevious\(/g) || []).length === 4 &&
    GK.gkTransitionDecision({ status: "ACTIVE" }, "revoke").ok === true &&
    GK.gkTransitionDecision({ status: "PENDING" }, "revoke").ok === true);
  // The owner list row carries the uid (the owner's eye can tell
  // two records of the same phone apart); the status surface and
  // cert payloads never do.
  check("device_uid: devices-list row carries a stored uid",
    GK.gkDeviceListItem("dev-30", {
      status: "ACTIVE", device_name: "Phone",
      device_uid: UID_A, package_name: PKG,
    }).device_uid === UID_A);
  check("device_uid: list row nulls an absent or malformed stored uid",
    GK.gkDeviceListItem("dev-31", {
      status: "ACTIVE", device_name: "Phone", package_name: PKG,
    }).device_uid === null &&
    GK.gkDeviceUidField({ device_uid: "not-a-uid" }).device_uid === null &&
    GK.gkDeviceUidField(null).device_uid === null);
  const statusSrc = src.slice(
    src.indexOf("async function gkHandleStatus("),
    src.indexOf("async function handleGatekeeper("));
  check("device_uid: status surface does not carry it",
    !statusSrc.includes("device_uid"));
}

// 12. In-app Gatekeeper owner view (the app legs: POST
//     /gatekeeper/app/devices, /gatekeeper/app/activate,
//     /gatekeeper/app/revoke). App-native legs — no CORS, no
//     owner tickets, no bearer tokens. Every call is the CALLER
//     device's key signature over gkAppAuthText (single-use
//     "sign" challenge, target bound into the signed text),
//     followed by the gkAuthenticatorDecision role gate: ACTIVE
//     + granted authenticator only, one error name for every
//     failure, so a PENDING caller can never self-activate.
{
  // Signed text — exact strings.
  check("app auth text: list carries an empty target segment",
    GK.gkAppAuthText("app-list", "caller-1", "", "chal-1") ===
    "gatekeeper/v1\napp-list\ncaller-1\n\nchal-1",
    GK.gkAppAuthText("app-list", "caller-1", "", "chal-1"));
  check("app auth text: action binds the target device id",
    GK.gkAppAuthText("app-activate", "caller-1", "target-1", "chal-1") ===
    "gatekeeper/v1\napp-activate\ncaller-1\ntarget-1\nchal-1" &&
    GK.gkAppAuthText("app-revoke", "caller-1", "target-1", "chal-1") ===
    "gatekeeper/v1\napp-revoke\ncaller-1\ntarget-1\nchal-1");
  check("app auth text: a captured signature cannot be retargeted",
    GK.gkAppAuthText("app-activate", "caller-1", "target-1", "chal-1") !==
    GK.gkAppAuthText("app-activate", "caller-1", "target-2", "chal-1") &&
    GK.gkAppAuthText("app-list", "caller-1", "", "chal-1") !==
    GK.gkAppAuthText("app-activate", "caller-1", "", "chal-1"));

  // Role-gate matrix — pure decision cases, one error name.
  const gateErr = (d) => GK.gkAuthenticatorDecision(d).error;
  check("app gate: ACTIVE + granted authenticator passes",
    GK.gkAuthenticatorDecision({
      status: "ACTIVE", requested_role: "authenticator",
      granted_role: "authenticator",
    }).ok === true);
  check("app gate: ACTIVE with no role is refused",
    gateErr({ status: "ACTIVE" }) === "authenticator_required" &&
    GK.gkAuthenticatorDecision({ status: "ACTIVE" }).ok === false);
  check("app gate: ACTIVE requested-but-not-granted is refused",
    gateErr({ status: "ACTIVE", requested_role: "authenticator" }) ===
    "authenticator_required");
  check("app gate: PENDING + requested is refused (no self-activation)",
    gateErr({ status: "PENDING", requested_role: "authenticator" }) ===
    "authenticator_required");
  check("app gate: REVOKED + previously granted is refused",
    gateErr({ status: "REVOKED", granted_role: "authenticator" }) ===
    "authenticator_required");
  check("app gate: missing device is refused with the same error",
    gateErr(null) === "authenticator_required" &&
    gateErr(undefined) === "authenticator_required");

  // List-shape parity: the app leg returns exactly the row
  // gkDeviceListItem shapes for the page leg — same field set.
  const fixture = {
    user_id: "andrew",
    device_name: "Galaxy S26 Ultra",
    public_key_pem: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
    attestation_level: "strongbox",
    attestation_verdict: "{\"ok\":true}",
    integrity_tier: "strong",
    status: "ACTIVE",
    created_at: "2026-12-17T22:00:00.000Z",
    last_seen_at: "2026-12-17T22:05:00.000Z",
    cert_expires_at: "2026-12-18T10:00:00.000Z",
    current_serial: "2026-000123",
    requested_role: "authenticator",
    granted_role: "authenticator",
    requester_email: "person@example.org",
    device_uid: "a".repeat(64),
    package_name: "com.andrewdhorowitz.me",
  };
  const row = GK.gkDeviceListItem("dev-uuid-1", fixture);
  check("app list: row field set matches the page leg's row exactly",
    JSON.stringify(Object.keys(row)) ===
    JSON.stringify(["device_id", "device_name", "status", "attestation_level",
      "integrity_tier", "created_at", "last_seen_at", "cert_expires_at",
      "current_serial", "requested_role", "granted_role", "requester_email",
      "device_uid", "app_set_id_hash", "sibling_count"]),
    JSON.stringify(Object.keys(row || {})));
  check("app list: row carries no key material or verdict JSON",
    !("public_key_pem" in row) && !("attestation_verdict" in row) &&
    !("user_id" in row) && !("package_name" in row));

  // Handler wiring — pinned structurally, in the established
  // style (the harness extracts pure code only).
  const appAuthSrc = src.slice(
    src.indexOf("async function gkAuthenticateAppDevice("),
    src.indexOf("async function gkHandleAppDevices("));
  const appListSrc = src.slice(
    src.indexOf("async function gkHandleAppDevices("),
    src.indexOf("async function gkHandleAppTransition("));
  const appTransitionSrc = src.slice(
    src.indexOf("async function gkHandleAppTransition("),
    src.indexOf("async function gkHandleSignCert("));
  const appSrc = appAuthSrc + appListSrc + appTransitionSrc;
  check("app legs: challenge is consumed before the caller is loaded",
    appAuthSrc.indexOf('gkConsumeChallenge(env, body.challenge_id, "sign")') >= 0 &&
    appAuthSrc.indexOf("gkConsumeChallenge") < appAuthSrc.indexOf("gkLoadDevice"));
  check("app legs: signature verifies over gkAppAuthText",
    appAuthSrc.includes("gkAppAuthText(action, body.device_id, target, body.challenge_id)") &&
    appAuthSrc.includes("gkVerifyDeviceSignature"));
  check("app legs: the role gate runs on every call, after signature verification",
    appAuthSrc.includes("gkAuthenticatorDecision(device)") &&
    appAuthSrc.indexOf("gkVerifyDeviceSignature") <
    appAuthSrc.indexOf("gkAuthenticatorDecision(device)"));
  check("app list: built like the page leg (same store read, shaping, sort) — since the panel amendment the VIEW shaping too: the latest check-in row rides each row",
    appListSrc.includes("gkListDeviceDocs(env)") &&
    appListSrc.includes("gkDeviceViewItem(") &&
    appListSrc.includes("gkSiblingCount(docs, d.id, d.fields)") &&
    appListSrc.includes("gkLatestCheckinByDevice(") &&
    appListSrc.includes("created_at") &&
    appListSrc.includes('gkAuthenticateAppDevice(env, body, "app-list", "")'));
  check("app actions: target is loaded and run through gkTransitionDecision",
    appTransitionSrc.includes("gkLoadDevice(env, targetDeviceId)") &&
    appTransitionSrc.includes("gkTransitionDecision(targetDevice, action)") &&
    appTransitionSrc.includes('"app-activate"') &&
    appTransitionSrc.includes('"app-revoke"'));
  check("app actions: audit actor is exactly authenticator:<caller_device_id>",
    appTransitionSrc.includes("const actor = `authenticator:${callerDeviceId}`;") &&
    appTransitionSrc.includes("actor,") &&
    appTransitionSrc.includes("GK_AUDIT_COLLECTION"));
  check("app actions: activation grant rides the transition patch, as the ticket leg",
    appTransitionSrc.includes('action === "activate" && transition.granted_role') &&
    appTransitionSrc.includes("transitionPatch.granted_role = transition.granted_role"));
  check("app activate: supersede runs with the same actor, response carries it",
    appTransitionSrc.includes("gkSupersedePrevious(") &&
    appTransitionSrc.includes("env, targetDeviceId, targetDevice, actor") &&
    appTransitionSrc.includes("response.superseded = superseded"));
  check("app legs: no owner ticket, no CORS, no bearer on any app leg",
    !appSrc.includes("OWNER_TICKET_CORS") &&
    !appSrc.includes("ownerTicket") &&
    !appSrc.includes("body.ticket") &&
    !appSrc.includes("Authorization"));
  const dispatchSrc = src.slice(
    src.indexOf("async function handleGatekeeper("),
    src.indexOf("// ---------- Owner one-time tickets"));
  check("app legs: dispatcher wires all three app paths to the app handlers",
    dispatchSrc.includes('path === "/gatekeeper/app/devices"') &&
    dispatchSrc.includes("gkHandleAppDevices(env, body)") &&
    dispatchSrc.includes('path === "/gatekeeper/app/activate"') &&
    dispatchSrc.includes('path === "/gatekeeper/app/revoke"') &&
    dispatchSrc.includes('gkHandleAppTransition(env, body, "activate")') &&
    dispatchSrc.includes('gkHandleAppTransition(env, body, "revoke")'));
  check("app legs: app paths are not owner legs (no preflight / CORS branch)",
    !dispatchSrc.slice(0, dispatchSrc.indexOf('path === "/gatekeeper/challenge"'))
      .includes('path === "/gatekeeper/app/'));
  const topSrc = src.slice(src.indexOf('path === "/gatekeeper/challenge"'));
  check("app legs: top-level path enumeration carries all three app paths",
    topSrc.includes('path === "/gatekeeper/app/devices"') &&
    topSrc.includes('path === "/gatekeeper/app/activate"') &&
    topSrc.includes('path === "/gatekeeper/app/revoke"'));
}

// 12b. Board 871 lineage filtration (assumption audit F10):
//     ANDROID_ID is per signing key + device + user, not
//     one-per-device — a legitimate signing-key change moves
//     the device_uid, and the pre-871 (package, uid) match
//     then never superseded the old ACTIVE record. Lineage
//     now requires package identity (same package, or the
//     same known-package family) PLUS a same-device signal
//     (same uid, or the same App Set ID group).
{
  const UID_A = "a".repeat(64);
  const UID_B = "b".repeat(64);
  const GRP = "c".repeat(64);
  const GRP2 = "d".repeat(64);
  const PKG = "com.andrewdhorowitz.me";
  check("lineage: identical packages are related; unrelated and missing are not",
    GK.gkPackagesRelated(PKG, PKG) === true &&
    GK.gkPackagesRelated(PKG, "com.example.other") === false &&
    GK.gkPackagesRelated(PKG, null) === false &&
    GK.gkPackagesRelated(null, null) === false);
  // The signing-key-change case: same package, same group,
  // DIFFERENT uid — the old record is a supersede candidate.
  const docs = [
    { id: "new-1", fields: { status: "PENDING", device_uid: UID_B, app_set_id_hash: GRP, package_name: PKG } },
    { id: "old-key", fields: { status: "ACTIVE", device_uid: UID_A, app_set_id_hash: GRP, package_name: PKG } },
    { id: "sib-app", fields: { status: "ACTIVE", device_uid: UID_A, app_set_id_hash: GRP, package_name: "com.example.other" } },
    { id: "other-group", fields: { status: "ACTIVE", device_uid: UID_A, app_set_id_hash: GRP2, package_name: PKG } },
    { id: "no-signal", fields: { status: "ACTIVE", package_name: PKG } },
  ];
  const activated = { status: "ACTIVE", device_uid: UID_B, app_set_id_hash: GRP, package_name: PKG };
  check("lineage: a signing-key change (new uid, same group, same app) supersedes the old ACTIVE record",
    JSON.stringify(GK.gkSupersedeCandidates(docs, "new-1", activated)) ===
    JSON.stringify(["old-key"]));
  check("lineage: a sibling app in the same group is never superseded (package filter)",
    !GK.gkSupersedeCandidates(docs, "new-1", activated).includes("sib-app"));
  check("lineage: a different group is a different device, even for the same app",
    !GK.gkSupersedeCandidates(docs, "new-1", activated).includes("other-group") &&
    GK.gkLineageMatch(activated, docs[3].fields) === false);
  check("lineage: no same-device signal, no match",
    GK.gkLineageMatch(activated, docs[4].fields) === false &&
    GK.gkLineageMatch(null, docs[1].fields) === false &&
    GK.gkLineageMatch(activated, null) === false);
  check("lineage: an activated record with only a group signal still supersedes its same-group old key",
    JSON.stringify(GK.gkSupersedeCandidates(docs, "new-1",
      { status: "ACTIVE", app_set_id_hash: GRP, package_name: PKG })) ===
    JSON.stringify(["old-key"]));
  check("siblings: group kinship counts when the uid has moved (signing-key change)",
    GK.gkSiblingCount(docs, "new-1", activated) === 2);
  check("siblings: a record with only a group hash has provable siblings",
    GK.gkSiblingCount(docs, "new-1", { app_set_id_hash: GRP, package_name: PKG }) === 2);
}

// 13. §5.1 sibling reporting (Andrew's ruling, Dec 17, 2026,
//     23:57 ET): records that share a device_uid are kin, and
//     the kinship is REPORTED wherever the records are shown —
//     both device-list legs carry sibling_count on every row,
//     /gatekeeper/status reports the caller's own sibling count.
//     Removal semantics are unchanged, and the
//     regression at the end pins them: revoking the ACTIVE
//     record ends the pairing (its status reports REVOKED, the
//     registry stops signing for it, paired apps stop passing)
//     and NEVER promotes a PENDING same-uid sibling — activation
//     is the only path to ACTIVE, and it is always the owner's
//     act; supersede happens only inside an activation.
{
  const UID_A = "a".repeat(64);
  const UID_B = "b".repeat(64);
  const PKG = "com.andrewdhorowitz.me";
  const docs = [
    { id: "self", fields: { status: "ACTIVE", device_uid: UID_A, package_name: PKG } },
    { id: "sib-pending", fields: { status: "PENDING", device_uid: UID_A, package_name: PKG } },
    { id: "sib-revoked", fields: { status: "REVOKED", device_uid: UID_A, package_name: PKG } },
    { id: "sib-other-app", fields: { status: "ACTIVE", device_uid: UID_A, package_name: "com.example.other" } },
    { id: "other-device", fields: { status: "ACTIVE", device_uid: UID_B, package_name: PKG } },
    { id: "no-uid", fields: { status: "ACTIVE", package_name: PKG } },
    { id: "bad-uid", fields: { status: "ACTIVE", device_uid: "not-a-uid", package_name: PKG } },
  ];
  check("siblings: every other record sharing the uid counts, whatever its status or app",
    GK.gkSiblingCount(docs, "self", docs[0].fields) === 3);
  check("siblings: the record itself never counts",
    GK.gkSiblingCount(docs, "sib-pending", docs[1].fields) === 3);
  check("siblings: a record with no uid has none",
    GK.gkSiblingCount(docs, "no-uid", docs[5].fields) === 0 &&
    GK.gkSiblingCount(docs, "x", {}) === 0 &&
    GK.gkSiblingCount(docs, "x", null) === 0);
  check("siblings: a malformed stored uid never matches anything",
    GK.gkSiblingCount(docs, "bad-uid", docs[6].fields) === 0);
  check("siblings: a lone record with a uid counts 0, as do empty/absent doc sets",
    GK.gkSiblingCount([docs[4]], "other-device", docs[4].fields) === 0 &&
    GK.gkSiblingCount([], "self", docs[0].fields) === 0 &&
    GK.gkSiblingCount(null, "self", docs[0].fields) === 0);
  check("siblings: list row carries the count the caller computed",
    GK.gkDeviceListItem("self", { status: "ACTIVE", device_uid: UID_A }, 3).sibling_count === 3);
  check("siblings: list row defaults the count to 0 and shapes garbage to 0",
    GK.gkDeviceListItem("self", { status: "ACTIVE", device_uid: UID_A }).sibling_count === 0 &&
    GK.gkDeviceListItem("self", { status: "ACTIVE" }, -1).sibling_count === 0 &&
    GK.gkDeviceListItem("self", { status: "ACTIVE" }, 1.5).sibling_count === 0 &&
    GK.gkDeviceListItem("self", { status: "ACTIVE" }, "2").sibling_count === 0);
  const pageListSrc = src.slice(
    src.indexOf("async function gkHandleDevices("),
    src.indexOf("async function gkAuthenticateAppDevice("));
  const appListSrc = src.slice(
    src.indexOf("async function gkHandleAppDevices("),
    src.indexOf("async function gkHandleAppTransition("));
  check("siblings: both list legs pass the computed count into the row (both through the devices view item, which forwards it to the registry shaping)",
    pageListSrc.includes("gkDeviceViewItem(") &&
    pageListSrc.includes("gkSiblingCount(docs, d.id, d.fields)") &&
    appListSrc.includes("gkDeviceViewItem(") &&
    appListSrc.includes("gkSiblingCount(docs, d.id, d.fields)"));
  const statusSrc = src.slice(
    src.indexOf("async function gkHandleStatus("),
    src.indexOf("async function handleGatekeeper("));
  check("siblings: status no longer computes or returns a count (removed Dec 25, 2026)",
    !statusSrc.includes("siblings") &&
    !statusSrc.includes("gkSiblingCount") &&
    statusSrc.includes("status: device.status"));
  check("siblings: status still carries no uid",
    !statusSrc.includes("device_uid"));

  // The no-auto-promotion regression. Two records, one device:
  // an ACTIVE pairing and its PENDING sibling. Revoking the
  // ACTIVE record is a transition on that record alone.
  const active = { status: "ACTIVE", attestation_verdict: OKV, device_uid: UID_A, package_name: PKG };
  const pending = { status: "PENDING", attestation_verdict: OKV, device_uid: UID_A, package_name: PKG };
  const revoke = GK.gkTransitionDecision(active, "revoke");
  check("no-promotion: revoking the ACTIVE record is a plain revoke to REVOKED, grant untouched",
    revoke.ok === true && revoke.toStatus === "REVOKED" && !("granted_role" in revoke));
  const afterRevoke = { ...active, status: revoke.toStatus };
  check("no-promotion: the revoked device reports REVOKED and the registry stops signing for it",
    afterRevoke.status === "REVOKED" &&
    GK.gkSignCertDecision(afterRevoke).error === "device_revoked");
  check("no-promotion: the PENDING sibling is untouched — still PENDING, still cannot sign",
    pending.status === "PENDING" &&
    GK.gkSignCertDecision(pending).error === "device_pending");
  check("no-promotion: the sibling's only path to ACTIVE is its own owner activation",
    GK.gkTransitionDecision(pending, "activate").toStatus === "ACTIVE");
  const transitionSrc = src.slice(
    src.indexOf("async function gkHandleTransition("),
    src.indexOf("async function gkListDeviceDocs("));
  const appTransitionSrc = src.slice(
    src.indexOf("async function gkHandleAppTransition("),
    src.indexOf("async function gkHandleSignCert("));
  check("no-promotion: in both transition handlers the supersede sweep sits inside activate only",
    transitionSrc.includes('if (action === "activate") {\n    superseded = await gkSupersedePrevious(') &&
    appTransitionSrc.includes('if (action === "activate") {\n    superseded = await gkSupersedePrevious('));
}

// 14. App-leg same-device scope (Andrew's ruling, Dec 18,
//     2026, 00:20 ET): "Its me should filter only to its old
//     keys and new key. And for same device. Not for other
//     devices." The app legs manage ONLY the caller's own
//     device lineage — the records sharing its device_uid.
//     The app list returns exactly that lineage; app activate
//     / revoke refuse an out-of-scope target with the SAME
//     device_unknown a nonexistent target gets, so the caller
//     learns nothing about other devices. The role gate is
//     unchanged, and the web owner page legs stay unscoped —
//     the full list lives on the browser surface alone.
{
  const UID_A = "a".repeat(64);
  const UID_B = "b".repeat(64);
  const PKG = "com.andrewdhorowitz.me";
  const caller = {
    status: "ACTIVE", granted_role: "authenticator",
    device_uid: UID_A, package_name: PKG,
  };
  const docs = [
    { id: "old-active", fields: { status: "ACTIVE", device_uid: UID_A, package_name: PKG } },
    { id: "old-key", fields: { status: "REVOKED", device_uid: UID_A, package_name: PKG } },
    { id: "new-key", fields: { ...caller } },
    { id: "pending-key", fields: {
      status: "PENDING", attestation_verdict: OKV, device_uid: UID_A,
      package_name: PKG, requested_role: "authenticator",
    } },
    { id: "other-pending", fields: {
      status: "PENDING", attestation_verdict: OKV, device_uid: UID_B, package_name: PKG,
    } },
    { id: "other-active", fields: { status: "ACTIVE", device_uid: UID_B, package_name: PKG } },
  ];
  const inScope = (c, cid, d) => GK.gkAppScopeIncludes(c, cid, d.id, d.fields);
  check("app scope: the app list filter keeps the caller's whole lineage — old keys and the current key",
    JSON.stringify(docs.filter((d) => inScope(caller, "new-key", d)).map((d) => d.id)) ===
    JSON.stringify(["old-active", "old-key", "new-key", "pending-key"]));
  check("app scope: the scope is status-blind — a same-device PENDING key awaiting activation is in the list",
    docs.filter((d) => inScope(caller, "new-key", d))
      .some((d) => d.id === "pending-key" && d.fields.status === "PENDING") &&
    JSON.stringify(
      docs.filter((d) => inScope(caller, "new-key", d)).map((d) => d.fields.status)) ===
    JSON.stringify(["ACTIVE", "REVOKED", "ACTIVE", "PENDING"]));
  check("app scope: the caller's own record is in scope by id, whatever its stored fields",
    GK.gkAppScopeIncludes(caller, "new-key", "new-key", {}) === true &&
    GK.gkAppScopeIncludes(caller, "new-key", "new-key", null) === true &&
    GK.gkAppScopeIncludes(caller, "new-key", "", docs[0].fields) === false);
  const uidLessCaller = { status: "ACTIVE", granted_role: "authenticator", package_name: PKG };
  const uidLessDocs = [
    { id: "solo", fields: { status: "ACTIVE", package_name: PKG } },
    { id: "solo-2", fields: { status: "ACTIVE", package_name: PKG } },
    { id: "other-device", fields: { status: "ACTIVE", device_uid: UID_B, package_name: PKG } },
  ];
  check("app scope: a uid-less caller sees exactly its own record and nothing else",
    JSON.stringify(uidLessDocs.filter((d) => inScope(uidLessCaller, "solo", d)).map((d) => d.id)) ===
    JSON.stringify(["solo"]));
  check("app scope: a malformed caller uid proves no lineage — self by id only",
    GK.gkAppScopeIncludes({ device_uid: "not-a-uid" }, "self", "sib", { device_uid: "not-a-uid" }) === false &&
    GK.gkAppScopeIncludes({ device_uid: "not-a-uid" }, "self", "self", { device_uid: "not-a-uid" }) === true &&
    GK.gkAppScopeIncludes(null, "self", "sib", { device_uid: UID_A }) === false);

  // The gate composes BEFORE the scope (Andrew's refinement,
  // Dec 18, 2026, 00:23 ET): the list serves ONLY
  // authenticator-approved callers — ACTIVE + granted
  // authenticator, enforced on every call. No role, no list
  // at all, not even the caller's own record.
  check("app scope: a non-authenticator ACTIVE caller is refused at the gate — authenticator_required, no list",
    GK.gkAuthenticatorDecision({ status: "ACTIVE", device_uid: UID_A }).ok === false &&
    GK.gkAuthenticatorDecision({ status: "ACTIVE", device_uid: UID_A }).error ===
    "authenticator_required" &&
    GK.gkAuthenticatorDecision({
      status: "ACTIVE", requested_role: "authenticator", device_uid: UID_A,
    }).error === "authenticator_required");
  check("app scope: gate first, then scope — an authenticator caller passes the gate and gets exactly its linked records",
    GK.gkAuthenticatorDecision(caller).ok === true &&
    JSON.stringify(docs.filter((d) => inScope(caller, "new-key", d)).map((d) => d.id)) ===
    JSON.stringify(["old-active", "old-key", "new-key", "pending-key"]));

  // The handler's composition, mirrored: an out-of-scope
  // target is nulled, and the decision over null is the
  // nonexistent-target answer for BOTH actions.
  const scopedTarget = (c, cid, tid, t) =>
    GK.gkAppScopeIncludes(c, cid, tid, t) ? t : null;
  check("app scope: cross-device activate is refused exactly like a nonexistent target",
    JSON.stringify(GK.gkTransitionDecision(
      scopedTarget(caller, "new-key", "other-pending", docs[4].fields), "activate")) ===
    JSON.stringify(GK.gkTransitionDecision(null, "activate")) &&
    GK.gkTransitionDecision(null, "activate").error === "device_unknown");
  check("app scope: cross-device revoke is refused exactly like a nonexistent target",
    JSON.stringify(GK.gkTransitionDecision(
      scopedTarget(caller, "new-key", "other-active", docs[5].fields), "revoke")) ===
    JSON.stringify(GK.gkTransitionDecision(null, "revoke")) &&
    GK.gkTransitionDecision(null, "revoke").error === "device_unknown");
  check("app scope: same-device activate still grants the requested role in the transition",
    GK.gkAppScopeIncludes(caller, "new-key", "pending-key", docs[3].fields) === true &&
    GK.gkTransitionDecision(docs[3].fields, "activate").ok === true &&
    GK.gkTransitionDecision(docs[3].fields, "activate").granted_role === "authenticator");
  check("app scope: same-device activation supersedes every other ACTIVE record of the device, never another device's",
    JSON.stringify(GK.gkSupersedeCandidates(docs, "pending-key", docs[3].fields)) ===
    JSON.stringify(["old-active", "new-key"]));

  // Handler wiring — pinned structurally, in the established
  // style. The page legs must NOT gain the scope: the full
  // list stays on the web owner page.
  const appListSrc = src.slice(
    src.indexOf("async function gkHandleAppDevices("),
    src.indexOf("async function gkHandleAppTransition("));
  const appTransitionSrc = src.slice(
    src.indexOf("async function gkHandleAppTransition("),
    src.indexOf("async function gkHandleSignCert("));
  const pageListSrc = src.slice(
    src.indexOf("async function gkHandleDevices("),
    src.indexOf("async function gkAuthenticateAppDevice("));
  const ticketTransitionSrc = src.slice(
    src.indexOf("async function gkHandleTransition("),
    src.indexOf("async function gkListDeviceDocs("));
  check("app scope: the app list filters every row through the scope",
    appListSrc.includes("gkAppScopeIncludes(auth.device, body.device_id, d.id, d.fields)"));
  check("app scope: the gate runs before any list exists — auth, its error return, then the store read, then the scope",
    appListSrc.indexOf("gkAuthenticateAppDevice") <
    appListSrc.indexOf("if (auth.error) return") &&
    appListSrc.indexOf("if (auth.error) return") <
    appListSrc.indexOf("gkListDeviceDocs(env)") &&
    appListSrc.indexOf("gkListDeviceDocs(env)") <
    appListSrc.indexOf("gkAppScopeIncludes"));
  check("app scope: the linked list is computed live at request time — a fresh store read on the call itself",
    appListSrc.includes("const docs = await gkListDeviceDocs(env);") &&
    !appListSrc.includes("cache"));
  check("app scope: the app transition nulls an out-of-scope target before the decision",
    appTransitionSrc.includes("gkAppScopeIncludes(auth.device, callerDeviceId, targetDeviceId, targetDevice)") &&
    appTransitionSrc.includes("targetDevice = null") &&
    appTransitionSrc.indexOf("targetDevice = null") <
    appTransitionSrc.indexOf("gkTransitionDecision(targetDevice, action)"));
  check("app scope: the web owner page legs stay unscoped — no scope filter on either",
    !pageListSrc.includes("gkAppScopeIncludes") &&
    !ticketTransitionSrc.includes("gkAppScopeIncludes"));
}

// 13. Board 877 composite device fingerprint (Andrew's
//     rulings, Dec 18, 2026 — SPEC §14.3–14.5): enroll also
//     carries app_set_id_hash — the SHA-256 hex of the device's
//     App Set ID, hashed on the phone (the raw id never leaves
//     it) — naming the DEVICE GROUP, where device_uid names
//     the app instance. The app legs' scope becomes the group
//     (§14.5: It's Me is shown only what is destined for its
//     device): same group + different uid = a sibling app on
//     the same device (linked, never a supersede candidate);
//     a different group is out even when the uid matches; a
//     missing hash on either side is UNKNOWN, never a
//     mismatch, and the pre-877 uid rule decides.
{
  const UID_A = "a".repeat(64);
  const UID_B = "b".repeat(64);
  const GRP_1 = "c".repeat(64);
  const GRP_2 = "d".repeat(64);
  const PKG = "com.andrewdhorowitz.me";
  check("app_set_id_hash: a 64-char lowercase hex string is kept",
    GK.gkAppSetIdHash(GRP_1) === GRP_1);
  check("app_set_id_hash: anything else drops silently to null",
    GK.gkAppSetIdHash(undefined) === null &&
    GK.gkAppSetIdHash(null) === null &&
    GK.gkAppSetIdHash(42) === null &&
    GK.gkAppSetIdHash("C".repeat(64)) === null &&
    GK.gkAppSetIdHash("c".repeat(63)) === null &&
    GK.gkAppSetIdHash("z".repeat(64)) === null);
  check("group: both hashes present decide membership — equal is in, different is out",
    GK.gkSameDeviceGroup({ app_set_id_hash: GRP_1 }, { app_set_id_hash: GRP_1 }) === true &&
    GK.gkSameDeviceGroup({ app_set_id_hash: GRP_1 }, { app_set_id_hash: GRP_2 }) === false);
  check("group: a missing or malformed hash on either side is unknown, never a mismatch",
    GK.gkSameDeviceGroup({ app_set_id_hash: GRP_1 }, {}) === null &&
    GK.gkSameDeviceGroup({}, { app_set_id_hash: GRP_1 }) === null &&
    GK.gkSameDeviceGroup({}, {}) === null &&
    GK.gkSameDeviceGroup(null, { app_set_id_hash: GRP_1 }) === null &&
    GK.gkSameDeviceGroup({ app_set_id_hash: "bad" }, { app_set_id_hash: GRP_1 }) === null);
  const caller = {
    status: "ACTIVE", granted_role: "authenticator",
    device_uid: UID_A, app_set_id_hash: GRP_1, package_name: PKG,
  };
  check("app scope: a sibling app in the caller's group (same group, different uid) is in scope",
    GK.gkAppScopeIncludes(caller, "me", "sibling-app", {
      status: "PENDING", device_uid: UID_B, app_set_id_hash: GRP_1,
      package_name: "com.example.sibling",
    }) === true);
  check("app scope: a different group is out of scope even when the uid matches",
    GK.gkAppScopeIncludes(caller, "me", "foreign", {
      status: "PENDING", device_uid: UID_A, app_set_id_hash: GRP_2,
      package_name: PKG,
    }) === false);
  check("app scope: unknown group falls back to the uid — legacy records keep their pre-877 scope",
    GK.gkAppScopeIncludes(caller, "me", "legacy", {
      status: "ACTIVE", device_uid: UID_A, package_name: PKG,
    }) === true &&
    GK.gkAppScopeIncludes(
      { status: "ACTIVE", device_uid: UID_A, package_name: PKG }, "me", "new", {
        status: "PENDING", device_uid: UID_A, app_set_id_hash: GRP_1,
        package_name: PKG,
      }) === true);
  check("app scope: unknown group and a different uid is out of scope",
    GK.gkAppScopeIncludes(caller, "me", "legacy-other", {
      status: "ACTIVE", device_uid: UID_B, package_name: PKG,
    }) === false);
  check("supersede: an in-group sibling app is never a supersede candidate",
    JSON.stringify(GK.gkSupersedeCandidates([
      { id: "sib", fields: {
        status: "ACTIVE", device_uid: UID_B, app_set_id_hash: GRP_1,
        package_name: "com.example.sibling",
      } },
      { id: "old", fields: {
        status: "ACTIVE", device_uid: UID_A, app_set_id_hash: GRP_1,
        package_name: PKG,
      } },
    ], "new", {
      status: "ACTIVE", device_uid: UID_A, app_set_id_hash: GRP_1,
      package_name: PKG,
    })) === JSON.stringify(["old"]));
  const enrollSrc = src.slice(
    src.indexOf("async function gkHandleEnroll("),
    src.indexOf("async function gkHandleTransition("));
  check("app_set_id_hash: enroll validates and stores it",
    enrollSrc.includes("const appSetIdHash = gkAppSetIdHash(body.app_set_id_hash);") &&
    enrollSrc.includes("app_set_id_hash: appSetIdHash"));
  check("first-class fields (§14.6): the package rides as its own field, never inside the integrity verdict blob",
    enrollSrc.includes("package_name: gate.packageName") &&
    !enrollSrc.slice(
      enrollSrc.indexOf("integrity_verdict: JSON.stringify({"),
      enrollSrc.indexOf("}),", enrollSrc.indexOf("integrity_verdict: JSON.stringify({"))
    ).includes("package_name"));
  check("app_set_id_hash: devices-list row carries a stored group hash, null when absent",
    GK.gkDeviceListItem("dev-40", {
      status: "ACTIVE", device_name: "Phone", app_set_id_hash: GRP_1,
    }).app_set_id_hash === GRP_1 &&
    GK.gkDeviceListItem("dev-41", {
      status: "ACTIVE", device_name: "Phone",
    }).app_set_id_hash === null &&
    GK.gkAppSetIdHashField({ app_set_id_hash: "not-a-hash" }).app_set_id_hash === null &&
    GK.gkAppSetIdHashField(null).app_set_id_hash === null);
  const statusSrc = src.slice(
    src.indexOf("async function gkHandleStatus("),
    src.indexOf("async function handleGatekeeper("));
  check("app_set_id_hash: status surface does not carry it",
    !statusSrc.includes("app_set_id_hash"));
}

// ---------- §14.9 check-in transport (board 888) ----------
{
  const W = GK.GK_CHECKIN_WINDOW_MS;
  const T0 = Date.parse("2026-12-18T17:00:00.000Z");
  const iso = (ms) => new Date(ms).toISOString();
  const rand = (seed) => Array.from({ length: 10 }, (_, i) => (seed + i * 37) % 256);

  // Time-based GUIDs: shape, embedded time, ordering.
  const g1 = GK.gkTimeGuid(T0, rand(3));
  const g2 = GK.gkTimeGuid(T0 + 1000, rand(200));
  check("§14.9 guid: UUIDv7 shape",
    /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(g1), g1);
  check("§14.9 guid: creation time rides inside the ID",
    GK.gkTimeGuidMs(g1) === T0 && GK.gkTimeGuidMs(g2) === T0 + 1000);
  check("§14.9 guid: IDs sort in creation order", g1 < g2);
  check("§14.9 guid: same-ms IDs differ by their random bits",
    GK.gkTimeGuid(T0, rand(3)) !== GK.gkTimeGuid(T0, rand(90)));
  check("§14.9 guid: a non-v7 string has no embedded time",
    GK.gkTimeGuidMs("not-a-guid") === null && GK.gkTimeGuidMs(null) === null);

  // Freshness at read time (stored real time + window vs now).
  check("§14.9 fresh: inside the window is fresh",
    GK.gkCheckinFresh(iso(T0), T0 + W - 1, W) === true);
  check("§14.9 fresh: exactly at the boundary is NOT fresh",
    GK.gkCheckinFresh(iso(T0), T0 + W, W) === false);
  check("§14.9 fresh: the never-authorized epoch reads expired",
    GK.gkCheckinFresh(GK.GK_CHECKIN_EXPIRED_ISO, T0, W) === false);
  check("§14.9 fresh: an absent or unparseable time is never fresh",
    GK.gkCheckinFresh(null, T0, W) === false && GK.gkCheckinFresh("junk", T0, W) === false);
  check("§14.9 window: the default is 12 hours", W === 12 * 3600 * 1000);
  check("§14.9 lease: NO compiled lease exists anymore — the constant is not exported; the window stands alone (simplified model, Dec 25, 2026)",
    !("GK_SIBLING_LEASE_MS" in GK) &&
    GK.GK_CHECKIN_WINDOW_MS === 12 * 3600 * 1000);
  check("§14.9 fcm: the inline budget sits under the 4 KB FCM cap",
    GK.GK_CHECKIN_FCM_INLINE_MAX < 4096);

  // Section swap: current moves to old, new takes its place.
  const s1 = GK.gkSectionSwap(null, g1, iso(T0));
  check("§14.9 swap: a first entry lands current with empty old",
    s1.current_guid === g1 && s1.current_ts === iso(T0) &&
    s1.old_guid === null && s1.old_ts === null);
  const s2 = GK.gkSectionSwap(
    { current_guid: s1.current_guid, current_ts: s1.current_ts }, g2, iso(T0 + 5));
  check("§14.9 swap: the previous pair moves into the old columns (moved, not revoked)",
    s2.current_guid === g2 && s2.old_guid === g1 && s2.old_ts === iso(T0));

  // Dedupe on the request GUID, current or just-swapped-out.
  const rec = { pend_current_guid: g2, pend_old_guid: g1 };
  check("§14.9 dedupe: the current pending GUID is a duplicate",
    GK.gkCheckinIsDuplicate(rec, g2) === true);
  check("§14.9 dedupe: the just-swapped-out GUID is a duplicate",
    GK.gkCheckinIsDuplicate(rec, g1) === true);
  check("§14.9 dedupe: a fresh GUID is not, and no record is never a duplicate",
    GK.gkCheckinIsDuplicate(rec, GK.gkTimeGuid(T0 + 9, rand(55))) === false &&
    GK.gkCheckinIsDuplicate(null, g1) === false &&
    GK.gkCheckinIsDuplicate(rec, "") === false);

  // Record key material: the identity triple, trimmed.
  check("§14.9 record key: package | app-set hash | signing-key fingerprint, trimmed",
    GK.gkCheckinRecordKeyMaterial(" com.example.app ", " ab12 ", " ff00 ") ===
      "com.example.app|ab12|ff00");
  check("§14.9 record key: missing parts are empty segments, never a crash",
    GK.gkCheckinRecordKeyMaterial(null, undefined, "") === "||");

  // The revision's row protocol (Andrew, Dec 22, 2026,
  // 02:59 ET): every check-in writes a NEW pending record.
  // SIMPLIFIED (Andrew, Dec 25, 2026): the presented code
  // is recorded on the record, never validated; the
  // master snapshot's freshness (<= window) is the only
  // test for a non-master; It's Me's status alone gates.
  const rowOf = (over) => GK.gkCheckinRowNormalize("row-1", {
    sender_guid: "row-1", package_name: "com.example.app",
    app_set_id: "grp-1", android_id: "uid-1",
    pending_datetime: iso(T0), device_name: "Pixel", email: "a@b.c",
    serial: "ser-1", other_ids: { device_id: "dev-1" },
    auth_guid: g1, auth_guid_ts: iso(T0), is_master: false,
    state: "approved", ...over,
  });
  check("§14.9 revision record: a stored row normalizes to the revision shape (auth_guid + ts, is_master false)",
    rowOf({}).auth_guid === g1 && rowOf({}).auth_guid_ts === iso(T0) &&
    rowOf({}).is_master === false && rowOf({}).sender_guid === "row-1" &&
    rowOf({}).app_set_id === "grp-1" && rowOf({}).android_id === "uid-1");
  check("§14.9 revision record: a legacy per-instance row normalizes through its aliases (auth_current_guid, device_uid, app_set_id_hash)",
    (() => { const r = GK.gkCheckinRowNormalize("legacy-1", {
      package_name: "com.example.app", app_set_id_hash: "grp-9",
      device_uid: "uid-9", pend_current_ts: iso(T0),
      auth_current_guid: g2, auth_current_ts: iso(T0) });
      return r.auth_guid === g2 && r.app_set_id === "grp-9" &&
        r.android_id === "uid-9" && r.pending_datetime === iso(T0) &&
        r.is_master === false; })());
  check("§14.9 revision record: It's Me's package normalizes to is_master true",
    GK.gkCheckinRowNormalize("m-1", { package_name: GK.GK_PLAY_PACKAGE }).is_master === true &&
    GK.gkCheckinRowNormalize("m-2", { package_name: "com.example.app", is_master: true }).is_master === true);
  const builtRow = GK.gkCheckinNewRow({
    senderGuid: "req-new", packageName: "com.example.app", deviceId: "dev-1",
    androidId: "uid-1", appSetId: "grp-1", pendingDatetime: iso(T0),
    deviceName: "Pixel", email: "a@b.c", serial: "ser-1",
    otherIds: { device_id: "dev-1" }, isMaster: false,
    escalationTrigger: "first_time", fcmToken: "tok-1", nowMs: T0,
  });
  check("§14.9 revision record: a new check-in row is pending with auth_guid NULL and the revision fields",
    builtRow.sender_guid === "req-new" && builtRow.auth_guid === null &&
    builtRow.auth_guid_ts === null && builtRow.is_master === false &&
    builtRow.pending_datetime === iso(T0) && builtRow.state === "pending authorization" &&
    builtRow.app_set_id === "grp-1" && builtRow.android_id === "uid-1" &&
    builtRow.serial === "ser-1" && builtRow.other_ids.device_id === "dev-1");
  check("§14.9 revision record: It's Me's new row is_master true",
    GK.gkCheckinNewRow({ senderGuid: "req-m", packageName: GK.GK_PLAY_PACKAGE,
      isMaster: true, pendingDatetime: iso(T0), nowMs: T0 }).is_master === true);
  // Master snapshot: latest master row holding an auth_guid.
  const masterRow = (over) => GK.gkCheckinRowNormalize("m-1", {
    package_name: GK.GK_PLAY_PACKAGE, app_set_id: "grp-1",
    android_id: "uid-master", auth_guid: "master-code",
    auth_guid_ts: iso(T0), is_master: true, state: "approved", ...over });
  check("§14.9 revision master: the snapshot takes the master row's auth_guid + its issue time for the group",
    GK.gkCheckinMasterSnapshot([rowOf({}), masterRow({})], "grp-1").authGuid === "master-code" &&
    GK.gkCheckinMasterSnapshot([masterRow({})], "grp-1").authTs === iso(T0));
  check("§14.9 revision master: no master row, a master without auth_guid, and another group's master all snapshot to null",
    GK.gkCheckinMasterSnapshot([rowOf({})], "grp-1") === null &&
    GK.gkCheckinMasterSnapshot([masterRow({ auth_guid: null })], "grp-1") === null &&
    GK.gkCheckinMasterSnapshot([masterRow({ app_set_id: "grp-2" })], "grp-1") === null);
  // Dead-row exclusion (Andrew, Dec 22, 2026,
  // app_set_id_missing ruling): a row in a terminal state
  // can never anchor a group, never match, and never be
  // completed — enforced in the snapshot/matcher/verdict
  // functions themselves, not by convention.
  check("§14.9 dead rows: a DENIED or REVOKED master row is excluded from the master snapshot even holding a fresh auth_guid",
    GK.gkCheckinMasterSnapshot([masterRow({ state: "denied" })], "grp-1") === null &&
    GK.gkCheckinMasterSnapshot([masterRow({ state: "revoked" })], "grp-1") === null);
  check("§14.9 simplified: the presented code is RECORDED on the new row verbatim (last_presented_code) — recording is all that ever happens to it",
    GK.gkCheckinNewRow({ senderGuid: "req-code", presentedCode: g1, nowMs: T0 })
      .last_presented_code === g1 &&
    GK.gkCheckinNewRow({ senderGuid: "req-none", nowMs: T0 })
      .last_presented_code === null);
  check("§14.9 dead rows: the shared verdict decision refuses a denied-at-birth record for approve AND deny — not_pending_authorization",
    GK.gkCheckinVerdictDecision({ verdict: "approve", record: { state: "denied", approval_request_id: "r1" }, requestId: "r1" }).error === "not_pending_authorization" &&
    GK.gkCheckinVerdictDecision({ verdict: "deny", record: { state: "denied", approval_request_id: "r1" }, requestId: "r1" }).error === "not_pending_authorization");
  // GUID/datetime rule (Andrew, Dec 22, 2026, 03:19 ET):
  // freshness is judged ONLY from the paired datetime
  // (auth_guid_ts), never from the GUID's embedded ordering.
  const newerGuidOldTs = GK.gkTimeGuid(T0 + W + 60 * 1000, rand(11));
  const olderGuidFreshTs = GK.gkTimeGuid(T0 - 60 * 1000, rand(77));
  check("§14.9 guid-datetime: a master auth_guid NEWER by GUID ordering but with an issued-at datetime >12h old reads STALE (no completion; the non-master's verdict is master_stale, delivered by the answer leg's push — simplified model, Dec 25, 2026)",
    (() => { const rows = [rowOf({}),
        masterRow({ auth_guid: newerGuidOldTs, auth_guid_ts: iso(T0) })];
      const d = GK.gkCheckinRowDecision({
        master: GK.gkCheckinMasterSnapshot(rows, "grp-1"),
        liveMasterExists: true,
        nowMs: T0 + W + 1, windowMs: W });
      return d.complete === false && d.reason === "master_stale" &&
        d.masterFresh === false && d.verdictPush === true; })());
  check("§14.9 guid-datetime: a master auth_guid OLDER by GUID ordering but with a FRESH issued-at datetime reads FRESH (completes)",
    (() => { const rows = [rowOf({}),
        masterRow({ auth_guid: olderGuidFreshTs, auth_guid_ts: iso(T0 + W) })];
      const d = GK.gkCheckinRowDecision({
        master: GK.gkCheckinMasterSnapshot(rows, "grp-1"),
        liveMasterExists: true,
        nowMs: T0 + W + 1000, windowMs: W });
      return d.complete === true && d.masterFresh === true &&
        d.reason === "master_freshness"; })());
  check("§14.9 guid-datetime: a master auth_guid with NO paired auth_guid_ts is never fresh — no fallback to pending_datetime, however fresh that looks",
    (() => { const rows = [rowOf({}),
        masterRow({ auth_guid: newerGuidOldTs, auth_guid_ts: null,
          pending_datetime: iso(T0 + W + 1000) })];
      const snap = GK.gkCheckinMasterSnapshot(rows, "grp-1");
      const d = GK.gkCheckinRowDecision({ master: snap,
        liveMasterExists: true,
        nowMs: T0 + W + 1000, windowMs: W });
      return !!snap && !snap.authTs && d.complete === false &&
        d.reason === "master_stale"; })());
  check("§14.9 guid-datetime: the snapshot picks the master row with the freshest auth_guid_ts even when another row's auth_guid AND sender_guid both order newer",
    (() => { const stale = GK.gkCheckinRowNormalize("m-stale", {
        package_name: GK.GK_PLAY_PACKAGE, app_set_id: "grp-1",
        android_id: "uid-master", sender_guid: newerGuidOldTs,
        auth_guid: newerGuidOldTs, auth_guid_ts: iso(T0), is_master: true });
      const fresh = GK.gkCheckinRowNormalize("m-fresh", {
        package_name: GK.GK_PLAY_PACKAGE, app_set_id: "grp-1",
        android_id: "uid-master", sender_guid: olderGuidFreshTs,
        auth_guid: olderGuidFreshTs, auth_guid_ts: iso(T0 + W), is_master: true });
      const snap = GK.gkCheckinMasterSnapshot([stale, fresh], "grp-1");
      return !!snap && snap.rowId === "m-fresh" && snap.authTs === iso(T0 + W); })());
  // sender_guid exemption (same rule): a pure identifier —
  // no paired datetime is stored or required for it, and no
  // time math is ever performed on it.
  check("§14.9 sender_guid exempt: a new row stores sender_guid verbatim (even a non-time-sortable one) and carries NO sender_guid datetime field",
    !("sender_guid_ts" in builtRow) && !("sender_ts" in builtRow) &&
    GK.gkCheckinNewRow({ senderGuid: "plain-request-id", nowMs: T0 })
      .sender_guid === "plain-request-id");
  check("§14.9 sender_guid exempt: the master decision is INVARIANT to sender_guid — swapping in sender GUIDs with far-past / far-future embedded times changes nothing",
    (() => { const mk = (sg) => [rowOf({}),
        masterRow({ sender_guid: sg, auth_guid: "master-code",
          auth_guid_ts: iso(T0) })];
      const past = GK.gkCheckinRowDecision({
        master: GK.gkCheckinMasterSnapshot(mk(GK.gkTimeGuid(T0 - 10 * W, rand(5))), "grp-1"),
        liveMasterExists: true,
        nowMs: T0 + 1000, windowMs: W });
      const future = GK.gkCheckinRowDecision({
        master: GK.gkCheckinMasterSnapshot(mk(GK.gkTimeGuid(T0 + 10 * W, rand(6))), "grp-1"),
        liveMasterExists: true,
        nowMs: T0 + 1000, windowMs: W });
      return past.complete === future.complete && past.complete === true &&
        past.masterFresh === future.masterFresh; })());
  // Configurable window (Andrew, Dec 22, 2026, 03:20 ET):
  // the decision compares (now − master auth datetime)
  // against the window it is GIVEN — the default is 12h
  // (GK_CHECKIN_WINDOW_MS), and the glue supplies the
  // GK_CHECKIN_WINDOW_HOURS config value instead when set.
  check("§14.9 window config: a 1-hour-old master auth reads FRESH under the 12h default but STALE under a configured 30-minute window (under the 30-minute window the non-master's verdict is master_stale — the window is the only clock, Dec 25, 2026)",
    (() => { const rows = [rowOf({}),
        masterRow({ auth_guid_ts: iso(T0 + W - 3600 * 1000) })];
      const master = GK.gkCheckinMasterSnapshot(rows, "grp-1");
      const at = { master, liveMasterExists: true, nowMs: T0 + W };
      return GK.gkCheckinRowDecision({ ...at, windowMs: W }).complete === true &&
        GK.gkCheckinRowDecision({ ...at, windowMs: 30 * 60 * 1000 }).complete === false &&
        GK.gkCheckinRowDecision({ ...at, windowMs: 30 * 60 * 1000 }).reason === "master_stale"; })());
  // The owner test posture (Dec 23, 2026): fail as
  // unauthenticated. The mark is a pure function of the
  // device record's flag + status — and it is NOT
  // revocation: the reason is its own token (never
  // device_revoked), and the record's status never moves.
  check("test posture: ACTIVE record with the flag set is marked test_fail_unauthenticated",
    GK.gkCheckinTestFailMark({ status: "ACTIVE", test_fail_unauthenticated: true }) ===
      GK.GK_TEST_FAIL_UNAUTHENTICATED_REASON &&
    GK.GK_TEST_FAIL_UNAUTHENTICATED_REASON === "test_fail_unauthenticated" &&
    GK.GK_TEST_FAIL_UNAUTHENTICATED_REASON !== "device_revoked");
  check("test posture: ACTIVE record without the flag is unmarked",
    GK.gkCheckinTestFailMark({ status: "ACTIVE" }) === null &&
    GK.gkCheckinTestFailMark({ status: "ACTIVE", test_fail_unauthenticated: false }) === null);
  check("test posture: the flag never governs a non-ACTIVE record — REVOKED answers as revoked, PENDING as pending",
    GK.gkCheckinTestFailMark({ status: "REVOKED", test_fail_unauthenticated: true }) === null &&
    GK.gkCheckinTestFailMark({ status: "PENDING", test_fail_unauthenticated: true }) === null &&
    GK.gkCheckinTestFailMark({ status: "DENIED", test_fail_unauthenticated: true }) === null);
  check("test posture: a string 'true' flag (store round-trip shape) marks; any other value does not",
    GK.gkCheckinTestFailMark({ status: "ACTIVE", test_fail_unauthenticated: "true" }) ===
      GK.GK_TEST_FAIL_UNAUTHENTICATED_REASON &&
    GK.gkCheckinTestFailMark({ status: "ACTIVE", test_fail_unauthenticated: "yes" }) === null &&
    GK.gkCheckinTestFailMark(null) === null &&
    GK.gkCheckinTestFailMark({}) === null);
  check("test posture: the owner devices view surfaces the flag as a posture, beside an untouched ACTIVE status",
    (() => { const item = GK.gkDeviceViewItem("dev-1",
      { status: "ACTIVE", device_name: "Phone", test_fail_unauthenticated: true }, 0, null);
      return item !== null && item.status === "ACTIVE" &&
        item.test_fail_unauthenticated === true; })() &&
    (() => { const item = GK.gkDeviceViewItem("dev-1",
      { status: "ACTIVE", device_name: "Phone" }, 0, null);
      return item !== null && item.test_fail_unauthenticated === false; })());
  // The row decision matrix — the SIMPLIFIED model
  // (Andrew, Dec 25, 2026): the decision takes NO code
  // input and NO stored rows; the master's freshness is
  // the only test for a non-master; a not-approved
  // non-master answer is a verdictPush denial (decided
  // in-request, delivered by the answer leg's FCM push —
  // the HTTP response is the plain acknowledgment); the
  // master's callerPending fork is the only pending state
  // a check-in can land in.
  const rowsNow = [rowOf({}), masterRow({})];
  const masterNow = GK.gkCheckinMasterSnapshot(rowsNow, "grp-1");
  const rowDecide = (over) => GK.gkCheckinRowDecision({
    master: masterNow, liveMasterExists: true,
    nowMs: T0 + 60 * 1000, windowMs: W, ...over,
  });
  check("§14.9 simplified decide: a fresh master completes a non-master — authorized, reason master_freshness, approval leg master_freshness, state approved, no pending kind",
    rowDecide({}).complete === true && rowDecide({}).result === "authorized" &&
    rowDecide({}).reason === "master_freshness" &&
    rowDecide({}).completionVia === "master_freshness" &&
    rowDecide({}).state === "approved" && rowDecide({}).masterFresh === true &&
    rowDecide({}).pendingKind === null);
  check("§14.9 simplified decide: the decision has NO code input and NO match/consume outputs — nothing in it can validate a presented code",
    !GK.gkCheckinRowDecision.toString().includes("presentedCode") &&
    !("matched" in rowDecide({})) && !("consume" in rowDecide({})) &&
    !("matchedRowId" in rowDecide({})));
  check("§14.9 simplified decide: master STALE — the verdict is denied master_stale, decided in-request and delivered by push (verdictPush), NOT marked, NO pending kind, NO escalation, NO expiry field",
    rowDecide({ nowMs: T0 + W + 1 }).complete === false &&
    rowDecide({ nowMs: T0 + W + 1 }).result === "denied" &&
    rowDecide({ nowMs: T0 + W + 1 }).reason === "master_stale" &&
    rowDecide({ nowMs: T0 + W + 1 }).state === "denied" &&
    rowDecide({ nowMs: T0 + W + 1 }).verdictPush === true &&
    rowDecide({ nowMs: T0 + W + 1 }).marked === false &&
    rowDecide({ nowMs: T0 + W + 1 }).pendingKind === null &&
    rowDecide({ nowMs: T0 + W + 1 }).escalation === null &&
    !("expire" in rowDecide({ nowMs: T0 + W + 1 })));
  check("§14.9 simplified decide: a null snapshot with a LIVE master record is the stale verdict too (the master lives but holds no fresh code)",
    rowDecide({ master: null }).complete === false &&
    rowDecide({ master: null }).reason === "master_stale" &&
    rowDecide({ master: null }).verdictPush === true);
  check("§14.9 simplified decide: NO live master — the master_missing verdict, same push shape, and NO expiry (Decision 3's expire stamp is gone with the model that needed it)",
    rowDecide({ master: null, liveMasterExists: false }).complete === false &&
    rowDecide({ master: null, liveMasterExists: false }).reason === "master_missing" &&
    rowDecide({ master: null, liveMasterExists: false }).verdictPush === true &&
    !("expire" in rowDecide({ master: null, liveMasterExists: false })));
  check("§14.9 simplified decide: callerPending is the MASTER's fork only — set on a non-master it changes nothing (a fresh master still completes it)",
    rowDecide({ callerPending: true }).complete === true &&
    rowDecide({ callerPending: true }).reason === "master_freshness");
  check("§14.9 simplified decide: It's Me PENDING (callerPending) lands pending approval — the one pending state a check-in can still land in",
    rowDecide({ isMaster: true, callerPending: true }).complete === false &&
    rowDecide({ isMaster: true, callerPending: true }).result === "pending" &&
    rowDecide({ isMaster: true, callerPending: true }).reason === "no_authorization" &&
    rowDecide({ isMaster: true, callerPending: true }).state === "pending approval" &&
    rowDecide({ isMaster: true, callerPending: true }).pendingKind === "approval" &&
    rowDecide({ isMaster: true, callerPending: true }).escalation === "first_time");
  check("§14.9 simplified decide: It's Me ACTIVE completes on its own check-in even with a STALE snapshot — its check-in IS the refresh; there is no master_stale for the master",
    (() => { const d = rowDecide({ isMaster: true, nowMs: T0 + W + 1 });
      return d.complete === true && d.reason === "master_freshness" &&
        d.masterFresh === false; })());
  check("§14.9 simplified decide: It's Me ACTIVE completes even with NO snapshot at all (its first approved check-in stamps presence)",
    rowDecide({ isMaster: true, master: null }).complete === true &&
    rowDecide({ isMaster: true, master: null }).reason === "master_freshness");
  check("§14.9 simplified decide: the removed machinery is GONE from the module — no vouch predicate, no lease constant or helper, no consume step",
    !("gkSiblingVouchDevice" in GK) && !("gkSiblingLeaseMs" in GK) &&
    !("GK_SIBLING_LEASE_MS" in GK) && !("gkCheckinConsumeIds" in GK));

  // Revocation swap: current moves to old; the new current
  // entry's computed expiry is exactly now.
  const liveRecord = { auth_current_guid: g1, auth_current_ts: iso(T0) };
  const NOW2 = T0 + 60 * 1000;
  const rv = GK.gkCheckinRevokeSwap(liveRecord, g2, NOW2, W);
  check("§14.9 revoke: the revoked authorization moves into the old pair",
    rv.old_guid === g1 && rv.old_ts === iso(T0));
  check("§14.9 revoke: the new current entry expires at now (reads not-authorized at once)",
    rv.current_guid === g2 &&
    GK.gkCheckinFresh(rv.current_ts, NOW2, W) === false &&
    Date.parse(rv.current_ts) + W === NOW2);
  check("§14.9 revoke: a never-authorized record revokes to the same expired shape",
    GK.gkCheckinRevokeSwap(null, g2, T0, W).old_guid === null &&
    GK.gkCheckinFresh(GK.gkCheckinRevokeSwap(null, g2, T0, W).current_ts, T0, W) === false);

  // Handler source shape: routes registered, one answer path.
  const checkinSrc = src.slice(
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue)"),
    src.indexOf("// ---------- Owner one-time tickets: legs"));
  check("§14.9 routes: checkin and pickup are routed",
    src.includes('path === "/gatekeeper/checkin"') &&
    src.includes('path === "/gatekeeper/checkin/pickup"'));
  check("§14.9 instant pass (Dec 22, 2026): an authorized check-in returns success in the response with code: null — the next code rides ONLY the FCM success broadcast",
    (() => {
      const at = checkinSrc.indexOf("// Instant pass (Dec 21, 2026; code channel Dec 22, 2026)");
      const block = at >= 0 ? checkinSrc.slice(at, at + 900) : "";
      return block.includes('result: "authorized",') &&
        block.includes("code: null,") &&
        !block.includes("code: newCode") &&
        block.includes("state: stateFor.state,");
    })());
  check("§14.9 owner panel (Dec 22, 2026): the pending + verdict legs are routed and owner-token gated like the checkins read",
    src.includes('path === "/gatekeeper/owner/pending"') &&
    src.includes('path === "/gatekeeper/owner/verdict"') &&
    checkinSrc.includes("gkHandleOwnerVerdict") &&
    checkinSrc.includes("gkRedeemOwnerTicket") &&
    checkinSrc.includes("ownerTicketPayloadHash"));
  check("§14.9 pickup (Dec 22, 2026): the stored-answer read strips the code — state only over HTTP",
    checkinSrc.includes("return json(200, { ok: true, ...payload, code: null });"));
  check("§14.9 ack (Dec 21, 2026): a check-in that cannot pass still ends at the plain acknowledgment",
    checkinSrc.includes("return json(200, { ok: true, accepted: true, request_id: requestId });"));
  check("§14.9 no-hold (Dec 22, 2026): no code path holds a check-in open — the hold mechanism is gone",
    !src.includes("gkAwaitCheckinCompletion") &&
    !src.includes("gkCheckinHoldMs") &&
    !src.includes("GK_CHECKIN_HOLD_MS"));
  check("§14.9 revision (Dec 22, 2026): no recheck remains — an It's Me check-in no longer completes other rows; completion happens on the requester's own check-in or by the owner panel",
    !src.includes("gkRecheckOpenCheckins") &&
    checkinSrc.includes("gkCompleteCheckinAnswer(env, {"));
  check("§14.9 revision (Dec 22, 2026): NO It's Me APPROVE surface exists — the approve route is gone from handler and router, no approval handler exists, no approve auth action",
    !src.includes('path === "/gatekeeper/checkin/approve"') &&
    !src.includes("gkHandleCheckinApprove") &&
    !src.includes('"checkin_approve"'));
  // RULING PASS (Dec 22, 2026, 17:44 ET + Decision 8):
  // the in-app DENY leg the 12:57 amendment added is
  // REMOVED — no handler, no route in either dispatch, no
  // checkin_deny auth action anywhere in the source. It's
  // Me's panel keeps the entries view and the pair-keyed
  // revoke of other apps' rows; deny lives only on the
  // owner panel.
  check("§14.9 ruling pass: NO It's Me DENY surface exists — the deny route is gone from handler and router, no deny handler exists, no checkin_deny auth action",
    !src.includes('path === "/gatekeeper/checkin/deny"') &&
    !src.includes("gkHandleCheckinDeny") &&
    !src.includes('"checkin_deny"') &&
    !src.includes('approvalHow: "itsme_panel"'));
  // Regression (Dec 21, 2026, live): the approve leg existed
  // in handleGatekeeper's dispatch but was missing from the
  // main fetch router's gatekeeper path list, so every
  // approval POST fell through the router to the catch-all
  // 404 — It's Me could never approve a waiting check-in.
  // The check above greps the whole source and cannot see
  // that; this one slices the router block itself — the
  // if-chain that ends in the handleGatekeeper call — and
  // requires every leg the handler dispatches to be named
  // in it.
  const routerEnd = src.indexOf("return handleGatekeeper(request, env, path);");
  const routerBlock =
    routerEnd >= 0 ? src.slice(Math.max(0, routerEnd - 1500), routerEnd) : "";
  check("§14.9 revision regression: the main router does NOT name the removed approve leg — a POST to it falls through to the catch-all",
    !routerBlock.includes('path === "/gatekeeper/checkin/approve"'));
  check("§14.9 routes regression: the main router names every leg handleGatekeeper dispatches",
    [
      "/gatekeeper/challenge", "/gatekeeper/enroll", "/gatekeeper/devices",
      "/gatekeeper/activate", "/gatekeeper/revoke", "/gatekeeper/app/devices",
      "/gatekeeper/app/activate", "/gatekeeper/app/revoke",
      "/gatekeeper/sign-cert", "/gatekeeper/status", "/gatekeeper/checkin",
      "/gatekeeper/checkin/pickup",
    ].every((p) => routerBlock.includes(`path === "${p}"`)));
  check("§14.9 ruling pass regression: the main router does NOT name the removed deny leg — a POST to it falls through to the catch-all",
    !routerBlock.includes('path === "/gatekeeper/checkin/deny"'));
  check("§14.9 sweep round 2: the main router does NOT name the removed entries/revoke legs — POSTs to them fall through to the catch-all (board 965)",
    !routerBlock.includes('path === "/gatekeeper/checkin/entries"') &&
    !routerBlock.includes('path === "/gatekeeper/checkin/revoke"'));
  check("sweep round 2: the removed Gatekeeper machinery is GONE from the source — no alert builders, no panel-items shaper, no entries/revoke handlers (board 965)",
    !src.includes("function gkBuildEnrollAlert") &&
    !src.includes("function gkBuildCheckinApprovalAlert") &&
    !src.includes("function gkCheckinPanelItems") &&
    !src.includes("function gkHandleCheckinEntries") &&
    !src.includes("function gkHandleCheckinSelfRevoke"));
  // Group adoption (Dec 21, 2026, live): It's Me's device
  // record was enrolled before enrollments carried the App
  // Set group, so it stores no group — and the check-in
  // handler keyed the record's group and the anchor lookup
  // on the stored value alone, so the anchor could never be
  // found for any other app and no first-time check-in
  // could ever be authorized or approved. The handler now
  // adopts the group the authenticated check-in presents
  // when the record carries none, and backfills the record.
  check("§14.9 anchor group: a check-in adopts the presented group when the device record carries none — but NEVER a malformed one (ruling pass, B3)",
    checkinSrc.includes("const effectiveGroup = appSetIdMalformed") &&
    checkinSrc.includes("app_set_id_hash: groupMark ? null : effectiveGroup || null,") &&
    checkinSrc.includes("gkFindAnchorRecord(env, effectiveGroup)") &&
    checkinSrc.includes("if (!storedGroup && payloadGroup && !appSetIdMalformed)"));
  check("§14.9 anchor group: the adopted group is backfilled onto the device record (best-effort)",
    checkinSrc.includes("app_set_id_hash: payloadGroup,") &&
    checkinSrc.includes("gatekeeper checkin group backfill FAILED"));
  check("§14.9 app_set_id_missing (Dec 22, 2026): the check-in handler judges the SUBMISSION — a synthetic denied-at-birth decision and the named log signal are in the handler",
    checkinSrc.includes("const appSetIdMissing = !payloadGroup;") &&
    checkinSrc.includes('? "app_set_id_missing"') &&
    checkinSrc.includes("gatekeeper checkin ${markReason}"));
  check("§14.9 app_set_id_malformed (ruling pass, Decision 7 / B3): the check-in handler judges the submission's SHAPE — the malformed mark, the shape test, and the registry-status gate are in the handler",
    checkinSrc.includes("const appSetIdMalformed =") &&
    checkinSrc.includes("!GK_APP_SET_ID_SHAPE.test(payloadGroup)") &&
    checkinSrc.includes('? "app_set_id_malformed"') &&
    checkinSrc.includes('deviceStatus === "REVOKED" ? "device_revoked"') &&
    checkinSrc.includes('deviceStatus === "DENIED" ? "device_denied"'));
  check("§14.9 simplified (Dec 25, 2026): the master-test verdict rides the answer leg — the handler pushes the denial for a verdictPush decision and does NOT answer it in the HTTP response (the response is the plain acknowledgment)",
    checkinSrc.includes("if (decision.verdictPush) {") &&
    checkinSrc.includes('answerResult === "denied" && !decision.verdictPush'));
  check("§14.9 simplified (Dec 25, 2026): the registry-status gate applies to the MASTER only — the glue computes the device mark behind callerIsMaster, so a non-master's status is never consulted",
    checkinSrc.includes("const callerIsMaster =") &&
    checkinSrc.includes("const deviceMark = !callerIsMaster"));
  check("§14.9 simplified (Dec 25, 2026): the removed machinery is absent from the worker — no vouch leg, no consume step, no lease binding read, no lease_expired or code_mismatch reason anywhere",
    !src.includes("gkSiblingVouchDevice") &&
    !src.includes("sibling_vouch") &&
    !src.includes("gkCheckinConsumeIds") &&
    !src.includes("gkSiblingLeaseMs") &&
    !src.includes("lease_expired") &&
    !src.includes("code_mismatch"));
  check("§14.9 revision (Dec 22, 2026): no approval-request push remains — no escalation ever FCMs It's Me for approval",
    !checkinSrc.includes("gkSendApprovalRequest") &&
    !src.includes('"gatekeeper_approval' + '_request"'));
  check("§14.9 push: the answer rides the fleet FCM machinery (messaging scope + v1 send, direct or via gb-firebase)",
    checkinSrc.includes("getAccessToken(env, FCM_SCOPE)") &&
    checkinSrc.includes("gbFcmUrl(env)") &&
    checkinSrc.includes("gatekeeper_checkin_answer"));
  check("§14.9 pickup: an answer is returned only to the device it was answered to",
    checkinSrc.includes('doc.device_id !== body.device_id') &&
    checkinSrc.includes('"answer_unknown"'));
}

// ---------- §14.9 protocol: states, escalation, approval (Dec 21, 2026) ----------
{
  const W = GK.GK_CHECKIN_WINDOW_MS;
  const T0 = Date.parse("2026-12-21T17:00:00.000Z");
  const iso = (ms) => new Date(ms).toISOString();
  const rand = (seed) => Array.from({ length: 10 }, (_, i) => (seed + i * 37) % 256);
  const g1 = GK.gkTimeGuid(T0, rand(3));
  const liveRecord = { auth_current_guid: g1, auth_current_ts: iso(T0) };
  const neverHeld = {
    auth_current_guid: null, auth_old_guid: null,
    auth_current_ts: GK.GK_CHECKIN_EXPIRED_ISO,
  };
  const everHeld = {
    auth_current_guid: null, auth_old_guid: g1,
    auth_current_ts: GK.GK_CHECKIN_EXPIRED_ISO,
  };

  // The state labels are Andrew's, verbatim.
  check("protocol states: the four labels, pending authorization distinct from pending",
    GK.GK_CHECKIN_STATE_CHECKIN === "checkin" &&
    GK.GK_CHECKIN_STATE_PENDING === "pending" &&
    GK.GK_CHECKIN_STATE_PENDING_AUTHORIZATION === "pending authorization" &&
    GK.GK_CHECKIN_STATE_APPROVED === "approved" &&
    GK.GK_CHECKIN_STATE_PENDING_AUTHORIZATION !== GK.GK_CHECKIN_STATE_PENDING);
  check("protocol no-hold (Dec 22, 2026): the hold bound is not part of the protocol surface",
    !("GK_CHECKIN_HOLD_MS" in GK));

  // The state mapping, simplified form (Dec 25, 2026):
  // the row decision itself carries the state — an
  // auto-completion lands approved; the master's pending
  // fork carries its kind; a non-master the master test
  // refuses lands denied as a verdictPush.
  check("protocol state (simplified): an auto-completing decision lands approved, no escalation — the fresh master snapshot alone completes it (no code is matched; the fixture's stored codes are never consulted)",
    (() => { const d = GK.gkCheckinRowDecision({
      master: { authGuid: "mc", authTs: iso(T0) },
      liveMasterExists: true, nowMs: T0 + 1000, windowMs: W });
      return d.state === "approved" && d.escalation === null &&
        d.complete === true; })());
  check("protocol state (simplified, Dec 25, 2026): a non-master with NO live master lands denied (master_missing, no escalation); a first-time MASTER lands pending approval (first_time); a first-time non-master on a FRESH master lands APPROVED (no pending master exists anymore); on a STALE master it lands denied master_stale",
    GK.gkCheckinRowDecision({ master: null, liveMasterExists: false,
      nowMs: T0, windowMs: W }).state === "denied" &&
    GK.gkCheckinRowDecision({ master: null, liveMasterExists: false,
      nowMs: T0, windowMs: W }).reason === "master_missing" &&
    GK.gkCheckinRowDecision({ master: null, liveMasterExists: false,
      nowMs: T0, windowMs: W }).escalation === null &&
    GK.gkCheckinRowDecision({ master: null, isMaster: true,
      callerPending: true, nowMs: T0, windowMs: W }).state === "pending approval" &&
    GK.gkCheckinRowDecision({ master: null, isMaster: true,
      callerPending: true, nowMs: T0, windowMs: W }).escalation === "first_time" &&
    GK.gkCheckinRowDecision({ master: { authGuid: "mc", authTs: iso(T0) },
      liveMasterExists: true, nowMs: T0 + 1000, windowMs: W }).state === "approved" &&
    GK.gkCheckinRowDecision({ master: { authGuid: "mc", authTs: iso(T0 - W) },
      liveMasterExists: true, nowMs: T0 + 1000, windowMs: W }).state === "denied" &&
    GK.gkCheckinRowDecision({ master: { authGuid: "mc", authTs: iso(T0 - W) },
      liveMasterExists: true, nowMs: T0 + 1000, windowMs: W }).reason === "master_stale");

  // IT'S ME APPROVAL IS DROPPED (Andrew, Dec 22, 2026,
  // 02:59 ET): no approval-request FCM type, no approval
  // payload builder, no echo-matching decision remains in
  // the pure section — the absence is pinned here and at
  // the source level below.
  check("protocol approval dropped: the pure section exports no approval-request type, payload, or echo decision",
    !("GK_CHECKIN_APPROVAL_TYPE" in GK) &&
    !("gkCheckinApprovalData" in GK) &&
    !("gkCheckinApprovalDecision" in GK) &&
    !src.includes("gatekeeper_approval" + "_request") &&
    !src.includes("gkCheckinApproval" + "Decision") &&
    !src.includes("gkCheckinApproval" + "Data"));

  // The owner view reads the new states against the anchor.
  const stateFields = {
    package_name: "com.example.app", app_set_id_hash: "ab12cd34",
    auth_current_guid: g1, auth_current_ts: iso(T0),
    pend_current_ts: iso(T0), fcm_token: "FCM-SECRET-TOKEN",
    last_presented_code: g1, state: "pending authorization",
    escalation_trigger: "guid_mismatch",
  };
  const stateItem = GK.gkCheckinListItem("recS", stateFields, T0 + 1000, W, iso(T0));
  check("protocol owner view: the state and its trigger shape out; credentials never do",
    stateItem.state === "pending authorization" &&
    stateItem.escalation_trigger === "guid_mismatch" &&
    !("last_presented_code" in stateItem) &&
    !JSON.stringify(stateItem).includes("FCM-SECRET-TOKEN"));
  check("protocol owner view: an approved record reads authorized on a fresh anchor past its own window",
    GK.gkCheckinListItem("recS",
      { ...stateFields, state: "approved", escalation_trigger: null },
      T0 + W + 1, W, iso(T0 + W)).authorized === true);
  check("protocol owner view: an approved record on a stale anchor reads not authorized",
    GK.gkCheckinListItem("recS",
      { ...stateFields, state: "approved", escalation_trigger: null },
      T0 + W + 1, W, iso(T0)).authorized === false);
  check("protocol owner view: a pending record is never authorized, however fresh the anchor",
    GK.gkCheckinListItem("recS",
      { ...stateFields, state: "pending", escalation_trigger: null },
      T0 + 1000, W, iso(T0)).authorized === false);
  const statePage = GK.gkRenderCheckinsPage([stateItem], 12);
  check("protocol owner view: the page renders the record's state and trigger",
    statePage.includes("pending authorization") &&
    statePage.includes("guid_mismatch"));
}

// ---------- §14.9 check-ins: the owner view (board 891) ----------
{
  const W = GK.GK_CHECKIN_WINDOW_MS;
  const T0 = Date.parse("2026-12-19T15:00:00.000Z");
  const iso = (ms) => new Date(ms).toISOString();
  const rand = (seed) => Array.from({ length: 10 }, (_, i) => (seed + i * 37) % 256);
  const guidA = GK.gkTimeGuid(T0, rand(5));
  const guidB = GK.gkTimeGuid(T0 + 1000, rand(90));

  const fullFields = {
    package_name: "com.example.app",
    app_set_id_hash: "ab12cd34ef56",
    signing_key_fp: "ff00aa11",
    device_id: "device-1",
    device_uid: "uid-1",
    email: "owner@example.com",
    app_version: "1.2.3",
    fcm_token: "FCM-SECRET-TOKEN",
    pend_current_guid: guidB, pend_current_ts: iso(T0 + 5000),
    pend_old_guid: guidA, pend_old_ts: iso(T0),
    auth_current_guid: guidB, auth_current_ts: iso(T0 + 4000),
    auth_old_guid: guidA, auth_old_ts: iso(T0 - 1000),
    last_answer_result: "authorized", last_answer_reason: "code_match",
    last_answer_response_id: guidB, last_answer_ms: T0 + 5000,
    last_push_result: "sent", last_push_ms: T0 + 5000,
    created_ms: T0 - 1000, updated_ms: T0 + 5000,
  };

  // Shaping: the row carries what the store carries.
  const item = GK.gkCheckinListItem("rec1", fullFields, T0 + 6000, W);
  check("owner view: a stored record shapes into its row (identity, both sections, last answer)",
    item && item.id === "rec1" && item.package_name === "com.example.app" &&
    item.app_set_id_hash === "ab12cd34ef56" && item.device_uid === "uid-1" &&
    item.pend_current_guid === guidB && item.pend_old_ts === iso(T0) &&
    item.auth_current_guid === guidB &&
    item.last_answer_result === "authorized" &&
    item.last_answer_reason === "code_match" &&
    item.last_push_result === "sent" && item.updated_ms === T0 + 5000);
  check("owner view: the stored push token is never shaped out",
    item && !("fcm_token" in item) &&
    !JSON.stringify(item).includes("FCM-SECRET-TOKEN"));
  check("owner view: a live authorization on a stateless (legacy) row reads authorized, until its own auth time + the WINDOW (the anchor read applies to state-carrying rows; the lease read is gone, Dec 25, 2026)",
    item.authorized === true &&
    item.authorized_until === iso(T0 + 4000 + W));
  check("owner view: an approved non-master past its own window still reads authorized on a FRESH anchor, until the anchor's window ends (the state read is anchor-keyed — restored pre-lease read, Dec 25, 2026)",
    (() => { const it = GK.gkCheckinListItem("recL1",
      { ...fullFields, state: "approved",
        auth_current_ts: iso(T0 - 6 * 3600 * 1000) },
      T0 + 6000, W, iso(T0));
      return it.authorized === true &&
        it.authorized_until === iso(T0 + W); })());
  check("owner view: an approved non-master past its own window on a STALE anchor reads not authorized",
    GK.gkCheckinListItem("recL2",
      { ...fullFields, state: "approved",
        auth_current_ts: iso(T0 - 6 * 3600 * 1000) },
      T0 + 6000, W, iso(T0 - 13 * 3600 * 1000)).authorized === false);
  check("owner view: a non-master whose own auth is an hour old reads NOT authorized on a stale anchor — its own auth time is not a leg anymore (the +240 lease read is removed, Dec 25, 2026); until is the anchor's window end",
    (() => { const it = GK.gkCheckinListItem("recL3",
      { ...fullFields, state: "approved",
        auth_current_ts: iso(T0 - 3600 * 1000) },
      T0 + 6000, W, iso(T0 - 13 * 3600 * 1000));
      return it.authorized === false &&
        it.authorized_until === iso(T0 - 13 * 3600 * 1000 + W); })());
  check("owner view: the MASTER's stateless row reads on its own auth time — 6 hours old is still inside its window, until auth time + window",
    (() => { const it = GK.gkCheckinListItem("recL4",
      { ...fullFields, package_name: GK.GK_PLAY_PACKAGE,
        auth_current_ts: iso(T0 - 6 * 3600 * 1000) },
      T0 + 6000, W);
      return it.authorized === true &&
        it.authorized_until === iso(T0 - 6 * 3600 * 1000 + W); })());
  check("owner view: It's Me's own record is the anchor row, others are not",
    GK.gkCheckinListItem("recM",
      { ...fullFields, package_name: GK.GK_PLAY_PACKAGE }, T0 + 6000, W)
      .is_anchor === true && item.is_anchor === false);
  const expired = GK.gkCheckinListItem("rec2",
    { ...fullFields, auth_current_ts: GK.GK_CHECKIN_EXPIRED_ISO }, T0 + 6000, W);
  check("owner view: the never-authorized epoch reads not authorized (until is the epoch + the window)",
    expired.authorized === false &&
    expired.authorized_until === iso(W));
  const bare = GK.gkCheckinListItem("rec3",
    { package_name: "com.example.bare" }, T0, W);
  check("owner view: a record with no auth time reads not authorized, until null",
    bare.authorized === false && bare.authorized_until === null &&
    bare.pend_current_ts === null && bare.last_answer_result === null);
  check("owner view: no record object shapes to null, never a fabricated row",
    GK.gkCheckinListItem("recX", null, T0, W) === null &&
    GK.gkCheckinListItem("recX", "nope", T0, W) === null);
  const wrongTypes = GK.gkCheckinListItem("rec4",
    { package_name: 42, updated_ms: "soon" }, T0, W);
  check("owner view: non-string / non-number stored values read as null",
    wrongTypes.package_name === null && wrongTypes.updated_ms === null);

  // Ordering: newest check-in first, updated_ms the fallback
  // activity, record id the tie-break.
  const older = GK.gkCheckinListItem("recB",
    { ...fullFields, pend_current_ts: iso(T0) }, T0 + 6000, W);
  const newer = GK.gkCheckinListItem("recA",
    { ...fullFields, pend_current_ts: iso(T0 + 9000) }, T0 + 10000, W);
  const noPend = GK.gkCheckinListItem("recC",
    { package_name: "com.example.c", updated_ms: T0 + 20000 }, T0 + 21000, W);
  check("owner view: rows sort newest activity first (updated_ms is the fallback activity)",
    GK.gkSortCheckinsNewestFirst([older, newer, noPend])
      .map((r) => r.id).join(",") === "recC,recA,recB");
  check("owner view: an empty store sorts to an empty list",
    GK.gkSortCheckinsNewestFirst([]).length === 0 &&
    GK.gkSortCheckinsNewestFirst(null).length === 0 &&
    GK.gkSortCheckinsNewestFirst([null]).length === 0);

  // Page authorization (the runner owner page's rule, #132).
  check("owner view token: the Bearer header wins over the query parameter",
    GK.gkPresentedToken("Bearer head-token", "query-token") === "head-token");
  check("owner view token: the query parameter is the fallback; empty reads empty",
    GK.gkPresentedToken("", "query-token") === "query-token" &&
    GK.gkPresentedToken("Bearer ", "query-token") === "query-token" &&
    GK.gkPresentedToken(null, null) === "");
  check("owner view auth: unconfigured (absent / empty / whitespace) refuses everything",
    (await GK.gkPageAuthState("", "anything")) === "unconfigured" &&
    (await GK.gkPageAuthState("   ", "anything")) === "unconfigured" &&
    (await GK.gkPageAuthState(undefined, "anything")) === "unconfigured");
  check("owner view auth: a missing or wrong token is bad; the right one (trimmed) is ok",
    (await GK.gkPageAuthState("s3cret", "")) === "bad" &&
    (await GK.gkPageAuthState("s3cret", "wrong")) === "bad" &&
    (await GK.gkPageAuthState("s3cret", "s3cret")) === "ok" &&
    (await GK.gkPageAuthState("s3cret", " s3cret ")) === "ok");

  // The page handler: auth states, the empty store, rendering.
  const pageDeps = (rows) => ({ windowHours: 12, listCheckins: async () => rows });
  const emptyPage = await GK.gkHandleCheckinsPage(pageDeps([]), "s3cret", "s3cret");
  check("owner view page: an empty store renders the honest empty state",
    emptyPage.status === 200 &&
    emptyPage.html.includes("No check-ins recorded yet."));
  const badPage = await GK.gkHandleCheckinsPage(pageDeps([item]), "s3cret", "nope");
  check("owner view page: a bad token is refused (401) and lists nothing",
    badPage.status === 401 && !badPage.html.includes("com.example.app"));
  const closedPage = await GK.gkHandleCheckinsPage(pageDeps([item]), "", "s3cret");
  check("owner view page: unconfigured refuses everything (503) and lists nothing",
    closedPage.status === 503 && !closedPage.html.includes("com.example.app"));
  const rowNew = GK.gkCheckinListItem("r1",
    { ...fullFields, package_name: "com.example.newest",
      pend_current_ts: iso(T0 + 9000) }, T0 + 10000, W);
  const rowOld = GK.gkCheckinListItem("r2",
    { ...fullFields, package_name: "com.example.oldest",
      pend_current_ts: iso(T0) }, T0 + 10000, W);
  const fullPage = await GK.gkHandleCheckinsPage(
    pageDeps(GK.gkSortCheckinsNewestFirst([rowOld, rowNew])), "s3cret", "s3cret");
  check("owner view page: rows render newest first, with the read-time verdict",
    fullPage.status === 200 &&
    fullPage.html.indexOf("com.example.newest") >= 0 &&
    fullPage.html.indexOf("com.example.newest") <
      fullPage.html.indexOf("com.example.oldest") &&
    fullPage.html.includes("Authorized"));
  const evil = GK.gkCheckinListItem("r3",
    { package_name: "com.example.<script>alert(1)</script>",
      pend_current_ts: iso(T0) }, T0, W);
  const evilPage = await GK.gkHandleCheckinsPage(pageDeps([evil]), "s3cret", "s3cret");
  check("owner view page: stored values are HTML-escaped, never raw markup",
    evilPage.status === 200 &&
    !evilPage.html.includes("<script>alert(1)</script>") &&
    evilPage.html.includes("&lt;script&gt;"));

  // Wiring: routes dispatched, auth reused, GET-only, read-only.
  // The slice ends at the owner PANEL section (Dec 22, 2026):
  // the read-only pin below governs the owner VIEW glue; the
  // panel legs below it are the writing verdict face and are
  // pinned by group 9e instead.
  const ownerSrc = src.slice(
    src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue)"),
    src.indexOf("// ---------- Gatekeeper §14.9: the owner panel legs (glue)"));
  check("owner view wiring: both routes are dispatched outside the POST gatekeeper handler",
    src.includes('path === "/gatekeeper/checkins"') &&
    src.includes('path === "/gatekeeper/checkins/view"') &&
    src.includes("return handleGatekeeperCheckins(request, env, path);"));
  check("owner view wiring: the JSON leg reuses the runner status authorization, fail-closed",
    ownerSrc.includes("rcStatusAuthorized(request, env)") &&
    ownerSrc.includes('"checkins_unconfigured"') &&
    ownerSrc.includes('json(401, { ok: false, error: "unauthorized" })'));
  check("owner view wiring: both legs are GET-only and the glue writes nothing",
    ownerSrc.includes('request.method !== "GET"') &&
    !ownerSrc.includes("firestorePatchFields") &&
    !ownerSrc.includes("firestoreCreateDoc") &&
    !ownerSrc.includes("firestoreDeleteDoc"));
}

// ---------- Request-ID dedupe for the device legs (Dec 21, 2026) ----------
// The fleet request-ID contract reaches challenge / enroll /
// status: an optional body.request_id in the time-sortable
// shape is extracted, recorded per leg, and a seen ID answers
// the call as a duplicate without re-running the leg. The
// glue (Firestore seen doc) is pinned by source inspection in
// request_id_seen_test.mjs; here the pure decisions are
// pinned.
{
  const T0 = 1797900000000;
  const idA = GK.gkTimeGuid(T0, new Uint8Array(10).fill(7));
  const idB = GK.gkTimeGuid(T0 + 1, new Uint8Array(10).fill(9));

  // Extraction: only the exact time-sortable shape counts.
  check("request-id: a well-formed v7 body ID is extracted",
    GK.gkRequestId({ request_id: idA }) === idA);
  check("request-id: surrounding whitespace is trimmed at the boundary",
    GK.gkRequestId({ request_id: `  ${idA}  ` }) === idA);
  check("request-id: absent, empty, and non-string values are null",
    GK.gkRequestId({}) === null &&
    GK.gkRequestId({ request_id: "" }) === null &&
    GK.gkRequestId({ request_id: "   " }) === null &&
    GK.gkRequestId({ request_id: 42 }) === null &&
    GK.gkRequestId(null) === null);
  check("request-id: a v4 UUID is NOT the time-sortable shape",
    GK.gkRequestId({ request_id: "123e4567-e89b-42d3-a456-426614174000" }) === null);
  check("request-id: free text is null",
    GK.gkRequestId({ request_id: "enroll-please-1" }) === null);

  // Sanitize: junk drops, payload fields are trimmed strings.
  const messy = GK.gkSeenEntriesSanitize([
    { id: idA, device_id: " dev-1 " },
    { id: "not-an-id", device_id: "dev-2" },
    { id: idB, device_id: 42 },
    "garbage",
    null,
    { device_id: "no-id" },
  ], ["device_id"]);
  check("seen sanitize: only well-formed entries survive, payload trimmed",
    messy.length === 2 &&
    messy[0].id === idA && messy[0].device_id === "dev-1" &&
    messy[1].id === idB && messy[1].device_id === "");
  check("seen sanitize: a non-array degrades to empty",
    Array.isArray(GK.gkSeenEntriesSanitize(null, [])) &&
    GK.gkSeenEntriesSanitize("x", []).length === 0);

  // Find + record: first recording stands, FIFO cap holds.
  let list = GK.gkSeenEntriesRecord([], { id: idA, device_id: "dev-1" });
  check("seen record: a fresh ID appends and is findable",
    list.length === 1 &&
    GK.gkSeenEntryFind(list, idA).device_id === "dev-1" &&
    GK.gkSeenEntryFind(list, idB) === null);
  list = GK.gkSeenEntriesRecord(list, { id: idA, device_id: "dev-OTHER" });
  check("seen record: re-recording an ID keeps the FIRST entry",
    list.length === 1 &&
    GK.gkSeenEntryFind(list, idA).device_id === "dev-1");
  let big = [];
  for (let i = 0; i < GK.GK_SEEN_IDS_KEEP + 5; i++) {
    big = GK.gkSeenEntriesRecord(big, {
      id: GK.gkTimeGuid(T0 + i, new Uint8Array(10).fill(3)),
    });
  }
  check("seen record: the list is capped at the newest KEEP entries",
    big.length === GK.GK_SEEN_IDS_KEEP &&
    GK.gkSeenEntryFind(big,
      GK.gkTimeGuid(T0, new Uint8Array(10).fill(3))) === null &&
    GK.gkSeenEntryFind(big,
      GK.gkTimeGuid(T0 + GK.GK_SEEN_IDS_KEEP + 4,
        new Uint8Array(10).fill(3))) !== null);
}


// 9g. Master-freshness at the handler level (Dec 22, 2026
//     revision): the auto-completion gate is the MASTER
//     record for the group — no master, a master without an
//     auth_guid, and a stale master auth_guid all leave the
//     new row pending with NO FCM; and It's Me's own check-in
//     runs the exact same sequence against itself.
//     AMENDED (Dec 25, 2026 lease ruling): a non-master
//     inside its own +240-minute lease completes on its own
//     standing even when the master is codeless or stale —
//     the master cases below now complete on the lease leg
//     (the fixtures' sibling codes are fresh), and the new
//     past-lease variants pin what happens once the lease
//     has lapsed. No-master (Decision 3) is unchanged: the
//     lease leg stands inside the existence predicate.
{
  const ciBeginG = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEndG = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  const legsGlueG = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const GKG = new Function(
    integritySection + "\n" + section + "\n" + legsGlueG + "\n" +
    src.slice(ciBeginG, ciEndG) +
    `
    const __g = { writes: [], creates: [], docs: {}, device: null, pushes: [] };
    function json(status, obj) { return { __status: status, __body: obj }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __g.device }; }
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __g.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) { return __g.docs[collection + "/" + id] || null; }
    async function firestorePatchFields(env, collection, id, fields) {
      __g.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __g.docs[key] = { ...(__g.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __g.creates.push({ collection, fields }); return "audit-id"; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__g.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __g };`
  )();
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemG = publicKey.export({ type: "spki", format: "pem" });
  const HEXG = "0123456789abcdef".repeat(4);
  const UIDM = "aaaa5555aaaa5555".repeat(4);
  const fleethubDeviceG = {
    device_id: "device-fixture-1", device_uid: HEXG,
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE", app_set_id_hash: HEXG, public_key_pem: pemG,
  };
  const itsmeDeviceG = {
    device_id: "device-itsme", device_uid: UIDM,
    package_name: "com.andrewdhorowitz.me",
    status: "ACTIVE", app_set_id_hash: HEXG, public_key_pem: pemG,
  };
  const postG = (body) => GKG.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {},
    "/gatekeeper/checkin");
  const bodyG = (device, requestId, presentedCode, uid, token) => ({
    device_id: device.device_id, challenge_id: "c", signature: "s",
    request_id: requestId, presented_code: presentedCode,
    app_set_id_hash: HEXG, email: "", app_version: "1.0.21",
    fcm_token: token, device_uid: uid,
  });
  const priorRow = (code) => ({
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXG, device_uid: HEXG, sender_guid: "prior-req",
    auth_guid: code, auth_guid_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-app",
  });
  const masterRowG = (over) => ({
    package_name: "com.andrewdhorowitz.me", is_master: true,
    app_set_id_hash: HEXG, device_uid: UIDM, sender_guid: "master-req",
    auth_guid: "master-code", auth_guid_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-itsme", ...over,
  });
  const resetG = () => {
    GKG.__g.docs = {}; GKG.__g.pushes.length = 0; GKG.__g.writes.length = 0;
  };
  const R = (n) => "01941f2a-7b3c-7000-8000-0000000000g" + n;

  // No master record at all: under the simplified model
  // (Dec 25, 2026) the verdict is master_missing, decided
  // in-request and delivered by the answer leg's push —
  // the HTTP response is the plain acknowledgment, the
  // stored answer is complete, and NOTHING is consumed or
  // expired (Decision 3's expire is gone).
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  const resA = await postG(bodyG(fleethubDeviceG, R("1"), "code-1", HEXG, "tok-app"));
  const pushA = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("1") && x.data.result === "denied");
  check("master gate (simplified): NO master record — the master_missing verdict rides the FCM answer push (denied, code empty), the HTTP response is the plain ack, the stored answer is complete, the presented code is recorded and NOT consumed, nothing expires",
    resA.__body.ok === true && resA.__body.accepted === true &&
    !("result" in resA.__body) &&
    !!pushA && pushA.data.reason === "master_missing" &&
    pushA.data.code === "" && pushA.token === "tok-app" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("1")].auth_guid === null &&
    GKG.__g.docs["gatekeeper_checkins/" + R("1")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("1")].approval_outcome === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("1")].approval_request_id === null &&
    GKG.__g.docs["gatekeeper_checkins/" + R("1")].last_presented_code === "code-1" &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1" &&
    !!GKG.__g.docs["gatekeeper_checkin_answers/" + R("1")] &&
    GKG.__g.docs["gatekeeper_checkin_answers/" + R("1")].result === "denied" &&
    typeof GKG.__g.docs["gatekeeper_checkin_answers/" + R("1")].completed_ms === "number",
    JSON.stringify(resA.__body));
  // Master record without an auth_guid: the master lives
  // but holds no fresh code — the verdict is master_stale
  // (the sibling's own code, fresh or not, is never a leg).
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({ auth_guid: null, auth_guid_ts: null });
  const resB = await postG(bodyG(fleethubDeviceG, R("2"), "code-1", HEXG, "tok-app"));
  const pushB = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("2") && x.data.result === "denied");
  check("master gate (simplified): a master record WITHOUT an auth_guid — the master_stale verdict by push, plain ack in the response, the prior code untouched",
    resB.__body.ok === true && !("result" in resB.__body) &&
    !!pushB && pushB.data.reason === "master_stale" && pushB.data.code === "" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("2")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("2")].auth_guid === null &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1",
    JSON.stringify(resB.__body));
  // Master without an auth_guid, presented code 5h old:
  // the SAME master_stale verdict — the code's age is not
  // an input to anything anymore.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid_ts =
    new Date(Date.now() - 5 * 3600 * 1000).toISOString();
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({ auth_guid: null, auth_guid_ts: null });
  const resB2 = await postG(bodyG(fleethubDeviceG, R("2b"), "code-1", HEXG, "tok-app"));
  const pushB2 = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("2b") && x.data.result === "denied");
  check("master gate (simplified): a codeless master + a 5-hour-old presented code — the same master_stale verdict by push, the aged code recorded and NOT consumed, no approval request",
    resB2.__body.ok === true && !("result" in resB2.__body) &&
    !!pushB2 && pushB2.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("2b")].auth_guid === null &&
    GKG.__g.docs["gatekeeper_checkins/" + R("2b")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("2b")].approval_request_id === null,
    JSON.stringify(resB2.__body));
  // Master auth_guid stale (>12h): the master_stale
  // verdict — the fresh presented code changes nothing.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({
    auth_guid_ts: new Date(Date.now() - 13 * 3600 * 1000).toISOString() });
  const resC = await postG(bodyG(fleethubDeviceG, R("3"), "code-1", HEXG, "tok-app"));
  const pushC = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("3") && x.data.result === "denied");
  check("master gate (simplified): a master auth_guid OLDER than 12h — the master_stale verdict by push, exactly one push (the verdict), no completion",
    resC.__body.ok === true && !("result" in resC.__body) &&
    GKG.__g.pushes.length === 1 &&
    !!pushC && pushC.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("3")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("3")].auth_guid === null,
    JSON.stringify(resC.__body));
  // Master auth_guid stale AND the presented code old:
  // the same verdict — no park, no burn, nothing pending.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid_ts =
    new Date(Date.now() - 5 * 3600 * 1000).toISOString();
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({
    auth_guid_ts: new Date(Date.now() - 13 * 3600 * 1000).toISOString() });
  const resC2 = await postG(bodyG(fleethubDeviceG, R("3b"), "code-1", HEXG, "tok-app"));
  const pushC2 = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("3b") && x.data.result === "denied");
  check("master gate (simplified): a stale master + an old presented code — master_stale verdict by push, NO pending row (pending_kind null), the aged code NOT consumed",
    resC2.__body.ok === true && !("result" in resC2.__body) &&
    !!pushC2 && pushC2.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("3b")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("3b")].pending_kind === null &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1",
    JSON.stringify(resC2.__body));
  // It's Me self-reauthorization, fresh master (itself).
  resetG();
  GKG.__g.device = itsmeDeviceG;
  GKG.__g.docs["gatekeeper_checkins/master-prior"] = masterRowG({
    sender_guid: "master-prior-req", auth_guid: "code-m",
    device_id: "device-itsme" });
  const resD = await postG(bodyG(itsmeDeviceG, R("4"), "code-m", UIDM, "tok-itsme"));
  const pushD = GKG.__g.pushes.find((x) => x.data && x.data.result === "authorized");
  const rowD = GKG.__g.docs["gatekeeper_checkins/" + R("4")];
  check("itsme self: a fresh master snapshot reauthorizes It's Me itself — NEW auth_guid by FCM to itself, carrying its sender_guid + the new auth_guid",
    resD.__body.result === "authorized" && resD.__body.code === null &&
    !!pushD && pushD.token === "tok-itsme" &&
    pushD.data.sender_guid === R("4") &&
    typeof pushD.data.auth_guid === "string" && pushD.data.auth_guid !== "code-m" &&
    rowD.is_master === true && rowD.auth_guid === pushD.data.auth_guid &&
    rowD.state === "approved",
    JSON.stringify(resD.__body));
  check("itsme self: its presented code is NOT consumed — the prior row keeps it as history",
    GKG.__g.docs["gatekeeper_checkins/master-prior"].auth_guid === "code-m");
  // It's Me self, stale master (itself): under the
  // simplified model there is no master_stale for the
  // master — its own check-in IS the refresh, so an ACTIVE
  // master completes and stamps presence however old its
  // last code is.
  resetG();
  GKG.__g.device = itsmeDeviceG;
  GKG.__g.docs["gatekeeper_checkins/master-prior"] = masterRowG({
    sender_guid: "master-prior-req", auth_guid: "code-m",
    auth_guid_ts: new Date(Date.now() - 13 * 3600 * 1000).toISOString(),
    device_id: "device-itsme" });
  const resE = await postG(bodyG(itsmeDeviceG, R("5"), "code-m", UIDM, "tok-itsme"));
  const pushE = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("5") && x.data.result === "authorized");
  check("itsme self (simplified): a STALE master snapshot does not refuse It's Me — its check-in completes, a NEW code rides the FCM to itself, presence is re-stamped",
    resE.__body.result === "authorized" && resE.__body.reason === "master_freshness" &&
    resE.__body.state === "approved" &&
    !!pushE && typeof pushE.data.auth_guid === "string" &&
    pushE.data.auth_guid !== "code-m" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("5")].is_master === true &&
    GKG.__g.docs["gatekeeper_checkins/" + R("5")].state === "approved" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("5")].auth_guid === pushE.data.auth_guid &&
    GKG.__g.docs["gatekeeper_checkins/master-prior"].auth_guid === "code-m",
    JSON.stringify(resE.__body));
  // Minted together (Dec 22, 2026, 03:20 ET) on the
  // auto-completion path: the completed row's auth_guid and
  // its paired datetimes are all THIS completion's now —
  // the master's 1h-old ts and the prior row's 2h-old ts are
  // carried over NOWHERE, and no write sets the GUID without
  // its paired datetime in the same write.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  const priorTsF = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
  const masterTsF = new Date(Date.now() - 1 * 3600 * 1000).toISOString();
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid_ts = priorTsF;
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({
    auth_guid_ts: masterTsF });
  const beforeF = Date.now();
  const resF = await postG(bodyG(fleethubDeviceG, R("6"), "code-1", HEXG, "tok-app"));
  const rowF = GKG.__g.docs["gatekeeper_checkins/" + R("6")];
  check("minted together (auto-complete): the completed row's auth_guid_ts == auth_current_ts == the completion time — not the master's ts, not the prior row's ts",
    resF.__body.result === "authorized" && !!rowF.auth_guid &&
    rowF.auth_guid_ts === rowF.auth_current_ts &&
    rowF.auth_guid_ts !== masterTsF && rowF.auth_guid_ts !== priorTsF &&
    Math.abs(Date.parse(rowF.auth_guid_ts) - beforeF) < 10000,
    JSON.stringify(rowF));
  check("minted together (auto-complete): every write that sets a non-null auth_guid / auth_current_guid carries its paired datetime in the SAME write",
    GKG.__g.writes.filter((w) => w.id === R("6")).every((w) =>
      (!w.fields.auth_guid || w.fields.auth_guid_ts === rowF.auth_guid_ts) &&
      (!w.fields.auth_current_guid || w.fields.auth_current_ts === rowF.auth_current_ts)));
  // Configurable window at the handler level (Dec 22, 2026,
  // 03:20 ET): with GK_CHECKIN_WINDOW_HOURS set to 0.5, a
  // master auth 1 hour old reads STALE — the check compares
  // (now − master auth datetime) against the CONFIGURED
  // window, not a hard-coded 12h. Simplified model
  // (Dec 25, 2026): the presented code here is 5 hours old
  // and that fact decides NOTHING — under the configured
  // 30-minute window the verdict is master_stale; under
  // the default 12h window the same check-in completes.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid_ts =
    new Date(Date.now() - 5 * 3600 * 1000).toISOString();
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({
    auth_guid_ts: new Date(Date.now() - 1 * 3600 * 1000).toISOString() });
  const postWin = (body, env) => GKG.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, env,
    "/gatekeeper/checkin");
  const resW = await postWin(
    bodyG(fleethubDeviceG, R("7"), "code-1", HEXG, "tok-app"),
    { GK_CHECKIN_WINDOW_HOURS: "0.5" });
  const pushW = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("7") && x.data.result === "denied");
  check("window config (handler): GK_CHECKIN_WINDOW_HOURS=0.5 makes a 1-hour-old master auth read STALE — the master_stale verdict rides the push, no completion, the presented code NOT consumed",
    resW.__body.ok === true && !("result" in resW.__body) &&
    !!pushW && pushW.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("7")].auth_guid === null &&
    GKG.__g.docs["gatekeeper_checkins/" + R("7")].state === "denied" &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1",
    JSON.stringify(resW.__body));
  const resW2 = await postWin(
    bodyG(fleethubDeviceG, R("7b"), "code-1", HEXG, "tok-app"),
    {});
  check("window config (handler): the SAME check-in under the default 12h window completes on the master leg — reason + approval_how master_freshness",
    resW2.__body.result === "authorized" && resW2.__body.reason === "master_freshness" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("7b")].approval_how === "master_freshness",
    JSON.stringify(resW2.__body));
  // The lease binding is INERT (Dec 25, 2026, simplified
  // model): GK_SIBLING_LEASE_MINUTES is no longer read by
  // the glue at all — the binding is removed in the same
  // deployment pass. With the master stale, the verdict is
  // master_stale with the binding set or unset; the
  // presented code's age (2 minutes here) decides nothing.
  resetG();
  GKG.__g.device = fleethubDeviceG;
  GKG.__g.docs["gatekeeper_checkins/prior"] = priorRow("code-1");
  GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid_ts =
    new Date(Date.now() - 2 * 60 * 1000).toISOString();
  GKG.__g.docs["gatekeeper_checkins/master-row"] = masterRowG({
    auth_guid_ts: new Date(Date.now() - 13 * 3600 * 1000).toISOString() });
  const resL = await postWin(
    bodyG(fleethubDeviceG, R("8"), "code-1", HEXG, "tok-app"),
    { GK_SIBLING_LEASE_MINUTES: "1" });
  const pushL = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("8") && x.data.result === "denied");
  check("lease binding inert (handler): GK_SIBLING_LEASE_MINUTES=1 changes NOTHING — with the master stale the verdict is master_stale by push, the code NOT consumed",
    resL.__body.ok === true && !("result" in resL.__body) &&
    !!pushL && pushL.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/prior"].auth_guid === "code-1" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("8")].state === "denied",
    JSON.stringify(resL.__body));
  const resL2 = await postWin(
    bodyG(fleethubDeviceG, R("8b"), "code-1", HEXG, "tok-app"),
    {});
  const pushL2 = GKG.__g.pushes.find(
    (x) => x.data && x.data.request_id === R("8b") && x.data.result === "denied");
  check("lease binding inert (handler): the SAME check-in with NO lease configured answers identically — master_stale by push (the master is stale in both runs; only the master ever decides)",
    resL2.__body.ok === true && !("result" in resL2.__body) &&
    !!pushL2 && pushL2.data.reason === "master_stale" &&
    GKG.__g.docs["gatekeeper_checkins/" + R("8b")].state === "denied",
    JSON.stringify(resL2.__body));
}

// 9h. The panel split (Andrew, Dec 22, 2026, 03:05 ET;
//     ruling-pass action set, Decision 8): the OWNER panel
//     approves pending-APPROVAL entries (master rows — the
//     only approval that exists), denies either pending
//     kind, and revokes ALL row entries (any app, any
//     group); IT'S ME's in-app panel sees only its own
//     app_set_id group, can revoke OTHER entries in it, and
//     can NEVER revoke its own/master entries. It's Me has
//     no approve role anywhere, and — the ruling pass
//     removed the 12:57 in-app deny amendment — no deny leg
//     either: the deny route is gone, for every caller.
{
  const ciBeginH = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ciEndH = src.indexOf("// ---------- Gatekeeper §14.9: the owner view (glue) ----------");
  const ovEndH = src.indexOf("// The §14.9 half of a registry revocation");
  const legsGlueH = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceH = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  const GKH2 = new Function(
    integritySection + "\n" + otSliceH + "\n" + section + "\n" + legsGlueH + "\n" +
    src.slice(ciBeginH, ovEndH) +
    `
    const __h2 = { writes: [], creates: [], docs: {}, device: null, pushes: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __h2.device }; }
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __h2.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) { return __h2.docs[collection + "/" + id] || null; }
    async function firestorePatchFields(env, collection, id, fields) {
      __h2.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __h2.docs[key] = { ...(__h2.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __h2.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__h2.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return []; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, handleGatekeeperOwner, __h2,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemH = publicKey.export({ type: "spki", format: "pem" });
  const HEXH = "0123456789abcdef".repeat(4);
  const G2H = "fedcba9876543210".repeat(4);
  const UIDMH = "aaaa5555aaaa5555".repeat(4);
  const UIDXH = "bbbb6666bbbb6666".repeat(4);
  const itsmeDeviceH = {
    device_id: "device-itsme", device_uid: UIDMH,
    package_name: "com.andrewdhorowitz.me",
    status: "ACTIVE", app_set_id_hash: HEXH, public_key_pem: pemH,
  };
  const fleethubDeviceH = {
    device_id: "device-fixture-1", device_uid: HEXH,
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE", app_set_id_hash: HEXH, public_key_pem: pemH,
  };
  const seedRowH = (docId, over) => {
    GKH2.__h2.docs["gatekeeper_checkins/" + docId] = {
      package_name: "com.andrewlabresearchstudio.fleethub",
      app_set_id_hash: HEXH, device_uid: HEXH, device_id: "device-fixture-1",
      sender_guid: docId, approval_request_id: docId,
      pend_current_ts: new Date().toISOString(),
      state: "pending authorization", escalation_trigger: "first_time",
      fcm_token: "tok-app", auth_guid: null, is_master: false,
      ...over,
    };
  };
  seedRowH("req-m", {
    package_name: "com.andrewdhorowitz.me", is_master: true,
    device_uid: UIDMH, device_id: "device-itsme", fcm_token: "tok-itsme",
  });
  seedRowH("req-f", {});
  seedRowH("req-x", {
    package_name: "com.andrewlabresearchstudio.homehelper",
    app_set_id_hash: G2H, device_uid: UIDXH, device_id: "device-other",
    sender_guid: "req-x", approval_request_id: null,
    state: "approved", auth_guid: "x-code",
    auth_current_guid: "x-code", auth_current_ts: new Date().toISOString(),
    fcm_token: "tok-other",
  });
  let ticketSeqH = 0;
  const makeTicketH = async (action, deviceId) => {
    ticketSeqH += 1;
    const ticket = "ot1." + ticketSeqH.toString(16).padStart(48, "0");
    const docId = await GKH2.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKH2.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: deviceId });
    GKH2.__h2.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return ticket;
  };
  const postH = (path, body) => GKH2.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  const verdictH = async (ticket, body) => GKH2.handleGatekeeperOwner(
    { method: "POST", headers: { get: () => null },
      text: async () => JSON.stringify({ ticket, ...body }) },
    {}, "/gatekeeper/owner/verdict");
  const rowH = (id) => GKH2.__h2.docs["gatekeeper_checkins/" + id];

  // Owner pending list includes the master entry.
  const pendH = await GKH2.handleGatekeeperOwner(
    { method: "GET",
      url: "https://hooks.example/gatekeeper/owner/pending",
      headers: { get: (n) => n === "Authorization"
        ? "Bearer " + "" : null } },
    {}, "/gatekeeper/owner/pending").catch(() => null);
  const pendListRes = await (async () => {
    const t = await makeTicketH("pending", "");
    return GKH2.handleGatekeeperOwner(
      { method: "GET",
        url: "https://hooks.example/gatekeeper/owner/pending",
        headers: { get: (n) => n === "Authorization" ? "Bearer " + t : null } },
      {}, "/gatekeeper/owner/pending");
  })();
  check("panel split: the owner pending list includes both fork kinds — the master entry as kind approval (approvable), the sibling as kind master (deny-only)",
    pendListRes.__body.ok === true &&
    pendListRes.__body.pending.some((i) => i.request_id === "req-m" && i.pending_kind === "approval") &&
    pendListRes.__body.pending.some((i) => i.request_id === "req-f" && i.pending_kind === "master"),
    JSON.stringify(pendListRes.__body));
  // Owner panel approves the MASTER entry: completion + FCM
  // to It's Me carrying its sender_guid + latest auth_guid.
  GKH2.__h2.pushes.length = 0;
  const apprM = await verdictH(await makeTicketH("approve", "req-m"),
    { request_id: "req-m", verdict: "approve" });
  const pushM = GKH2.__h2.pushes.find(
    (x) => x.data && x.data.result === "authorized");
  check("panel split: the owner panel approves a MASTER entry — its record completes with an auth_guid and It's Me gets the success FCM with its sender_guid + latest auth_guid",
    apprM.__body.ok === true && apprM.__body.result === "authorized" &&
    !!pushM && pushM.token === "tok-itsme" &&
    pushM.data.sender_guid === "req-m" &&
    typeof pushM.data.auth_guid === "string" && pushM.data.auth_guid !== "" &&
    rowH("req-m").state === "approved" &&
    rowH("req-m").auth_guid === pushM.data.auth_guid &&
    !JSON.stringify(apprM.__body).includes(pushM.data.auth_guid),
    JSON.stringify(apprM.__body));
  // Minted together (Dec 22, 2026, 03:20 ET) on the
  // owner-approval path: the approved row's paired datetimes
  // are the APPROVAL's now (the row sat pending with
  // auth_guid NULL and no auth ts), both datetime fields
  // agree, and no write set the GUID without its paired
  // datetime in the same write.
  check("minted together (owner approval): the completed MASTER row's auth_guid_ts == auth_current_ts == the approval time, and every GUID-setting write carried its paired datetime",
    !!rowH("req-m").auth_guid &&
    rowH("req-m").auth_guid_ts === rowH("req-m").auth_current_ts &&
    Math.abs(Date.parse(rowH("req-m").auth_guid_ts) - Date.now()) < 10000 &&
    GKH2.__h2.writes.filter((w) => w.id === "req-m").every((w) =>
      (!w.fields.auth_guid || !!w.fields.auth_guid_ts) &&
      (!w.fields.auth_current_guid || !!w.fields.auth_current_ts)),
    JSON.stringify(rowH("req-m")));
  // Owner revoke: ticket binding first (wrong action refuses,
  // nothing written), then the arbitrary-row revoke.
  const wrongRev = await verdictH(await makeTicketH("approve", "req-x"),
    { request_id: "req-x", verdict: "revoke" });
  check("panel split: an owner revoke with a ticket bound to another action is refused (payload_mismatch), the row untouched",
    wrongRev.__body.ok === false && wrongRev.__body.error === "payload_mismatch" &&
    rowH("req-x").state === "approved",
    JSON.stringify(wrongRev.__body));
  const revX = await verdictH(await makeTicketH("revoke", "req-x"),
    { request_id: "req-x", verdict: "revoke" });
  check("panel split: the owner panel revokes an ARBITRARY row — any app, any group, any state — auth_guid nulled, authorization expired at once",
    revX.__body.ok === true && revX.__body.result === "revoked" &&
    revX.__body.state === "revoked" &&
    rowH("req-x").state === "revoked" &&
    rowH("req-x").auth_guid === null &&
    GK.gkCheckinFresh(rowH("req-x").auth_current_ts, Date.now(), GK.GK_CHECKIN_WINDOW_MS) === false,
    JSON.stringify(revX.__body));

  // --- The panel DENY leg is REMOVED (ruling pass,
  //     Andrew, Dec 22, 2026, 17:44 ET + Decision 8). The
  //     12:57 ET amendment's deny coverage is now ABSENCE
  //     coverage: the route is not dispatched for ANY
  //     caller — It's Me, an ordinary app — no row is
  //     touched, nothing is written, no push is sent. It's
  //     Me's panel powers are the entries view and the
  //     pair-keyed revoke above; deny lives only on the
  //     owner panel. Fresh rows: req-d / req-v pending
  //     in-group siblings, req-ap an APPROVED in-group
  //     sibling, req-o pending OUTSIDE the group, req-m2 a
  //     pending MASTER row.
  const UIDAH = "cccc7777cccc7777".repeat(4);
  seedRowH("req-d", {});
  seedRowH("req-v", {});
  seedRowH("req-ap", {
    package_name: "com.andrewlabresearchstudio.homehelper",
    device_uid: UIDAH, device_id: "device-ap", fcm_token: "tok-ap",
    approval_request_id: null, state: "approved", auth_guid: "ap-code",
    auth_current_guid: "ap-code", auth_current_ts: new Date().toISOString(),
  });
  seedRowH("req-o", {
    package_name: "com.andrewlabresearchstudio.homehelper",
    app_set_id_hash: G2H, device_uid: UIDXH, device_id: "device-other",
    sender_guid: "req-o", approval_request_id: "req-o",
    fcm_token: "tok-other",
  });
  seedRowH("req-m2", {
    package_name: "com.andrewdhorowitz.me", is_master: true,
    device_uid: UIDMH, device_id: "device-itsme", fcm_token: "tok-itsme",
  });
  GKH2.__h2.device = itsmeDeviceH;
  GKH2.__h2.writes.length = 0;
  GKH2.__h2.pushes.length = 0;
  const denyGone = await postH("/gatekeeper/checkin/deny", {
    device_id: "device-itsme", challenge_id: "c", signature: "s",
    request_id: "req-d" });
  check("panel deny removed: POST /gatekeeper/checkin/deny is NOT routed for It's Me — 404, the pending sibling untouched, nothing written, no push",
    denyGone.__status === 404 && denyGone.__body.ok === false &&
    denyGone.__body.error === "not_found" &&
    rowH("req-d").state === "pending authorization" &&
    GKH2.__h2.writes.every((w) => w.collection !== "gatekeeper_checkins") &&
    GKH2.__h2.pushes.length === 0,
    JSON.stringify(denyGone.__body));
  const denyGoneMaster = await postH("/gatekeeper/checkin/deny", {
    device_id: "device-itsme", challenge_id: "c", signature: "s",
    request_id: "req-m2" });
  check("panel deny removed: the master row is equally unreachable — 404, untouched",
    denyGoneMaster.__status === 404 &&
    rowH("req-m2").state === "pending authorization",
    JSON.stringify(denyGoneMaster.__body));
  GKH2.__h2.device = fleethubDeviceH;
  const denyGoneOrdinary = await postH("/gatekeeper/checkin/deny", {
    device_id: "device-fixture-1", challenge_id: "c", signature: "s",
    request_id: "req-v" });
  check("panel deny removed: an ordinary app caller gets the same 404 — the leg exists for no one",
    denyGoneOrdinary.__status === 404 &&
    denyGoneOrdinary.__body.error === "not_found" &&
    rowH("req-v").state === "pending authorization",
    JSON.stringify(denyGoneOrdinary.__body));
  GKH2.__h2.device = itsmeDeviceH;
}

// 9i. The devices VIEW + the row's own lifecycle fields
//     (Dec 22, 2026): the check-in row records its role
//     (declared on the call, server-clamped as at enroll)
//     and its approval outcome (approved/denied, when, and
//     how — owner panel vs master-freshness auto-completion)
//     on the row itself, keyed by its sender_guid; cert
//     expiry is NEVER a row field — the owner devices view
//     generates it at read time from the device record,
//     while the device's §14.9 state, freshness, role, and
//     approval come from its LATEST check-in row. An
//     enroll-only device (no check-in row) still appears,
//     with every check-in field null.
{
  // --- pure: the row's role ---
  check("view: a presented authenticator ask under It's Me's package is the row's role",
    GK.gkCheckinRoleForRow("authenticator", GK.GK_PLAY_PACKAGE, {}) === "authenticator");
  check("view: a presented authenticator ask under any other package clamps to no role",
    GK.gkCheckinRoleForRow("authenticator", "com.example.other",
      { requested_role: null }) === null);
  check("view: no presented role falls back to the device record's stored (enroll-clamped) role",
    GK.gkCheckinRoleForRow(undefined, "com.example.other",
      { requested_role: "authenticator" }) === "authenticator" &&
    GK.gkCheckinRoleForRow(null, GK.GK_PLAY_PACKAGE, {}) === null &&
    GK.gkCheckinRoleForRow(undefined, GK.GK_PLAY_PACKAGE, null) === null);
  check("view: an invalid presented role never rejects — the stored role stands",
    GK.gkCheckinRoleForRow("superuser", "com.example.other",
      { requested_role: "authenticator" }) === "authenticator" &&
    GK.gkCheckinRoleForRow(42, "com.example.other", {}) === null);

  // --- pure: the new row carries role + blank approval ---
  const newRow = GK.gkCheckinNewRow({
    senderGuid: "req-role", packageName: "com.example.other",
    deviceId: "dev-1", androidId: "uid-1", appSetId: "grp",
    pendingDatetime: "2026-12-22T10:00:00.000Z",
    role: "authenticator", nowMs: 1,
  });
  check("view: a NEW row records its role and starts with NO approval outcome",
    newRow.role === "authenticator" &&
    newRow.approval_outcome === null &&
    newRow.approval_ts === null &&
    newRow.approval_how === null,
    JSON.stringify(newRow));
  const normRow = GK.gkCheckinRowNormalize("req-role", {
    ...newRow, approval_outcome: "approved",
    approval_ts: "2026-12-22T11:00:00.000Z", approval_how: "owner_panel",
  });
  check("view: normalize surfaces the row's role + approval fields",
    normRow.role === "authenticator" &&
    normRow.approval_outcome === "approved" &&
    normRow.approval_ts === "2026-12-22T11:00:00.000Z" &&
    normRow.approval_how === "owner_panel");

  // --- pure: latest row per device ---
  const rowAt = (id, deviceId, ts, extra) => GK.gkCheckinRowNormalize(id, {
    device_id: deviceId, pending_datetime: ts,
    sender_guid: id, state: "pending authorization", ...extra,
  });
  const latest = GK.gkLatestCheckinByDevice([
    rowAt("r-old", "dev-1", "2026-12-22T09:00:00.000Z"),
    rowAt("r-new", "dev-1", "2026-12-22T10:00:00.000Z"),
    rowAt("r-other", "dev-2", "2026-12-22T08:00:00.000Z"),
    rowAt("r-nodev", "", "2026-12-22T12:00:00.000Z"),
    rowAt("r-tie-a", "dev-3", "2026-12-22T10:00:00.000Z"),
    rowAt("r-tie-b", "dev-3", "2026-12-22T10:00:00.000Z"),
  ]);
  check("view: the latest row per device wins on pending_datetime; deviceless rows are skipped; ties break on the row id",
    latest["dev-1"].id === "r-new" &&
    latest["dev-2"].id === "r-other" &&
    latest["dev-3"].id === "r-tie-b" &&
    Object.keys(latest).length === 3,
    JSON.stringify(Object.keys(latest)));

  // --- pure: the view item's sourcing ---
  const registryDevice = {
    device_name: "Phone A", status: "ACTIVE",
    created_at: "2026-12-01T00:00:00.000Z",
    last_seen_at: "2026-12-01T00:00:00.000Z",
    cert_expires_at: "2027-06-01T00:00:00.000Z",
    current_serial: "2026-001",
  };
  const latestRow = GK.gkCheckinRowNormalize("r-new", {
    device_id: "dev-1", sender_guid: "r-new",
    package_name: "com.andrewlabresearchstudio.fleethub",
    pending_datetime: "2026-12-22T10:00:00.000Z",
    state: "approved", role: null,
    auth_guid: "code-x", auth_guid_ts: "2026-12-22T10:05:00.000Z",
    approval_outcome: "approved",
    approval_ts: "2026-12-22T10:05:00.000Z",
    approval_how: "master_freshness",
    // A row must never be the cert source: even a row
    // object carrying a stray cert value is ignored.
    cert_expires_at: "1999-01-01T00:00:00.000Z",
  });
  const viewItem = GK.gkDeviceViewItem("dev-1", registryDevice, 0, latestRow);
  check("view: cert expiry comes from the DEVICE RECORD at read time — never from the check-in row",
    viewItem.cert_expires_at === "2027-06-01T00:00:00.000Z",
    JSON.stringify(viewItem.cert_expires_at));
  check("view: state, freshness, role, and approval come from the LATEST check-in row",
    viewItem.package_name === "com.andrewlabresearchstudio.fleethub" &&
    viewItem.checkin_state === "approved" &&
    viewItem.last_checkin_at === "2026-12-22T10:00:00.000Z" &&
    viewItem.checkin_sender_guid === "r-new" &&
    viewItem.checkin_role === null &&
    viewItem.approval_outcome === "approved" &&
    viewItem.approval_ts === "2026-12-22T10:05:00.000Z" &&
    viewItem.approval_how === "master_freshness" &&
    viewItem.pend_current_guid === "r-new" &&
    viewItem.auth_current_guid === "code-x" &&
    viewItem.auth_current_ts === "2026-12-22T10:05:00.000Z",
    JSON.stringify(viewItem));
  const enrollOnly = GK.gkDeviceViewItem("dev-9",
    { ...registryDevice, status: "PENDING" }, 0, null);
  check("view: an enroll-only device (no check-in row) keeps its registry facts and reads null on every check-in field",
    enrollOnly.status === "PENDING" &&
    enrollOnly.cert_expires_at === "2027-06-01T00:00:00.000Z" &&
    enrollOnly.checkin_state === null &&
    enrollOnly.package_name === null &&
    enrollOnly.last_checkin_at === null &&
    enrollOnly.checkin_sender_guid === null &&
    enrollOnly.approval_outcome === null &&
    enrollOnly.pend_current_guid === null &&
    enrollOnly.auth_current_ts === null,
    JSON.stringify(enrollOnly));
  check("view: a device record with no status still shapes to null (the registry contract stands)",
    GK.gkDeviceViewItem("dev-x", { device_name: "No status" }, 0, latestRow) === null);
}

// 9i (glue). The completion paths write the approval
//     fields on the row they complete — owner approve,
//     owner deny, and the check-in's own master-freshness
//     auto-completion — and /gatekeeper/devices serves the
//     derived view end to end.
{
  const ciBeginF = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ovEndF = src.indexOf("// The §14.9 half of a registry revocation");
  const legsGlueF = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceF = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  const GKF = new Function(
    integritySection +
    "\n" +
    otSliceF +
    "\n" +
    section +
    "\n" +
    legsGlueF +
    "\n" +
    src.slice(ciBeginF, ovEndF) +
    `
    const __f = { writes: [], creates: [], docs: {}, devices: [], device: null, pushes: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkLoadDevice(env, id) { return null; }
    async function gkAuthenticateDevice(env, body, action) { return { device: __f.device }; }
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __f.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __f.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      __f.writes.push({ collection, id, fields });
      const key = collection + "/" + id;
      __f.docs[key] = { ...(__f.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __f.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__f.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) { return __f.devices; }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, handleGatekeeperOwner, __f,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemF = publicKey.export({ type: "spki", format: "pem" });
  const HEXF = "0123456789abcdef".repeat(4);
  const ordinaryDevice = {
    device_id: "device-a",
    package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE",
    app_set_id_hash: HEXF,
    device_uid: HEXF,
    public_key_pem: pemF,
  };
  const itsmeDevice = {
    device_id: "device-m",
    package_name: "com.andrewdhorowitz.me",
    status: "ACTIVE",
    app_set_id_hash: HEXF,
    device_uid: "f".repeat(64),
    requested_role: "authenticator",
    public_key_pem: pemF,
  };
  let ticketSeqF = 0;
  const makeTicketF = async (action, deviceId) => {
    ticketSeqF += 1;
    const ticket = "ot1." + ticketSeqF.toString(16).padStart(48, "0");
    const docId = await GKF.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKF.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: deviceId });
    GKF.__f.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return ticket;
  };
  const postF = (path, body) => GKF.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  const verdictF = async (body) => GKF.handleGatekeeperOwner(
    { method: "POST", headers: { get: () => null },
      text: async () => JSON.stringify(body) },
    {}, "/gatekeeper/owner/verdict");
  const checkinBodyF = (device, requestId, presentedCode) => ({
    device_id: device.device_id,
    challenge_id: "challenge-fixture",
    signature: "fixture-signature",
    request_id: requestId,
    client_ts: new Date().toISOString(),
    presented_code: presentedCode,
    app_set_id_hash: HEXF,
    email: "",
    app_version: "1.0.21",
    fcm_token: "tok-" + device.device_id,
    device_uid: device.device_uid,
  });
  const rowF = (id) => GKF.__f.docs["gatekeeper_checkins/" + id];

  // Role on the row: It's Me's row records the clamped
  // authenticator role; an ordinary device's records none.
  // The master runs PENDING here — its first enrollment,
  // the one state that still waits for the owner.
  GKF.__f.device = { ...itsmeDevice, status: "PENDING" };
  await postF("/gatekeeper/checkin", checkinBodyF(itsmeDevice, "req-m1", ""));
  check("view glue: It's Me's check-in row records role=authenticator (the enroll-clamped declaration)",
    !!rowF("req-m1") && rowF("req-m1").role === "authenticator" &&
    rowF("req-m1").approval_outcome === null,
    JSON.stringify(rowF("req-m1") && rowF("req-m1").role));
  GKF.__f.device = ordinaryDevice;
  GKF.__f.pushes.length = 0;
  await postF("/gatekeeper/checkin", checkinBodyF(ordinaryDevice, "req-a1", ""));
  check("view glue: an ordinary device's check-in row records NO role — and with no fresh master yet its verdict is the master_stale denial (outcome denied, how null, the denial pushed, nothing parked)",
    !!rowF("req-a1") && rowF("req-a1").role === null &&
    rowF("req-a1").state === "denied" &&
    rowF("req-a1").approval_outcome === "denied" &&
    rowF("req-a1").approval_how === null &&
    typeof rowF("req-a1").approval_ts === "string" &&
    rowF("req-a1").last_answer_reason === "master_stale" &&
    rowF("req-a1").approval_request_id === null &&
    GKF.__f.pushes.some((x) => x.data &&
      x.data.request_id === "req-a1" && x.data.result === "denied" &&
      x.data.reason === "master_stale"),
    JSON.stringify(rowF("req-a1")));

  // Owner-panel approval writes the outcome on the row,
  // keyed by its sender_guid (the document IS the request),
  // approval time minted together with the auth_guid. The
  // approved row is the MASTER's (req-m1): under the fork
  // (Decision 8) it is the only approvable row — a
  // non-master's row is never pending at all under the
  // simplified model (req-a1 above was answered at once).
  GKF.__f.pushes.length = 0;
  const apprM1 = await verdictF({
    ticket: await makeTicketF("approve", "req-m1"),
    request_id: "req-m1", verdict: "approve" });
  check("view glue: the owner-panel approval writes approval_outcome/how on THE row (doc = sender_guid), approval_ts == auth_guid_ts",
    apprM1.__body.ok === true &&
    rowF("req-m1").approval_outcome === "approved" &&
    rowF("req-m1").approval_how === "owner_panel" &&
    typeof rowF("req-m1").approval_ts === "string" &&
    rowF("req-m1").approval_ts === rowF("req-m1").auth_guid_ts &&
    typeof rowF("req-m1").auth_guid === "string" && !!rowF("req-m1").auth_guid,
    JSON.stringify(rowF("req-m1")));
  const issuedForM1 = rowF("req-m1").auth_guid;

  // Master-freshness auto-completion writes the outcome on
  // the NEW row with how = master_freshness: It's Me
  // presents the approved code and re-authorizes against
  // its own fresh row.
  GKF.__f.docs["gatekeeper_checkins/master-row"] = {
    package_name: "com.andrewdhorowitz.me",
    is_master: true,
    app_set_id_hash: HEXF, app_set_id: HEXF,
    device_uid: "master-uid", android_id: "master-uid",
    device_id: "device-m",
    sender_guid: "master-req",
    auth_guid: "master-code",
    auth_guid_ts: new Date().toISOString(),
    auth_current_guid: "master-code",
    auth_current_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-anchor",
  };
  GKF.__f.device = itsmeDevice;
  await postF("/gatekeeper/checkin", checkinBodyF(itsmeDevice, "req-m2", issuedForM1));
  // (itsmeDevice is the ACTIVE fixture — the approval above
  // is what an enrollment approval leaves behind.)
  check("view glue: auto-completion writes approval_outcome=approved, how=master_freshness on the new row, approval_ts == its auth_guid_ts",
    !!rowF("req-m2") &&
    rowF("req-m2").state === "approved" &&
    rowF("req-m2").approval_outcome === "approved" &&
    rowF("req-m2").approval_how === "master_freshness" &&
    rowF("req-m2").approval_ts === rowF("req-m2").auth_guid_ts,
    JSON.stringify(rowF("req-m2")));
  GKF.__f.device = ordinaryDevice;

  // Owner-panel denial writes the outcome on the row; no
  // code is issued and none is implied by the fields. The
  // deniable row is a PENDING master's (a second It's Me
  // enrollment) — under the simplified model it is the
  // only kind of row that can wait for a verdict at all.
  const itsmeDevice2 = { ...itsmeDevice, device_id: "device-m2",
    status: "PENDING" };
  GKF.__f.device = itsmeDevice2;
  await postF("/gatekeeper/checkin", checkinBodyF(itsmeDevice2, "req-m3", ""));
  const denyM3 = await verdictF({
    ticket: await makeTicketF("deny", "req-m3"),
    request_id: "req-m3", verdict: "deny" });
  check("view glue: the owner-panel denial writes approval_outcome=denied, how=owner_panel, approval_ts set — auth_guid stays NULL",
    denyM3.__body.ok === true &&
    rowF("req-m3").approval_outcome === "denied" &&
    rowF("req-m3").approval_how === "owner_panel" &&
    typeof rowF("req-m3").approval_ts === "string" &&
    rowF("req-m3").auth_guid === null,
    JSON.stringify(rowF("req-m3")));
  GKF.__f.device = ordinaryDevice;

  // The devices view, end to end: device A's state comes
  // from its latest row (req-a1, the master_stale verdict —
  // denied), its cert expiry from the registry;
  // enroll-only device B appears with null check-in fields.
  GKF.__f.devices = [
    { id: "device-a", fields: {
      device_name: "Phone A", status: "ACTIVE",
      created_at: "2026-12-01T00:00:00.000Z",
      last_seen_at: "2026-12-01T00:00:00.000Z",
      cert_expires_at: "2027-06-01T00:00:00.000Z",
    } },
    { id: "device-b", fields: {
      device_name: "Phone B", status: "PENDING",
      created_at: "2026-12-02T00:00:00.000Z",
      cert_expires_at: "2027-07-01T00:00:00.000Z",
    } },
  ];
  const viewRes = await postF("/gatekeeper/devices",
    { ticket: await makeTicketF("list", "") });
  const viewDevices = viewRes.__body && viewRes.__body.devices;
  const viewA = Array.isArray(viewDevices) &&
    viewDevices.find((d) => d.device_id === "device-a");
  const viewB = Array.isArray(viewDevices) &&
    viewDevices.find((d) => d.device_id === "device-b");
  check("view glue: /gatekeeper/devices derives each device's state + freshness from its LATEST check-in row and its cert expiry from the registry",
    viewRes.__body.ok === true && !!viewA &&
    viewA.checkin_state === "denied" &&
    viewA.checkin_sender_guid === "req-a1" &&
    viewA.last_checkin_at === rowF("req-a1").pending_datetime &&
    viewA.approval_outcome === "denied" &&
    viewA.approval_how === null &&
    viewA.cert_expires_at === "2027-06-01T00:00:00.000Z",
    JSON.stringify(viewA));
  check("view glue: the enroll-only device appears with its registry facts (cert expiry included) and null check-in fields",
    !!viewB && viewB.status === "PENDING" &&
    viewB.cert_expires_at === "2027-07-01T00:00:00.000Z" &&
    viewB.checkin_state === null &&
    viewB.last_checkin_at === null &&
    viewB.checkin_sender_guid === null &&
    viewB.approval_outcome === null &&
    viewB.pend_current_guid === null,
    JSON.stringify(viewB));
}

// 9j. The ruling pass (Andrew, Dec 22–23, 2026), end to
//     end through the real handlers: the malformed App Set
//     ID check-in mark (Decision 7 / B3), the registry-status
//     gate (Decision 2 / B1), the pending fork at the
//     handler level, supersede at discovery (Decision 5),
//     approve narrowed to pending-approval rows
//     (Decision 8), the owner signal (Decision 9,
//     retired Dec 30, 2026, board 965 — pinned silent), the
//     Dec 23 one-approval act (activation + completion in
//     one verdict), and the pair-keyed revocation
//     retirement keyed by the explicit registry id (B1).
//     Device records here carry NO device_id field — the
//     production shape: the id is the document id only.
{
  const ciBeginJ = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ovEndJ = src.indexOf("// ---------- Owner one-time tickets: legs ----------");
  const legsGlueJ = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceJ = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  check("ruling-pass harness: slices located",
    ciBeginJ > 0 && ovEndJ > ciBeginJ, `ci=${ciBeginJ} ovEnd=${ovEndJ}`);
  const GKJ = new Function(
    integritySection + "\n" + otSliceJ + "\n" + section + "\n" + legsGlueJ + "\n" +
    src.slice(ciBeginJ, ovEndJ) +
    `
    const __j = { docs: {}, pushes: [], creates: [], alerts: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkAuthenticateDevice(env, body, action) {
      const d = __j.docs["gatekeeper_devices/" + body.device_id];
      return d ? { device: d } : { error: "device_unknown" };
    }
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __j.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __j.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      const key = collection + "/" + id;
      __j.docs[key] = { ...(__j.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __j.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__j.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) {
      return Object.entries(__j.docs)
        .filter(([k]) => k.startsWith("gatekeeper_devices/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_devices/".length), fields }));
    }
    async function upsertAlertDoc(env, id, fields) { __j.alerts.push({ id, fields }); }
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, handleGatekeeperOwner, __j,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pemJ = publicKey.export({ type: "spki", format: "pem" });
  const HEXJ = "0123456789abcdef".repeat(4);
  const UIDMJ = "aaaa5555aaaa5555".repeat(4);
  const UIDSJ = "bbbb6666bbbb6666".repeat(4);
  const OKV = JSON.stringify({ result: "ok" });
  const J = (n) => "01941f2a-7b3c-7000-8000-0000000000j" + n;
  const seedDeviceJ = (id, fields) => {
    GKJ.__j.docs["gatekeeper_devices/" + id] = { public_key_pem: pemJ, ...fields };
  };
  const devJ = (id) => GKJ.__j.docs["gatekeeper_devices/" + id];
  const rowJ = (id) => GKJ.__j.docs["gatekeeper_checkins/" + id];
  const postJ = (path, body) => GKJ.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  const bodyJ = (deviceId, requestId, presentedCode, uid, group) => ({
    device_id: deviceId, challenge_id: "c", signature: "s",
    request_id: requestId, presented_code: presentedCode,
    app_set_id_hash: group === undefined ? HEXJ : group,
    email: "", app_version: "1.0.21",
    fcm_token: "tok-" + deviceId, device_uid: uid,
  });
  let ticketSeqJ = 0;
  const makeTicketJ = async (action, deviceId) => {
    ticketSeqJ += 1;
    const ticket = "ot1." + ticketSeqJ.toString(16).padStart(48, "0");
    const docId = await GKJ.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKJ.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: deviceId });
    GKJ.__j.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return { ticket, docId };
  };
  const verdictJ = async (ticket, body) => GKJ.handleGatekeeperOwner(
    { method: "POST", headers: { get: () => null },
      text: async () => JSON.stringify({ ticket, ...body }) },
    {}, "/gatekeeper/owner/verdict");

  // The shape itself (pure).
  check("ruling pass pure: the App Set ID shape is exactly 64 lowercase hex",
    GK.GK_APP_SET_ID_SHAPE.test(HEXJ) &&
    !GK.GK_APP_SET_ID_SHAPE.test(HEXJ.toUpperCase()) &&
    !GK.GK_APP_SET_ID_SHAPE.test("abc123") &&
    !GK.GK_APP_SET_ID_SHAPE.test("g".repeat(64)));

  // J1: malformed App Set ID on CHECK-IN — born denied, and
  // the malformed value is never adopted: the device record
  // (which carries NO group) stays groupless, the row's
  // group fields are null.
  seedDeviceJ("device-sib", {
    device_name: "Sibling", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE", device_uid: UIDSJ,
  });
  const resJ1 = await postJ("/gatekeeper/checkin",
    bodyJ("device-sib", J("1"), "", UIDSJ, "not-a-hex-group"));
  check("malformed check-in: answered AT ONCE denied app_set_id_malformed, state denied, code null",
    resJ1.__status === 200 && resJ1.__body.ok === true &&
    resJ1.__body.result === "denied" &&
    resJ1.__body.reason === "app_set_id_malformed" &&
    resJ1.__body.state === "denied" && resJ1.__body.code === null,
    JSON.stringify(resJ1.__body));
  check("malformed check-in: the row is born denied with NULL group fields, and the malformed value was NEVER adopted or backfilled onto the device record (B3)",
    !!rowJ(J("1")) && rowJ(J("1")).state === "denied" &&
    rowJ(J("1")).app_set_id === null && rowJ(J("1")).app_set_id_hash === null &&
    rowJ(J("1")).approval_outcome === "denied" &&
    !("app_set_id_hash" in devJ("device-sib")) &&
    GKJ.__j.pushes.length === 0 &&
    GKJ.__j.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "checkin_app_set_id_malformed"),
    JSON.stringify(rowJ(J("1"))));
  // J1b: a malformed submission is denied even when the
  // device record DOES carry a (different) stored group —
  // the mark is judged on the submission, not rescued and
  // not an identity_mismatch.
  seedDeviceJ("device-sib2", {
    device_name: "Sibling 2", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE", device_uid: UIDSJ, app_set_id_hash: HEXJ,
  });
  const resJ1b = await postJ("/gatekeeper/checkin",
    bodyJ("device-sib2", J("2"), "", UIDSJ, "zzzz"));
  check("malformed check-in: a stored group does not rescue a malformed submission — denied app_set_id_malformed (not identity_mismatch), the stored group untouched",
    resJ1b.__body.result === "denied" &&
    resJ1b.__body.reason === "app_set_id_malformed" &&
    devJ("device-sib2").app_set_id_hash === HEXJ &&
    rowJ(J("2")).app_set_id_hash === null,
    JSON.stringify(resJ1b.__body));

  // J2: the registry-status gate — MASTER ONLY under the
  // simplified model (Dec 25, 2026). A REVOKED or DENIED
  // NON-master's status is never consulted: its check-in
  // stands or falls on the master's freshness alone (here
  // no master exists yet in the group, so the verdict is
  // master_missing, delivered by push). The gate itself
  // survives exactly where the model keeps it: It's Me.
  GKJ.__j.docs["gatekeeper_checkins/sib-prior"] = {
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXJ, app_set_id: HEXJ, device_uid: UIDSJ,
    android_id: UIDSJ, device_id: "device-revoked",
    sender_guid: "sib-prior-req", auth_guid: "sib-code",
    auth_guid_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-device-revoked",
  };
  seedDeviceJ("device-revoked", {
    device_name: "Revoked", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "REVOKED", device_uid: UIDSJ, app_set_id_hash: HEXJ,
  });
  GKJ.__j.pushes.length = 0;
  const resJ2 = await postJ("/gatekeeper/checkin",
    bodyJ("device-revoked", J("3"), "sib-code", UIDSJ));
  const pushJ2 = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("3") && x.data.result === "denied");
  check("registry gate (simplified): a REVOKED NON-master is NOT refused for its status — the master test answers instead (master_missing verdict by push, plain ack), the held code NOT consumed, the record untouched",
    resJ2.__body.ok === true && !("result" in resJ2.__body) &&
    !!pushJ2 && pushJ2.data.reason === "master_missing" &&
    !!rowJ(J("3")) && rowJ(J("3")).state === "denied" &&
    rowJ(J("3")).last_answer_reason === "master_missing" &&
    rowJ(J("3")).last_presented_code === "sib-code" &&
    GKJ.__j.docs["gatekeeper_checkins/sib-prior"].auth_guid === "sib-code" &&
    devJ("device-revoked").status === "REVOKED",
    JSON.stringify(resJ2.__body));
  seedDeviceJ("device-denied", {
    device_name: "Denied", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "DENIED", device_uid: UIDSJ, app_set_id_hash: HEXJ,
    enroll_outcome: "denied",
  });
  const resJ2b = await postJ("/gatekeeper/checkin",
    bodyJ("device-denied", J("4"), "", UIDSJ));
  const pushJ2b = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("4") && x.data.result === "denied");
  check("registry gate (simplified): a DENIED non-master likewise answers on the master test alone — master_missing verdict by push, NOT device_denied",
    resJ2b.__body.ok === true && !("result" in resJ2b.__body) &&
    !!pushJ2b && pushJ2b.data.reason === "master_missing" &&
    rowJ(J("4")).state === "denied" &&
    rowJ(J("4")).last_answer_reason === "master_missing",
    JSON.stringify(resJ2b.__body));
  // The gate where it still lives: It's Me itself.
  seedDeviceJ("device-mrev", {
    device_name: "Revoked master", package_name: "com.andrewdhorowitz.me",
    status: "REVOKED", device_uid: UIDMJ, app_set_id_hash: HEXJ,
  });
  GKJ.__j.pushes.length = 0;
  const resJ2c = await postJ("/gatekeeper/checkin",
    bodyJ("device-mrev", J("3m"), "", UIDMJ));
  check("registry gate: a REVOKED MASTER is refused at birth — denied device_revoked in the response, row recorded, no FCM",
    resJ2c.__body.result === "denied" &&
    resJ2c.__body.reason === "device_revoked" &&
    resJ2c.__body.state === "denied" && resJ2c.__body.code === null &&
    !!rowJ(J("3m")) && rowJ(J("3m")).state === "denied" &&
    rowJ(J("3m")).last_answer_reason === "device_revoked" &&
    GKJ.__j.pushes.length === 0,
    JSON.stringify(resJ2c.__body));
  seedDeviceJ("device-mden", {
    device_name: "Denied master", package_name: "com.andrewdhorowitz.me",
    status: "DENIED", device_uid: UIDMJ, app_set_id_hash: HEXJ,
    enroll_outcome: "denied",
  });
  const resJ2d = await postJ("/gatekeeper/checkin",
    bodyJ("device-mden", J("4m"), "", UIDMJ));
  check("registry gate: a DENIED MASTER is refused at birth — denied device_denied",
    resJ2d.__body.result === "denied" &&
    resJ2d.__body.reason === "device_denied" &&
    rowJ(J("4m")).state === "denied",
    JSON.stringify(resJ2d.__body));

  // J3: the Dec 23 one-approval act. A PENDING It's Me
  // device (requesting the authenticator role) checks in
  // codeless → pending approval (no owner signal fires —
  // Decision 9 retired, board 965); the
  // owner's single approve verdict then activates the
  // device record AND completes the check-in together.
  seedDeviceJ("device-mj", {
    device_name: "It's Me phone", package_name: "com.andrewdhorowitz.me",
    status: "PENDING", attestation_verdict: OKV,
    requested_role: "authenticator", granted_role: null,
    device_uid: UIDMJ, app_set_id_hash: HEXJ,
  });
  GKJ.__j.alerts.length = 0;
  const resJ3 = await postJ("/gatekeeper/checkin",
    bodyJ("device-mj", J("5"), "", UIDMJ));
  check("one-approval: a PENDING master's codeless check-in lands pending approval (it cannot complete, Decision 2) — and NO owner signal fires (Decision 9 retired, board 965)",
    resJ3.__body.result === "pending" &&
    resJ3.__body.state === "pending approval" &&
    !!rowJ(J("5")) && rowJ(J("5")).pending_kind === "approval" &&
    rowJ(J("5")).approval_request_id === J("5") &&
    GKJ.__j.alerts.length === 0,
    JSON.stringify(resJ3.__body));
  GKJ.__j.pushes.length = 0;
  const tJ3 = await makeTicketJ("approve", J("5"));
  const apprJ3 = await verdictJ(tJ3.ticket,
    { request_id: J("5"), verdict: "approve" });
  const pushJ3 = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("5") && x.data.result === "authorized");
  check("one-approval: the single approve verdict completes the check-in (FCM carries the code) AND activates the device record with its granted role — neither half left outstanding",
    apprJ3.__body.ok === true && apprJ3.__body.result === "authorized" &&
    !!pushJ3 && typeof pushJ3.data.code === "string" && pushJ3.data.code !== "" &&
    rowJ(J("5")).state === "approved" &&
    rowJ(J("5")).auth_guid === pushJ3.data.code &&
    devJ("device-mj").status === "ACTIVE" &&
    devJ("device-mj").granted_role === "authenticator" &&
    GKJ.__j.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "activate_with_checkin_approval"),
    JSON.stringify(apprJ3.__body));

  // J4: a PENDING non-master under the simplified model:
  // its registry status is never consulted — the master
  // (approved in J3, still fresh) completes its check-in
  // like any sibling's. The code it presented is recorded;
  // its pair row's code stands untouched (nothing is
  // consumed, ever); its record STAYS PENDING — a check-in
  // never activates a non-master (the vouch's activation
  // half is gone with the vouch).
  GKJ.__j.docs["gatekeeper_checkins/sib2-prior"] = {
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXJ, app_set_id: HEXJ, device_uid: UIDSJ,
    android_id: UIDSJ, device_id: "device-pend",
    sender_guid: "sib2-prior-req", auth_guid: "pend-code",
    auth_guid_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-device-pend",
  };
  seedDeviceJ("device-pend", {
    device_name: "Pending sibling", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "PENDING", attestation_verdict: OKV,
    device_uid: UIDSJ, app_set_id_hash: HEXJ,
  });
  GKJ.__j.pushes.length = 0;
  const resJ4 = await postJ("/gatekeeper/checkin",
    bodyJ("device-pend", J("6"), "pend-code", UIDSJ));
  const pushJ4 = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("6") && x.data.result === "authorized");
  check("simplified: a PENDING non-master COMPLETES on the fresh master — authorized, new code ONLY in the FCM, row approved how master_freshness, presented code recorded, pair code NOT consumed, record still PENDING",
    resJ4.__body.result === "authorized" &&
    resJ4.__body.reason === "master_freshness" &&
    resJ4.__body.state === "approved" && resJ4.__body.code === null &&
    !!pushJ4 && typeof pushJ4.data.code === "string" && pushJ4.data.code !== "" &&
    !!rowJ(J("6")) && rowJ(J("6")).state === "approved" &&
    rowJ(J("6")).approval_how === "master_freshness" &&
    rowJ(J("6")).last_presented_code === "pend-code" &&
    GKJ.__j.docs["gatekeeper_checkins/sib2-prior"].auth_guid === "pend-code" &&
    devJ("device-pend").status === "PENDING",
    JSON.stringify(resJ4.__body));

  // J5: supersede at discovery — under the simplified
  // model the only rows that can be pending are a PENDING
  // master's, so the scenario runs there: the enrolling
  // master checks in again; its earlier pending-approval
  // row closes as superseded and the pair has exactly one
  // live pending row.
  seedDeviceJ("device-sib3", {
    device_name: "Sibling 3", package_name: "com.andrewlabresearchstudio.fleethub",
    status: "ACTIVE", device_uid: UIDSJ, app_set_id_hash: HEXJ,
  });
  // device-sib3 shares the pair (group + UIDSJ) with the
  // rows above; use its own uid to keep the pair distinct.
  const UID3 = "dddd8888dddd8888".repeat(4);
  devJ("device-sib3").device_uid = UID3;
  const UIDM2 = "9999000099990000".repeat(4);
  seedDeviceJ("device-mj2", {
    device_name: "It's Me phone 2", package_name: "com.andrewdhorowitz.me",
    status: "PENDING", attestation_verdict: OKV,
    requested_role: "authenticator", granted_role: null,
    device_uid: UIDM2, app_set_id_hash: HEXJ,
  });
  const resJ5a = await postJ("/gatekeeper/checkin",
    bodyJ("device-mj2", J("7"), "", UIDM2));
  const resJ5b = await postJ("/gatekeeper/checkin",
    bodyJ("device-mj2", J("8"), "", UIDM2));
  check("supersede: a new check-in supersedes the pair's earlier active pending row — it lands denied/superseded with no approval request; the new row is the pair's one live pending row (Decision 5)",
    resJ5a.__body.state === "pending approval" &&
    resJ5b.__body.state === "pending approval" &&
    rowJ(J("7")).state === "denied" &&
    rowJ(J("7")).approval_outcome === "superseded" &&
    rowJ(J("7")).approval_how === "superseded" &&
    rowJ(J("7")).approval_request_id === null &&
    rowJ(J("8")).state === "pending approval" &&
    rowJ(J("8")).pending_kind === "approval" &&
    rowJ(J("8")).approval_request_id === J("8"),
    JSON.stringify({ a: resJ5a.__body, b: resJ5b.__body }));

  // J6: approve aimed at a pending-MASTER row is refused
  // approve_not_available — before the ticket is burned —
  // and the row still waits. No check-in can CREATE such
  // a row under the simplified model; the row here is
  // seeded history (the store still holds rows the old
  // fork parked), and Decision 8's refusal still governs
  // them.
  GKJ.__j.docs["gatekeeper_checkins/legacy-pm"] = {
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXJ, app_set_id: HEXJ, device_uid: UIDSJ,
    android_id: UIDSJ, device_id: "device-legacy",
    sender_guid: "legacy-pm", state: "pending master",
    pending_kind: "master", approval_request_id: "legacy-pm",
    fcm_token: "tok-legacy",
  };
  const tJ6 = await makeTicketJ("approve", "legacy-pm");
  const apprJ6 = await verdictJ(tJ6.ticket,
    { request_id: "legacy-pm", verdict: "approve" });
  check("action set: approving a pending-master row is refused approve_not_available, the ticket is NOT burned, the row still waits (Decision 8)",
    apprJ6.__body.ok === false &&
    apprJ6.__body.error === "approve_not_available" &&
    GKJ.__j.docs["owner_tickets/" + tJ6.docId].used === false &&
    rowJ("legacy-pm").state === "pending master",
    JSON.stringify(apprJ6.__body));

  // J7: the revocation retirement (B1) — the owner revokes
  // the sibling's registry record through the transition
  // leg; its check-in rows' authorization is retired
  // pair-keyed, found by the EXPLICIT registry id (the
  // device record carries no device_id field to key on).
  GKJ.__j.docs["gatekeeper_checkins/sib3-prior"] = {
    package_name: "com.andrewlabresearchstudio.fleethub",
    app_set_id_hash: HEXJ, app_set_id: HEXJ, device_uid: UID3,
    android_id: UID3, device_id: "device-sib3",
    sender_guid: "sib3-prior-req", auth_guid: "sib3-code",
    auth_guid_ts: new Date().toISOString(),
    auth_current_guid: "sib3-code",
    auth_current_ts: new Date().toISOString(),
    state: "approved", fcm_token: "tok-device-sib3",
  };
  const tJ7 = await makeTicketJ("revoke", "device-sib3");
  const revJ7 = await postJ("/gatekeeper/revoke",
    { ticket: tJ7.ticket, device_id: "device-sib3" });
  const retired = GKJ.__j.docs["gatekeeper_checkins/sib3-prior"];
  check("retirement (B1): a registry revocation retires the device's check-in rows pair-keyed — auth_guid nulled AND its paired datetime expired, the retired code kept only as history",
    revJ7.__body.ok === true && revJ7.__body.status === "REVOKED" &&
    devJ("device-sib3").status === "REVOKED" &&
    retired.auth_guid === null &&
    retired.auth_current_guid === null &&
    retired.auth_guid_ts === retired.auth_current_ts &&
    Date.parse(retired.auth_guid_ts) <= Date.now() - 11 * 3600 * 1000 &&
    retired.auth_old_guid === "sib3-code",
    JSON.stringify(revJ7.__body));

  // J8: the simplified model where the sibling vouch used
  // to be (vouch removed, Dec 25, 2026). A PENDING
  // non-master's codeless first check-in completes on the
  // fresh master alone (J3's master, group HEXJ) — the
  // first code rides ONLY the FCM success broadcast, the
  // response carries none — and the enrolling record is
  // NOT activated: a non-master's registry status is never
  // consulted and never changed by a check-in.
  seedDeviceJ("device-vouch", {
    device_name: "Enrolling sibling", package_name: "com.andrewlabresearchstudio.familyboard",
    status: "PENDING", attestation_verdict: OKV,
    device_uid: "cccc7777cccc7777".repeat(4), app_set_id_hash: HEXJ,
  });
  GKJ.__j.pushes.length = 0;
  const resJ8 = await postJ("/gatekeeper/checkin",
    bodyJ("device-vouch", J("9"), "", "cccc7777cccc7777".repeat(4)));
  const pushJ8 = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("9") && x.data.result === "authorized");
  check("simplified (vouch removed): a PENDING sibling's codeless first check-in completes on master freshness — authorized in the response with code null, the first code ONLY in the FCM broadcast, the row approved with approval_how master_freshness",
    resJ8.__body.result === "authorized" &&
    resJ8.__body.reason === "master_freshness" &&
    resJ8.__body.state === "approved" && resJ8.__body.code === null &&
    !!pushJ8 && typeof pushJ8.data.code === "string" && pushJ8.data.code !== "" &&
    pushJ8.token === "tok-device-vouch" &&
    rowJ(J("9")).state === "approved" &&
    rowJ(J("9")).auth_guid === pushJ8.data.code &&
    rowJ(J("9")).auth_guid_ts === rowJ(J("9")).approval_ts &&
    rowJ(J("9")).approval_how === "master_freshness" &&
    rowJ(J("9")).approval_request_id === null,
    JSON.stringify(resJ8.__body));
  check("simplified (vouch removed): the enrolling record is NOT activated — it stays PENDING, no activation audit exists, the completion audit is the ordinary checkin_authorized",
    devJ("device-vouch").status === "PENDING" &&
    !GKJ.__j.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "activate_sibling_vouch") &&
    GKJ.__j.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "checkin_authorized"),
    JSON.stringify(devJ("device-vouch")));

  // J9: the stale-master verdict, end to end (Andrew's
  // Dec 25, 2026 flow ruling). A sibling checks in on a
  // group whose master's last approved check-in is 13
  // hours old — outside the 12h default window: the
  // verdict (denied, master_stale) is decided in-request
  // and delivered by the answer leg's FCM push, so the
  // client's verdict wait resolves with a failure it can
  // offer Retry on. The HTTP response is the plain
  // acknowledgment — no result in it at all. Nothing is
  // parked, nothing is consumed, no code is minted, and
  // the record stays PENDING.
  const GRP9 = "ffff1111ffff1111".repeat(4);
  GKJ.__j.docs["gatekeeper_checkins/m-group9"] = {
    package_name: GK.GK_PLAY_PACKAGE,
    app_set_id_hash: GRP9, app_set_id: GRP9,
    device_uid: UIDMJ, android_id: UIDMJ, device_id: "device-mj9",
    sender_guid: "m-group9-req", auth_guid: "m9-code",
    auth_guid_ts: new Date(Date.now() - 13 * 3600 * 1000).toISOString(),
    state: "approved", fcm_token: "tok-device-mj9",
  };
  seedDeviceJ("device-novou", {
    device_name: "Stale-master sibling", package_name: "com.andrewlabresearchstudio.familyboard",
    status: "PENDING", attestation_verdict: OKV,
    device_uid: "eeee0000eeee0000".repeat(4), app_set_id_hash: GRP9,
  });
  GKJ.__j.pushes.length = 0;
  const resJ9 = await postJ("/gatekeeper/checkin",
    bodyJ("device-novou", J("10"), "", "eeee0000eeee0000".repeat(4), GRP9));
  const pushJ9 = GKJ.__j.pushes.find(
    (x) => x.data && x.data.request_id === J("10"));
  check("stale-master verdict: the failure rides the FCM answer push (denied, master_stale, code empty) — the HTTP response is the plain ack with NO result, the stored answer is complete, nothing parked or consumed, no code minted, the record stays PENDING",
    resJ9.__body.ok === true && resJ9.__body.accepted === true &&
    !("result" in resJ9.__body) &&
    !!pushJ9 && pushJ9.data.result === "denied" &&
    pushJ9.data.reason === "master_stale" && pushJ9.data.code === "" &&
    pushJ9.token === "tok-device-novou" &&
    !!rowJ(J("10")) && rowJ(J("10")).state === "denied" &&
    rowJ(J("10")).pending_kind === null &&
    rowJ(J("10")).auth_guid === null &&
    rowJ(J("10")).approval_request_id === null &&
    rowJ(J("10")).approval_outcome === "denied" &&
    !!GKJ.__j.docs["gatekeeper_checkin_answers/" + J("10")] &&
    GKJ.__j.docs["gatekeeper_checkin_answers/" + J("10")].result === "denied" &&
    typeof GKJ.__j.docs["gatekeeper_checkin_answers/" + J("10")].completed_ms === "number" &&
    devJ("device-novou").status === "PENDING",
    JSON.stringify(resJ9.__body));
}


// 9k. §14.10 bypass (Dec 23, 2026), end to end through the
//     real handlers: params, validate, and the two-phase
//     owner-ticket reset, with the store, Secret Manager,
//     fleet-event, push, and delay legs stubbed. The client
//     leg is reproduced EXACTLY as Part B runs it, with
//     node:crypto: an HMAC-SHA-256 pre-hash of the code
//     keyed by the server salt, then the scrypt KDF over
//     that pre-hash with the client salt at the pinned
//     parameters. All salts and codes here are fixtures.
{
  const ciBeginK = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ovEndK = src.indexOf("// ---------- Owner one-time tickets: legs ----------");
  const legsGlueK = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceK = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  check("bypass harness: slices located",
    ciBeginK > 0 && ovEndK > ciBeginK, `ci=${ciBeginK} ovEnd=${ovEndK}`);
  const GKB = new Function(
    integritySection + "\n" + otSliceK + "\n" + section + "\n" + legsGlueK + "\n" +
    src.slice(ciBeginK, ovEndK) +
    `
    const __b = { docs: {}, pushes: [], creates: [], events: [], delays: [],
      sm: { client: null, server: null, pepper: null }, smAdds: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __b.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __b.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      const key = collection + "/" + id;
      __b.docs[key] = { ...(__b.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __b.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreCreateOnlyDoc(env, collection, id, fields) {
      const key = collection + "/" + id;
      if (__b.docs[key]) return false;
      __b.docs[key] = { ...fields };
      return true;
    }
    async function firestoreDeleteDoc(env, collection, id) {
      const key = collection + "/" + id;
      const existed = key in __b.docs;
      delete __b.docs[key];
      return existed;
    }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_devices/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_devices/".length), fields }));
    }
    async function gkStoreListDocsWithIds(env, collection, pageSize) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith(collection + "/"))
        .map(([k, fields]) => ({ id: k.slice(collection.length + 1), fields }));
    }
    async function gkBypassSmReadLatest(env, secretId) {
      if (secretId.includes("CLIENT_SALT")) return __b.sm.client;
      if (secretId.includes("SERVER_SALT")) return __b.sm.server;
      if (secretId.includes("PEPPER")) return __b.sm.pepper;
      return null;
    }
    async function gkBypassSmAddVersion(env, secretId, bytes) {
      __b.smAdds.push({ secretId, hex: Buffer.from(bytes).toString("hex") });
      if (secretId.includes("CLIENT_SALT")) __b.sm.client = bytes;
      if (secretId.includes("SERVER_SALT")) __b.sm.server = bytes;
      return "versions/next";
    }
    async function storeFleetEvent(env, event) { __b.events.push(event); }
    async function gkBypassSleep(ms) { __b.delays.push(ms); }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __b,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const hexBytes = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
  const FIX = {
    pepper: "aa".repeat(32),
    clientPlaceholder: "00".repeat(32),
    serverPlaceholder: "01".repeat(32),
    clientA: "11".repeat(32),
    clientB: "22".repeat(32),
    codeA: "fixture code alpha",
    codeB: "fixture code bravo",
  };
  GKB.__b.sm.client = hexBytes(FIX.clientPlaceholder);
  GKB.__b.sm.server = hexBytes(FIX.serverPlaceholder);
  GKB.__b.sm.pepper = hexBytes(FIX.pepper);
  const clientHash = (code, clientSaltHex, serverSaltHex) => {
    const pre = createHmac("sha256", Buffer.from(serverSaltHex, "hex"))
      .update(code, "utf8").digest();
    return scryptSync(pre, Buffer.from(clientSaltHex, "hex"), 32,
      { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString("hex");
  };
  const postB = (path, body) => GKB.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  let ticketSeqB = 0;
  const makeTicketB = async (action) => {
    ticketSeqB += 1;
    const ticket = "ot1." + ticketSeqB.toString(16).padStart(48, "0");
    const docId = await GKB.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKB.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: "" });
    GKB.__b.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return { ticket, docId };
  };
  let reqSeqB = 0;
  const seedPendingB = () => {
    reqSeqB += 1;
    const id = "req-b" + reqSeqB;
    GKB.__b.docs["gatekeeper_checkins/" + id] = {
      device_id: "device-b1",
      package_name: "com.andrewlabresearchstudio.fleethub",
      sender_guid: id, approval_request_id: id,
      state: "pending approval", pending_kind: "approval",
      fcm_token: "tok-device-b1",
      pending_datetime: new Date().toISOString(),
      auth_current_guid: null, auth_current_ts: null,
    };
    return id;
  };
  GKB.__b.docs["gatekeeper_devices/device-b1"] = {
    device_name: "Bypass fixture phone", status: "PENDING",
    package_name: "com.andrewlabresearchstudio.fleethub",
  };
  const rowB = (id) => GKB.__b.docs["gatekeeper_checkins/" + id];
  const bypassDocsB = () => Object.entries(GKB.__b.docs)
    .filter(([k]) => k.startsWith("gatekeeper_bypass/"))
    .map(([k, fields]) => ({ id: k.slice("gatekeeper_bypass/".length), fields }));

  // Blank start: no credential, params is exactly
  // { ok:true, configured:false } plus the bypass mode
  // (Dec 23, 2026 server leg; ok:true added gate 0.1.29,
  // Dec 25, 2026 — the blank start is a SUCCESSFUL "no
  // credential exists" answer, and the client reads `ok`
  // from the body to recognize a params answer at all):
  // the mode rides every params answer, blank start
  // included, and with no settings document stored it
  // serves the ship default "simple".
  const params0 = await postB("/gatekeeper/bypass/params", { device_id: "device-b1" });
  check("bypass blank start: params answers exactly {ok:true, configured:false, gate_bypass_mode:\"simple\"} before any reset (no settings doc stored)",
    params0.__status === 200 &&
    JSON.stringify(params0.__body) === JSON.stringify({ ok: true, configured: false, gate_bypass_mode: "simple" }),
    JSON.stringify(params0.__body));

  // Validate with NO credential configured still fails
  // closed (gate 0.1.29): the uniform failure, byte for
  // byte — the ok:true blank start changes nothing about
  // validate's posture.
  const valNoCred = await postB("/gatekeeper/bypass/validate",
    { guid: "00000000-0000-4000-8000-000000000000", hash: "00".repeat(32), request_id: "req-none" });
  check("bypass validate with no credential configured: the uniform failure {ok:false, error:bypass_failed}",
    valNoCred.__status === 200 &&
    JSON.stringify(valNoCred.__body) === JSON.stringify({ ok: false, error: "bypass_failed" }),
    JSON.stringify(valNoCred.__body));

  // Reset A, phase one: staged only — SM untouched, params
  // still unconfigured, the staged server salt returned.
  const tA1 = await makeTicketB("bypass_reset_begin");
  const beginA = await postB("/gatekeeper/bypass/reset/begin",
    { ticket: tA1.ticket, client_salt: FIX.clientA });
  check("bypass reset begin: stages a reset and returns reset_id, guid, and the staged server salt",
    beginA.__body.ok === true && !!beginA.__body.reset_id &&
    !!beginA.__body.guid && /^[0-9a-f]{64}$/.test(beginA.__body.server_salt),
    JSON.stringify(beginA.__body));
  check("bypass reset begin (contract amendment, Dec 23, 2026): the response ALSO carries the staged credential's kdf — the same values and shape the params endpoint serves",
    !!beginA.__body.kdf &&
    beginA.__body.kdf.algo === "scrypt" && beginA.__body.kdf.N === 32768 &&
    beginA.__body.kdf.r === 8 && beginA.__body.kdf.p === 1 &&
    beginA.__body.kdf.key_len === 32 &&
    JSON.stringify(Object.keys(beginA.__body.kdf).sort()) ===
      JSON.stringify(["N", "algo", "key_len", "p", "r"]),
    JSON.stringify(beginA.__body.kdf));
  const serverA = beginA.__body.server_salt;
  const guidA = beginA.__body.guid;
  const paramsStaged = await postB("/gatekeeper/bypass/params", {});
  check("bypass reset begin: staged material validates nothing — params still unconfigured and SM salts unchanged until commit",
    JSON.stringify(paramsStaged.__body) === JSON.stringify({ ok: true, configured: false, gate_bypass_mode: "simple" }) &&
    Buffer.from(GKB.__b.sm.client).toString("hex") === FIX.clientPlaceholder &&
    GKB.__b.smAdds.length === 0,
    JSON.stringify(paramsStaged.__body));
  check("bypass reset: initiation raised the owner fleet event",
    GKB.__b.events.some((e) => e.path === "/internal/gatekeeper-bypass/bypass_reset_initiated"));

  // Reset A, phase two: commit flips everything at once.
  const hashA = clientHash(FIX.codeA, FIX.clientA, serverA);
  const tA2 = await makeTicketB("bypass_reset_commit");
  const commitA = await postB("/gatekeeper/bypass/reset/commit",
    { ticket: tA2.ticket, reset_id: beginA.__body.reset_id, guid: guidA, hash: hashA });
  check("bypass reset commit: flips the credential — ok, both salts deposited as new SM versions, pending cleared",
    commitA.__body.ok === true && commitA.__body.guid === guidA &&
    GKB.__b.smAdds.some((a) => a.secretId.includes("CLIENT_SALT") && a.hex === FIX.clientA) &&
    GKB.__b.smAdds.some((a) => a.secretId.includes("SERVER_SALT") && a.hex === serverA) &&
    !bypassDocsB().some((d) => d.fields.kind === "pending_reset"),
    JSON.stringify(commitA.__body));
  const paramsA = await postB("/gatekeeper/bypass/params", {});
  check("bypass params after reset: configured with the current guid, both live salts, and the self-described scrypt parameters",
    paramsA.__body.ok === true &&
    paramsA.__body.configured === true && paramsA.__body.guid === guidA &&
    paramsA.__body.client_salt === FIX.clientA &&
    paramsA.__body.server_salt === serverA &&
    paramsA.__body.kdf.algo === "scrypt" && paramsA.__body.kdf.N === 32768 &&
    paramsA.__body.kdf.r === 8 && paramsA.__body.kdf.p === 1 &&
    paramsA.__body.kdf.key_len === 32,
    JSON.stringify(paramsA.__body));

  // The bypass mode setting (server leg, Dec 23, 2026):
  // params serves gate_bypass_mode from the settings
  // document in the bypass collection, validated to the
  // two named modes, failing toward "simple".
  check("bypass mode: configured params serve \"simple\" while no settings document is stored",
    paramsA.__body.gate_bypass_mode === "simple",
    JSON.stringify(paramsA.__body));
  GKB.__b.docs["gatekeeper_bypass/settings"] =
    { kind: "settings", gate_bypass_mode: "real" };
  const paramsModeReal = await postB("/gatekeeper/bypass/params", {});
  check("bypass mode: a stored \"real\" is served as \"real\" on the configured answer, every other field unchanged",
    paramsModeReal.__body.gate_bypass_mode === "real" &&
    paramsModeReal.__body.configured === true &&
    paramsModeReal.__body.guid === guidA &&
    paramsModeReal.__body.client_salt === FIX.clientA &&
    paramsModeReal.__body.server_salt === serverA,
    JSON.stringify(paramsModeReal.__body));
  GKB.__b.docs["gatekeeper_bypass/settings"] =
    { kind: "settings", gate_bypass_mode: "simple" };
  const paramsModeSimple = await postB("/gatekeeper/bypass/params", {});
  check("bypass mode: a stored \"simple\" is served as \"simple\"",
    paramsModeSimple.__body.gate_bypass_mode === "simple",
    JSON.stringify(paramsModeSimple.__body));
  GKB.__b.docs["gatekeeper_bypass/settings"] =
    { kind: "settings", gate_bypass_mode: "bogus" };
  const paramsModeBogus = await postB("/gatekeeper/bypass/params", {});
  check("bypass mode: an unrecognized stored value serves \"simple\", never a third state",
    paramsModeBogus.__body.gate_bypass_mode === "simple",
    JSON.stringify(paramsModeBogus.__body));
  GKB.__b.docs["gatekeeper_bypass/settings"] = { kind: "settings" };
  const paramsModeAbsent = await postB("/gatekeeper/bypass/params", {});
  check("bypass mode: a settings document without the field serves \"simple\"",
    paramsModeAbsent.__body.gate_bypass_mode === "simple",
    JSON.stringify(paramsModeAbsent.__body));
  delete GKB.__b.docs["gatekeeper_bypass/settings"];
  check("bypass dummy backfill: the commit filled the store to the dummy target with same-shape verifier records (obscurity only)",
    bypassDocsB().filter((d) => d.fields.kind === "verifier").length >= 300 &&
    bypassDocsB().filter((d) => d.fields.kind === "verifier")
      .every((d) => /^[0-9a-f]{64}$/.test(d.fields.blob_verifier) &&
        d.fields.kdf_N === 32768 && !("dummy" in d.fields)),
    String(bypassDocsB().filter((d) => d.fields.kind === "verifier").length));

  // Validate A succeeds end to end: the pending check-in
  // completes with approval_how "bypass", the audit names
  // the bypass, and — the device record has never been
  // ACTIVE — the fleet event is the unmissable variant.
  const reqA = seedPendingB();
  GKB.__b.events.length = 0;
  const valA = await postB("/gatekeeper/bypass/validate",
    { guid: guidA, hash: hashA, request_id: reqA });
  check("bypass validate: reset-then-validate succeeds — the response mirrors the successful check-in answer (authorized, approved state, code never in the response)",
    valA.__body.ok === true && valA.__body.result === "authorized" &&
    valA.__body.reason === "approved_by_bypass" &&
    valA.__body.state === "approved" && valA.__body.request_id === reqA &&
    !("code" in valA.__body),
    JSON.stringify(valA.__body));
  check("bypass validate: the check-in completed with approval_how bypass and the audit row marks it a bypass (actor + action)",
    rowB(reqA).state === "approved" && rowB(reqA).approval_how === "bypass" &&
    rowB(reqA).approval_outcome === "approved" &&
    GKB.__b.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "checkin_bypass" && c.fields.actor === "bypass"),
    JSON.stringify(rowB(reqA)));
  check("bypass validate: a never-ACTIVE device raises the UNMISSABLE owner fleet event (server_error class), and the presented hash appears in no event",
    GKB.__b.events.some((e) =>
      e.path === "/internal/gatekeeper-bypass/bypass_success_never_active" &&
      e.status === 500 && e.class === "server_error") &&
    !JSON.stringify(GKB.__b.events).includes(hashA),
    JSON.stringify(GKB.__b.events));

  // Uniform failures: unknown GUID and wrong hash are the
  // same response, byte for byte; failures delay escalates.
  const reqF = seedPendingB();
  const failUnknown = await postB("/gatekeeper/bypass/validate",
    { guid: "00000000-0000-4000-8000-000000000000", hash: hashA, request_id: reqF });
  const failWrong = await postB("/gatekeeper/bypass/validate",
    { guid: guidA, hash: clientHash("not the code", FIX.clientA, serverA), request_id: reqF });
  check("bypass validate: unknown GUID and wrong hash return IDENTICAL uniform responses {ok:false, error:bypass_failed}",
    JSON.stringify(failUnknown.__body) === JSON.stringify({ ok: false, error: "bypass_failed" }) &&
    JSON.stringify(failWrong.__body) === JSON.stringify(failUnknown.__body) &&
    failUnknown.__status === 200 && failWrong.__status === 200,
    JSON.stringify({ u: failUnknown.__body, w: failWrong.__body }));
  check("bypass validate: failures carry an escalating delay and the pending row is untouched",
    GKB.__b.delays.length >= 2 &&
    GKB.__b.delays[GKB.__b.delays.length - 1] >= GKB.__b.delays[0] &&
    rowB(reqF).state === "pending approval",
    JSON.stringify(GKB.__b.delays));
  check("bypass validate: dummy records never validate — a dummy GUID with any hash is the uniform failure",
    await (async () => {
      const dummy = bypassDocsB().find(
        (d) => d.fields.kind === "verifier" && d.id !== guidA);
      const res = await postB("/gatekeeper/bypass/validate",
        { guid: dummy.id, hash: hashA, request_id: reqF });
      return JSON.stringify(res.__body) ===
        JSON.stringify({ ok: false, error: "bypass_failed" });
    })());

  // Abandoned reset: begin B, never commit — the old
  // credential keeps working and params still serve A.
  const tB1 = await makeTicketB("bypass_reset_begin");
  const beginB = await postB("/gatekeeper/bypass/reset/begin",
    { ticket: tB1.ticket, client_salt: FIX.clientB });
  const serverB = beginB.__body.server_salt;
  const guidB = beginB.__body.guid;
  const reqAbandoned = seedPendingB();
  const valAbandoned = await postB("/gatekeeper/bypass/validate",
    { guid: guidA, hash: hashA, request_id: reqAbandoned });
  const paramsAbandoned = await postB("/gatekeeper/bypass/params", {});
  check("bypass abandoned reset: begin without commit leaves the OLD credential working and params unchanged",
    beginB.__body.ok === true && valAbandoned.__body.ok === true &&
    valAbandoned.__body.result === "authorized" &&
    paramsAbandoned.__body.guid === guidA &&
    paramsAbandoned.__body.client_salt === FIX.clientA,
    JSON.stringify(valAbandoned.__body));

  // Single-flight: a second begin while B is in flight
  // fails closed, alerts, and does NOT burn its ticket.
  const tB2 = await makeTicketB("bypass_reset_begin");
  const beginBlocked = await postB("/gatekeeper/bypass/reset/begin",
    { ticket: tB2.ticket, client_salt: FIX.clientB });
  check("bypass reset single-flight: a second begin while one is in flight fails closed with an owner alert and its ticket unburned",
    beginBlocked.__body.ok === false &&
    beginBlocked.__body.error === "reset_in_progress" &&
    GKB.__b.docs["owner_tickets/" + tB2.docId].used === false &&
    GKB.__b.events.some((e) =>
      e.path === "/internal/gatekeeper-bypass/bypass_reset_blocked_single_flight" &&
      e.class === "server_error"),
    JSON.stringify(beginBlocked.__body));

  // Commit B: rotation kills A on every axis.
  const hashB = clientHash(FIX.codeB, FIX.clientB, serverB);
  const tB3 = await makeTicketB("bypass_reset_commit");
  const commitB = await postB("/gatekeeper/bypass/reset/commit",
    { ticket: tB3.ticket, reset_id: beginB.__body.reset_id, guid: guidB, hash: hashB });
  check("bypass reset commit B: the rotation completes and raises the reset-completion fleet event",
    commitB.__body.ok === true &&
    GKB.__b.events.some((e) => e.path === "/internal/gatekeeper-bypass/bypass_reset_completed"),
    JSON.stringify(commitB.__body));
  const reqRot = seedPendingB();
  const valOldGuid = await postB("/gatekeeper/bypass/validate",
    { guid: guidA, hash: hashA, request_id: reqRot });
  const valOldClientSalt = await postB("/gatekeeper/bypass/validate",
    { guid: guidB, hash: clientHash(FIX.codeB, FIX.clientA, serverB), request_id: reqRot });
  const valOldServerSalt = await postB("/gatekeeper/bypass/validate",
    { guid: guidB, hash: clientHash(FIX.codeB, FIX.clientB, serverA), request_id: reqRot });
  check("bypass rotation: the old GUID, the old client salt, and the old server salt EACH fail after the reset",
    [valOldGuid, valOldClientSalt, valOldServerSalt].every((r) =>
      JSON.stringify(r.__body) === JSON.stringify({ ok: false, error: "bypass_failed" })),
    JSON.stringify([valOldGuid.__body, valOldClientSalt.__body, valOldServerSalt.__body]));
  const valB = await postB("/gatekeeper/bypass/validate",
    { guid: guidB, hash: hashB, request_id: reqRot });
  check("bypass rotation: the new credential validates end to end",
    valB.__body.ok === true && valB.__body.result === "authorized" &&
    rowB(reqRot).approval_how === "bypass",
    JSON.stringify(valB.__body));

  // Each single kill lever alone breaks validation. The
  // honest-client reading: params serves the lever's new
  // value, the client leg runs over it, and the result no
  // longer matches the stored blob.
  const leverReq = seedPendingB();
  // Lever 1 — GUID pointer only.
  await postB("/gatekeeper/bypass/params", {}); // warm read, no-op
  GKB.__b.docs["gatekeeper_bypass/current"] = {
    kind: "current", guid: "11111111-1111-4111-8111-111111111111", updated_ms: Date.now(),
  };
  const leverGuidParams = await postB("/gatekeeper/bypass/params", {});
  const leverGuid = await postB("/gatekeeper/bypass/validate",
    { guid: leverGuidParams.__body.guid, hash: hashB, request_id: leverReq });
  GKB.__b.docs["gatekeeper_bypass/current"] = {
    kind: "current", guid: guidB, updated_ms: Date.now(),
  };
  check("bypass kill lever 1 (GUID pointer alone): validation breaks — params serves the new guid and no credential validates under it",
    leverGuidParams.__body.guid === "11111111-1111-4111-8111-111111111111" &&
    JSON.stringify(leverGuid.__body) === JSON.stringify({ ok: false, error: "bypass_failed" }),
    JSON.stringify(leverGuid.__body));
  // Lever 2 — client salt only (SM version change).
  GKB.__b.sm.client = hexBytes("33".repeat(32));
  const leverClientParams = await postB("/gatekeeper/bypass/params", {});
  const leverClient = await postB("/gatekeeper/bypass/validate",
    { guid: guidB,
      hash: clientHash(FIX.codeB, leverClientParams.__body.client_salt, serverB),
      request_id: leverReq });
  GKB.__b.sm.client = hexBytes(FIX.clientB);
  check("bypass kill lever 2 (client salt alone): validation breaks — a hash run under the new client salt no longer matches",
    leverClientParams.__body.client_salt === "33".repeat(32) &&
    JSON.stringify(leverClient.__body) === JSON.stringify({ ok: false, error: "bypass_failed" }),
    JSON.stringify(leverClient.__body));
  // Lever 3 — server salt only (SM version change).
  GKB.__b.sm.server = hexBytes("44".repeat(32));
  const leverServerParams = await postB("/gatekeeper/bypass/params", {});
  const leverServer = await postB("/gatekeeper/bypass/validate",
    { guid: guidB,
      hash: clientHash(FIX.codeB, FIX.clientB, leverServerParams.__body.server_salt),
      request_id: leverReq });
  GKB.__b.sm.server = hexBytes(serverB);
  check("bypass kill lever 3 (server salt alone): validation breaks — a hash run under the new server salt no longer matches",
    leverServerParams.__body.server_salt === "44".repeat(32) &&
    JSON.stringify(leverServer.__body) === JSON.stringify({ ok: false, error: "bypass_failed" }),
    JSON.stringify(leverServer.__body));
  // And with all levers restored, B still validates — the
  // levers break the credential, they do not corrupt it.
  const valRestored = await postB("/gatekeeper/bypass/validate",
    { guid: guidB, hash: hashB, request_id: leverReq });
  check("bypass kill levers: restoring all three levers restores validation (no state was corrupted by a lever pull)",
    valRestored.__body.ok === true && valRestored.__body.result === "authorized",
    JSON.stringify(valRestored.__body));

  // Router regression: the main fetch router names every
  // bypass leg handleGatekeeper dispatches.
  const routerEndB = src.indexOf("return handleGatekeeper(request, env, path);");
  const routerBlockB =
    routerEndB >= 0 ? src.slice(Math.max(0, routerEndB - 2200), routerEndB) : "";
  check("bypass routes regression: the main router names every bypass leg",
    ["/gatekeeper/bypass/params", "/gatekeeper/bypass/validate",
     "/gatekeeper/bypass/reset/begin", "/gatekeeper/bypass/reset/commit"]
      .every((p) => routerBlockB.includes(`path === "${p}"`)));
  check("bypass redaction: no fleet event, audit row, or response anywhere in the suite carries a presented client hash",
    !JSON.stringify(GKB.__b.events).includes(hashB) &&
    !JSON.stringify(GKB.__b.creates).includes(hashB) &&
    !JSON.stringify(GKB.__b.events).includes(hashA));
}

// 9l. §14.10 bypass FIX PASS (Dec 23, 2026): the Compliance
//     (C-B1/C-S2) and Trust & Safety (B1/B2/S1/S2/S4)
//     closures on the server leg — CRITICAL reset events,
//     the alert ladder with burst aggregation and
//     evidence-preserving counters, the pending_reset TTL
//     enforced at commit, the retention trim, the dummy
//     field-set pin, success-event context, and the
//     fleet-event delivery-gap marker. Same harness shape
//     as 9k, plus a fleet-event failure switch and the
//     retention trim in the return surface.
{
  const ciBeginL = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ovEndL = src.indexOf("// ---------- Owner one-time tickets: legs ----------");
  const legsGlueL = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceL = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  check("bypass fix-pass harness: slices located",
    ciBeginL > 0 && ovEndL > ciBeginL, `ci=${ciBeginL} ovEnd=${ovEndL}`);
  const GKL = new Function(
    integritySection + "\n" + otSliceL + "\n" + section + "\n" + legsGlueL + "\n" +
    src.slice(ciBeginL, ovEndL) +
    `
    const __b = { docs: {}, pushes: [], creates: [], events: [], delays: [],
      sm: { client: null, server: null, pepper: null }, smAdds: [],
      failEvents: false };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __b.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __b.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      const key = collection + "/" + id;
      __b.docs[key] = { ...(__b.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __b.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreCreateOnlyDoc(env, collection, id, fields) {
      const key = collection + "/" + id;
      if (__b.docs[key]) return false;
      __b.docs[key] = { ...fields };
      return true;
    }
    async function firestoreDeleteDoc(env, collection, id) {
      const key = collection + "/" + id;
      const existed = key in __b.docs;
      delete __b.docs[key];
      return existed;
    }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_devices/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_devices/".length), fields }));
    }
    async function gkStoreListDocsWithIds(env, collection, pageSize) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith(collection + "/"))
        .map(([k, fields]) => ({ id: k.slice(collection.length + 1), fields }));
    }
    async function gkBypassSmReadLatest(env, secretId) {
      if (secretId.includes("CLIENT_SALT")) return __b.sm.client;
      if (secretId.includes("SERVER_SALT")) return __b.sm.server;
      if (secretId.includes("PEPPER")) return __b.sm.pepper;
      return null;
    }
    async function gkBypassSmAddVersion(env, secretId, bytes) {
      __b.smAdds.push({ secretId, hex: Buffer.from(bytes).toString("hex") });
      if (secretId.includes("CLIENT_SALT")) __b.sm.client = bytes;
      if (secretId.includes("SERVER_SALT")) __b.sm.server = bytes;
      return "versions/next";
    }
    async function storeFleetEvent(env, event) {
      if (__b.failEvents) {
        const err = new Error("firestore_http_503");
        err.cls = "firestore_http_503";
        throw err;
      }
      __b.events.push(event);
    }
    async function gkBypassSleep(ms) { __b.delays.push(ms); }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __b, gkBypassRetentionTrim,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const hexBytesL = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
  const FIXL = {
    pepper: "bb".repeat(32),
    clientPlaceholder: "00".repeat(32),
    serverPlaceholder: "01".repeat(32),
    clientA: "11".repeat(32),
    clientB: "22".repeat(32),
    codeA: "fixture code alpha",
    wrongHash: "ff".repeat(32),
  };
  GKL.__b.sm.client = hexBytesL(FIXL.clientPlaceholder);
  GKL.__b.sm.server = hexBytesL(FIXL.serverPlaceholder);
  GKL.__b.sm.pepper = hexBytesL(FIXL.pepper);
  const clientHashL = (code, clientSaltHex, serverSaltHex) => {
    const pre = createHmac("sha256", Buffer.from(serverSaltHex, "hex"))
      .update(code, "utf8").digest();
    return scryptSync(pre, Buffer.from(clientSaltHex, "hex"), 32,
      { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString("hex");
  };
  const postL = (path, body) => GKL.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  let ticketSeqL = 0;
  const makeTicketL = async (action) => {
    ticketSeqL += 1;
    const ticket = "ot1." + ticketSeqL.toString(16).padStart(48, "0");
    const docId = await GKL.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKL.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: "" });
    GKL.__b.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return { ticket, docId };
  };
  let reqSeqL = 0;
  const seedPendingL = () => {
    reqSeqL += 1;
    const id = "req-l" + reqSeqL;
    GKL.__b.docs["gatekeeper_checkins/" + id] = {
      device_id: "device-l1",
      package_name: "com.andrewlabresearchstudio.fleethub",
      sender_guid: id, approval_request_id: id,
      state: "pending approval", pending_kind: "approval",
      fcm_token: "tok-device-l1",
      pending_datetime: new Date().toISOString(),
      auth_current_guid: null, auth_current_ts: null,
    };
    return id;
  };
  GKL.__b.docs["gatekeeper_devices/device-l1"] = {
    device_name: "Fix Pass Phone", status: "PENDING",
    package_name: "com.andrewlabresearchstudio.fleethub",
  };
  const bypassDocsL = () => Object.entries(GKL.__b.docs)
    .filter(([k]) => k.startsWith("gatekeeper_bypass/"))
    .map(([k, fields]) => ({ id: k.slice("gatekeeper_bypass/".length), fields }));
  const throttleL = () => GKL.__b.docs["gatekeeper_bypass/throttle"] || {};
  const eventsNamed = (name) =>
    GKL.__b.events.filter((e) => e.path === "/internal/gatekeeper-bypass/" + name);
  const DAYL = 24 * 3600 * 1000;

  // Reset A end to end — B1: initiation and completion are
  // CRITICAL, and completion says the credential was replaced.
  const tL1 = await makeTicketL("bypass_reset_begin");
  const beginL = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tL1.ticket, client_salt: FIXL.clientA });
  const guidLA = beginL.__body.guid;
  const serverLA = beginL.__body.server_salt;
  check("bypass fix-pass B1: reset initiation raises a CRITICAL (unmissable) fleet event",
    beginL.__body.ok === true &&
    eventsNamed("bypass_reset_initiated").some((e) =>
      e.status === 500 && e.class === "server_error"),
    JSON.stringify(GKL.__b.events));
  const hashLA = clientHashL(FIXL.codeA, FIXL.clientA, serverLA);
  const tL2 = await makeTicketL("bypass_reset_commit");
  const commitL = await postL("/gatekeeper/bypass/reset/commit",
    { ticket: tL2.ticket, reset_id: beginL.__body.reset_id, guid: guidLA, hash: hashLA });
  check("bypass fix-pass B1: reset completion raises a CRITICAL event that says the credential was replaced, with the reset id",
    commitL.__body.ok === true &&
    eventsNamed("bypass_reset_completed").some((e) =>
      e.status === 500 && e.class === "server_error" &&
      e.errMsg.includes("credential_replaced") &&
      e.errMsg.includes(beginL.__body.reset_id)),
    JSON.stringify(eventsNamed("bypass_reset_completed")));

  // The dummy discrepancy, pinned: a dummy record's field
  // set is EXACTLY the real record's field set — no marker.
  const realRec = bypassDocsL().find((d) => d.id === guidLA);
  const dummyRec = bypassDocsL().find(
    (d) => d.fields.kind === "verifier" && d.id !== guidLA);
  check("bypass fix-pass dummy pin: dummy records carry exactly the real record's field set (no distinguishing field)",
    !!realRec && !!dummyRec &&
    JSON.stringify(Object.keys(realRec.fields).sort()) ===
      JSON.stringify(Object.keys(dummyRec.fields).sort()) &&
    !("dummy" in dummyRec.fields) && !("dummy" in realRec.fields),
    JSON.stringify({
      real: realRec && Object.keys(realRec.fields).sort(),
      dummy: dummyRec && Object.keys(dummyRec.fields).sort(),
    }));

  // The failure ladder (B2): 1–3 unmissable, 4–7 routine,
  // 8 one unmissable burst, 9–10 suppressed to routine —
  // and the counters keep the evidence.
  GKL.__b.events.length = 0;
  const failOnce = () => postL("/gatekeeper/bypass/validate",
    { guid: guidLA, hash: FIXL.wrongHash, device_id: "device-l1", request_id: "req-x" });
  await failOnce(); await failOnce(); await failOnce();
  check("bypass fix-pass B2: failures 1-3 each raise an UNMISSABLE bypass_failure event carrying the presented context",
    eventsNamed("bypass_failure").filter((e) => e.status === 500).length === 3 &&
    eventsNamed("bypass_failure").every((e) =>
      e.errMsg.includes("device=device-l1") && e.errMsg.includes("request=req-x")),
    JSON.stringify(eventsNamed("bypass_failure")));
  await failOnce(); await failOnce(); await failOnce(); await failOnce();
  check("bypass fix-pass B2: failures 4-7 record routine events — no silent rung, no extra CRITICALs",
    eventsNamed("bypass_failure").filter((e) => e.status === 500).length === 3 &&
    eventsNamed("bypass_failure").filter((e) => e.status === 200).length === 4,
    JSON.stringify(eventsNamed("bypass_failure").map((e) => e.status)));
  await failOnce();
  check("bypass fix-pass B2: the 8th failure raises ONE unmissable burst event with the running counts",
    eventsNamed("bypass_failure_burst").filter((e) => e.status === 500).length === 1 &&
    eventsNamed("bypass_failure_burst")[0].errMsg.includes("failures=8") &&
    eventsNamed("bypass_failure_burst")[0].errMsg.includes("total_failures=8"),
    JSON.stringify(eventsNamed("bypass_failure_burst")));
  await failOnce(); await failOnce();
  check("bypass fix-pass B2: failures inside the burst window do NOT re-fire the CRITICAL — they record routine events marked suppressed",
    eventsNamed("bypass_failure_burst").filter((e) => e.status === 500).length === 1 &&
    eventsNamed("bypass_failure").some((e) =>
      e.status === 200 && e.errMsg.includes("burst_alert=suppressed_window")),
    JSON.stringify(GKL.__b.events.map((e) => [e.path, e.status])));
  check("bypass fix-pass B2: the throttle doc keeps consecutive AND lifetime counters (failures=10, total_failures=10)",
    throttleL().failures === 10 && throttleL().total_failures === 10,
    JSON.stringify(throttleL()));

  // Success after the burst (B2/N4 + S2): the consecutive
  // counter resets, the lifetime total and the standing
  // count survive, and the event names the app and device.
  const reqL = seedPendingL();
  GKL.__b.events.length = 0;
  const valL = await postL("/gatekeeper/bypass/validate",
    { guid: guidLA, hash: hashLA, request_id: reqL });
  check("bypass fix-pass S2: the success event carries app, device label, and the failure count that stood at the success",
    valL.__body.ok === true &&
    eventsNamed("bypass_success_never_active").some((e) =>
      e.errMsg.includes("app=com.andrewlabresearchstudio.fleethub") &&
      e.errMsg.includes("device_name=Fix Pass Phone") &&
      e.errMsg.includes("prior_failures=10")),
    JSON.stringify(eventsNamed("bypass_success_never_active")));
  check("bypass fix-pass S2: the bypass audit row carries the completed app beside the bypass mark",
    GKL.__b.creates.some((c) =>
      c.collection === "gatekeeper_audit" &&
      c.fields.action === "checkin_bypass" &&
      c.fields.package_name === "com.andrewlabresearchstudio.fleethub"),
    JSON.stringify(GKL.__b.creates));
  check("bypass fix-pass B2: a success resets only the consecutive counter — total_failures and failures_at_last_success preserve the burst evidence",
    throttleL().failures === 0 && throttleL().total_failures === 10 &&
    throttleL().failures_at_last_success === 10,
    JSON.stringify(throttleL()));

  // Burst window expiry: age the last burst alert past the
  // window and the next failure re-fires the CRITICAL.
  GKL.__b.docs["gatekeeper_bypass/throttle"] = {
    ...throttleL(), failures: 10,
    last_burst_alert_ms: Date.now() - (3600 * 1000 + 1000),
  };
  GKL.__b.events.length = 0;
  await failOnce();
  check("bypass fix-pass B2: after the burst-alert window, a further failure re-fires one unmissable burst event",
    eventsNamed("bypass_failure_burst").filter((e) => e.status === 500).length === 1 &&
    eventsNamed("bypass_failure_burst")[0].errMsg.includes("failures=11"),
    JSON.stringify(eventsNamed("bypass_failure_burst")));

  // Single-flight (B2): the unmissable block fires once per
  // pending reset; repeats are routine; no ticket burns.
  const tLB = await makeTicketL("bypass_reset_begin");
  const beginLB = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tLB.ticket, client_salt: FIXL.clientB });
  GKL.__b.events.length = 0;
  const tLC = await makeTicketL("bypass_reset_begin");
  const blockedC = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tLC.ticket, client_salt: FIXL.clientB });
  const tLD = await makeTicketL("bypass_reset_begin");
  const blockedD = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tLD.ticket, client_salt: FIXL.clientB });
  check("bypass fix-pass B2: single-flight blocks alert unmissably ONCE per pending reset — repeats are routine, tickets unburned",
    beginLB.__body.ok === true &&
    blockedC.__body.error === "reset_in_progress" &&
    blockedD.__body.error === "reset_in_progress" &&
    eventsNamed("bypass_reset_blocked_single_flight")
      .filter((e) => e.status === 500).length === 1 &&
    eventsNamed("bypass_reset_blocked_single_flight")
      .filter((e) => e.status === 200).length === 1 &&
    GKL.__b.docs["owner_tickets/" + tLC.docId].used === false &&
    GKL.__b.docs["owner_tickets/" + tLD.docId].used === false,
    JSON.stringify(eventsNamed("bypass_reset_blocked_single_flight")));

  // Commit TTL (C-S2): a staged reset older than 30 minutes
  // is refused, deleted, and its ticket is NOT burned.
  const pendingKeyL = "gatekeeper_bypass/pending_reset";
  GKL.__b.docs[pendingKeyL] = {
    ...GKL.__b.docs[pendingKeyL],
    created_ms: Date.now() - (30 * 60 * 1000 + 1000),
  };
  const tLE = await makeTicketL("bypass_reset_commit");
  const commitExpired = await postL("/gatekeeper/bypass/reset/commit",
    { ticket: tLE.ticket, reset_id: beginLB.__body.reset_id,
      guid: beginLB.__body.guid, hash: FIXL.wrongHash });
  check("bypass fix-pass C-S2: commit refuses an expired pending_reset (reset_expired), deletes the staged record, and does not burn the ticket",
    commitExpired.__body.ok === false &&
    commitExpired.__body.error === "reset_expired" &&
    !(pendingKeyL in GKL.__b.docs) &&
    GKL.__b.docs["owner_tickets/" + tLE.docId].used === false &&
    eventsNamed("bypass_reset_expired").length === 1,
    JSON.stringify(commitExpired.__body));
  const tLF = await makeTicketL("bypass_reset_begin");
  const beginAfterExpiry = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tLF.ticket, client_salt: FIXL.clientB });
  check("bypass fix-pass C-S2: after an expired reset is cleared, a fresh begin is not single-flight blocked",
    beginAfterExpiry.__body.ok === true,
    JSON.stringify(beginAfterExpiry.__body));

  // Retention trim (C-S2): old non-current verifiers and a
  // stale pending_reset go; current-state never does; the
  // dummy blend is topped back up with fresh records.
  const nowTrim = Date.now();
  // Simulate a store already drained below target (as an
  // earlier trim would leave it): drop five live dummies so
  // the top-up leg has something to restore.
  for (const d of bypassDocsL().filter(
    (x) => x.fields.kind === "verifier" && x.id !== guidLA).slice(0, 5)) {
    delete GKL.__b.docs["gatekeeper_bypass/" + d.id];
  }
  const verifierShape = (createdMs) => ({
    kind: "verifier", blob_verifier: "ab".repeat(32),
    kdf_algo: "scrypt", kdf_N: 32768, kdf_r: 8, kdf_p: 1,
    kdf_key_len: 32, created_ms: createdMs,
  });
  for (const n of ["old-1", "old-2", "old-3"]) {
    GKL.__b.docs["gatekeeper_bypass/" + n] =
      { guid: n, ...verifierShape(nowTrim - 15 * DAYL) };
  }
  GKL.__b.docs["gatekeeper_bypass/young-1"] =
    { guid: "young-1", ...verifierShape(nowTrim - 13 * DAYL) };
  GKL.__b.docs[pendingKeyL] = {
    ...GKL.__b.docs[pendingKeyL],
    created_ms: nowTrim - (30 * 60 * 1000 + 1000),
  };
  const trim1 = await GKL.gkBypassRetentionTrim({}, nowTrim);
  check("bypass fix-pass C-S2: the retention trim deletes 14d+ non-current verifiers and the stale pending_reset, then tops the dummy blend back up",
    trim1.deleted_verifiers === 3 && trim1.deleted_pending === 1 &&
    trim1.topped_up === 4 &&
    !("gatekeeper_bypass/old-1" in GKL.__b.docs) &&
    !(pendingKeyL in GKL.__b.docs) &&
    bypassDocsL().filter((d) => d.fields.kind === "verifier").length === 300,
    JSON.stringify(trim1));
  check("bypass fix-pass C-S2: current-state survives the trim however old — the pointer, the current verifier, a young verifier, and the throttle doc",
    !!GKL.__b.docs["gatekeeper_bypass/current"] &&
    !!GKL.__b.docs["gatekeeper_bypass/" + guidLA] &&
    !!GKL.__b.docs["gatekeeper_bypass/young-1"] &&
    !!GKL.__b.docs["gatekeeper_bypass/throttle"],
    JSON.stringify(bypassDocsL().map((d) => d.id).slice(0, 8)));
  GKL.__b.docs[pendingKeyL] = {
    kind: "pending_reset", reset_id: "seeded-fresh", guid: "seeded-guid",
    client_salt: FIXL.clientB, server_salt: FIXL.clientB,
    created_ms: Date.now(), owner_email: "andrew@example.com",
  };
  const trim2 = await GKL.gkBypassRetentionTrim({}, Date.now());
  check("bypass fix-pass C-S2: a pending_reset inside its TTL is kept by the trim",
    trim2.deleted_pending === 0 && pendingKeyL in GKL.__b.docs,
    JSON.stringify(trim2));
  delete GKL.__b.docs[pendingKeyL];
  check("bypass fix-pass C-S2: the retention sweep runs the bypass trim as its own leg",
    src.includes("await gkBypassRetentionTrim(env, nowMs)") &&
    src.includes('GK_BYPASS_COLLECTION + ":verifiers"'));

  // Event delivery failure (S4): an unmissable event whose
  // write fails twice leaves a durable marker in the gate
  // store; the next landed unmissable event carries the gap
  // and clears the marker. The leg itself never blocks.
  GKL.__b.failEvents = true;
  const tLG = await makeTicketL("bypass_reset_begin");
  const beginGap = await postL("/gatekeeper/bypass/reset/begin",
    { ticket: tLG.ticket, client_salt: FIXL.clientB });
  const marker1 = GKL.__b.docs["gatekeeper_bypass/event_delivery"] || {};
  check("bypass fix-pass S4: a failed unmissable event write is stamped in the gate-store delivery marker (not just the console), and the leg still completes",
    beginGap.__body.ok === true &&
    marker1.last_failed_reason === "bypass_reset_initiated" &&
    marker1.failed_total === 1,
    JSON.stringify(marker1));
  GKL.__b.failEvents = false;
  GKL.__b.events.length = 0;
  const hashGap = clientHashL(FIXL.codeA, FIXL.clientB, beginGap.__body.server_salt);
  const tLH = await makeTicketL("bypass_reset_commit");
  const commitGap = await postL("/gatekeeper/bypass/reset/commit",
    { ticket: tLH.ticket, reset_id: beginGap.__body.reset_id,
      guid: beginGap.__body.guid, hash: hashGap });
  const marker2 = GKL.__b.docs["gatekeeper_bypass/event_delivery"] || {};
  check("bypass fix-pass S4: the next landed unmissable event carries the delivery gap in its detail and clears the marker",
    commitGap.__body.ok === true &&
    eventsNamed("bypass_reset_completed").some((e) =>
      e.errMsg.includes("event_delivery_gap") &&
      e.errMsg.includes("bypass_reset_initiated")) &&
    marker2.failed_total === 0,
    JSON.stringify({
      events: eventsNamed("bypass_reset_completed"), marker: marker2 }));
}

// 9n. §14.10 bypass CAUSE RECORDING (Dec 25, 2026): the
//     validate failure path names the coarse cause in the
//     owner-side fleet event detail — mismatch / leg_error /
//     no_pending / bad_hash, plus the leg's error class on a
//     leg_error — while the client response stays the one
//     uniform bypass_failed on every branch (S5 blinds the
//     client, never the owner's own records). Same harness
//     shape as 9l, fresh instance so the throttle ladder
//     starts at zero.
{
  const ciBeginN = src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------");
  const ovEndN = src.indexOf("// ---------- Owner one-time tickets: legs ----------");
  const legsGlueN = src.slice(
    src.indexOf("// ---------- Gatekeeper: legs (impure glue) ----------"),
    src.indexOf("// ---------- Gatekeeper §14.9: check-in transport (glue) ----------"));
  const otSliceN = src.slice(
    src.indexOf("// === OWNER TICKET BEGIN ==="),
    src.indexOf("// === OWNER TICKET END ==="));
  check("bypass cause-recording harness: slices located",
    ciBeginN > 0 && ovEndN > ciBeginN, `ci=${ciBeginN} ovEnd=${ovEndN}`);
  const GKN = new Function(
    integritySection + "\n" + otSliceN + "\n" + section + "\n" + legsGlueN + "\n" +
    src.slice(ciBeginN, ovEndN) +
    `
    const __b = { docs: {}, pushes: [], creates: [], events: [], delays: [],
      sm: { client: null, server: null, pepper: null }, smAdds: [] };
    const OWNER_TICKETS_COLLECTION = "owner_tickets";
    const OWNER_TICKET_CORS = { "Access-Control-Allow-Origin": "https://private.andrewlabresearchstudio.com" };
    function ownerTicketPreflight() { return { __status: 204, __body: null }; }
    function json(status, obj, headers) { return { __status: status, __body: obj, __headers: headers || null }; }
    // storeError lives outside the composed slices in
    // worker.js (module top level); reproduce it verbatim
    // so a server-leg throw carries its production class.
    function storeError(cls, httpStatus) {
      const err = new Error(cls);
      err.cls = cls;
      if (httpStatus) err.httpStatus = httpStatus;
      return err;
    }
    async function gkConsumeChallenge(env, id, purpose) { return new Uint8Array(32).fill(7); }
    async function gkSeenFind(env, field, id) { return null; }
    async function gkSeenRecord(env, field, entry) {}
    async function gkFindAnchorRecord(env, group) { return null; }
    async function gkSendCheckinAnswerPush(env, token, data) { __b.pushes.push({ token, data }); return "sent"; }
    async function firestoreGetDoc(env, collection, id) {
      return __b.docs[collection + "/" + id] || null;
    }
    async function firestorePatchFields(env, collection, id, fields) {
      const key = collection + "/" + id;
      __b.docs[key] = { ...(__b.docs[key] || {}), ...fields };
      return true;
    }
    async function firestoreCreateDoc(env, collection, fields) { __b.creates.push({ collection, fields }); return "audit-id"; }
    async function firestoreCreateOnlyDoc(env, collection, id, fields) {
      const key = collection + "/" + id;
      if (__b.docs[key]) return false;
      __b.docs[key] = { ...fields };
      return true;
    }
    async function firestoreDeleteDoc(env, collection, id) {
      const key = collection + "/" + id;
      const existed = key in __b.docs;
      delete __b.docs[key];
      return existed;
    }
    async function firestoreRunQuery(env, collection, spec) { return []; }
    async function gkListCheckinRecords(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_checkins/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_checkins/".length), fields }));
    }
    async function gkListDeviceDocs(env) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith("gatekeeper_devices/"))
        .map(([k, fields]) => ({ id: k.slice("gatekeeper_devices/".length), fields }));
    }
    async function gkStoreListDocsWithIds(env, collection, pageSize) {
      return Object.entries(__b.docs)
        .filter(([k]) => k.startsWith(collection + "/"))
        .map(([k, fields]) => ({ id: k.slice(collection.length + 1), fields }));
    }
    async function gkBypassSmReadLatest(env, secretId) {
      if (secretId.includes("CLIENT_SALT")) return __b.sm.client;
      if (secretId.includes("SERVER_SALT")) return __b.sm.server;
      if (secretId.includes("PEPPER")) return __b.sm.pepper;
      return null;
    }
    async function gkBypassSmAddVersion(env, secretId, bytes) {
      __b.smAdds.push({ secretId, hex: Buffer.from(bytes).toString("hex") });
      if (secretId.includes("CLIENT_SALT")) __b.sm.client = bytes;
      if (secretId.includes("SERVER_SALT")) __b.sm.server = bytes;
      return "versions/next";
    }
    async function storeFleetEvent(env, event) { __b.events.push(event); }
    async function gkBypassSleep(ms) { __b.delays.push(ms); }
    async function upsertAlertDoc(env, id, fields) {}
    async function alertsEnabled(env) { return false; }
    async function sendAlertTickle(env) {}
    ; return { handleGatekeeper, __b,
        __ot: { ownerTicketSha256Hex, ownerTicketPayloadHash } };`
  )();

  const hexBytesN = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
  const FIXN = {
    pepper: "cc".repeat(32),
    clientPlaceholder: "00".repeat(32),
    serverPlaceholder: "01".repeat(32),
    clientA: "11".repeat(32),
    codeA: "fixture code alpha",
    wrongHash: "ff".repeat(32),
  };
  GKN.__b.sm.client = hexBytesN(FIXN.clientPlaceholder);
  GKN.__b.sm.server = hexBytesN(FIXN.serverPlaceholder);
  GKN.__b.sm.pepper = hexBytesN(FIXN.pepper);
  const clientHashN = (code, clientSaltHex, serverSaltHex) => {
    const pre = createHmac("sha256", Buffer.from(serverSaltHex, "hex"))
      .update(code, "utf8").digest();
    return scryptSync(pre, Buffer.from(clientSaltHex, "hex"), 32,
      { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString("hex");
  };
  const postN = (path, body) => GKN.handleGatekeeper(
    { method: "POST", text: async () => JSON.stringify(body) }, {}, path);
  let ticketSeqN = 0;
  const makeTicketN = async (action) => {
    ticketSeqN += 1;
    const ticket = "ot1." + ticketSeqN.toString(16).padStart(48, "0");
    const docId = await GKN.__ot.ownerTicketSha256Hex(ticket);
    const payloadHash = await GKN.__ot.ownerTicketPayloadHash({
      gatekeeper_action: action, device_id: "" });
    GKN.__b.docs["owner_tickets/" + docId] = {
      payload_hash: payloadHash,
      expires_ms: Date.now() + 30 * 60 * 1000,
      used: false, owner_email: "andrew@example.com",
    };
    return { ticket, docId };
  };
  GKN.__b.docs["gatekeeper_devices/device-n1"] = {
    device_name: "Cause Phone", status: "PENDING",
    package_name: "com.andrewlabresearchstudio.fleethub",
  };
  const failEventsN = () =>
    GKN.__b.events.filter(
      (e) => e.path === "/internal/gatekeeper-bypass/bypass_failure");
  const UNIFORM = JSON.stringify({ ok: false, error: "bypass_failed" });

  // Configure the credential through the real reset flow.
  const tN1 = await makeTicketN("bypass_reset_begin");
  const beginN = await postN("/gatekeeper/bypass/reset/begin",
    { ticket: tN1.ticket, client_salt: FIXN.clientA });
  const guidN = beginN.__body.guid;
  const hashN = clientHashN(FIXN.codeA, FIXN.clientA, beginN.__body.server_salt);
  const tN2 = await makeTicketN("bypass_reset_commit");
  const commitN = await postN("/gatekeeper/bypass/reset/commit",
    { ticket: tN2.ticket, reset_id: beginN.__body.reset_id, guid: guidN, hash: hashN });
  check("bypass cause-recording setup: the fixture credential commits",
    commitN.__body.ok === true, JSON.stringify(commitN.__body));
  GKN.__b.events.length = 0;

  // Branch 1 — mismatch: current GUID, well-formed hash
  // that does not equal the stored verifier.
  const rMismatch = await postN("/gatekeeper/bypass/validate",
    { guid: guidN, hash: FIXN.wrongHash, device_id: "device-n1", request_id: "req-n1" });
  check("bypass cause mismatch: uniform client response, and the failure event names cause=mismatch with no leg_class",
    JSON.stringify(rMismatch.__body) === UNIFORM && rMismatch.__status === 200 &&
    failEventsN().length === 1 &&
    failEventsN()[0].errMsg.includes("cause=mismatch") &&
    !failEventsN()[0].errMsg.includes("leg_class"),
    JSON.stringify(failEventsN()));

  // Branch 2 — bad_hash: a non-hex presented hash, then a
  // short well-formed one; neither parses to 32 bytes.
  const rBadHex = await postN("/gatekeeper/bypass/validate",
    { guid: guidN, hash: "zz-not-hex", device_id: "device-n1", request_id: "req-n1" });
  const rBadShort = await postN("/gatekeeper/bypass/validate",
    { guid: guidN, hash: "abcd", device_id: "device-n1", request_id: "req-n1" });
  check("bypass cause bad_hash: non-hex and short presented hashes are each the uniform response, and each failure event names cause=bad_hash",
    JSON.stringify(rBadHex.__body) === UNIFORM &&
    JSON.stringify(rBadShort.__body) === UNIFORM &&
    failEventsN().length === 3 &&
    failEventsN()[1].errMsg.includes("cause=bad_hash") &&
    failEventsN()[2].errMsg.includes("cause=bad_hash"),
    JSON.stringify(failEventsN().map((e) => e.errMsg)));

  // Branch 3 — leg_error: the pepper read comes back
  // empty, so the server leg throws before any comparison.
  GKN.__b.sm.pepper = null;
  const rLeg = await postN("/gatekeeper/bypass/validate",
    { guid: guidN, hash: hashN, device_id: "device-n1", request_id: "req-n1" });
  GKN.__b.sm.pepper = hexBytesN(FIXN.pepper);
  check("bypass cause leg_error: uniform client response, and the failure event names cause=leg_error with the leg's error class",
    JSON.stringify(rLeg.__body) === UNIFORM && rLeg.__status === 200 &&
    failEventsN().length === 4 &&
    failEventsN()[3].errMsg.includes("cause=leg_error") &&
    failEventsN()[3].errMsg.includes("leg_class=bypass_pepper_unconfigured"),
    JSON.stringify(failEventsN().map((e) => e.errMsg)));

  // Branch 4 — no_pending: the hash MATCHES, but no
  // check-in is waiting for this request or device (the
  // harness holds no check-in rows at all).
  const rNoPending = await postN("/gatekeeper/bypass/validate",
    { guid: guidN, hash: hashN, device_id: "device-n1", request_id: "req-n1" });
  check("bypass cause no_pending: a correct hash with nothing waiting is the uniform response, and the failure event names cause=no_pending",
    JSON.stringify(rNoPending.__body) === UNIFORM && rNoPending.__status === 200 &&
    failEventsN().length === 5 &&
    failEventsN()[4].errMsg.includes("cause=no_pending"),
    JSON.stringify(failEventsN().map((e) => e.errMsg)));

  // All four branches, one client shape: every response
  // above is byte-identical, and the cause lives only in
  // the event detail — no response carries a cause field.
  check("bypass cause recording: the four branches' responses are byte-identical and none carries a cause",
    [rMismatch, rBadHex, rBadShort, rLeg, rNoPending].every((r) =>
      JSON.stringify(r.__body) === UNIFORM && !("cause" in r.__body)),
    JSON.stringify([rMismatch.__body, rBadHex.__body, rBadShort.__body,
      rLeg.__body, rNoPending.__body]));
}

// 9m. §14.10 bypass CLIENT-PROJECT SPLIT (Dec 23, 2026): the
//     client salt is read from (and at reset commit deposited
//     into) the client-secrets project fleet-config-client
//     under the dedicated reader credential, while the server
//     salt and the pepper stay in fleet-config-516603 under
//     the Firebase service account. The REAL SM legs are
//     sliced out of the worker and run against stubbed token
//     and fetch legs that record every call's project and
//     bearer token, so the routing is proven mechanically —
//     including that a missing reader binding fails closed
//     with a named error and never falls back to the
//     server-side credential.
{
  const legsStartM = src.indexOf("const GK_BYPASS_SM_PROJECT");
  const legsEndM = src.indexOf("// The server leg:", legsStartM);
  check("bypass client-project harness: SM legs slice located",
    legsStartM > 0 && legsEndM > legsStartM);
  const storeErrorM = (name, status) => {
    const e = new Error(name); e.cls = name; e.status = status; return e;
  };
  const makeLegsM = (fetchImpl) => new Function(
    "getAccessToken", "fetch", "storeError",
    "gkB64ToBytes", "gkB64Encode", "gkBytesToHex",
    "pemToDer", "b64urlText", "b64urlEncode", "TOKEN_URL",
    `const GK_SM_SCOPE = "https://www.googleapis.com/auth/secretmanager";\n` +
    // The SM legs build their URL through gkBypassSmUrl, which
    // routes via the Class B google-bridge helpers; carry that
    // region in (with no GB_* bindings in this harness's envs,
    // gbRewriteUrl returns the direct Google URL unchanged).
    src.slice(gbBegin, gbEnd) + "\n" +
    src.slice(legsStartM, legsEndM) +
    `; return { gkBypassSmRoute, gkBypassSmReadLatest, gkBypassSmAddVersion };`
  )(
    async () => "server-token",
    fetchImpl,
    storeErrorM,
    (b64) => new Uint8Array(Buffer.from(b64, "base64")),
    (bytes) => Buffer.from(bytes).toString("base64"),
    (bytes) => Buffer.from(bytes).toString("hex"),
    (pem) => new Uint8Array(Buffer.from(
      pem.replace(/-----BEGIN [^-]+-----/, "")
        .replace(/-----END [^-]+-----/, "")
        .replace(/\s+/g, ""), "base64")),
    (t) => Buffer.from(t, "utf8").toString("base64url"),
    (bytes) => Buffer.from(bytes).toString("base64url"),
    "https://oauth2.googleapis.com/token"
  );
  const callsM = [];
  const fetchM = async (url, opts = {}) => {
    callsM.push({ url, method: opts.method || "GET",
      auth: (opts.headers && opts.headers.Authorization) || "" });
    if (url === "https://oauth2.googleapis.com/token") {
      return { ok: true, status: 200,
        json: async () => ({ access_token: "client-token", expires_in: 3600 }) };
    }
    if (url.includes(":access")) {
      return { ok: true, status: 200, json: async () => ({
        payload: { data: Buffer.from("ab".repeat(32), "utf8").toString("base64") } }) };
    }
    if (url.includes(":addVersion")) {
      return { ok: true, status: 200,
        json: async () => ({ name: url.split(":addVersion")[0] }) };
    }
    throw new Error("unexpected fetch " + url);
  };
  const legsM = makeLegsM(fetchM);
  check("bypass client-project routing: only the client salt routes to fleet-config-client",
    legsM.gkBypassSmRoute("GATE_BYPASS_CLIENT_SALT").project === "fleet-config-client" &&
    legsM.gkBypassSmRoute("GATE_BYPASS_CLIENT_SALT").client === true &&
    legsM.gkBypassSmRoute("GATE_BYPASS_SERVER_SALT").project === "fleet-config-516603" &&
    legsM.gkBypassSmRoute("GATE_BYPASS_SERVER_SALT").client === false &&
    legsM.gkBypassSmRoute("GATE_BYPASS_PEPPER").project === "fleet-config-516603" &&
    legsM.gkBypassSmRoute("GATE_BYPASS_PEPPER").client === false);
  const { privateKey: readerKeyM } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const envM = { GATE_CLIENT_READER_SA_JSON: JSON.stringify({
    client_email: "gate-client-reader@fleet-config-client.iam.gserviceaccount.com",
    private_key: readerKeyM.export({ type: "pkcs8", format: "pem" }),
  }) };
  const clientReadM = await legsM.gkBypassSmReadLatest(envM, "GATE_BYPASS_CLIENT_SALT");
  const clientCallM = callsM.find((c) => c.url.includes("CLIENT_SALT"));
  check("bypass client-project read: the client salt is fetched from fleet-config-client under the reader credential",
    clientCallM.url.includes("projects/fleet-config-client/secrets/GATE_BYPASS_CLIENT_SALT/versions/latest") &&
    clientCallM.auth === "Bearer client-token" &&
    clientReadM && clientReadM.length === 32,
    JSON.stringify(clientCallM));
  const pepperReadM = await legsM.gkBypassSmReadLatest(envM, "GATE_BYPASS_PEPPER");
  const pepperCallM = callsM.find((c) => c.url.includes("PEPPER"));
  check("bypass client-project read: the pepper still comes from fleet-config-516603 under the server credential",
    pepperCallM.url.includes("projects/fleet-config-516603/secrets/GATE_BYPASS_PEPPER/versions/latest") &&
    pepperCallM.auth === "Bearer server-token" &&
    pepperReadM && pepperReadM.length === 32,
    JSON.stringify(pepperCallM));
  await legsM.gkBypassSmAddVersion(envM, "GATE_BYPASS_CLIENT_SALT", new Uint8Array(32).fill(3));
  const clientAddM = callsM.find((c) => c.url.includes("CLIENT_SALT") && c.method === "POST");
  check("bypass client-project flip: the client salt's next version is deposited in fleet-config-client under the reader credential",
    clientAddM.url.includes("projects/fleet-config-client/secrets/GATE_BYPASS_CLIENT_SALT:addVersion") &&
    clientAddM.auth === "Bearer client-token",
    JSON.stringify(clientAddM));
  await legsM.gkBypassSmAddVersion(envM, "GATE_BYPASS_SERVER_SALT", new Uint8Array(32).fill(4));
  const serverAddM = callsM.find((c) => c.url.includes("SERVER_SALT") && c.method === "POST");
  check("bypass client-project flip: the server salt's next version is deposited in fleet-config-516603 under the server credential",
    serverAddM.url.includes("projects/fleet-config-516603/secrets/GATE_BYPASS_SERVER_SALT:addVersion") &&
    serverAddM.auth === "Bearer server-token",
    JSON.stringify(serverAddM));
  const legsNoBindM = makeLegsM(fetchM);
  const callsBeforeM = callsM.length;
  let noBindErrM = null;
  try {
    await legsNoBindM.gkBypassSmReadLatest({}, "GATE_BYPASS_CLIENT_SALT");
  } catch (err) { noBindErrM = err; }
  check("bypass client-project fail-closed: a missing reader binding names bypass_client_reader_unconfigured and no SM call is made for the client salt",
    !!noBindErrM && noBindErrM.cls === "bypass_client_reader_unconfigured" &&
    !callsM.slice(callsBeforeM).some((c) => c.url.includes("CLIENT_SALT")),
    noBindErrM ? String(noBindErrM.cls || noBindErrM.message) : "no error");
}

// ---------- live-health standard: check-ins page health header ----------
{
  const T0 = Date.parse("2026-12-25T17:00:00.000Z");
  const iso = (ms) => new Date(ms).toISOString();
  check("health header: age text floors to seconds/minutes/hours",
    GK.gkCheckinAgeText(iso(T0 - 45000), T0) === "45s ago" &&
    GK.gkCheckinAgeText(iso(T0 - 5 * 60000), T0) === "5m ago" &&
    GK.gkCheckinAgeText(iso(T0 - 26 * 3600000), T0) === "26h 0m ago");
  check("health header: missing stamp reads never recorded",
    GK.gkCheckinAgeText(null, T0) === "never recorded" &&
    GK.gkCheckinAgeText("not a date", T0) === "never recorded");
  const page = GK.gkRenderCheckinsPage([{
    package_name: "com.example.app", authorized: true,
    pend_current_ts: iso(T0 - 120000),
  }], 12, T0);
  check("health header: page carries LIVE tick, snapshot time and ticking data age",
    page.includes("LIVE") && page.includes('id="gk-age"') &&
    page.includes("Dec 25, 2026") && page.includes("setInterval(tick,1000)") &&
    page.includes("location.reload"));
  check("health header: page component is Up - HTTP 200 expects 200, unauthenticated 401 expects 401",
    page.includes("Up \u2014 HTTP 200 \u00b7 expects 200") &&
    page.includes("HTTP 401 \u00b7 expects 401"));
  check("health header: per-section status differs by section (authorized section is Up with its check-in age)",
    page.includes("Section health: Up \u2014 authorized") &&
    page.includes("last check-in 2m ago"));
  const pageDown = GK.gkRenderCheckinsPage([{
    package_name: "com.example.app", authorized: false,
    pend_current_ts: iso(T0 - 120000),
  }], 12, T0);
  check("health header: an unauthorized section reads Down, not Up",
    pageDown.includes("Section health: Down \u2014 not authorized"));
}


console.log(`\ngatekeeper_test: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
