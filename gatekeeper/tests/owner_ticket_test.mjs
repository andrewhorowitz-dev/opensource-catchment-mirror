#!/usr/bin/env node
/**
 * Tests for the OWNER TICKET pure decisions in worker.js — the
 * Invite Bridge owner path's one-time ticket flow (Dec 16, 2026):
 * the canonical payload string every side hashes (key order,
 * trimming, lowercased emails, em-dash action strings, group
 * labels deduplicated and sorted), the ticket format check, the
 * mint decision (owner identities only), and the redeem decision
 * (not_found / used / expired / payload_mismatch, in that fixed
 * order, expiry failing closed). Extracts the functions between
 * the OWNER TICKET markers so the tested code is byte-for-byte
 * the deployed code; no network, no credentials. The legs'
 * storage I/O is not covered here — as with the other receiver
 * suites, the pure decisions the legs delegate to are what is
 * pinned. The one exception is the JWKS verifier
 * (verifyFirebaseWebTokenJwks): it sits inside the markers, so
 * it is exercised here against a locally generated RSA keypair
 * with the JWKS fetch stubbed — no live network either.
 *
 * Usage: node owner_ticket_test.mjs [path-to-worker.js]
 * Default worker path: ./worker.js next to this file.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const workerPath = process.argv[2] || join(here, "worker.js");
const src = readFileSync(workerPath, "utf8");
const begin = src.indexOf("// === OWNER TICKET BEGIN ===");
const end = src.indexOf("// === OWNER TICKET END ===");
if (begin < 0 || end < 0 || end <= begin) {
  console.error("FAIL: OWNER TICKET markers not found in " + workerPath);
  process.exit(1);
}
const slice = src.slice(begin, end);
const {
  ownerTicketCanonical,
  ownerTicketSha256Hex,
  ownerTicketFormatOk,
  ownerTicketMintDecision,
  ownerTicketRedeemDecision,
  ownerTicketWebClaimsOk,
  verifyFirebaseWebTokenJwks,
} = new Function(
  slice +
    "\nreturn { ownerTicketCanonical, ownerTicketSha256Hex," +
    " ownerTicketFormatOk, ownerTicketMintDecision," +
    " ownerTicketRedeemDecision," +
    " ownerTicketWebClaimsOk, verifyFirebaseWebTokenJwks };"
)();

let pass = 0, fail = 0;
function check(label, cond, extra) {
  if (cond) { pass++; console.log("PASS", label); }
  else { fail++; console.log("FAIL", label, extra ? JSON.stringify(extra) : ""); }
}

const NOW = Date.parse("2026-12-16T12:00:00.000Z");

// ---- ownerTicketCanonical + ownerTicketSha256Hex ----
// The vectors are the cross-side contract: the owner page and
// the Invite Bridge processor build this exact string (and hash)
// from the same submission, so the canonical form and its hash
// are pinned literally, not just self-consistently.

const CANONICAL_FULL =
  "{\"respondent\":\"owner@example.com\"," +
  "\"target\":\"playreviewer@example.com\"," +
  "\"action\":\"Force-resend invite — Smart Focus Board\"," +
  "\"groups\":[\"Apps Beta Testers\",\"Beta — Smart Focus Board\"]}";
const HASH_FULL =
  "f3bbec6bfe97ea0a31b8dc5840464258c77a03708dd25b44ee3460f6c59f5ffe";

const messy = {
  respondent: "  Owner@Example.com ",
  target: " PlayReviewer@Example.com",
  action: " Force-resend invite — Smart Focus Board ",
  groups: [
    "Beta — Smart Focus Board",
    " Apps Beta Testers ",
    "Beta — Smart Focus Board",
    "Apps Beta Testers",
  ],
};
check("canonical: messy full payload renders the exact canonical string",
  ownerTicketCanonical(messy) === CANONICAL_FULL,
  ownerTicketCanonical(messy));
check("canonical: em dash stays unescaped in the canonical string",
  ownerTicketCanonical(messy).includes("—") &&
    !ownerTicketCanonical(messy).includes("\\u2014"),
  ownerTicketCanonical(messy));
check("hash: full payload hashes to the pinned vector",
  (await ownerTicketSha256Hex(CANONICAL_FULL)) === HASH_FULL,
  await ownerTicketSha256Hex(CANONICAL_FULL));
check("hash: hashing the canonicalized payload equals the pinned vector",
  (await ownerTicketSha256Hex(ownerTicketCanonical(messy))) === HASH_FULL);

const CANONICAL_LEGACY =
  "{\"respondent\":\"owner@example.com\"," +
  "\"target\":\"owner@example.com\",\"action\":\"\",\"groups\":[]}";
const HASH_LEGACY =
  "a822f31fd7d856a709edd1dbfedce51817918e3c83c8b474886c86462cac8f06";
check("canonical: legacy owner-add payload (no action, no groups)",
  ownerTicketCanonical({
    respondent: "owner@example.com",
    target: "owner@example.com",
  }) === CANONICAL_LEGACY,
  ownerTicketCanonical({ respondent: "owner@example.com" }));
check("hash: legacy payload hashes to the pinned vector",
  (await ownerTicketSha256Hex(CANONICAL_LEGACY)) === HASH_LEGACY);

const CANONICAL_EMPTY =
  "{\"respondent\":\"\",\"target\":\"\",\"action\":\"\",\"groups\":[]}";
const HASH_EMPTY =
  "95e6c2bef4345e44238fe31cc0775d92b3ea6b3269ed98fd86b94b467ea8caab";
check("canonical: missing payload and missing fields default to empty",
  ownerTicketCanonical(null) === CANONICAL_EMPTY &&
    ownerTicketCanonical(undefined) === CANONICAL_EMPTY &&
    ownerTicketCanonical({}) === CANONICAL_EMPTY &&
    ownerTicketCanonical("nope") === CANONICAL_EMPTY,
  ownerTicketCanonical(null));
check("hash: empty payload hashes to the pinned vector",
  (await ownerTicketSha256Hex(CANONICAL_EMPTY)) === HASH_EMPTY);
check("hash: non-string input hashes as the empty string",
  (await ownerTicketSha256Hex(null)) ===
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  await ownerTicketSha256Hex(null));

check("canonical: groups sort lexicographically by code unit",
  ownerTicketCanonical({ groups: ["b", "A", "a"] }) ===
    "{\"respondent\":\"\",\"target\":\"\",\"action\":\"\"," +
      "\"groups\":[\"A\",\"a\",\"b\"]}",
  ownerTicketCanonical({ groups: ["b", "A", "a"] }));
check("canonical: non-string and empty group entries never reach the hash",
  ownerTicketCanonical({ groups: ["X", 42, null, "  ", "X"] }) ===
    "{\"respondent\":\"\",\"target\":\"\",\"action\":\"\"," +
      "\"groups\":[\"X\"]}",
  ownerTicketCanonical({ groups: ["X", 42, null, "  ", "X"] }));
check("canonical: non-array groups read as no groups",
  ownerTicketCanonical({ groups: "Beta" }) === CANONICAL_EMPTY);

// ---- ownerTicketFormatOk ----

const GOOD_TICKET = "ot1." + "0123456789abcdef".repeat(3);
check("format: a minted-shape ticket is accepted",
  ownerTicketFormatOk(GOOD_TICKET) === true);
check("format: uppercase hex is not a ticket",
  ownerTicketFormatOk("ot1." + "0123456789ABCDEF".repeat(3)) === false);
check("format: short and long tickets are not tickets",
  ownerTicketFormatOk("ot1." + "a".repeat(47)) === false &&
    ownerTicketFormatOk("ot1." + "a".repeat(49)) === false);
check("format: missing prefix and non-strings are not tickets",
  ownerTicketFormatOk("a".repeat(48)) === false &&
    ownerTicketFormatOk("") === false &&
    ownerTicketFormatOk(null) === false &&
    ownerTicketFormatOk(42) === false);

// ---- ownerTicketMintDecision ----

const OWNERS = ["owner@example.com", "owner2@example.com"];
let d = ownerTicketMintDecision("owner@example.com", OWNERS);
check("mint: an owner identity mints", d.ok === true, d);
d = ownerTicketMintDecision("  Owner@Example.com ", OWNERS);
check("mint: the verified email is normalized before the decision",
  d.ok === true, d);
d = ownerTicketMintDecision("playreviewer@example.com", OWNERS);
check("mint: a stranger is not_owner",
  d.ok === false && d.error === "not_owner", d);
d = ownerTicketMintDecision("", OWNERS);
check("mint: an empty verified email is not_owner",
  d.ok === false && d.error === "not_owner", d);
d = ownerTicketMintDecision("owner@example.com", null);
check("mint: a missing owner list mints nothing (fail closed)",
  d.ok === false && d.error === "not_owner", d);
d = ownerTicketMintDecision(null, OWNERS);
check("mint: a missing verified email is not_owner",
  d.ok === false && d.error === "not_owner", d);

// ---- ownerTicketRedeemDecision ----

function ticketDoc(over = {}) {
  return {
    payload_hash: HASH_FULL,
    owner_email: "owner@example.com",
    expires_ms: NOW + 10 * 60 * 1000,
    used: false,
    ...over,
  };
}

d = ownerTicketRedeemDecision(null, HASH_FULL, NOW);
check("redeem: unknown ticket -> not_found",
  d.ok === false && d.error === "not_found", d);

d = ownerTicketRedeemDecision(ticketDoc(), HASH_FULL, NOW);
check("redeem: live ticket with the matching payload -> ok + owner email",
  d.ok === true && d.owner_email === "owner@example.com", d);

d = ownerTicketRedeemDecision(ticketDoc({ used: true }), HASH_FULL, NOW);
check("redeem: a burned ticket -> used (single use)",
  d.ok === false && d.error === "used", d);

d = ownerTicketRedeemDecision(
  ticketDoc({ used: true, expires_ms: NOW - 1 }), "0".repeat(64), NOW);
check("redeem order: used is reported before expired and payload_mismatch",
  d.ok === false && d.error === "used", d);

d = ownerTicketRedeemDecision(
  ticketDoc({ expires_ms: NOW - 1 }), HASH_FULL, NOW);
check("redeem: a past-expiry ticket -> expired",
  d.ok === false && d.error === "expired", d);

d = ownerTicketRedeemDecision(ticketDoc({ expires_ms: NOW }), HASH_FULL, NOW);
check("redeem: expiry at exactly now is expired",
  d.ok === false && d.error === "expired", d);

d = ownerTicketRedeemDecision(
  ticketDoc({ expires_ms: undefined }), HASH_FULL, NOW);
check("redeem: a missing expiry fails closed as expired",
  d.ok === false && d.error === "expired", d);

d = ownerTicketRedeemDecision(
  ticketDoc({ expires_ms: NOW - 1 }), "0".repeat(64), NOW);
check("redeem order: expired is reported before payload_mismatch",
  d.ok === false && d.error === "expired", d);

d = ownerTicketRedeemDecision(ticketDoc(), "0".repeat(64), NOW);
check("redeem: a live ticket with a different payload -> payload_mismatch",
  d.ok === false && d.error === "payload_mismatch", d);

d = ownerTicketRedeemDecision(ticketDoc(), "", NOW);
check("redeem: an empty presented hash -> payload_mismatch",
  d.ok === false && d.error === "payload_mismatch", d);

d = ownerTicketRedeemDecision(
  ticketDoc({ expires_ms: String(NOW + 60000) }), HASH_FULL, NOW);
check("redeem: a string expiry from storage still redeems",
  d.ok === true, d);

// ---- route registration ----
// The three legs must stay registered in the fetch dispatch; a
// dropped registration would strand the whole flow at a 404.
check("routes: all three owner-ticket legs are registered",
  src.includes('path === "/owner-ticket"') &&
    src.includes('path === "/owner-ticket/verify"') &&
    src.includes('path === "/owner-ticket/redeem"'));

// ---- ownerTicketWebClaimsOk ----
// The private section's browser sign-in mints Firebase web tokens:
// audience is the project id, issuer is the project's securetoken
// host. Only that exact pair is accepted for the owner legs.
check("web claims: project aud + securetoken iss accepted",
  ownerTicketWebClaimsOk({ aud: "family-routines-app", iss: "https://securetoken.google.com/family-routines-app" }) === true);
check("web claims: OAuth-client aud is not the web shape",
  ownerTicketWebClaimsOk({ aud: "826159679918-vqg2kd88n2tkchc2f2cfoofj1prgmtpa.apps.googleusercontent.com", iss: "https://securetoken.google.com/family-routines-app" }) === false);
check("web claims: project aud with a foreign issuer rejected",
  ownerTicketWebClaimsOk({ aud: "family-routines-app", iss: "https://securetoken.google.com/other-project" }) === false);
check("web claims: project aud with the OAuth issuer rejected",
  ownerTicketWebClaimsOk({ aud: "family-routines-app", iss: "https://accounts.google.com" }) === false);
check("web claims: missing claims rejected",
  ownerTicketWebClaimsOk(null) === false && ownerTicketWebClaimsOk({}) === false);

// ---- verifyFirebaseWebTokenJwks ----
// The owner legs verify Firebase web sign-in tokens locally by
// JWKS (tokeninfo's claim shape failed genuine tokens live).
// Tokens below are self-signed with a locally generated RSA
// keypair; the securetoken JWKS fetch is stubbed to serve that
// keypair's public half. NOW is pinned, so expiry and iat are
// deterministic.

const NOW_SEC = Math.floor(NOW / 1000);
const TEST_KID = "owner-ticket-test-key-1";
const testKeyPair = await crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"]
);
const otherKeyPair = await crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"]
);
const testPubJwk = await crypto.subtle.exportKey("jwk", testKeyPair.publicKey);
const testJwks = {
  keys: [{ ...testPubJwk, kid: TEST_KID, alg: "RS256", use: "sig" }],
};

const realFetch = globalThis.fetch;
globalThis.fetch = async (url) => {
  if (
    String(url) ===
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
  ) {
    return new Response(JSON.stringify(testJwks), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=3600",
      },
    });
  }
  throw new Error("unexpected fetch in the JWKS tests: " + url);
};

function b64urlEncodeBytes(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlEncodeText(text) {
  return b64urlEncodeBytes(new TextEncoder().encode(text));
}
async function mintTestToken(payload, signKey = testKeyPair.privateKey, kid = TEST_KID) {
  const input =
    b64urlEncodeText(JSON.stringify({ alg: "RS256", typ: "JWT", kid })) +
    "." +
    b64urlEncodeText(JSON.stringify(payload));
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    signKey,
    new TextEncoder().encode(input)
  );
  return input + "." + b64urlEncodeBytes(new Uint8Array(sig));
}
function firebasePayload(over = {}) {
  return {
    iss: "https://securetoken.google.com/family-routines-app",
    aud: "family-routines-app",
    email: " Owner@Example.com ",
    email_verified: true,
    iat: NOW_SEC - 60,
    exp: NOW_SEC + 3600,
    ...over,
  };
}

let v = await verifyFirebaseWebTokenJwks(await mintTestToken(firebasePayload()), NOW);
check("jwks: a valid Firebase-shaped token verifies, email normalized",
  !!v && v.email === "owner@example.com", v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ aud: "other-project" })), NOW);
check("jwks: wrong aud fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({
    iss: "https://securetoken.google.com/other-project",
  })), NOW);
check("jwks: wrong iss fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ exp: NOW_SEC - 10 })), NOW);
check("jwks: an expired token fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ iat: NOW_SEC + 3600 })), NOW);
check("jwks: an iat beyond the skew window fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload(), otherKeyPair.privateKey), NOW);
check("jwks: a bad signature fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload(), testKeyPair.privateKey, "no-such-kid"), NOW);
check("jwks: an unknown kid fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ email_verified: false })), NOW);
check("jwks: email_verified false fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ email: "" })), NOW);
check("jwks: a missing email fails", v === null, v);

v = await verifyFirebaseWebTokenJwks("not-a-jwt", NOW);
check("jwks: a non-JWT string fails", v === null, v);

v = await verifyFirebaseWebTokenJwks(
  await mintTestToken(firebasePayload({ email: "stranger@example.com" })), NOW);
d = v ? ownerTicketMintDecision(v.email, OWNERS) : null;
check("jwks + mint: a verified stranger is not_owner (the handler's 403 split)",
  !!v && v.email === "stranger@example.com" &&
    !!d && d.ok === false && d.error === "not_owner", { v, d });

globalThis.fetch = realFetch;

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
