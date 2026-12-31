#!/usr/bin/env node
/**
 * Tests for the PAIRING TICKET pure decisions in worker.js — the
 * Family Board pairing rework (Dec 13, 2026, board item 813):
 * transaction-ID minting, the ticket claim decision (yes / no with
 * reason codes, expiry, burn, single use), the claim-body
 * rejection (a client-supplied key is never accepted), the TV
 * status view (one-time transfer delivery), and the transaction
 * record projection (identifiers and outcome only — never key
 * material), plus the Dec 15, 2026 legacy-leg retirement pin
 * (the retired route registrations stay absent). Extracts the functions between the PAIRING TICKET
 * markers so the tested code is byte-for-byte the deployed code;
 * no network, no credentials. The legs' storage I/O is not covered
 * here — as with the other receiver suites, the pure decisions the
 * legs delegate to are what is pinned.
 *
 * Usage: node pairing_ticket_test.mjs [path-to-worker.js]
 * Default worker path: ./worker.js next to this file.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const workerPath = process.argv[2] || join(here, "worker.js");
const src = readFileSync(workerPath, "utf8");
const begin = src.indexOf("// === PAIRING TICKET BEGIN ===");
const end = src.indexOf("// === PAIRING TICKET END ===");
if (begin < 0 || end < 0 || end <= begin) {
  console.error("FAIL: PAIRING TICKET markers not found in " + workerPath);
  process.exit(1);
}
const slice = src.slice(begin, end);
const {
  uuidFromRandomBytes,
  ticketExpiredAt,
  ticketClaimDecision,
  ticketClaimBodyRejection,
  ticketStatusView,
  buildPairingTransactionRecord,
} = new Function(
  slice +
    "\nreturn { uuidFromRandomBytes, ticketExpiredAt, ticketClaimDecision," +
    " ticketClaimBodyRejection, ticketStatusView," +
    " buildPairingTransactionRecord };"
)();

let pass = 0, fail = 0;
function check(label, cond, extra) {
  if (cond) { pass++; console.log("PASS", label); }
  else { fail++; console.log("FAIL", label, extra ? JSON.stringify(extra) : ""); }
}

const NOW = Date.parse("2026-12-13T22:30:00.000Z");
const MAX_ATTEMPTS = 5;
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function ticket(over = {}) {
  return {
    flow: "ticket",
    ticket: "ABC234",
    device_id: "tv-device-1",
    status: "pending",
    created_at: "2026-12-13T22:25:00.000Z",
    expires_at: "2026-12-13T22:35:00.000Z",
    attempts: 0,
    delivered: false,
    transfer: null,
    ...over,
  };
}

// ---- uuidFromRandomBytes: the transaction ID ----

const zeroId = uuidFromRandomBytes(new Uint8Array(16));
check("uuid: all-zero bytes give the zero UUID with v4/variant bits",
  zeroId === "00000000-0000-4000-8000-000000000000", zeroId);

const seqBytes = new Uint8Array(16);
for (let i = 0; i < 16; i++) seqBytes[i] = i * 17;
const seqId = uuidFromRandomBytes(seqBytes);
check("uuid: sequential bytes give a well-formed v4 UUID",
  UUID_RE.test(seqId), seqId);
check("uuid: version nibble is 4 and variant is 8/9/a/b",
  seqId[14] === "4" && "89ab".includes(seqId[19]), seqId);

const otherBytes = new Uint8Array(16).fill(255);
check("uuid: distinct byte sets give distinct IDs",
  uuidFromRandomBytes(otherBytes) !== seqId &&
    UUID_RE.test(uuidFromRandomBytes(otherBytes)),
  uuidFromRandomBytes(otherBytes));
check("uuid: missing bytes still give a well-formed UUID",
  UUID_RE.test(uuidFromRandomBytes(null)) &&
    UUID_RE.test(uuidFromRandomBytes([1, 2, 3])),
  uuidFromRandomBytes(null));

// ---- ticketExpiredAt ----

check("expiry: future expiry is not expired",
  ticketExpiredAt(ticket(), NOW) === false);
check("expiry: past expiry is expired",
  ticketExpiredAt(ticket({ expires_at: "2026-12-13T22:29:59.000Z" }), NOW) === true);
check("expiry: missing expiry fails closed (expired)",
  ticketExpiredAt(ticket({ expires_at: undefined }), NOW) === true);
check("expiry: unparseable expiry fails closed (expired)",
  ticketExpiredAt(ticket({ expires_at: "not-a-date" }), NOW) === true);

// ---- ticketClaimDecision ----

let d = ticketClaimDecision(null, NOW, MAX_ATTEMPTS);
check("claim: unknown code -> no / no_such_ticket / 404 / no attempt",
  d.outcome === "no" && d.reason_code === "no_such_ticket" &&
    d.http_status === 404 && d.counts_attempt === false, d);

d = ticketClaimDecision(
  { code: "ABC234", status: "pending", attempts: 0,
    expires_at: "2026-12-13T22:35:00.000Z" },
  NOW, MAX_ATTEMPTS);
check("claim: a legacy pairing document reads as no_such_ticket (flows never cross)",
  d.outcome === "no" && d.reason_code === "no_such_ticket", d);

d = ticketClaimDecision(ticket(), NOW, MAX_ATTEMPTS);
check("claim: live pending ticket -> yes / claimed / 200",
  d.outcome === "yes" && d.reason_code === "claimed" &&
    d.http_status === 200 && d.counts_attempt === false, d);

d = ticketClaimDecision(ticket({ attempts: MAX_ATTEMPTS - 1 }), NOW, MAX_ATTEMPTS);
check("claim: attempts below the burn limit do not block a good claim",
  d.outcome === "yes", d);

d = ticketClaimDecision(ticket({ status: "claimed" }), NOW, MAX_ATTEMPTS);
check("claim: already-claimed ticket -> no / ticket_not_pending / 409 / counts attempt (single use)",
  d.outcome === "no" && d.reason_code === "ticket_not_pending" &&
    d.http_status === 409 && d.counts_attempt === true, d);

d = ticketClaimDecision(ticket({ status: "revoked" }), NOW, MAX_ATTEMPTS);
check("claim: revoked ticket -> no / ticket_not_pending / 409 / counts attempt",
  d.outcome === "no" && d.reason_code === "ticket_not_pending" &&
    d.counts_attempt === true, d);

d = ticketClaimDecision(ticket({ status: "burned" }), NOW, MAX_ATTEMPTS);
check("claim: burned ticket -> no / ticket_burned / 410 / no further attempt counted",
  d.outcome === "no" && d.reason_code === "ticket_burned" &&
    d.http_status === 410 && d.counts_attempt === false, d);

d = ticketClaimDecision(ticket({ attempts: MAX_ATTEMPTS }), NOW, MAX_ATTEMPTS);
check("claim: attempts at the limit burn even while status is pending",
  d.outcome === "no" && d.reason_code === "ticket_burned" &&
    d.http_status === 410, d);

d = ticketClaimDecision(
  ticket({ expires_at: "2026-12-13T22:29:59.000Z" }), NOW, MAX_ATTEMPTS);
check("claim: expired ticket -> no / ticket_expired / 410 / counts attempt",
  d.outcome === "no" && d.reason_code === "ticket_expired" &&
    d.http_status === 410 && d.counts_attempt === true, d);

d = ticketClaimDecision(ticket({ expires_at: undefined }), NOW, MAX_ATTEMPTS);
check("claim: ticket with no expiry reads expired (fail closed)",
  d.outcome === "no" && d.reason_code === "ticket_expired", d);

// ---- ticketClaimBodyRejection ----

const KEY = "profile-key-abc";
check("body: no key fields -> accepted",
  ticketClaimBodyRejection({ ticket: "ABC234" }, KEY) === null);
check("body: client-supplied encryption key -> client_key_not_accepted / 400 / counts attempt",
  (() => { const r = ticketClaimBodyRejection(
    { ticket: "ABC234", encryption_key_b64: "AAAA" }, KEY);
    return r && r.reason_code === "client_key_not_accepted" &&
      r.http_status === 400 && r.counts_attempt === true; })());
check("body: empty/null encryption key fields are not a supply attempt",
  ticketClaimBodyRejection({ encryption_key_b64: "" }, KEY) === null &&
    ticketClaimBodyRejection({ encryption_key_b64: null }, KEY) === null);
check("body: profile_key matching the presented key -> accepted",
  ticketClaimBodyRejection({ profile_key: KEY }, KEY) === null);
check("body: profile_key mismatch -> bad_profile_key",
  (() => { const r = ticketClaimBodyRejection(
    { profile_key: "someone-elses-key" }, KEY);
    return r && r.reason_code === "bad_profile_key"; })());
check("body: non-string profile_key -> bad_profile_key",
  (() => { const r = ticketClaimBodyRejection({ profile_key: 42 }, KEY);
    return r && r.reason_code === "bad_profile_key"; })());

// ---- ticketStatusView ----

check("status: non-ticket document -> null",
  ticketStatusView(null, NOW) === null &&
    ticketStatusView({ status: "pending" }, NOW) === null);

let v = ticketStatusView(ticket(), NOW);
check("status: pending and live -> pending, no delivery",
  v.status === "pending" && v.deliver_transfer === false, v);

v = ticketStatusView(
  ticket({ expires_at: "2026-12-13T22:29:59.000Z" }), NOW);
check("status: pending past TTL -> expired, no delivery",
  v.status === "expired" && v.deliver_transfer === false, v);

v = ticketStatusView(ticket({
  status: "claimed",
  transfer: { profile_key: "k", encryption_key_b64: "e" },
}), NOW);
check("status: claimed with transfer, undelivered -> the delivering poll",
  v.status === "claimed" && v.deliver_transfer === true, v);

v = ticketStatusView(ticket({
  status: "claimed", delivered: true,
  transfer: { profile_key: "k", encryption_key_b64: "e" },
}), NOW);
check("status: claimed and already delivered -> no second delivery",
  v.status === "claimed" && v.deliver_transfer === false, v);

v = ticketStatusView(ticket({ status: "claimed", transfer: null }), NOW);
check("status: claimed with wiped transfer -> no delivery",
  v.status === "claimed" && v.deliver_transfer === false, v);

v = ticketStatusView(ticket({ status: "burned" }), NOW);
check("status: burned -> burned, no delivery",
  v.status === "burned" && v.deliver_transfer === false, v);

v = ticketStatusView(ticket({ status: "revoked" }), NOW);
check("status: revoked -> revoked, no delivery",
  v.status === "revoked" && v.deliver_transfer === false, v);

// ---- buildPairingTransactionRecord ----

const full = buildPairingTransactionRecord({
  transaction_id: "11111111-2222-4333-8444-555555555555",
  ticket_id: "tk_abc",
  profile_id: "prof_1",
  phone_device_id: "phone-1",
  tv_device_id: "tv-device-1",
  outcome: "yes",
  reason_code: "claimed",
  created_at: "2026-12-13T22:30:00.000Z",
});
check("record: full input keeps every projected field",
  full.transaction_id === "11111111-2222-4333-8444-555555555555" &&
    full.ticket_id === "tk_abc" && full.profile_id === "prof_1" &&
    full.phone_device_id === "phone-1" &&
    full.tv_device_id === "tv-device-1" && full.outcome === "yes" &&
    full.reason_code === "claimed" &&
    full.created_at === "2026-12-13T22:30:00.000Z", full);
check("record: field set is exactly the projection (nothing extra can ride)",
  JSON.stringify(Object.keys(full).sort()) === JSON.stringify([
    "created_at", "outcome", "phone_device_id", "profile_id",
    "reason_code", "ticket_id", "transaction_id", "tv_device_id",
  ]), Object.keys(full));

const hostile = buildPairingTransactionRecord({
  transaction_id: "11111111-2222-4333-8444-555555555555",
  outcome: "yes",
  reason_code: "claimed",
  encryption_key_b64: "SECRETKEYMATERIAL",
  profile_key: "SECRETPROFILEKEY",
  ticket: "ABC234",
  transfer: { encryption_key_b64: "SECRETKEYMATERIAL" },
});
check("record: key material and the ticket code never reach the record",
  !("encryption_key_b64" in hostile) && !("profile_key" in hostile) &&
    !("ticket" in hostile) && !("transfer" in hostile) &&
    !JSON.stringify(hostile).includes("SECRETKEYMATERIAL") &&
    !JSON.stringify(hostile).includes("SECRETPROFILEKEY") &&
    !JSON.stringify(hostile).includes("ABC234"), hostile);

const coerced = buildPairingTransactionRecord({ outcome: "maybe" });
check("record: an unknown outcome coerces to error",
  coerced.outcome === "error", coerced);
check("record: missing fields become nulls and reason unknown",
  coerced.transaction_id === null && coerced.ticket_id === null &&
    coerced.profile_id === null && coerced.reason_code === "unknown" &&
    coerced.created_at === null, coerced);

const empty = buildPairingTransactionRecord(null);
check("record: non-object input yields a safe empty record",
  empty.transaction_id === null && empty.outcome === "error" &&
    empty.reason_code === "unknown", empty);

// ---- legacy leg retirement (Dec 15, 2026) ----
// The Stage 6 legacy pairing legs were retired by Andrew's ruling
// once the published app moved to the ticket legs on both halves.
// The route registrations must stay absent from the Worker source
// (the paths fall through to the handler's generic 404), and the
// ticket legs must stay registered. The retirement note's prose
// mentions the old paths without the registration shape, so these
// checks pin registrations, not mentions.
check("retired: legacy pairing create leg is not registered",
  !src.includes('path === "/board-profiles/pairing"'));
check("retired: legacy pairing claim leg is not registered",
  !src.includes('path === "/board-profiles/pairing-claim"'));
check("retired: legacy pairing status leg is not registered",
  !src.includes('path === "/board-profiles/pairing-status"'));
// Extraction note (fleet-hooks breakup Step 1): the monolith
// check "ticket legs remain registered (create, claim, status)"
// is NOT carried into this copy — it asserts that the
// /board-profiles/ticket* legs (Family Board, plan leg D1) stay
// registered in the fleet-hooks monolith's router, which this
// Worker does not contain by design. That check stays live in
// services-fleet-hooks, where the legs live.

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
