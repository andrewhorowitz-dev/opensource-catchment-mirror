// gatekeeper_sql_store_test.mjs — the Cloud SQL gate store
// (Dec 22, 2026): SCRAM-SHA-256 math pinned against the RFC
// 7677 worked example, the hand-rolled Postgres wire client
// driven against a scripted in-process server (auth exchange,
// one round-trip query, one server error), and the gkStore*
// surface exercised end to end over that fake with an in-memory
// gk_documents table — patch-merge, create-only, list order,
// and the response_id equality lookup the pickup leg depends
// on. The Firestore branches are stubbed to throw: these tests
// run with GK_STORE=sql and must never touch them (the
// fail-closed selection case asserts exactly that). Section 7
// covers the retention sweep (Dec 22, 2026): the fake gains an
// `ages` map standing in for the table's updated_at stamp, and
// the pins are the 14-day boundary, the per-collection batch
// bound, the identity/state collections never being trimmed,
// the Firestore no-op, and the WARN -> CRITICAL failure signal.
// The ruling pass adds Decision 10's class trim to section 7:
// device records born DENIED at enrollment (status DENIED +
// enroll_outcome denied) trim on the same 14-day age; the fake
// honors the query's field predicate, and the pins are the
// class boundary — a live device and a later-denied device of
// the same age both survive.
//
// Run: node receiver/gatekeeper_sql_store_test.mjs receiver/worker.js
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

const workerPath = process.argv[2] || "receiver/worker.js";
const src = readFileSync(workerPath, "utf8");

let passed = 0;
let failed = 0;
function check(name, cond, extra) {
  if (cond) {
    passed++;
    console.log(`  ok  ${name}`);
  } else {
    failed++;
    console.log(`FAIL  ${name}${extra ? ` :: ${extra}` : ""}`);
  }
}

const begin = src.indexOf("// === GATEKEEPER SQL STORE BEGIN ===");
const end = src.indexOf("// === GATEKEEPER SQL STORE END ===");
check("sql store section located", begin > 0 && end > begin);
const section = src.slice(begin, end);

const GK_PRELUDE = `
  const GK_USERS_COLLECTION = "gatekeeper_users";
  const GK_DEVICES_COLLECTION = "gatekeeper_devices";
  const GK_CERT_LOG_COLLECTION = "gatekeeper_cert_log";
  const GK_AUDIT_COLLECTION = "gatekeeper_audit";
  const GK_CHALLENGES_COLLECTION = "gatekeeper_challenges";
  const GK_STATE_COLLECTION = "gatekeeper_state";
  const GK_CHECKINS_COLLECTION = "gatekeeper_checkins";
  const GK_CHECKIN_ANSWERS_COLLECTION = "gatekeeper_checkin_answers";
  const GK_BYPASS_COLLECTION = "gatekeeper_bypass";
`;
const GK = new Function(
  GK_PRELUDE +
  section +
    `
  // Stubs for everything outside the section. storeError mirrors
  // the Worker's own (a later declaration wins inside the harness,
  // but the section defines none, so this is the only one).
  function storeError(cls, httpStatus) {
    const err = new Error(cls);
    err.cls = cls;
    if (httpStatus) err.httpStatus = httpStatus;
    return err;
  }
  const FIRESTORE_BASE = "https://firestore.invalid";
  let __fsTouched = 0;
  async function firestoreGetDoc() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestorePatchFields() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestoreCreateDoc() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestoreCreateOnlyDoc() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestoreDeleteDoc() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestoreListDocs() { __fsTouched++; throw new Error("fs in sql test"); }
  async function firestoreRunQuery() { __fsTouched++; throw new Error("fs in sql test"); }
  async function getAccessToken() { __fsTouched++; throw new Error("fs in sql test"); }
  function docToObject() { __fsTouched++; throw new Error("fs in sql test"); }
  function fsTouched() { return __fsTouched; }
  return {
    gkStoreSqlSelected, gkSqlQuery, gkSqlSession, gkSqlSetPipeFactoryForTest,
    gkScramClientFirst, gkScramClientFinal, gkPgWithTimeout,
    gkStoreGetDoc, gkStorePatchFields, gkStoreCreateDoc, gkStoreCreateOnlyDoc,
    gkStoreListDocs, gkStoreListDocsWithIds, gkStoreQueryEqual, gkStoreDeleteDoc,
    gkStoreNewId, fsTouched, gkMd5Hex,
    gkStoreDeleteOlderThan, gkRetentionSweepRun, gkRetentionCutoffIso,
    GK_RETENTION_EVENT_COLLECTIONS:
      typeof GK_RETENTION_EVENT_COLLECTIONS !== "undefined"
        ? GK_RETENTION_EVENT_COLLECTIONS : [],
    GK_RETENTION_DAYS:
      typeof GK_RETENTION_DAYS !== "undefined" ? GK_RETENTION_DAYS : 0,
    GK_SQL_GET: typeof GK_SQL_GET !== "undefined" ? GK_SQL_GET : "",
  };`
)();

// ---------- byte queue + scripted fake Postgres server ----------
class ByteQueue {
  constructor() {
    this.buf = new Uint8Array(0);
    this.waiters = [];
    this.closedFlag = false;
  }
  push(bytes) {
    const merged = new Uint8Array(this.buf.length + bytes.length);
    merged.set(this.buf, 0);
    merged.set(bytes, this.buf.length);
    this.buf = merged;
    const waiters = this.waiters.splice(0);
    for (const w of waiters) w();
  }
  close() {
    this.closedFlag = true;
    const waiters = this.waiters.splice(0);
    for (const w of waiters) w();
  }
  async readExact(n) {
    while (this.buf.length < n) {
      if (this.closedFlag) throw new Error("queue closed");
      await new Promise((resolve) => this.waiters.push(resolve));
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }
}

function u32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}
function u16(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n & 0xffff);
  return b;
}
function cstr(s) {
  return concat([new TextEncoder().encode(String(s)), new Uint8Array([0])]);
}
function concat(parts) {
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
function errBody(pairs) {
  const parts = [];
  for (const [code, value] of pairs) {
    parts.push(new TextEncoder().encode(code));
    parts.push(new TextEncoder().encode(value));
    parts.push(new Uint8Array([0]));
  }
  parts.push(new Uint8Array([0]));
  return concat(parts);
}
function bmsg(type, body) {
  return concat([new TextEncoder().encode(type), u32(body.length + 4), body]);
}
function readU32(buf, off) {
  return new DataView(buf.buffer, buf.byteOffset + off, 4).getUint32(0);
}
function readU16(buf, off) {
  return new DataView(buf.buffer, buf.byteOffset + off, 2).getUint16(0);
}
function readCStr(buf, off) {
  let end = off;
  while (end < buf.length && buf[end] !== 0) end++;
  return [new TextDecoder().decode(buf.slice(off, end)), end + 1];
}

// A minimal scripted server. mode "ok": AuthenticationOk at once.
// mode "scram": full SCRAM-SHA-256 with password "pencil",
// verifying the client's proof by recomputation. mode "error":
// the first query gets an ErrorResponse (28P01). The in-memory
// table is shared across connections via `table` (Map keyed
// collection\0doc_id -> fields object). Two options serve the
// retention tests: `ages` (a Map with the same keys holding
// each row's updated_at as epoch ms — writes through the fake
// stamp it with the current time, and the DELETE branch ages
// rows on it; a key with no age entry counts as epoch-old),
// and `failSqlIncludes` (any statement containing the string
// gets an ErrorResponse 58000 instead of running).
function makeFakeServer({ mode, table, ages, failSqlIncludes }) {
  const inbox = new ByteQueue();
  const outbox = new ByteQueue();
  const pipe = {
    async write(bytes) {
      inbox.push(bytes);
    },
    async readExact(n) {
      return outbox.readExact(n);
    },
    close() {
      inbox.close();
      outbox.close();
    },
  };

  async function readFrontendMessage(first) {
    if (first) {
      const lenBytes = await inbox.readExact(4);
      const len = readU32(lenBytes, 0);
      const body = await inbox.readExact(len - 4);
      return { type: "startup", body };
    }
    const head = await inbox.readExact(5);
    const type = String.fromCharCode(head[0]);
    const len = readU32(head, 1);
    const body = len > 4 ? await inbox.readExact(len - 4) : new Uint8Array(0);
    return { type, body };
  }

  function sendRows(rows) {
    const parts = [bmsg("1", new Uint8Array(0)), bmsg("2", new Uint8Array(0))];
    parts.push(bmsg("T", concat([u16(1), cstr("fields"), u32(0), u16(0), u32(3802), u16(-1), u32(-1), u16(0)])));
    for (const row of rows) {
      const cols = [u16(row.length)];
      for (const v of row) {
        if (v === null) cols.push(u32(0xffffffff));
        else {
          const bytes = new TextEncoder().encode(v);
          cols.push(u32(bytes.length), bytes);
        }
      }
      parts.push(bmsg("D", concat(cols)));
    }
    parts.push(bmsg("C", cstr("SELECT 1")));
    parts.push(bmsg("Z", new TextEncoder().encode("I")));
    outbox.push(concat(parts));
  }

  function runStatement(sql, params) {
    const key = (c, id) => `${c} ${id}`;
    if (sql.startsWith("DELETE FROM") && sql.includes("doc_id = $2")) {
      // The exact-one delete (§14.10 bypass pending clear):
      // (collection, doc_id); returns the id when a row went.
      const k = key(params[0], params[1]);
      if (!table.has(k)) return [];
      table.delete(k);
      if (ages) ages.delete(k);
      return [[params[1]]];
    }
    if (sql.startsWith("DELETE FROM")) {
      // (collection, cutoff ISO, limit): delete the collection's
      // rows aged (per `ages`) strictly before the cutoff,
      // oldest first, at most `limit`; return the deleted ids.
      // The born-denied class delete (Decision 10) carries its
      // predicate in the SQL text; the fake honors it against
      // the stored fields, exactly as Postgres would.
      const [collection, cutoffIso, limit] = params;
      const cutoffMs = Date.parse(cutoffIso);
      const bornDeniedOnly = sql.includes("fields->>'status'");
      const candidates = [];
      for (const k of table.keys()) {
        if (!k.startsWith(`${collection} `)) continue;
        if (bornDeniedOnly) {
          const f = table.get(k) || {};
          if (!(f.status === "DENIED" && f.enroll_outcome === "denied")) {
            continue;
          }
        }
        const age = ages && ages.has(k) ? ages.get(k) : 0;
        if (age < cutoffMs) candidates.push([age, k]);
      }
      candidates.sort((a, b) => a[0] - b[0]);
      const out = [];
      for (const [, k] of candidates.slice(0, Number(limit))) {
        table.delete(k);
        if (ages) ages.delete(k);
        out.push([k.slice(collection.length + 1)]);
      }
      return out;
    }
    if (sql.includes("count(*)")) {
      const c = params[0];
      let n = 0;
      for (const k of table.keys()) if (k.startsWith(`${c} `)) n++;
      return [[String(n)]];
    }
    if (sql.includes("ON CONFLICT DO NOTHING")) {
      const k = key(params[0], params[1]);
      if (table.has(k)) return [];
      table.set(k, JSON.parse(params[2]));
      if (ages) ages.set(k, Date.now());
      return [[params[1]]];
    }
    if (sql.includes("EXCLUDED.source_updated_at >=")) {
      // backfill upsert: the fake applies the insert branch only
      // when absent; the stamp guard is pinned by construction
      // in the SQL text (see the section) — here we record.
      const k = key(params[0], params[1]);
      if (!table.has(k)) table.set(k, JSON.parse(params[2]));
      return [[params[1]]];
    }
    if (sql.includes("DO UPDATE")) {
      const k = key(params[0], params[1]);
      const existing = table.get(k) || {};
      table.set(k, { ...existing, ...JSON.parse(params[2]) });
      if (ages) ages.set(k, Date.now());
      return [];
    }
    if (sql.startsWith("INSERT INTO")) {
      const k = key(params[0], params[1]);
      table.set(k, JSON.parse(params[2]));
      if (ages) ages.set(k, Date.now());
      return [];
    }
    if (sql.includes("fields->>")) {
      const [collection, field, value, limit] = params;
      const out = [];
      for (const [k, fields] of [...table.entries()].sort()) {
        if (!k.startsWith(`${collection} `)) continue;
        if (String(fields[field]) === value) {
          out.push([JSON.stringify(fields)]);
          if (out.length >= Number(limit)) break;
        }
      }
      return out;
    }
    if (sql.includes("SELECT doc_id, fields")) {
      const [collection, limit] = params;
      const out = [];
      for (const [k, fields] of [...table.entries()].sort()) {
        if (!k.startsWith(`${collection} `)) continue;
        out.push([k.slice(collection.length + 1), JSON.stringify(fields)]);
        if (out.length >= Number(limit)) break;
      }
      return out;
    }
    if (sql.includes("AND doc_id = $2")) {
      const fields = table.get(key(params[0], params[1]));
      return fields ? [[JSON.stringify(fields)]] : [];
    }
    if (sql.includes("SELECT fields")) {
      // list form: (collection, limit)
      const [collection, limit] = params;
      const out = [];
      for (const [k, fields] of [...table.entries()].sort()) {
        if (!k.startsWith(`${collection} `)) continue;
        out.push([JSON.stringify(fields)]);
        if (out.length >= Number(limit)) break;
      }
      return out;
    }
    throw new Error(`fake server: unhandled SQL: ${sql}`);
  }

  async function run() {
    try {
      await readFrontendMessage(true);
      if (mode === "scram") {
        outbox.push(
          bmsg("R", concat([u32(10), cstr("SCRAM-SHA-256"), new Uint8Array([0])]))
        );
        const initial = await readFrontendMessage(false);
        const bodyText = initial.body;
        let off = 0;
        let mech;
        [mech, off] = readCStr(bodyText, off);
        const initLen = readU32(bodyText, off);
        off += 4;
        const clientFirst = new TextDecoder().decode(
          bodyText.slice(off, off + initLen)
        );
        const bare = clientFirst.slice(3); // strip "n,,"
        const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
        let saltB64 = "";
        for (const b of salt) saltB64 += String.fromCharCode(b);
        saltB64 = Buffer.from(salt).toString("base64");
        const clientNonce = bare.split(",r=")[1];
        const serverFirst = `r=${clientNonce}SrvNonce,i=4096,s=${saltB64}`;
        // fix key order to the RFC shape r=...,s=...,i=...
        const serverFirstMsg = `r=${clientNonce}SrvNonce,s=${saltB64},i=4096`;
        outbox.push(bmsg("R", concat([u32(11), new TextEncoder().encode(serverFirstMsg)])));
        const final = await readFrontendMessage(false);
        const finalText = new TextDecoder().decode(final.body);
        const proofMatch = finalText.match(/,p=([A-Za-z0-9+/=]+)$/);
        const withoutProof = finalText.slice(0, finalText.lastIndexOf(",p="));
        // Recompute the expected proof with the section's helpers
        // via a fresh client-final computation on the same inputs:
        // derive salted key from the password and compare proofs.
        const pbkdf2 = await crypto.subtle.importKey(
          "raw", new TextEncoder().encode("pencil"), "PBKDF2", false, ["deriveBits"]
        );
        const salted = new Uint8Array(await crypto.subtle.deriveBits(
          { name: "PBKDF2", hash: "SHA-256", salt, iterations: 4096 }, pbkdf2, 256));
        const hmac = async (keyBytes, data) => {
          const k = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
          return new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(data)));
        };
        const clientKey = await hmac(salted, "Client Key");
        const storedKey = new Uint8Array(await crypto.subtle.digest("SHA-256", clientKey));
        const authMessage = `${bare},${serverFirstMsg},${withoutProof}`;
        const sig = await hmac(storedKey, authMessage);
        const proof = new Uint8Array(clientKey.length);
        for (let i = 0; i < clientKey.length; i++) proof[i] = clientKey[i] ^ sig[i];
        const expectedProof = Buffer.from(proof).toString("base64");
        if (!proofMatch || proofMatch[1] !== expectedProof) {
          outbox.push(bmsg("E", errBody([
            ["S", "FATAL"], ["C", "28P01"],
            ["M", "password authentication failed"],
          ])));
          outbox.push(bmsg("Z", new TextEncoder().encode("I")));
          return;
        }
        const serverKey = await hmac(salted, "Server Key");
        const verifier = Buffer.from(await hmac(serverKey, authMessage)).toString("base64");
        outbox.push(bmsg("R", concat([u32(12), new TextEncoder().encode(`v=${verifier}`)])));
        void serverFirst;
      }
      if (mode === "md5") {
        const salt = new Uint8Array([0x11, 0x22, 0x33, 0x44]);
        outbox.push(bmsg("R", concat([u32(5), salt])));
        const pwMsg = await readFrontendMessage(false);
        const presented = new TextDecoder().decode(pwMsg.body).replace(/\0.*$/, "");
        const md5hex = (data) => createHash("md5").update(data).digest("hex");
        const stage1 = md5hex("pencil" + "gatekeeper");
        const expected = "md5" + md5hex(Buffer.concat([Buffer.from(stage1, "utf8"), Buffer.from(salt)]));
        if (presented !== expected) {
          outbox.push(bmsg("E", errBody([
            ["S", "FATAL"], ["C", "28P01"],
            ["M", "password authentication failed"],
          ])));
          outbox.push(bmsg("Z", new TextEncoder().encode("I")));
          return;
        }
      }
      outbox.push(concat([
        bmsg("R", u32(0)),
        bmsg("S", concat([cstr("server_version"), cstr("18.0")])),
        bmsg("K", concat([u32(123), u32(456)])),
        bmsg("Z", new TextEncoder().encode("I")),
      ]));
      // One query per connection in these tests.
      let sql = "";
      let params = [];
      for (let i = 0; i < 5; i++) {
        const msg = await readFrontendMessage(false);
        if (msg.type === "P") {
          let off = 0;
          let stmt;
          [stmt, off] = readCStr(msg.body, off);
          [sql, off] = readCStr(msg.body, off);
        } else if (msg.type === "B") {
          let off = 0;
          let portal, stmt;
          [portal, off] = readCStr(msg.body, off);
          [stmt, off] = readCStr(msg.body, off);
          const nFmt = readU16(msg.body, off);
          off += 2 + nFmt * 2;
          const nParams = readU16(msg.body, off);
          off += 2;
          params = [];
          for (let p = 0; p < nParams; p++) {
            const len = readU32(msg.body, off);
            off += 4;
            if (len === 0xffffffff) params.push(null);
            else {
              params.push(new TextDecoder().decode(msg.body.slice(off, off + len)));
              off += len;
            }
          }
        } else if (msg.type === "S") {
          break;
        }
      }
      if (mode === "error") {
        outbox.push(concat([
          bmsg("E", errBody([
            ["S", "ERROR"], ["C", "28P01"],
            ["M", "password authentication failed for user"],
          ])),
          bmsg("Z", new TextEncoder().encode("I")),
        ]));
        return;
      }
      if (failSqlIncludes && sql.includes(failSqlIncludes)) {
        outbox.push(concat([
          bmsg("E", errBody([
            ["S", "ERROR"], ["C", "58000"],
            ["M", "fake failure injected by the retention tests"],
          ])),
          bmsg("Z", new TextEncoder().encode("I")),
        ]));
        return;
      }
      sendRows(runStatement(sql, params));
    } catch (_) {
      /* client closed */
    }
  }
  const done = run();
  return { pipe, done };
}

const sqlEnv = {
  GK_STORE: "sql",
  GK_SQL_USER: "gatekeeper",
  GK_SQL_PASSWORD: "pencil",
  GK_SQL_DB: "fleet_config",
};

// ---------- 1. selection ----------
check("selection: 'sql' selects SQL", GK.gkStoreSqlSelected({ GK_STORE: "sql" }) === true);
check("selection: trimmed + case-insensitive", GK.gkStoreSqlSelected({ GK_STORE: " SQL " }) === true);
check("selection: unset selects Firestore", GK.gkStoreSqlSelected({}) === false);
check("selection: other values select Firestore", GK.gkStoreSqlSelected({ GK_STORE: "firestore" }) === false);

{
  // GK_STORE=sql with no connection parameters: fail closed with
  // the named class, and the Firestore branch is never touched.
  let cls = null;
  try {
    await GK.gkStoreGetDoc({ GK_STORE: "sql" }, "gatekeeper_devices", "x");
  } catch (err) {
    cls = err.cls;
  }
  check("selection: sql without config fails closed (gk_sql_not_configured)",
    cls === "gk_sql_not_configured", String(cls));
  check("selection: fail-closed path never touches Firestore", GK.fsTouched() === 0);
}

// ---------- 2. SCRAM math against the RFC 7677 example ----------
{
  const first = await GK.gkScramClientFirst("user", "rOprNGfwEbeRWgbNEkqO");
  check("scram: client-first bare matches RFC 7677",
    first.bare === "n=user,r=rOprNGfwEbeRWgbNEkqO", first.bare);
  check("scram: client-first message carries the gs2 header",
    first.message === "n,,n=user,r=rOprNGfwEbeRWgbNEkqO", first.message);
  const fin = await GK.gkScramClientFinal(
    "pencil",
    first.bare,
    "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
  );
  check("scram: client proof matches RFC 7677",
    fin.message.endsWith(",p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="),
    fin.message);
  check("scram: expected server signature matches RFC 7677",
    fin.expectedServerSignature === "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    fin.expectedServerSignature);
}

// ---------- 3. wire protocol: SCRAM round trip + a query ----------
{
  const table = new Map();
  table.set("gatekeeper_devices dev-1", { device_id: "dev-1", status: "ACTIVE" });
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "scram", table }).pipe);
  const doc = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-1");
  check("wire: SCRAM auth round trip + get returns the stored fields",
    !!doc && doc.device_id === "dev-1" && doc.status === "ACTIVE",
    JSON.stringify(doc));
  const missing = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "nope");
  check("wire: get of a missing doc returns null", missing === null);
}

// ---------- 4. wire protocol: a server error surfaces its sqlstate ----------
{
  const table = new Map();
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "error", table }).pipe);
  let cls = null;
  try {
    await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-1");
  } catch (err) {
    cls = err.cls;
  }
  check("wire: ErrorResponse surfaces as gk_sql_<sqlstate>",
    cls === "gk_sql_28P01", String(cls));
}

// ---------- 5. store semantics over the fake ----------
{
  const table = new Map();
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "ok", table }).pipe);
  const env = sqlEnv;

  await GK.gkStorePatchFields(env, "gatekeeper_checkins", "rec-b", {
    status: "pending", n: 1, gone: undefined,
  });
  await GK.gkStorePatchFields(env, "gatekeeper_checkins", "rec-a", {
    status: "pending",
  });
  await GK.gkStorePatchFields(env, "gatekeeper_checkins", "rec-b", {
    status: "completed", extra: true,
  });
  const recB = await GK.gkStoreGetDoc(env, "gatekeeper_checkins", "rec-b");
  check("store: patch merges top-level fields, undefined skipped",
    recB && recB.status === "completed" && recB.n === 1 && recB.extra === true && !("gone" in recB),
    JSON.stringify(recB));

  const created1 = await GK.gkStoreCreateOnlyDoc(env, "gatekeeper_state", "serial_counter", { next: 5 });
  const created2 = await GK.gkStoreCreateOnlyDoc(env, "gatekeeper_state", "serial_counter", { next: 9 });
  check("store: createOnly is true once, false on the existing doc",
    created1 === true && created2 === false,
    `${created1}/${created2}`);
  const counter = await GK.gkStoreGetDoc(env, "gatekeeper_state", "serial_counter");
  check("store: createOnly loser does not overwrite", counter && counter.next === 5,
    JSON.stringify(counter));

  const auditId = await GK.gkStoreCreateDoc(env, "gatekeeper_audit", { event: "x" });
  check("store: create returns a 20-char Firestore-shaped id",
    typeof auditId === "string" && /^[A-Za-z0-9]{20}$/.test(auditId), String(auditId));
  const auditDoc = await GK.gkStoreGetDoc(env, "gatekeeper_audit", auditId);
  check("store: created doc reads back", !!auditDoc && auditDoc.event === "x");

  const listed = await GK.gkStoreListDocsWithIds(env, "gatekeeper_checkins", 100);
  check("store: list returns {id, fields} in doc_id order",
    listed.length === 2 && listed[0].id === "rec-a" && listed[1].id === "rec-b" &&
    listed[1].fields.status === "completed",
    JSON.stringify(listed.map((d) => d.id)));
  const listedDocs = await GK.gkStoreListDocs(env, "gatekeeper_checkins", 100);
  check("store: listDocs returns bare field objects",
    listedDocs.length === 2 && listedDocs[0].status === "pending");

  await GK.gkStorePatchFields(env, "gatekeeper_checkin_answers", "req-1", {
    response_id: "resp-9", payload_json: "{}",
  });
  const found = await GK.gkStoreQueryEqual(
    env, "gatekeeper_checkin_answers", "response_id", "resp-9", 1);
  check("store: queryEqual finds the row by response_id",
    found.length === 1 && found[0].response_id === "resp-9",
    JSON.stringify(found));
  const notFound = await GK.gkStoreQueryEqual(
    env, "gatekeeper_checkin_answers", "response_id", "resp-x", 1);
  check("store: queryEqual misses cleanly", notFound.length === 0);

  await GK.gkStorePatchFields(env, "gatekeeper_bypass", "pending_reset", {
    kind: "pending_reset",
  });
  const deleted1 = await GK.gkStoreDeleteDoc(env, "gatekeeper_bypass", "pending_reset");
  const deleted2 = await GK.gkStoreDeleteDoc(env, "gatekeeper_bypass", "pending_reset");
  const afterDelete = await GK.gkStoreGetDoc(env, "gatekeeper_bypass", "pending_reset");
  check("store: deleteDoc removes exactly the named doc — true once, false on the repeat, the doc reads back gone (§14.10 pending clear)",
    deleted1 === true && deleted2 === false && afterDelete === null,
    `${deleted1}/${deleted2}/${JSON.stringify(afterDelete)}`);
}

// ---------- 5b. MD5: RFC 1321 vectors + the Hyperdrive auth leg ----------
{
  const vectors = [
    ["", "d41d8cd98f00b204e9800998ecf8427e"],
    ["a", "0cc175b9c0f1b6a831c399e269772661"],
    ["abc", "900150983cd24fb0d6963f7d28e17f72"],
    ["message digest", "f96b697d7cb7938d525a2f31aaf161d0"],
    ["abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"],
    ["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     "d174ab98d277d9f5a5611c2c9f419d9f"],
    ["12345678901234567890123456789012345678901234567890123456789012345678901234567890",
     "57edf4a22be3c955ac49da2e2107b67a"],
  ];
  let allOk = true;
  for (const [input, expected] of vectors) {
    if (GK.gkMd5Hex(input) !== expected) allOk = false;
  }
  check("md5: RFC 1321 test suite passes", allOk);

  const table = new Map();
  table.set("gatekeeper_devices dev-1", { device_id: "dev-1", status: "ACTIVE" });
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "md5", table }).pipe);
  const doc = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-1");
  check("md5: Hyperdrive-style MD5 auth round trip + get",
    !!doc && doc.device_id === "dev-1", JSON.stringify(doc));
}

// ---------- 6. timeout helper ----------
{
  let timedOut = null;
  try {
    await GK.gkPgWithTimeout(new Promise(() => {}), 25, null);
  } catch (err) {
    timedOut = err.cls;
  }
  check("timeout: a stalled exchange fails as gk_sql_timeout",
    timedOut === "gk_sql_timeout", String(timedOut));
}

// ---------- 7. retention sweep: 14-day trim of the event collections ----------
{
  const DAY = 24 * 3600 * 1000;
  const HOUR = 3600 * 1000;
  const now = Date.now();

  check("retention: the trimmed set is exactly the five event collections",
    GK.GK_RETENTION_EVENT_COLLECTIONS.length === 5 &&
    GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_checkins") &&
    GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_checkin_answers") &&
    GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_audit") &&
    GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_cert_log") &&
    GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_challenges") &&
    !GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_users") &&
    !GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_devices") &&
    !GK.GK_RETENTION_EVENT_COLLECTIONS.includes("gatekeeper_state"),
    JSON.stringify(GK.GK_RETENTION_EVENT_COLLECTIONS));
  check("retention: window is 14 days and the cutoff is exactly that far back",
    GK.GK_RETENTION_DAYS === 14 &&
    Date.parse(GK.gkRetentionCutoffIso(now)) === now - 14 * DAY);

  const table = new Map();
  const ages = new Map();
  const seed = (collection, id, ageMs, fields) => {
    table.set(`${collection} ${id}`, fields || {});
    ages.set(`${collection} ${id}`, ageMs);
  };
  // Check-ins straddling the boundary: 13d23h kept, exactly 14d
  // kept (the delete is a strict <), 14d+1s and 30d deleted.
  seed("gatekeeper_checkins", "young", now - (13 * DAY + 23 * HOUR));
  seed("gatekeeper_checkins", "edge", now - 14 * DAY);
  seed("gatekeeper_checkins", "old", now - 14 * DAY - 1000);
  seed("gatekeeper_checkins", "ancient", now - 30 * DAY);
  // One old row in each other event collection.
  seed("gatekeeper_checkin_answers", "ans-old", now - 20 * DAY);
  seed("gatekeeper_audit", "aud-old", now - 20 * DAY);
  seed("gatekeeper_cert_log", "2026-000001", now - 20 * DAY);
  seed("gatekeeper_challenges", "ch-old", now - 20 * DAY);
  // Identity/state rows, far older than the window: never trimmed.
  seed("gatekeeper_devices", "dev-old", now - 90 * DAY, { device_id: "dev-old" });
  seed("gatekeeper_users", "andrew", now - 90 * DAY, { user: "andrew" });
  seed("gatekeeper_state", "serial_counter", now - 90 * DAY, { next_seq: 7 });
  // The Decision 10 class: a device BORN DENIED at enrollment
  // (status DENIED + enroll_outcome denied), older than the
  // window, is trimmed; a live ACTIVE device of the same age
  // and a DENIED device that was NOT born denied (no enroll
  // outcome) are current state and survive.
  seed("gatekeeper_devices", "dev-born-denied", now - 30 * DAY,
    { status: "DENIED", enroll_outcome: "denied" });
  seed("gatekeeper_devices", "dev-live-old", now - 30 * DAY,
    { status: "ACTIVE", enroll_outcome: "pending" });
  seed("gatekeeper_devices", "dev-denied-later", now - 30 * DAY,
    { status: "DENIED", enroll_outcome: "pending" });
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "ok", table, ages }).pipe);

  const r = await GK.gkRetentionSweepRun(sqlEnv, now);
  check("retention: sweep runs when due", r.ran === true && !r.failed,
    JSON.stringify(r));
  check("retention: check-ins delete exactly the 14d+ rows",
    r.deleted && r.deleted.gatekeeper_checkins === 2, JSON.stringify(r.deleted));
  check("retention: each other event collection deletes its old row",
    r.deleted && r.deleted.gatekeeper_checkin_answers === 1 &&
    r.deleted.gatekeeper_audit === 1 &&
    r.deleted.gatekeeper_cert_log === 1 &&
    r.deleted.gatekeeper_challenges === 1,
    JSON.stringify(r.deleted));
  check("retention: total is the sum across collections", r.total === 7,
    String(r.total));
  check("retention: the born-denied device class trims as its own leg (Decision 10)",
    r.deleted && r.deleted["gatekeeper_devices:born_denied"] === 1,
    JSON.stringify(r.deleted));

  const young = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_checkins", "young");
  const edge = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_checkins", "edge");
  const old = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_checkins", "old");
  check("retention: 13d23h and exactly-14d rows are kept, 14d+ is gone",
    !!young && !!edge && old === null);
  const dev = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-old");
  const usr = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_users", "andrew");
  const counter = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_state", "serial_counter");
  check("retention: identity/state rows survive however old",
    !!dev && dev.device_id === "dev-old" && !!usr &&
    !!counter && counter.next_seq === 7,
    JSON.stringify({ dev: !!dev, usr: !!usr, counter }));
  const bornDenied = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-born-denied");
  const liveOld = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-live-old");
  const deniedLater = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_devices", "dev-denied-later");
  check("retention: the born-denied device is gone; live and later-denied devices survive (Decision 10 class boundary)",
    bornDenied === null && !!liveOld && !!deniedLater,
    JSON.stringify({ bornDenied: !!bornDenied, liveOld: !!liveOld, deniedLater: !!deniedLater }));

  const r2 = await GK.gkRetentionSweepRun(sqlEnv, now + 1000);
  check("retention: a second run inside the interval is not due",
    r2.ran === false && r2.skipped === "not_due", JSON.stringify(r2));
  // 21h later the sweep is due again — and the two boundary
  // rows have crossed the line by then (the cutoff moves).
  const r3 = await GK.gkRetentionSweepRun(sqlEnv, now + 21 * HOUR);
  check("retention: the next due run trims what crossed since",
    r3.ran === true && r3.deleted.gatekeeper_checkins === 2 &&
    r3.total === 2,
    JSON.stringify(r3));
}

// ---------- 7b. retention: the per-collection batch bound ----------
{
  const DAY = 24 * 3600 * 1000;
  const now = Date.now();
  const table = new Map();
  const ages = new Map();
  for (let i = 0; i < 5; i++) {
    table.set(`gatekeeper_audit a${i}`, { n: i });
    ages.set(`gatekeeper_audit a${i}`, now - 30 * DAY);
  }
  GK.gkSqlSetPipeFactoryForTest(async () => makeFakeServer({ mode: "ok", table, ages }).pipe);
  const n = await GK.gkStoreDeleteOlderThan(
    sqlEnv, "gatekeeper_audit", GK.gkRetentionCutoffIso(now), 2);
  check("retention: one delete call honors the batch bound", n === 2, String(n));
  const left = await GK.gkStoreListDocs(sqlEnv, "gatekeeper_audit", 100);
  check("retention: the rest wait for the next run", left.length === 3,
    String(left.length));
}

// ---------- 7c. retention: Firestore store is a no-op, sweep skips ----------
{
  const before = GK.fsTouched();
  const n = await GK.gkStoreDeleteOlderThan(
    {}, "gatekeeper_audit", GK.gkRetentionCutoffIso(Date.now()), 10);
  check("retention: delete on the Firestore store returns null (no-op)",
    n === null, String(n));
  const r = await GK.gkRetentionSweepRun({}, Date.now());
  check("retention: the sweep skips on the Firestore store",
    r.ran === false && r.skipped === "store_not_sql", JSON.stringify(r));
  check("retention: the skip path touches no Firestore glue",
    GK.fsTouched() === before);
}

// ---------- 7d. retention: failure surfaces the named signal ----------
{
  GK.gkSqlSetPipeFactoryForTest(async () =>
    makeFakeServer({ mode: "error", table: new Map() }).pipe);
  const r = await GK.gkRetentionSweepRun(sqlEnv, Date.now());
  check("retention: a store failure returns a failed result, never throws",
    r.ran === true && r.failed === true, JSON.stringify(r));
  check("retention: the failure carries its class",
    r.cls === "gk_sql_28P01", String(r.cls));
  check("retention: a first failure is WARN",
    r.severity === "WARN" && r.consecutive_failures === 1, JSON.stringify(r));
}
{
  // Deletes fail (58000) while reads/writes succeed, and the
  // state doc already holds two consecutive failures: this
  // failure is the third — CRITICAL — and the count persists.
  const table = new Map();
  const ages = new Map();
  table.set("gatekeeper_state retention_sweep", { consecutive_failures: 2, next_due_ms: 0 });
  ages.set("gatekeeper_state retention_sweep", Date.now());
  GK.gkSqlSetPipeFactoryForTest(async () =>
    makeFakeServer({ mode: "ok", table, ages, failSqlIncludes: "DELETE FROM" }).pipe);
  const r = await GK.gkRetentionSweepRun(sqlEnv, Date.now());
  check("retention: a third consecutive failure is CRITICAL",
    r.failed === true && r.severity === "CRITICAL" &&
    r.consecutive_failures === 3 && r.cls === "gk_sql_58000",
    JSON.stringify(r));
  const st = await GK.gkStoreGetDoc(sqlEnv, "gatekeeper_state", "retention_sweep");
  check("retention: the failure count persists in the state doc",
    !!st && st.consecutive_failures === 3, JSON.stringify(st));
}

GK.gkSqlSetPipeFactoryForTest(null);
console.log(`\ngatekeeper_sql_store_test: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
