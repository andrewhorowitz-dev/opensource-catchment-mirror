# Deploy runbook — Phase 1 collector (mail)

Sequences the deploy from "code merged" to "Step 9 verified". Steps
are labelled **ME** (Muse, in its own tooling) or **YOU** (Andrew —
console/secret actions only he can take). Nothing in this runbook
runs during the build pass.

Order matters (revised 2026-11-30, Security S-3): hostname/config →
Cloudflare resources → deploy → secret deposits → Google
registrations that depend on the hostname → verification. The
Worker deploys BEFORE the deposits and fails closed with named
missing-secret errors until they land; the deposit script in turn
refuses to run unless the Worker already exists and its secret list
is readable.

## 0. Preconditions

- [x] **YOU** — Hostname decision made (ledger L4): **decided by
      Andrew, Nov 30, 2026 — `catchmentmirror.andrewdhorowitz.com`.**
      Everything below derives from it: `CM_HOSTNAME` (set in
      `wrangler.toml`), the OAuth redirect URI
      (`https://catchmentmirror.andrewdhorowitz.com/oauth/callback`),
      and the Pub/Sub push endpoint
      (`https://catchmentmirror.andrewdhorowitz.com/pubsub/push`).
      The domain must still be Google-verified (Search Console) for
      Pub/Sub push delivery — that step is §3, at deploy time.
- [x] **YOU** — Read the GCP project ID string off the console
      (project number is 433340300416) and confirm it for
      `CM_PROJECT_ID` in `wrangler.toml` — done: `catchment-mirror`
      (set by PR #7; gcloud-confirmed at deposit time, 2026-11-30).
- [x] **ME** — Set `CM_HOSTNAME` in `wrangler.toml` `[vars]` to the
      decided hostname (done — the hostname PR). `CM_PROJECT_ID`
      set by PR #7 (see above).

## 1. Secret deposits (YOU — via the secure path; never in chat, never in the repo)

Deposited by the attended converger
`owner-queue/drafts/cm-secrets-deposit.sh` in the fleet-kit repo,
run by hand in Termux AFTER the deploy (§5) — never via the owner
loop. Transport is the Cloudflare API directly (curl): wrangler
cannot run in Termux (its bundled workerd has no android-arm64
build). The script prompts (hidden) for a one-job Cloudflare API
token (custom token, Account → Workers Scripts → Edit — create it,
use it once, delete it afterwards) and for the OAuth client secret,
generates the KEK and operator key on the phone, and fails closed
unless the Worker already exists with a readable secret list:

- [ ] `CM_OAUTH_CLIENT_SECRET` — the Web client secret for client
      `433340300416-ckeu43cpjeu7dan0tbuldqqpo0b79b8d.apps.googleusercontent.com`.
- [ ] `CM_TOKEN_KEK` — base64 of 32 random bytes, generated at
      deposit time. **Back this up in the password manager**: losing
      it makes every stored refresh token unreadable (by design);
      leaking it with the Firestore ciphertext exposes the tokens.
- [ ] `CM_INGEST_SA_KEY` — a key for `cm-ingest-writer`
      (roles/datastore.user).
- [ ] `CM_READER_SA_KEY` — a key for `cm-reader`
      (roles/datastore.viewer).
- [ ] `CM_OPERATOR_KEY` — a random operator credential for the
      destructive `/revoke` endpoint. Reader keys are read-only and
      deliberately do NOT authorize revocation (Security S2).

## 2. Cloudflare resources (ME)

- [ ] Create the queue: `wrangler queues create cm-work`.
- [ ] Confirm the Durable Object migration (`v1`, `AccountSyncDO`)
      in `wrangler.toml` matches the account's namespace state.

## 3. Hostname binding (ME config, YOU domain control)

- [ ] **ME** — Bind the Worker route for
      `https://catchmentmirror.andrewdhorowitz.com/*` (or a
      Custom Domain) in `wrangler.toml`/dashboard.
- [ ] **YOU** — Verify the domain in Google Search Console (Pub/Sub
      push requires a Google-verified domain; `*.workers.dev` cannot
      be verified and is staging-only).

## 4. Google registrations that depend on the hostname (YOU — console)

- [ ] Add the redirect URI
      `https://catchmentmirror.andrewdhorowitz.com/oauth/callback` to
      the "Catchment Mirror Collector" Web client.
- [ ] Create the push subscription on topic `cm-gmail-events`:
      push endpoint
      `https://catchmentmirror.andrewdhorowitz.com/pubsub/push`, OIDC
      authentication with service account `cm-pubsub-push`
      (audience = the push endpoint URL).
- [ ] Delete the console placeholder pull subscription
      `cm-gmail-events-sub`.

## 5. Deploy (ME)

- [ ] `wrangler deploy` (from merged `main`).
- [ ] Smoke: `GET https://catchmentmirror.andrewdhorowitz.com/`
      returns the identity line; `GET /health` with a reader key
      returns the health payload.

## 6. First binds (YOU)

- [ ] **YOU — GATE (Compliance C-F1):** publish the mail module's
      data-handling statement (docs/privacy-module.md) into the live
      privacy policy at https://andrewdhorowitz.com/privacy — the
      URL the consent screen links. **No account is bound before
      this is live.**

- [ ] **ME** — Issue one invite code per account (operator tooling;
      invites are HMAC'd with the KEK-derived key and expire in 24h).
- [ ] **YOU** — Open each invite link and complete the consent +
      confirmation for the three accounts (fourpshot@gmail.com,
      andrewhorowitz3@gmail.com, andrew@andrewdhorowitz.com — the
      last requires the Workspace trusted-app entry, done Nov 30).
- [ ] **YOU (attended, Termux)** — Issue the first reader key:
      `npx tsx tools/issue-reader-key.ts` from the repo checkout.
      Issuance is a Firestore write that needs the cm-ingest-writer
      credential, which lives only in your custody (the Worker's
      CM_INGEST_SA_KEY is write-only), so the tool runs on your
      phone: it finds the writer SA key in Downloads by content
      (never by filename), issues through the repo's own
      issueReaderKey(), and prints the key exactly once — hand it to
      Muse via the secure entry page, never in chat. Only the hash
      is kept collector-side; the issued key then lives in the
      reader's own secret handling (ME). The tool refuses to mint a
      second live key under the same label; to revoke a reader key,
      set revoked=true on its tenants/andrew/readerKeys record in
      the Firestore console. Afterwards, move the writer SA key JSON
      out of Downloads (into 1Password, or delete it) — it is a full
      write credential, and a fresh one can be downloaded for the
      next issuance.

## 7. Verification — worksheet Step 9 (ME runs, YOU read)

- [ ] Run the automated read-backs:
      `CM_VERIFY_ACCESS_TOKEN=… CM_PROJECT_ID=… CM_PROJECT_NUMBER=433340300416 CM_OAUTH_CLIENT_ID=… npx tsx tools/step9-verify.ts`
      (APIs, topic + Gmail push grant, Firestore shape, service
      accounts + role split; OAuth client/brand are best-effort
      read-backs and report "not-verifiable" rather than failing when
      Google exposes no REST surface). The role-split checks read
      both the project IAM policy and the Firestore (default)
      database policy; a policy that cannot be read makes its checks
      "not-verifiable" with the HTTP code, never a fail or a pass on
      an empty read.
- [ ] Functional proof: send a test message to a bound account;
      confirm the push arrives, the cache updates within a minute,
      and a reader-API read returns it. Delete a message in Gmail;
      confirm the cached copy disappears on the next sync.
- [ ] Freshness proof period: readers migrate only after the health
      surface shows sustained `fresh` verdicts (digests first).

## Rollback / freeze

- Ingestion epoch off: set `CM_INGESTION_ENABLED=false` and redeploy
  — reads refuse as SOMETHING_WORSE, nothing new is ingested (§13.4).
  The Durable Objects also honor the switch on every sync path,
  including queued work — no redeploy-independent drain is needed.
- Per-account freeze/purge: `POST /revoke` with a reader key.
- Full stop: `wrangler delete` removes the Worker; Firestore data
  remains until deleted in the console (YOU).

## Circuit breaker (automatic-work self-pause)

Every automatic sync attempt — Pub/Sub queue work, the hourly DO
alarm, read fills — passes one gate in the account's Durable
Object. Consecutive failures back off exponentially (1m → 2m → 4m
→ 8m, jittered, 30m ceiling); at 5 consecutive failures the
account's breaker trips OPEN and the account pauses its own
syncing for 6 hours. Nothing about a trip needs the operator for
the pause itself — the pause IS the escalation:

- Health shows it: each account carries a `breaker` object
  (`status`, `trippedAt`, `tripReason`, `nextAttemptAt`), and the
  top-level `escalations` list carries one machine-readable
  `circuit-open` marker per tripped account — the hook a
  Muse-side watcher alerts on.
- A tripped breaker does not reset on a timer. After the cooldown,
  exactly ONE probe attempt is allowed; success closes the
  breaker, failure re-opens it with a doubled cooldown (12h, then
  the 24h ceiling).
- Operator reset (before the cooldown, or to clear a known-fixed
  account): `POST /breaker/reset` with the OPERATOR key and body
  `{"accountId": "<sub>"}`. The reset is audit-logged
  (`circuit-breaker-reset`). Reader keys can never reset a
  breaker.
