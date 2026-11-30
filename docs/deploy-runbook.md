# Deploy runbook — Phase 1 collector (mail)

Sequences the deploy from "code merged" to "Step 9 verified". Steps
are labelled **ME** (Muse, in its own tooling) or **YOU** (Andrew —
console/secret actions only he can take). Nothing in this runbook
runs during the build pass; deploy waits for the secret deposits.

Order matters: secrets → hostname → Google registrations that depend
on the hostname → deploy → verification.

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
- [ ] **YOU** — Read the GCP project ID string off the console
      (project number is 433340300416; the ID string is unconfirmed)
      and confirm it for `CM_PROJECT_ID` in `wrangler.toml`.
- [x] **ME** — Set `CM_HOSTNAME` in `wrangler.toml` `[vars]` to the
      decided hostname (done — the hostname PR). `CM_PROJECT_ID`
      still waits on the console read above.

## 1. Secret deposits (YOU — via the secure path; never in chat, never in the repo)

Deposit each into the Worker with `wrangler secret put <NAME>` (or
the fleet's owner-space deposit pipeline):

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
- [ ] **ME** — Issue the first reader key (digest reader) and store
      it in the reader's own secret handling. Only the hash is kept
      collector-side.

## 7. Verification — worksheet Step 9 (ME runs, YOU read)

- [ ] Run the automated read-backs:
      `CM_VERIFY_ACCESS_TOKEN=… CM_PROJECT_ID=… CM_PROJECT_NUMBER=433340300416 CM_OAUTH_CLIENT_ID=… npx tsx tools/step9-verify.ts`
      (APIs, topic + Gmail push grant, Firestore shape, service
      accounts + role split; OAuth client/brand are best-effort
      read-backs and report "not-verifiable" rather than failing when
      Google exposes no REST surface).
- [ ] Functional proof: send a test message to a bound account;
      confirm the push arrives, the cache updates within a minute,
      and a reader-API read returns it. Delete a message in Gmail;
      confirm the cached copy disappears on the next sync.
- [ ] Freshness proof period: readers migrate only after the health
      surface shows sustained `fresh` verdicts (digests first).

## Rollback / freeze

- Ingestion epoch off: set `CM_INGESTION_ENABLED=false` and redeploy
  — reads refuse as SOMETHING_WORSE, nothing new is ingested (§13.4).
- Per-account freeze/purge: `POST /revoke` with a reader key.
- Full stop: `wrangler delete` removes the Worker; Firestore data
  remains until deleted in the console (YOU).
