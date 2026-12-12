# Sync Middleware — Spec v2 (2026-11-29)

Status: DESIGN SETTLED. v2 supersedes the v1 spec of the same date. It folds in: the five roster reviewer memos (Security, Compliance, Trust & Safety, Legal, Marketing — 29 Nov 2026), the Gemini second-opinion review of the same morning, and Andrew's design rulings of Nov 29, 2026 (~10:34–11:28 EST), which govern wherever they differ from v1 or the memos. Not yet built. Build phasing is §19.

Working name: "the collector" / "google collector" is internal shorthand only. The public naming rules are in §17 and §18; in particular, public and policy text does not call this subsystem "shared" (see §17).

## 1. Purpose

Replace the fleet's many independent Google-API polling jobs (the 08:21 mail digests, the every-15-minute comms watch, the 30-minute security watch, calendar scans, and the rest) with one ingestion layer that keeps a cache of each connected account's Google data current. Every reader consumes the cache through the read contract (§11); no reader calls Google directly. The motivating failure is the common Gmail connector rate limit being drained by the morning cluster of jobs, truncating runs (Nov 28–29, 2026).

The subsystem is built for reuse from the first commit: one common codebase, imported per host and per feed (§6), multi-user in its architecture (§4), and designed so its mechanism can later be published as an open-source package (§18).

## 2. Design principles

- **One codebase, imported never forked.** The sync engine lives in a single source of truth. Hosts import it pinned; CI checks the pin (§18). No host carries a private variant of sync behavior.
- **No special cases.** Rules are generic per feed, per account, per tenant. There are no named carve-outs for any person or any single reader; a mechanism that only works because of a special case is the wrong mechanism.
- **Guarantees, not scale.** The properties this design claims are mechanical and checkable: the retention ceilings (§13), deletion/modification propagation (§9), the freshness contract (§10), and the read contract (§11). Nothing in the design or its description claims users, customers, or adoption that do not exist.
- **Google stays the source of truth.** The cache is a mirror. Turning the layer off degrades readers; it never loses data (§21).

## 3. Feeds and mechanisms

Four Google feeds, plus a second ingestion class for sources that arrive through Andrew's own pipelines. Sync is **per account** for every Google feed: each connected account has its own watches, cursors, and sync state, because Google's cursors do not span accounts. Cross-account and cross-feed views are built at the read layer (§15), never by merging sync.

### 3.1 Mail (Gmail)

- Per account, after one-time OAuth consent, the host calls `users.watch()` scoped to the INBOX (`labelIds: [INBOX]`), so Google publishes change notifications to a Cloud Pub/Sub topic. `gmail-api-push@system.gserviceaccount.com` must hold Pub/Sub Publisher on the topic, or the watch registers successfully and nothing ever arrives. One watch per mailbox per project; re-calling replaces it.
- A push subscription delivers to the common webhook surface (§6.3). The handler authenticates the delivery (§8.2), stamps the arrival on the account's Durable Object (§10.5), and returns 200. The account's Object calls `users.history.list` from the stored historyId on its collation timer, fetching only new/changed messages.
- Message fetches are batched (Batch API) or concurrency-capped (≤10). The binding quota is Gmail's per-user per-second burst limit (~250 quota units/s), not daily volume.
- *Implementation constraint (Nov 30, 2026):* the ≤10 cap counts in-flight HTTP requests, not `getMessages` calls. Chunking ids into cap-sized batches and running the batches concurrently under the same cap multiplies out to cap² (100) requests in flight and trips the per-user burst quota (403 on the first fetch wave) — the second half of the Nov 30, 2026 sync fault (the first half, the `fetch`-receiver fault, is at §7). Fetches therefore map over individual ids under the cap (`mapWithConcurrency` in `throttle.ts`) at both the incremental-sync and re-baseline call sites.
- *Implementation constraint (Nov 30, 2026):* the ≤10 concurrency cap bounds in-flight requests, not rate — 10 requests completing every ~200 ms sustain ~50 requests/s (≈250 quota units/s at published per-call costs) and trip the per-user burst limiter mid-sync (403, first on `getMessage`, then on `messages.list` as attempts accumulated; third capture of the Nov 30, 2026 sync fault). All Gmail calls in `RestGmailClient` are therefore also paced through a token bucket in `throttle.ts` (`TokenBucket`: 250-unit capacity, refill at 100 units/s — the per-second budget is not the only enforced window: at a 200/s refill a re-baseline's first minute still tripped the limiter, captured live with reason `rateLimitExceeded`; 100/s keeps the second, minute, and burst arithmetic all comfortably inside the budget), acquiring at Gmail's published per-call quota costs before each request is issued. The concurrency cap remains in force; pacing is additive, not a substitute for it.
- Watch registrations expire after 7 days; a daily renewal job re-calls `users.watch()` per account.
- A stale historyId (HTTP 404) triggers a **bounded re-baseline** (§9.3): the cursor is re-anchored one hour back — the anchor is derived from the last hour's mail (a bounded `messages.list` over the window), or is the current profile historyId when the hour is empty — and the pull covers only that hour. A fallback is never a literal full-history re-sync.
- *Amendment (Dec 11, 2026) — the one-hour pull cap:* no pull, on any path (push-triggered, hourly reconciliation, read fill, reset/recovery), ever reaches back more than one hour. A stored cursor whose position is more than an hour old is never pulled from: the sync re-anchors to one hour back and pulls only that hour, and the skipped span is recorded (old cursor, anchor cursor, skipped window) in the §8.3 audit record — a miss is visible after the fact, never silent. A reset never lands the cursor older than one hour, by construction. (This supersedes the former `newer_than:30d` re-baseline window; the `messages.list` result cap remains as a hard brake on any listing.)
- *Implementation constraint (Dec 8, 2026):* a per-message HTTP 404 at fetch time is a different case from a stale historyId and must never abort a sync. A message named by the history window (or the re-baseline listing) can be permanently deleted or expunged before the fetch; `RestGmailClient.getMessages` reports such IDs in its result's `notFoundIds` instead of throwing, and the mail module **tombstones** them — deletion semantics (cached copies are deleted, the IDs are recorded on the coordinator's tombstone log and surfaced on health as `recentTombstones`). Before this, one poisoned ID rejected the whole fetch before the cursor advanced, so every later sync replayed the identical window and died on the identical ID (the Dec 3, 2026 block: 3,095 consecutive failures, with the failing ID visible on no surface). All non-404 fetch failures keep the previous behavior: the sync aborts and the cursor does not move.

### 3.2 Calendar

- `events.watch` push notifications go directly to the webhook (no Pub/Sub). The payload is headers-only; the initial `sync` handshake is answered 200 with no parsing. Channel TTL is at most ~30 days, so channels are renewed on schedule like Gmail watches.
- Incremental sync uses the per-account syncToken. A stale syncToken (HTTP 410 Gone) triggers a bounded re-sync over a time window, adopting the final `nextSyncToken`.
- Webhook endpoints require a Google-verified domain (§7).
- *As built (Dec 11, 2026):* the module is wired into the collector as a subsystem of the existing Worker, Firestore project, token vault, and collation machinery — no second scheduler. Sync tokens are stored **per calendar** (a refinement of the per-account wording above: tokens are issued per calendar by Google) together with the channel registrations, in a tenant-scoped Firestore state store (`tenants/{tenantId}/calendarStates/…`); cached items are keyed by the composite `${calendarId}:${eventId}`, because event IDs are unique per calendar only. Channels request the 30-day maximum TTL and renew inside a 7-day margin in the hourly reconciliation leg (isolated, like the Gmail watch leg), with the daily cron sweep as backstop. Notifications arrive at `POST /calendar/notify` and are verified against the stored registration (channel ID + resource ID) before anything is recorded (§8.2); unknown channels are audited as probing (channel ID hashed, never raw) and answered with the same minimal 200 as every other outcome. A verified notification stamps the account's Durable Object exactly as a Pub/Sub push does, and the pull runs through the same collation gate; read fills dispatch by feed. Calendar selection is the account's **primary calendar plus operator-configured extras** (`CM_CALENDAR_IDS`) — never a sweep of every visible calendar. A sync with no stored token, or a 410, takes the bounded window path (±30 days, `showDeleted=true`) and adopts the final `nextSyncToken`. Cancelled events land as **content-free tombstones** (ID, calendar ID, status, timestamps — no title, description, location, or attendees), recorded on the coordinator's tombstone log and trimmed under the §13.2 rule; events are cached as served, with no recurrence expansion. Retention is configured in days (`CM_CALENDAR_RETENTION_DAYS`, default 7 = the §13.2 ceiling), and the retention trim covers the calendar feed on the same reconcile path as mail. The module never records account success/failure itself: recordings stay at the Durable Object choke points, so a calendar outcome can never mask or double-count a mail outcome — account freshness remains a single account-level signal. The feed is enabled per account (the bind's feed list governs); accounts not enabled are untouched no-ops on every calendar path.
- *Window edges configurable (Dec 12, 2026):* the bounded window path's two edges are host configuration — `CM_CALENDAR_WINDOW_BACK_DAYS` and `CM_CALENDAR_WINDOW_FORWARD_DAYS`, whole days, each defaulting to 30 (the symmetric ±30-day window the module shipped with), parsed with the house never-throws discipline (absent, unparseable, or non-positive falls back to the default). Andrew's setting: mail caches 30 days back to current; calendar 30 days back, up to 1 year forward. Both window paths — the initial baseline and the re-sync after a 410 — list over the configured window; incremental syncToken syncs are unaffected. The window is independent of retention (`CM_CALENDAR_RETENTION_DAYS`, §13.2): the window bounds what a window sync fetches, while retention trims what the cache keeps, by event end — a 365-day forward window with 30-day retention is coherent, because retention never trims an event whose end is still ahead, and events already cached that fall outside a newly narrowed window are removed by retention, never by the window. **Window-change behavior:** a changed edge takes effect on the next window sync for a calendar — an initial baseline or a 410-triggered re-sync. An account already holding a syncToken syncs incrementally and does not re-run a window sync on its own: changes to events inside a newly widened band arrive incrementally as they happen (an incremental sync reports every change since the token and carries no time bound), but events in the band that already existed unchanged when the token was issued are not picked up until a window sync runs for that calendar.

### 3.3 Tasks

- Google Tasks has no push and no sync token. A single scheduled poller per account keeps the cache current using `updatedMin` **with `showDeleted=true`**; omitting `showDeleted` leaves deleted tasks as ghosts in the cache. One poller, many readers.

### 3.4 Notes

- Notes sync via Google Drive/Docs: `changes.list` with a startPageToken, plus Drive push notifications filtered in the Worker by file/folder/mimeType (a Drive watch fires for every file change, including autosave noise).
- A stale startPageToken (400/410) triggers `changes.getStartPageToken` plus a targeted delta audit.
- Google Keep is excluded: it has no usable API for personal accounts. The notes store itself is an open question (§20).

### 3.5 Private-pipe feeds (no Google)

Sources that already flow through Andrew's own pipelines plug into the same cache directly: Bridge texts (phone capture → receiver Worker → Firestore), Home Helper samples/logs (signed posts → hooks Worker), location (phone → location cache). These feeds are **not** part of the Google sync package (§18) and carry no Google consent or scopes. Every cached item records its ingestion class permanently; private-pipe content is default-excluded from family-facing and any future tenant-facing surfaces (§15.3).

## 4. Accounts, tenants, and identity

- **Multi-login.** One or more Google logins can be connected per tenant. Each login is a first-class account: its own consent, tokens, watches/pollers per feed. Every cached item carries its tenant and its account.
- **Identity is keyed by the Google `sub` ID**, never by the email string, which kills alias/rename confusion. Starting accounts: the operator's own mailboxes (one a Workspace account the operator administers).
- **Multi-user architecture from the first commit.** Tenants, per-tenant consent/tokens/keys, and tenant isolation are foundational (§14.2). Andrew is tenant one, not the design center. Tenancy is *enabled* only for Andrew until the gates in §5.3 are passed.
- **Clients hold no keys.** A client — including Andrew acting as a client — never creates, holds, or hands out any key beyond their Google OAuth consent. Access is gated by identity (§6.3): an invited Google identity, checked by `sub`. All internal keys (envelope key-encryption key, service accounts) are operator-side and invisible to clients.
- **Connect flow rigor.** Binding an account to a tenant is an attack surface and is built like sign-in: strict OAuth `state`/nonce validation, an explicit confirmation showing which account is being bound to which tenant, a plain per-feed statement of what will be cached and for how long, a "is this account used by anyone else?" prompt (a yes warns and recommends scoping down), and an audit record of every bind and unbind.
- **Re-consent (Dec 1, 2026).** A fresh consent through the invite flow for an account already bound to the tenant is a re-consent, not an error and not a second bind. The callback — after the same invite gate, one-time state, verified-email, and invited-email checks as a first bind — refreshes the existing bind in place: the sealed refresh token is replaced with the newly granted one (the authorize request sends `prompt=consent` with `access_type=offline`, so Google normally issues one; if a response ever carries none, the stored token is kept, never wiped), the granted scope set from the token response and the re-consent time are recorded on the bind, and a `reconsent` audit event is written. No second confirmation is required — the bind was confirmed once, at first bind. Identity (tenant + `sub`), the bind's feeds, its original bind time, and all sync state (history cursor, account coordinator state) are preserved: a re-consent enables no feed (calendar enablement is the operator's CM_CALENDAR_STATE var, §19) and resets no cursor. The lookup is the same tenant-scoped, `sub`-keyed registry get as the first-bind path, so a different `sub` follows the first-bind path and can never take over an existing bind, and a bind under another tenant is neither matched nor modified. This is the path by which the §14.4 calendar scope lands on the accounts bound before it was requested.
- **State token scope.** The OAuth `state` token has the form `<tenantId>.<base64url(32 random bytes)>`. `takeState` receives no tenant argument — the callback query string is all Google returns — and connect start and callback are separate invocations with no shared process memory, so the tenant scope travels inside the token itself. The tenantId in the token is a non-secret routing scope (it also travels inside the invite code); the lookup remains a direct tenant-scoped document get under `tenants/{tenantId}/authStates/` (§14.2) — no unscoped query is ever issued — and the bind uses the tenantId stored in the state record, not the parsed prefix. TenantIds embedded this way must remain opaque, non-personal slugs; see the §5.3 gate if that ever changes.
- **Workspace rule.** Workspace integration is per-mailbox OAuth consent only — never domain-wide delegation, never admin-granted access to other users' data (§14.4). The OAuth client must be marked Trusted in the Workspace org's API controls for the Workspace account; that setting is a deployment-checklist item and an external dependency of that feed's health.

## 5. Verification and compliance posture

### 5.1 Where verification attaches

Google verification attaches to the **OAuth client and the scopes it requests** — not to hosting shape, not to where the code runs. Importing common logic shares code; it never shares compliance status. Each host that goes public requests its own verification for its own scopes. This spec does not describe any arrangement as avoiding verification; where an obligation does not yet apply, it is **deferred, with the reason recorded** — and the reason is always that no offering to others has occurred.

### 5.2 The operative mechanism today

What permits the current build is the **unverified-app allowance** on project family-routines-app: its consent screen is **In Production but unverified** (standing decision, Nov 9, 2026), which carries the "unverified app" warning and a **100-user cap** on authorizations. That posture holds only while its preconditions hold, and the preconditions are design constraints, monitored rather than assumed:

1. Every authorizing user is Andrew (his three accounts), and total authorizations stay far under the cap. Authorized-user count per client is a health signal (§15.2); an unknown authorizing user triggers the response in §5.4.
2. No third party ever connects their own Google account through this client.
3. The posture is re-examined the moment any precondition changes.

Scope weight is recorded per feed, because scope — not feed — sets the verification burden: `gmail.readonly` is a **restricted** scope; `drive.readonly` (required for the notes corpus) is **restricted**; Calendar and Tasks read-only scopes are **sensitive**. All scopes are read-only and the narrowest workable per feed (§14.4).

### 5.3 Gates

- **First non-Andrew authorization** (any person, including family, connecting an account through this client) is a hard gate requiring a fresh compliance decision *before* it is built — including verification, and a CASA security assessment if restricted scopes are involved for external users; the controller/processor role question and the minors policy (minors are data subjects in a parent's account, never account holders) answered with counsel; and a service privacy policy published.
- **Public offering** (Shape A, §6.1) is a separate, later decision that additionally requires: the entity decision (LLC vs sole proprietor is undecided as of this spec), a full legal document set (terms of service, service-specific privacy policy, data-processing terms, sub-processor list, liability language for safety-adjacent readers), and the Trust & Safety gate for client-facing use (connection notification emails to the connected account, one-click revoke-with-purge, and no sender-keyed alerting feature offered to tenants without a fresh Trust & Safety review).
- **Monetization** of this layer, if it ever happens, is a counsel checkpoint, not a pricing toggle.

### 5.4 Unknown-user response

If monitoring (§5.2) detects an authorization by an unknown identity: revoke that authorization, purge that tenant's tokens and cached data (§13.4), and surface the event to Andrew the same day.

## 6. Hosting shapes and hosts

### 6.1 Two shapes, one codebase

- **Shape A — standalone service:** the middleware deployed as its own Worker, serving a client API. Not offered to anyone yet; gated by §5.3.
- **Shape B — imported instance:** the same code imported as a module into another Worker, running as a private instance inside that host. In design terms such a host has two components (its own Worker code and the middleware); operationally it is one deployed Worker, the middleware running in-process with no service hop.

### 6.2 Per-host, per-feed imports

Each host imports only the feed modules it uses, and carries only those feeds' scopes — least privilege falls out of the structure:

| Host | Modules imported | Notes |
|---|---|---|
| Family Board | Calendar | Feed scoped per-calendar, default-deny (§15.3). Runs as a Shape B instance inside the Family Board Worker. |
| Status Board | Tasks | Same import pattern as Family Board's calendar module. |
| Bridge | Mail, Calendar, Tasks, Notes | The maximal configuration — see §6.4. |

If two hosts need the same feed, both import the same module and each runs its own instance under its own consent and policy (§6.5).

### 6.3 One webhook surface, invite-only

There is one common webhook surface for push and change notifications across hosts. Access to it is strictly gated and **invite-only**: the gate is identity-based (invited Google identities, by `sub` — §4), not key-based. The gate is the enforcement mechanism behind "not offered yet": non-offering is a control, not an intention. Google's own deliveries are separately authenticated (§8.2) — the gate governs clients; verification governs Google.

### 6.4 Bridge is a configuration, not a codebase

Bridge's collector is not a special variant of the subsystem. It is the **maximal configuration** of the ordinary one: all four Google feed modules imported, all of Andrew's logins connected, retention set to the system maximum (§13.2). In addition, Bridge receives its own **private-pipe feeds** (§3.5) — texts, samples, location — which are Bridge's own ingestion, plug into the same tabs-and-health surface, and are not part of the Google package.

### 6.5 Duplicated sync is accepted; common state is not

Where two hosts' scopes overlap (e.g. Family Board and Bridge both syncing family calendars), each syncs its own copy under its own policy. A host never reads another host's instance — in particular, Family Board never reads Bridge's collector. Duplicated sync costs quota, which is ample at this scale; collapsing the copies would break tenant isolation and the per-host policy model (§13.1).

## 7. Storage and the layer ladder

- **Firestore** is the durable, queryable system of record, accessed from Workers via the REST API with service-account JWT (existing fleet practice), not the Node SDK. Every item carries tenant, account (`sub`), feed, ingestion class, source timestamps, and sync provenance. Consent screen, verified domains, Pub/Sub topic, and OAuth client all live in one project (assumed family-routines-app, §20).
- *Implementation constraint (Nov 30, 2026):* in the Workers runtime, `fetch` is invoked as a bare call, never as a method of a client instance — workerd throws `TypeError: Illegal invocation` for a receiver that is not the global object, while Node's fetch ignores the receiver, so the test suite cannot see a violation (strict-receiver regression tests pin the convention instead). Every HTTP client in the collector (Firestore, Gmail, OIDC certs, reader API) retrieves the implementation per call and invokes it bare. This was the root cause of the Nov 30, 2026 sync fault: the Gmail client called fetch as an instance method and every sync threw on its first external call.
- *Implementation constraint (Dec 11, 2026):* every external fetch the collector makes is bounded by a per-call timeout — an `AbortSignal.timeout` signal created per call at the three transport chokepoints (the Gmail REST client's `request()`, the Firestore REST client's document calls and its service-account token exchange, and the OAuth transport) — configured in seconds by `CM_HTTP_TIMEOUT_SECONDS` (default 10). The signal covers the fetch only, never pacer or backoff waits. An abort surfaces as a `TimeoutError` in the sync error taxonomy: an ordinary recorded failure, priced by the collation window like any other — it adds no retries, and it can never be classified as token death, because no response body exists for the invalid_grant classification to read. The Pub/Sub OIDC certs fetch is bounded separately by jose's own 5-second default timeout.
- **Durable Objects — one per tenant-account — are the two-in-one layer** in front of Firestore:
  1. *Coordination:* a Durable Object is single-threaded, so it serializes all syncs for its account. Concurrent pushes cannot race and clobber the stored historyId or syncToken. The Object also owns the hourly reconciliation wake-up via its alarms (§10.3).
  2. *Hot cache:* it holds the sync cursors, the freshness state (§10.1), and the recent window of items, so common reads never touch Firestore.
- *Implementation constraint (Dec 11, 2026):* Durable Object SQLite storage caps a single value at 2 MB, and the recent window is stored as one value — so the window is bounded by serialized bytes as well as by item count (`RECENT_WINDOW_MAX_BYTES` in the coordinator, set at half the platform cap for headroom). An item too large for the window on its own is simply not held in the hot cache; it lives in Firestore and reads fall back to it. (Motivating incident: the largest account's count-capped window outgrew the value cap and every applying sync threw `SQLITE_TOOBIG` at the write — Dec 11, 2026.)
- **Read ladder**, fastest to slowest: on-device cache (Bridge / Family Board local copies) → Worker memory (volatile; a bonus, never a promise) → Durable Object → Firestore → Google's APIs (the bottom layer the design exists to shield; reads never go there directly, §11).
- **Failure recording and token death (clarified Nov 30, 2026).** A failed sync records a failure in the Object's health signals on EVERY execution path — the alarm, the `/sync` route (which is also how host-called work reaches the engine), and the read fill — not only on the alarm path. When token death surfaces on a path that reports it to the Worker (the alarm, or the `/sync` route via its 409 TOKEN_DEAD response), the Object freezes the account at once and the Worker completes the §9.4 path. The read path does not surface token death distinctly — a fill that throws becomes the read contract's SOMETHING_WORSE — so on that path the failure is recorded and the freeze follows on the next surfacing work for the account.
- **No work queue.** Handlers reach the per-account Durable Objects directly; there is no queue between a handler and an Object, and nothing asynchronous stores work for later (the cm-work queue was removed on Dec 11, 2026, §12).
- A Durable Object is not cross-account queryable; aggregation across accounts happens over Firestore at the read layer (§15.1).

## 8. Ingestion mechanics

### 8.1 Notify is decoupled from sync

Push and webhook handlers validate, record the arrival on the account's Durable Object, and return 200 immediately; the Object pulls on its collation timer (§10.5). Handlers never pull inline, which keeps slow syncs out of the delivery path and prevents Worker timeouts from turning into Google retry storms. Notifications are treated as hints only: a notification never specifies *what* to fetch, only *that* a registered resource changed; truth is always pulled from Google with stored credentials.

### 8.2 Ingestion is authenticated, both directions

- **Pub/Sub push:** every delivery's OIDC JWT is verified — signature, issuer, audience, and the push service account's identity — before any processing.
- **Calendar/Drive webhooks:** channel IDs are high-entropy random values treated as bearer secrets. Every notification's channel ID and resource ID are verified against the stored registration before anything is recorded; per-channel rate limits apply; notifications for unknown channels are treated as probing and alerted on.
- Handlers carry only an opaque reference (the registered account/channel/resource ID) into the account's Object; tenant/account context is re-resolved against stored registrations and derived there — never from notification fields. Sync operations are idempotent by construction: a pull always re-reads truth from the stored cursor, so a duplicated notification collapses into the same pull.
- All rejection responses are identical and minimal — no tenant/account/channel existence oracles, including by timing.
- *Note (Nov 30, 2026, permanent):* internal error objects — not responses — may carry Google's machine-readable reason slug (e.g. `rateLimitExceeded`, `userRateLimitExceeded`, `insufficientPermissions`), extracted from the error body under strict shape validation; response bodies are never surfaced whole. The slug is an enum-like token from Google's fixed vocabulary that names the failure class and carries no user data — the same treatment as Google/Firestore error codes. No response changes: with the diagnostic gate off, no surface above carries the slug, and the minimal rejection responses in this section are unchanged.
- *Deviation note (Nov 30, 2026, temporary):* while the operator gate `CM_DEBUG_SYNC_ERRORS` is set to exactly `1`, a sanitized error description (error name + scrubbed message: no tokens or authorization codes, URLs, emails, or long identifiers; 200-char cap; Google/Firestore error codes and reason slugs survive by design — they name the failing step and carry no user data) is surfaced for sync failures, alongside the unchanged status and code in each case: (i) failures on the Durable Object's `/sync` route and read fill carry it on the response, and the reader API passes it through on its reader-key-authenticated 503 response; (ii) the Durable Object persists the most recent such description in its own storage on any sync failure — including the alarm and direct-call paths, whose errors no response carries — written only while the gate is on; and (iii) the Durable Object's `/health` probe returns it and the Worker's reader-key-authenticated `/health` surface passes it through, each only while the gate is on. This exists to diagnose the Nov 30, 2026 sync fault and is removed, with its tests, once the fault is fixed — the same pattern as the earlier connect-flow diagnostic. With the gate absent or set to anything else, no description is written or surfaced and responses are byte-identical to the minimal surface above.

### 8.3 Cursor integrity

Sync cursors (historyId, syncToken, startPageToken) are security-critical state: only the sync path writes them, through the tenant-scoped data layer (§14.2). Movement is monotonic; backward movement is rejected except via the explicit re-baseline path (§9.3), and every re-baseline is logged and alerted on.

### 8.4 Burst throttling

Gmail's per-user per-second burst limit (~250 quota units/s) is the binding quota; daily quotas do not bind at this scale. Fetches are batched or concurrency-capped per §3.1. Watch out for forced-sync abuse: authenticated-but-forged notifications are capped by §8.2's verification and rate limits.

## 9. Sync semantics

### 9.1 Per-account sync

Each account syncs independently, through its own Durable Object (§7). No sync state, cursor, or watch is shared between accounts or hosts.

### 9.2 Deletion and modification propagate — for every class

Deletions and modifications at the source are applied to the cache as first-class sync operations for **all** Google data classes — mail, calendar, tasks, notes. No feed class is exempt. Gmail deletion/label events from `history.list` are applied; Drive removals are applied; Tasks deletions arrive via `showDeleted=true` polling (§3.3). The cache must never become a shadow archive of data the user deleted at Google.

### 9.3 Re-baseline reconciliation

A bounded re-baseline (§3.1) re-anchors the cursor one hour back and pulls that hour's history window: adds, updates, and deletions inside the window apply as first-class sync operations, exactly as in an incremental sync from a live cursor. Deletions older than the window are not reconciled by the pull; items outside the window are governed by the retention ceilings (§13.2), which are the backstop that guarantees out-of-window deletions are eventually honored. Every re-baseline records its skip — the old cursor, the anchor cursor, and the skipped window — in the §8.3 audit log.

### 9.4 Revocation

Revocation sits on top of propagation as a **bulk delete**, with immediate effect and patient work:

- On revocation (by the user, or detected via `invalid_grant` / token death), a **revocation notice** issues.
- The account **freezes at once**: nothing new is accepted and no updates are applied — **except deletions, which always continue**. Source deletions keep propagating, and the purge proceeds. A revoked account can only shrink.
- The purge itself (tokens destroyed, cached items deleted, watches/pollers stopped) is direct revocation work: the host calls the account's Object as part of the revocation itself, so the purge executes in the revocation's own request path rather than waiting behind other work. The freeze is immediate; the physical purge follows in the same path.
- A calendar being unshared triggers the same treatment for that calendar: purge, not merely stopped sync.
- Revocation and purge completion are visible in the Health tab (§15.2).

## 10. Freshness contract

### 10.1 Freshness is computed, not assumed

Each feed's freshness is a **dynamic** state computed from live signals — API health, connection state, and internal error reports — never a fixed TTL. Per-account, per-feed last-successful-sync is mandatory metadata, and the Durable Object holds the current freshness verdict for its account (§7).

### 10.2 Alarm-grade readers check before acting

Any reader whose output drives real-world action (alerts, alarms, leave-times, pickups) checks freshness before acting. If the feed is not fresh, the reader treats the state as **unknown** — never as "all quiet." An empty result from a dead feed is the one output this system must never produce. The rule is generic: it applies to every alarm-grade reader identically, with no named carve-outs for any person or feed.

### 10.3 Hourly reconciliation, jittered

At least hourly, each instance wakes into Pub/Sub and verifies nothing was missed, re-syncing any gap — so a dropped push is caught within the hour. "Hourly" is jittered: each instance schedules its next refresh at **60 minutes ± a random 5 minutes**, so instances never wake in lockstep and never burst Google or Pub/Sub on the hour.

*Dec 11, 2026:* the collation scheduler (§10.5) subsumes this cadence. The per-account timer runs this reconciliation's watch-renewal and retention-trim legs when they fall due (hourly); its sync leg obeys the notification gate like every other pull (§10.5), with the probe interval as the bound on how long a dropped push can go unnoticed — the hourly guarantee is therefore carried by the probe, and the no-lockstep rule is unchanged.

### 10.4 Failure discipline: the collation window is the only backoff (Dec 8, 2026; breaker removed Dec 11, 2026)

Automatic work never retries unboundedly — the fleet principle for anything not literally manually triggered. Every sync attempt, from every trigger path (direct host calls, the collation timer, read fill), passes a single per-account gate in the Durable Object before any engine work runs. The gate has exactly two checks, in order: the operator's ingestion switch (§13.4), then the collation gate (§10.5).

- **One recording, one mechanism.** Every failure, from every path, is recorded once — the freshness signals' consecutive-failure count, the last-error record (§10.6), and the collation window's step-up all come from that single recording, so all paths share one count and one pacing state.
- **Backoff.** The collation window is the failure discipline: its error step grows geometrically over consecutive failures, and the window is capped at the max window — the capped window IS the pause, so there is no separate pause state, pause duration, or resume (§10.5). There is no second mechanism beside it.
- **Exemptions.** Revocation work — purge and watch-stop — is never gated: deletions always continue, exactly as under the §9.4 freeze.

History: a separate circuit breaker (Dec 8, 2026 — exponential attempt backoff, a trip at 5 consecutive failures, a 6-hour cooldown with a single probe, and an operator reset at `POST /breaker/reset`) gated these same paths beside the collation window. On Dec 11, 2026 the operator directed its removal: two overlapping backoff systems meant the unspecced one decided the account's actual cadence (that day it tripped while the specced collation window had only climbed to 160 seconds, and its 6-hour pause overrode the design's own pause-and-resume). The breaker, its probe, its reset route, its persisted state, and its health-surface `breaker` object and `escalations` marker list are gone; the collation system is the sole failure-backoff mechanism.

Motivating incident (Dec 2–8, 2026): with no backoff anywhere, three independent retry paths sustained ~63–87 failed attempts per hour per account for ~150 hours, and the upstream penalty they kept re-triggering could only clear inside a genuine zero-attempt window the retries themselves prevented.

### 10.5 Collation scheduler: notification-gated pulls with an adaptive window (Dec 11, 2026)

Pulls are **notification-gated per account**. Each account's Durable Object alarm is the collation timer, but a timer fire only *asks*: a pull — any Gmail history/list/get call — runs only when one of two things is true:

1. **A notification is pending.** At least one Pub/Sub change notification for the account arrived since the last pull. Arrivals are stamped on the account's Object as they land (the OIDC-verified push webhook stamps the arrival after registry resolution; the stamp is the signal's only carrier, and a lost stamp costs at most a probe-interval delay — the probe below is the backstop). Notifications *collate down to one — the earliest* unconsumed arrival is the pending marker — because one pull covers everything since the stored cursor, however many notifications announced it. An admitted pull consumes the marker.
2. **The probe is due.** The silence since the last activity — the later of the last pull and the last notification — reaches the probe interval (1 hour at the defaults). If Pub/Sub has gone quiet (a dead watch, dropped pushes), the account still checks in once per probe interval instead of never: "if it's been over an hour with no notifications, check regardless." A fresh account has no recorded activity, so its probe is due at once and it checks in rather than waiting for a first notification that may never come.

No notification and no probe due means the timer fire does **nothing external at all** — there is no reason to make the call. The same collation gate sits beside the ingestion switch (§10.4) at the single choke point every automatic path passes through (direct host calls, the timer itself, read fills), so no path can pull early, pull around the window, or pull without a reason. The state is per-account in the Durable Object; accounts never share a window, a marker, or a hold.

Window dynamics — the window paces the pulls that *do* happen, and it **is** the pause:

- **Floor.** The window starts at the floor (10 seconds): a pull never runs more often than the window allows, so notifications always collate for at least that long.
- **Error step.** Each *failed* pull adds an error step to the window, and the step grows geometrically over consecutive failures: the n-th consecutive failure adds `errorStep × growthRatio^(n−1)` — at the defaults, +30 seconds, then +45, +67.5, +101.25, …. A *successful or empty* pull resets the consecutive-failure count, so the next failure starts again at the base step.
- **Recovery step.** Each *successful or empty* pull subtracts the recovery step (−10 seconds), never below the floor. The step-down is deliberately slow — there is no snap-back to the floor on a single success.
- **Max window.** The window never exceeds the max window (2 hours — double the one-hour cursor cap, §3.1). The penalty itself has no separate cap; it is bounded only because the window it feeds stops at the max, and a failure at the cap leaves the window where it is. A window sitting at the max simply means the next callback does not happen for that long — that *is* the pause, so there is no pause state, no pause duration, and no resume transition. (This replaced the earlier auto-pause state machine the same day it shipped: a separate pause-at threshold, a pause duration, and a resume-to-floor duplicated what the capped window already expresses, and the operator directed the simpler model.)
- **Change log.** Every window change, up and down, is appended to a bounded per-account transition log (kind, from, to, timestamp — codes and counts only, never content), and the current window, the notification markers, and the most recent transitions ride the health surface (§15.2): a window that keeps climbing is visible after the fact, never silent.
- **Manual hold.** An operator can hold an account (`POST /collation/hold`, operator key only, audit-logged) and release it (`POST /collation/release`, likewise). A manual hold stops all pulls outright. Only the operator's release lifts a hold — in particular, the operator's collation reset (`POST /collation/reset`, likewise gated and logged), which returns an account's collation state to fresh for a restart, never lifts one.
- **Jitter.** Each timer fire adds a uniform random delay in [0, jitterMax) (default 5 seconds), so accounts never fire in lockstep on the upstream API.
- **Self-healing arm.** Once armed, the timer perpetuates itself: every fire re-arms, whatever the fire's outcome (a pull, a gated skip, a failure). The arm is also re-established on any contact with the account's Object: a fetch that finds no alarm set — or only a legacy hourly arm, later than the collation schedule allows — (re)arms at the collation time. An account bound before the scheduler shipped, or whose alarm is ever lost, therefore rejoins the cadence on first contact; the cadence never depends on a notification or an operator action to (re)start.

The hourly reconciliation (§10.3) runs **inside** this schedule, split at the gate: when it falls due, a timer fire runs its watch-renewal and retention-trim legs **ungated** — watches must not expire, and the trim touches only the cache, so neither waits for a notification — and its sync leg runs only when the gate admits a pull, like every other pull. Watch renewal therefore keeps its cadence without a second timer.

*Amendment (Dec 11, 2026) — leg isolation:* the reconciliation's non-sync legs are isolated from the sync leg. A failing watch-renewal or retention-trim leg is recorded in the health signals and the §10.6 error record exactly as before, and the reconciliation counts as run only when both legs succeed (a failing leg keeps its hourly retry) — but a leg failure no longer aborts the timer fire: the sync leg still runs whenever the gate admits it. A leg's recording also does not step the collation window: the window's error step is a failed *pull's* penalty, and stepping it for a leg failure would move the next-pull time past the same fire's gate check and deny the pull the fire was admitted for. This is what makes the §3.1 cap hold as a precondition of cursor use rather than a step one call path reaches: the cap is enforced at the single point where a stored cursor is consumed for a pull, and no earlier leg's failure can preempt that consumption. (The defect this repairs: one shared try block let a persistently failing leg — recorded indistinguishably as a sync failure — preempt every pull for ~5 hours while the reconciliation stayed permanently due in front of the sync leg.)

The gate's checks compose in this order: the operator's ingestion switch (§13.4), then the collation gate — manual hold, then the window, then the notification gate. The collation window paces *all* pulls, successful ones included, and its geometric error step is what spaces *failed* attempts (§10.4). The one-hour cursor cap (§3.1) is a separate bound again: no pull ever reaches back more than the cap, whatever the window size — a long window delays pulls, it never widens them.

Configuration — every knob is a plain (non-secret) Worker variable, read when present and defaulted when absent **or unparseable** (parsing never throws; a typo'd variable degrades to the designed behavior instead of taking the collector down):

| Variable | Default | Meaning |
|---|---|---|
| `CM_COLLATE_FLOOR_SECONDS` | 10 | Minimum collation window. |
| `CM_COLLATE_ERROR_STEP_SECONDS` | 30 | Base error step: added to the window on the first consecutive failed pull; each later consecutive failure multiplies it by the growth ratio. |
| `CM_COLLATE_ERROR_GROWTH_RATIO` | 1.5 | Per-error multiplier of the error step over consecutive failures: the n-th consecutive failure adds step × ratio^(n−1). 1 keeps the step flat. May be fractional; below 1 falls back to the default. |
| `CM_COLLATE_RECOVERY_STEP_SECONDS` | 10 | Subtracted from the window per successful or empty pull. |
| `CM_COLLATE_MAX_WINDOW_HOURS` | 2 | The longest window an account can reach: failed pulls step the window up toward it and never past it. The capped window is the pause — there is no separate pause setting. |
| `CM_COLLATE_PROBE_AFTER_HOURS` | 1 | The probe interval: at or over this much silence since the last activity (the later of the last pull and the last notification), a pull runs regardless of notifications. |
| `CM_COLLATE_JITTER_MAX_SECONDS` | 5 | Upper bound of the per-fire random jitter. |
| `CM_CURSOR_MAX_AGE_HOURS` | 1 | The §3.1 pull cap: no pull reaches back further than this. Fractional hours are honored (0.5 = 30 minutes); absent, unparseable, zero, negative, or below one minute falls back to the default. |
| `CM_PULL_BATCH_SIZE` | 50 | Records per sub-batch — one Gmail request (`maxResults` on history.list and on the re-anchor messages.list). |
| `CM_PULL_MAX_RECORDS` | 150 | Total records per pull — a ceiling, not a target; a pull ends early when the data runs out. |
| `CM_PULL_SUBBATCH_PAUSE_SECONDS` | 1 | Pause between sub-batches of one pull (seconds). |

Each variable's unit follows its scale: sub-minute values are in seconds, hour-scale values in hours, so the number an operator reads is the number they mean.

With no variables set, behavior is exactly the designed defaults above.

**Pull shape (Dec 11, 2026).** The window above decides *when* a pull runs; this decides *how* it reads. Every pull — a normal history pull and the re-anchor listing alike, no exceptions — pages in sub-batches of `CM_PULL_BATCH_SIZE` records per Gmail request (`maxResults` set on every history.list and messages.list call), pauses `CM_PULL_SUBBATCH_PAUSE_SECONDS` between sub-batches, and returns at most `CM_PULL_MAX_RECORDS` records in total. The total is a ceiling, not a target: a pull ends early when the data runs out — 149 records means the third sub-batch is partial and the loop simply stops. A pull that hits the ceiling advances the cursor only over the records it actually read, so the next pull resumes where this one stopped and nothing is skipped.

### 10.6 Sync-error visibility: the last-error record and tracing (Dec 11, 2026)

A failing sync must be diagnosable from the operator's own surfaces. The health surface carried the failure discipline's state — counts, timestamps, and collation state — but no error class, so an account could sit down for hours with "what's the error?" unanswerable from the reader side (Dec 11, 2026). Two mechanisms close that, both class-markers-only:

- **Last-error record.** The single failure recording (§10.4) also persists one bounded per-account record — `{class, code?, at}`: the thrown error's class name, a machine code when the error carries one (a provider reason slug in preference to an HTTP status), and the failure time. The message is never read, so no provider payload, identifier, or content can enter the record. The record is the most recent failure's: it survives later successes — like the tombstone log, it exists so a failure stays identifiable after the fact — and only the revocation purge clears it. Health carries it as `lastSyncError` when present (§15.2). The operator-gated temporary diagnostic (sanitized full message, `CM_DEBUG_SYNC_ERRORS`) is unchanged and remains the deeper surface; this record is the always-on half.
- **Tracing.** Workers observability traces are enabled, and the request, alarm, and sync paths annotate the invocation's active span (`cloudflare:workers` tracing) with operational context — `tenant.id`, `account.id`, `cm.route`, `trigger.kind` (push / alarm / read-fill / operator / request), `sync.kind`. A failed sync additionally records its class/code on the span (`error.class` / `error.code` attributes, an error status, and a synthetic exception built from the class/code only — never the thrown value). Tracing is best-effort decoration: it never alters a path's behavior, outcome, or pacing, and a tracing failure is swallowed where it happens.

Neither mechanism measures processing time (the standing rule), and neither carries mail content, subjects, or credentials — operational metadata only, under the same discipline as the rest of the health surface.

## 11. Read contract

Callers see one interface and no layers. Every read is served from the Durable Object cache; a caller never reads the bottom layer (Google) directly, and values found by a bottom-layer pull are never handed straight back — they land in the cache first and the caller is then served from there. A fill makes a read slower, never different in shape. Concurrent misses for one account collapse into a single pull via the Durable Object's serialization (§7).

A read has exactly three outcomes:

1. **An almost immediate answer** — good or bad, but strictly from the caller's own data. Never another tenant's, never synthesized.
2. **Reasonable retry** — while a fill is in flight, the call waits and retries rather than failing early.
3. **A timeout error** — one of two distinguishable errors, and the caller can tell which it got:
   - **WORK IN PROGRESS** — the fill is underway; worth a retry, soon.
   - **SOMETHING WORSE** — a genuine system-health problem; retry later.

An empty or fabricated answer dressed as data is impossible by contract: silence-as-data is precisely the failure the freshness contract (§10) exists to kill.

### 11.1 The streaming read — point-in-time delivery (added Dec 12, 2026)

Alongside the read above — which stays exactly as specified, all-or-nothing over the caller's full cached window for a feed — the reader API offers a second delivery shape for consumers that need the changes since a point in time rather than the window: `POST /read/stream {accountId, feed, since}`, answered as Server-Sent Events (`text/event-stream`). Andrew's ruling (Dec 12, 2026): the read is read-all only; point-in-time delivery is the stream's job, and neither shape dilutes the other. Three options extend the request, all opt-in and all composing with each other: `follow: true` (the stream stays open past catch-up), `thin: true` (items are projected server-side), and `encrypt: true` (item bodies are sealed under a per-stream key agreed in-band).

- **Same auth, same refusals.** Reader-key authentication, tenant from the key, one identical 401. A closed cache (§13.4) refuses before the stream opens, as SOMETHING_WORSE — the plain HTTP error contract, unchanged. A down feed refuses the same way, pre-stream.
- **What it delivers.** Every cached item of the feed whose `sourceUpdatedAt` is strictly after the caller's `since` watermark (epoch ms) — creations and updates alike. Calendar tombstones are delivered like any other change: a deletion after the watermark must reach the consumer, and the tombstone payload stays content-free (§9.2). Items are individual `item` events, in delivery order: what the cache already holds first, then — when the feed needs a fill, run under the same gate and recording as a read fill — the fill's newly landed matches as they land. SSE comment keepalives beat while a fill is in flight and nothing has landed.
- **The stream is the wait.** There is no WORK_IN_PROGRESS response on this path. The one exception: a fill still in flight when the read fill timeout (10s, the same discipline as the read) expires ends the stream with a terminal `error` event carrying WORK_IN_PROGRESS.
- **Terminal watermark.** A successful stream ends with a `done` event carrying the new high-water watermark: the maximum `sourceUpdatedAt` among the items this stream delivered, or the caller's own watermark when nothing was delivered — it never moves backwards. `done` is emitted only after any fill has completed and a final sweep of the window has run, so every item the cache held above the caller's watermark at that moment has been delivered; storing the returned watermark as the next call's `since` skips nothing the cache held. Consumers dedupe by item id (the composite calendar id, the mail id), the discipline the mail readers already keep, which makes re-asking with the same watermark safe and idempotent.
- **Errors never look like completion.** Before the stream opens, errors are the plain HTTP contract. After it opens, a failure is a terminal `error` event carrying the code, then the stream closes. Every stream ends with exactly one terminal event — `done`, `reconnect`, `closing`, or `error`; a stream that ends with none of them was cut, not completed — the framing makes silence-as-data as impossible here as it is in the read.
- **Lifetime bound (catch-up).** A catch-up stream's life is the cached sweep (bounded by the window's count/byte caps) plus at most one fill wait under the 10s timeout; it then closes with `done`. A consumer that wants more asks again with its new watermark. The one longer-lived shape is follow mode, bounded separately below.
- **Wire format.** Standard SSE throughout, consumable by a browser `EventSource`: named events (`item`, `caught-up`, `reconnect`, `closing`, `done`, `error`) and an `id:` line on every `item` carrying the item's `sourceUpdatedAt` — its watermark position, in the same units `since` uses, so Last-Event-ID bookkeeping and watermark bookkeeping are one and the same. Authentication stays the reader key; no browser/owner-session auth variant exists on this path.
- **Follow mode (`follow: true`).** After catch-up completes, the stream does not close: it sends a `caught-up` event carrying the current watermark and stays open, pushing each new matching item — calendar tombstones included — as syncs and fills land it. SSE comment heartbeats beat at least every 20s while the follow sits idle, so NATs and proxies keep the connection. The follow is bounded: at 30 minutes (`FOLLOW_MAX_MS`) the stream sends a terminal `reconnect` event carrying the watermark and closes gracefully; the consumer reopens with that watermark and loses nothing. A follower that stops reading is dropped, never buffered for without bound: a write that stays blocked past the stall deadline (15s) unwinds the stream, one best-effort `closing` event (reason `slow-consumer`, with the watermark delivered so far) is attempted, and the connection is dropped — lossless, because the consumer resumes from its watermark. A feed that goes down mid-follow ends the stream with the terminal `error` event, as elsewhere.
- **Thin mode (`thin: true`).** Each item is projected down to its metadata/scheduling fields server-side, before framing — in thin mode the full item never crosses the wire. The envelope (id, tenant/account, feed, the source timestamps) is intact, so watermark and dedupe behavior are unchanged; control events are unchanged. A thin mail item's payload is exactly `{from, subject, snippet}`, read out of the cached Gmail message resource; a thin calendar item's payload carries only the event-resource keys it actually has among `summary`, `start`, `end`, `location`, `status` — description, attendees, and all other resource fields are dropped. Tombstones are already thin by construction and pass through unchanged. Feeds without a defined projection deliver envelope-only. The privacy property is the point: a thin consumer never receives body text at all, so a consumer that only needs to know what is scheduled, or that mail arrived, is never handed content it has no business holding. The default remains the full payload; the §11 read has no thin option and is untouched.
- **Encrypted delivery (`encrypt: true`, added Dec 12, 2026).** A third opt-in seals an item's body under a content key agreed per stream, in the handshake model Andrew chose: a consumer's only long-lived secret stays its reader token — there is no pre-shared content secret and no separate handshake endpoint. The request carries the consumer's ephemeral ECDH (P-256) public key (base64url, uncompressed point); a missing or malformed key is a plain 400 before the stream opens, and the option never degrades silently to cleartext. The Worker generates its own ephemeral P-256 key pair per stream, and the stream's first event is `key-exchange`, carrying the Worker's public key and an authentication tag — public values only. Both sides derive the shared secret by ECDH and the content key by HKDF-SHA256 (salt: SHA-256 over the two public keys; info: the context string, the account, and the feed), AES-256-GCM. **Envelope clear, body sealed:** the split is deliberate, so consumers can route, filter, and triage on the clear envelope without decrypting, while bodies stay sealed until a consumer actually needs content. For mail, the envelope is the item envelope plus the headers, snippet, labelIds, and message metadata; every MIME part body carrying data is lifted out and sealed as one JSON structure under a single `{nonce, ciphertext}` envelope at `payload.sealedBody` (each lifted body replaced in place by a `{size?, sealed: true}` marker). For calendar, `summary`, `start`, `end`, `location`, and `status` stay clear; `description` and `attendees` are sealed under `payload.sealedContent`, their values replaced in place by a `{sealed: true}` marker. Restoring is exact — decryption returns the item byte-identical to its unencrypted form. Each sealed envelope carries a fresh random 96-bit nonce; control events stay plaintext, as they carry no content. Thin composes first: a thin mail item carries no body, so there is nothing further to seal and it crosses unchanged; feeds without a defined body split (tasks, notes) stream as in plain mode under `encrypt`. **Authentication binding:** reader keys are stored only as SHA-256 hashes (§14.5), so the raw token is never available server-side and no token-keyed binding exists to be built; the strongest binding that storage allows is built instead — the `key-exchange` event's `authTag` is HMAC-SHA256 over the handshake transcript (context, both public keys, account, feed) keyed by the raw bytes of the reader key's stored hash, which a consumer holding the token derives for itself as SHA-256(token) and verifies, proving the endpoint it is agreeing with holds that reader's key record. (A consumer reaching the API through a credential surrogate, never holding its token, cannot verify the tag; the key agreement itself is unaffected.) Ephemeral keys are per-stream — a follow reconnect runs a fresh handshake with fresh keys — so one stream's key reveals nothing about another's. Private keys and content keys are non-extractable WebCrypto keys held only in the stream's closure: never logged, never persisted, never carried in any event or error. The consumer side of the contract is Andrew's principle, recorded with the model: if they are honest and secure, they handle the clear text as ephemeral as possible — the protocol seals content up to the moment of decryption, and a consumer issued a reader key is trusted to treat decrypted clear text as ephemeral: decrypt in memory, use it, do not persist it, do not log item bodies, retain nothing beyond what its function requires. Thin is the protocol-side lever that shrinks what a consumer ever holds in clear at all.

## 12. Bulk-work chunking

Bulk operations are chunked: if an update or delete set exceeds a threshold number of updates — the parameter `BURST_THRESHOLD`, whose value is set at build time (§20) — it is applied in slices of at most that size rather than as one unbounded store operation. This applies to all feeds and all tenants (the engine's retention trim is the standing user). A side benefit: a mass change (the Nov 26, 2026 precedent — thousands of calendar instances cancelled by an external sync process) cannot slam through in one motion; the enforced chunking is the window in which it can be flagged as anomalous.

History: this section once specified the cm-work queue's priority tiers and anti-starvation interleaving (active users' work first, then new-user backfill, then bulk revocation purge; burst slices interleaved behind ordinary work). On Dec 11, 2026 the operator directed the queue's removal: the gated-pull redesign (§10.5) had absorbed its jobs — the collation alarm inside each account's Object owns scheduling, backoff, and retries, handlers reach the Objects directly, and the reader API owns distribution to readers — and with queue delivery paused, queued revocation purges silently never executed (§9.4). The queue, its bindings, its consumer, and its tier scheduler are gone; the burst threshold survives only as the chunk size above.

## 13. Retention and data lifecycle

### 13.1 Per-host policy, as configuration

Each host declares its own retention, use, and storage policy, and the declaration is **module configuration** — set when the host imports, never by forking code. A host with no declared policy does not run the module. Each host's privacy policy (§16) states its own module's data handling, in its own words, because the host actually controls its instance's storage.

### 13.2 System-max ceilings

The common code enforces retention ceilings. A host may configure **lower** limits, never higher. The Bridge collector (§6.4) sits at the maximum tier:

| Data class | Ceiling |
|---|---|
| Completed tasks | Trimmed once 3 days old |
| Calendar events | Trimmed once more than a week past |
| Notes | Trimmed after 30 days unmodified |
| Mail | Trimmed once 30 days old (ruled by Andrew, Dec 11, 2026, superseding the Nov 30, 2026 3-day ruling; configured per host via the CM_MAIL_RETENTION_DAYS variable, default 30; §20.1 updated) |

### 13.3 Sensitivity class for minors' data

Kid-related content (Kids calendar, per-kid mirrors, any event naming Andrew's daughters, comms-watch material) is a named sensitivity class in the schema: shortest retention in the cache, excluded from any tenant-facing surface, and purged when source access is revoked or the source item is deleted.

### 13.4 Deletion, purge, and decommission

- Deletion propagation per §9.2; revocation purge per §9.4. Purges are logged and visible in the Health tab.
- **Decommission:** disabling or replacing the layer includes deleting the cache contents and the stored refresh tokens, verified — not merely stopping the Workers. When ingestion is off, the cache marks itself closed (a generation/epoch marker) and readers refuse it rather than reading frozen data as live.

## 14. Security requirements

These are build requirements, in the spec before code — not discoveries for during the build.

### 14.1 Token custody

Refresh tokens are the crown jewels: long-lived standing access to every connected account. They are stored under **per-tenant (ideally per-account) envelope encryption**: a data-encryption key per tenant wraps the tokens; the key-encryption key lives outside Firestore, as an operator-side secret, and never in the cache store. Tokens never appear in logs, error messages, or health output. Key rotation and tenant offboarding (destroy the tenant's key material, delete documents, enumerate backup/export copies) are designed procedures, tested in the pilot. A written breach-response note (who is notified, in what order, within what window) is part of the build deliverables.

### 14.2 Mechanical tenant isolation

Tenant isolation is mechanical, not remembered. Data is structured in per-tenant subcollections behind a **single tenant-scoped data-access layer that cannot issue an unscoped query**; no other code path touches Firestore directly. Automated cross-tenant isolation tests (a cross-tenant read attempt must return nothing) run in CI as a merge gate. Credentials are split by function: the ingestion writer and the reader path use different service accounts with least-privilege access.

### 14.3 Tokens behind a narrow interface (Shape B)

Inside a Shape B host, the token vault and sync engine sit behind a strict internal boundary: host code never receives a refresh token. The interface returns short-lived access tokens or performs the Google call itself. Before any import lands, the host Worker is audited to the middleware's security standard (endpoints, secrets, logging) — a host incident must not become a middleware incident. If a host's surface grows, the option to split the instance into its own Worker stays open.

### 14.4 Scope discipline

Scopes are enumerated per feed, read-only everywhere, narrowest workable: mail read-only (restricted), calendar read-only (sensitive), tasks read-only (sensitive), Drive limited to the notes corpus where the API allows — if `changes.list` forces `drive.readonly` (restricted), that is recorded as an accepted risk with its reason. Reader jobs and apps get no Google scopes at all; they read the cache. **Workspace domain-wide delegation is prohibited** in this design under all circumstances.

**Collector connect-flow scopes (Nov 30, 2026).** The collector's connect flow requests `gmail.readonly` and `calendar.readonly` (plus `openid`/`email` for identity). Phase 1 shipped with `gmail.readonly` alone; the calendar scope was pulled forward ahead of the Phase 2 calendar wiring at Andrew's direction (Nov 30, 2026) so the permission lands first. The grant alone enables nothing: the calendar feed is switched on by the operator's CM_CALENDAR_STATE var (§19), and even then an account syncs calendar only while its own recorded grant carries the calendar scope — already-bound accounts and their tokens are untouched, and an added scope is granted only on a fresh consent through the invite flow — there is no forced re-consent. When calendar collection starts it is governed by §3.2 and the §13.2 ceiling (events trimmed once more than a week past their end), and the calendar data-handling statement (docs/privacy-calendar-module.md) ships with it per §16. **Re-consent path (Dec 1, 2026):** the fresh consent this paragraph anticipated is implemented with the re-consent semantics of §4 — the first live attempt (Dec 1, 2026) showed the flow had no such path and rejected already-bound accounts outright; it now refreshes the bind in place and records the granted scope set on it.

### 14.5 Access paths and logging

- Bridge and other apps reach the cache only through a reader API with per-device, per-tenant, read-only, revocable credentials (the fleet's It's Me owner-key pattern is the model) — never through Firestore with a service account. The Health tab sits behind the same owner authentication as the fleet's other debug faces.
- Logging policy: identifiers and cursors may be logged (hashed where feasible); message content and credentials never. Log retention is short and log access is restricted like cache access.
- No message bodies or event details in notification/push bodies — lock-screen-safe summaries only; full content sits behind the app's biometric gate. Family-facing displays apply the standing redaction filter to anything cache-derived, with Andrew shown what was removed. Alerts about a person quote verbatim, name the account the item came from, and link to the item in context — never a bare snippet.

## 15. Consumer surfaces

### 15.1 Reader jobs and unified views

Server-side reader jobs (digests, comms watch, security watch, travel/time-to-leave, calendar-change watch, Experian sweep) read the cache under §11 instead of calling Google. Sync is per account (§9.1); **aggregation happens at the read layer**. A unified view across a user's accounts is a host app's stated purpose, declared in that app's policy (§16) — the user who consents to that app has consented to that aggregation, so it needs no extra gate. New purposes for cached data beyond those declared require a policy/consent review before they ship.

### 15.2 Bridge console and Health

- Tabs: **Mail, Calendar, Tasks, Notes** — one per feed, with a **section per login** inside each (account name and address on every section header). These sit beside Bridge's existing tabs.
- **Health tab:** one section per app/Worker, showing up/down, last seen, and errors — never processing times (standing rule). The primary signal per feed is **age of last successful sync**, with an explicit stale state past the freshness contract's verdict; a feed is never rendered healthy on "no errors" alone. Health also carries the authorized-user count per OAuth client (§5.2) and revocation/purge status (§9.4).
- The phone is not in the ingestion path: Google-feed data originates on Google's servers, so ingestion runs with the phone off.

### 15.3 Family Board feed scoping

The middleware's consumer API requires an explicit **per-calendar allowlist per consumer, default-deny**. Family Board's instance may receive only the calendars Andrew has named for it — never Primary wholesale. The **[never-share] tag is enforced inside the middleware itself**: tagged material is never emitted to any consumer other than Andrew's own private surfaces, regardless of which calendar it sits on. Private-pipe content (§3.5) is default-excluded from family-facing surfaces, and any new consumer must declare which ingestion classes it may read.

## 16. Privacy deliverable

Per the standing change-spec rule, policy work ships in the same pass as the code that changes data handling:

- Each host's privacy policy is updated to describe **its own module's** data handling: data types cached, storage location and providers (Cloudflare, Google Cloud/Firestore), the host's configured retention (§13.1), deletion and revocation behavior (§9), and an affirmative Limited Use conformance statement for restricted-scope data.
- The consent-screen surface (app name, homepage, policy URL, scope list) is reviewed in the same pass so what users see matches what the app actually does.
- The standalone middleware, if ever offered, carries its own policy, written at the §5.3 offering gate.

## 17. Public description and claims discipline

Public copy describes this subsystem in terms of **layers (in general) and guarantees** — the mechanically true properties in §2 — in the builder's voice. "A maintained, tested subsystem" is the honest phrasing. Rules:

- **Never call a host the middleware's "client"** in public copy. Family Board is not a customer; the middleware *powers* Family Board's calendar feed, or *runs inside* it.
- **"Multi-tenant"** may appear only with **"designed to, currently in private use"** attached in the same sentence. Architecture facts are not market facts.
- **Nothing is listed as a product, platform, or client offering** — on any surface — until it is actually offered (the §5.3 gate). Before that, the subsystem is presented as a builder's project, not as a product offering.
- **Avoid the word "shared"** for the subsystem in public and policy text: in Google's vocabulary, "shared" means data given to third parties, and it invites disclosure questions that have nothing to do with code reuse. Say **"common"** or **"reused."** (Each host holds its own copy under its own policy; the only third-party data sharing anywhere in the fleet remains the separately disclosed, opt-in cases.)
- **Don't borrow scale from vendors.** "Runs on Cloudflare Workers and Google Pub/Sub" is a technical fact; "enterprise-grade platform" is not. Credit lines stay in the established form: built by Andrew, a person — no team, no "we," no labs.
- **Claims ladder:** public wording may only describe the stage actually reached — design (nothing public, or a build-log note), built and running privately (present tense about Andrew's own use only), proven over time (measured reliability facts, "just me" stated plainly), offered (only after the §5.3 gate, with verification done).

## 18. Open-source package

Elements of the Google collector become an **open-source package**: the sync mechanism only — the per-feed sync modules, the Durable Object coordinator pattern, the read and freshness contracts, retention-ceiling enforcement. Excluded, permanently: credentials and real token material, tenant configuration, invite lists, operator deployment wiring, and all private-pipe code (§3.5).

- **The package is code, not compliance.** Anyone who deploys it needs their own Google OAuth client and their own verification for restricted scopes; the README states this plainly.
- **Hosts import it pinned; CI checks the pin.** "Imported, never forked" is enforced mechanically, not by memory.
- **Publication is a separate decision gate**, and requires a security pass first — the package will be read by people looking for holes; its protections are architecture, not secrets, and the pass is what proves it.
- **The package name must not imply Google endorsement.** "Google collector" is an internal working name only; the public name is cleared for trademark and Google branding before it hardens (§20).
- **Working home (provisional):** the GitHub org **andrewhorowitz-dev**. This is Andrew's to reverse; the package does not move until he confirms.
- License is chosen at the publication gate, not in this spec. **Decided Dec 1, 2026 (Andrew): MIT** — the LICENSE file is in the repo now; the repo stays private and publication remains a separate gate.

## 19. Build phasing

- **Phase 0 — Spec and skeleton.** This spec v2; the repository and package skeleton; the name decided and cleared (§17, §18).
- **Phase 1 — Mail module + Bridge collector.** The mail module (§3.1) built and running in Bridge's maximal configuration (§6.4); reader jobs migrated to the read contract (§11), in the order settled at §20.5. **Functional proof (reframed Dec 11, 2026):** the phase closes on a live end-to-end observation, timed at each leg — a test message is sent to a connected account and observed arriving via its Gmail push notification, admitted by the collation-gated pull (§10.5), and visible in the cache through the reader API (§11); then the message is deleted at the source and the deletion's arrival in the cache is observed the same way. No queue participates in either leg (the cm-work queue the proof was originally framed around was removed the same day, §12).
- **Phase 2 — Calendar module + Family Board instance.** The calendar module (§3.2) imported into the Family Board Worker as its Shape B instance, with the §15.3 allowlist and [never-share] enforcement live from the first sync. **Permission step pulled forward (Nov 30, 2026):** the collector's connect flow requests `calendar.readonly` now (§14.4), and the calendar data-handling statement is drafted (docs/privacy-calendar-module.md). **Module wiring built (Dec 11, 2026):** the Phase 1 mail design was ruled proven the same evening, the deletion leg a non-blocker ("if delete has issue we fix"), and the module was built and wired into the collector per the §3.2 as-built note, with the privacy statement updated in the same pass. Re-consent of the connected accounts through the invite flow is done (Dec 1, 2026, §4). **Feed-state variables (Dec 12, 2026):** feed control is a pair of operator-set Worker vars, `CM_MAIL_STATE` and `CM_CALENDAR_STATE`, each `on` | `hold` | `off`. `on` runs the feed normally; `hold` stops new pulls while keeping the feed's registrations warm (mail keeps collating change notifications and its watch stays renewed; calendar push channels stay renewed), so a return to `on` resumes with no re-sync; `off` stops the feed fully — no pulls, no renewals — and reads serve whatever the cache already holds. The vars are the operative switch for every sync, pull, and renewal leg; `CM_INGESTION_ENABLED` (§13.4) remains the master over both, and the retention trim runs in every state (it touches only the cache). Defaults preserve the behavior that predates the vars — mail `on`, calendar `off` — and parsing never throws: an absent or unrecognized value falls back to the default. The one per-account rule that survives is fail-closed (§14.4): with the calendar var `on`, an account whose recorded grantedScopes lack calendar.readonly does not sync calendar — it skips cleanly, so enablement can never outrun the grant. The registry record's `feeds` list is informational only and gates nothing. **State transitions (Dec 12, 2026):** the engine persists the last-applied state per feed per account — mail in the account Object's state, calendar in the calendar-state store — and compares it against the configured var on every cycle; a difference runs the transition actions once, then updates the record (a failed action leaves the record untouched, so the next cycle retries the transition). Detection is per cycle, not per deploy: a dashboard var flip is seen on the next cycle exactly like a deploy-carried one, and an absent record reads as the feed's default state. The transitions: calendar off→on runs the initial sync (a calendar with no stored syncToken window-syncs over the configured window, §3.2; channels register after it) and incremental thereafter; hold→on is an incremental catch-up (a 410 falls back to the window re-sync); on→hold stops the pulls and keeps the channel-renewal leg running, cache untouched; on/hold→off actively stops the push channels while keeping the stored sync state, so a later on resumes from the kept tokens where Google still honors them (cached events stay; the retention trim still applies in every state). Mail on→hold keeps notifications arriving and collating, with no pulls and the cursor untouched; hold→on and off→on resume pulls under the cursor-cap precondition (§3.1), so a long pause never becomes a giant catch-up; on/hold→off stops pulls, and inbound push deliveries are acked and ignored — not collated — while cached mail stays readable. **Superseded the same day:** a `POST /feeds/enable` operator route (operator-key auth, audit-logged as `feed-enable`) was built that morning as the per-account enablement mechanism and was removed before ever being deployed, at the operator's direction — feed control lives on the operator's own variable surface ("instead of opkey curl command"), not behind an operator-key call. One control mechanism only. Remaining Phase 2 steps are deployment-side: the operator console changes (Google Calendar API enabled in the collector's project; the scope added to the consent screen), deploying the updated Worker, setting `CM_CALENDAR_STATE=on` when calendar collection is to start, publication of the privacy-disclosure addition, and the Family Board Shape B instance itself, which is a separate build.
- **Phase 3 — Tasks module + Status Board instance.** The tasks module (§3.3) imported into Status Board.
- **Phase 4 — Notes module.** Built only after the notes-store decision (§20.2).
- **Phase 5 — Open-source publication pass.** Separate go (§18): security pass, name clearance, license, README with the code-not-compliance statement.

Each phase ships with its privacy-policy update in the same pass (§16) and passes the standing fleet reviews.

## 20. Open questions

1. **Mail retention ceiling.** RESOLVED Nov 30, 2026 (3 days), SUPERSEDED Dec 11, 2026: Andrew ruled that mail is kept up to 30 days old; the §13.2 mail retention is 30 days, held as configuration (the CM_MAIL_RETENTION_DAYS variable, default 30) rather than a constant.
2. **Notes store.** Docs/Drive is assumed (§3.4); Google Keep is impossible (no consumer API). Confirm the store before Phase 4.
3. **Package name.** Unsettled. Must clear trademark and Google-branding checks before it hardens into a repo, Worker, or consent screen (§18).
4. **Project placement.** family-routines-app is assumed (consent screen In Production, billing enabled, co-location requirement §7). Confirm before Phase 1.
5. **Reader-job migration order within Phase 1.** The mail digests and the comms watch are the rate-limit sufferers and the natural first migrants; the exact order is to be settled at Phase 1 kickoff.
6. **`BURST_THRESHOLD` value** (§12). The parameter exists; its number is set at build time from observed burst sizes.

## 21. Limits & risk (layers-of-reuse rule)

- **Hosted pieces:** Cloud Pub/Sub (push delivery; free tier covers this volume), Cloudflare Workers Paid (in place since Nov 22, 2026), Cloudflare Durable Objects, Firestore (the fleet already lives there; bounded re-baselines protect write quotas). Per-piece free-tier limits and exit costs are recorded at build time per the standing rule.
- **Exit cost:** the cache is a mirror, never the source of truth — Google remains authoritative for every Google feed, and the private pipes keep their own stores. Turning the layer off degrades readers to direct pulls, not data loss. Decommission follows §13.4.
- **Google-level risks are inherited, not prevented.** Google can revoke tokens, enforce the user cap, reclassify scopes, change or retire APIs, or tighten policy from underneath any client architecture; a compromised Google account feeds a faithfully compromised cache. The design's answer is bounded exposure (retention ceilings — the cache always holds less than the account), fast detection (the freshness contract and hourly reconciliation surface a Google-side failure as SOMETHING WORSE within the hour), and cheap exit (above). No claim stronger than that is made anywhere.
- **Concentration risk** is the standing exposure: one store aggregating mail, calendar, tasks, notes, and (in Bridge) texts and location is a richer target than any single account it mirrors. §14 (envelope encryption, mechanical isolation, split credentials, authenticated ingestion) is the mitigation set, and it is why those requirements are in the spec rather than in a later hardening pass.
