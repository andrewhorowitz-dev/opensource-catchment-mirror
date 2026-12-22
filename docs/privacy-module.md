# Module data-handling statement — Mail module (Phase 1)

This is the §16 privacy deliverable for the mail module: the statement
a host's privacy policy incorporates for this module's data handling.
It describes the mechanism as built; each host remains responsible
for its own policy page and its own verification.

**Effective date: December 11, 2026** (mail retention updated this
date — see Retention, below).

## What is cached

For each connected Google account, the collector caches the account's
INBOX mail as delivered by the Gmail API under the read-only scope
`https://www.googleapis.com/auth/gmail.readonly`:

- Message headers (From, Subject, Date, and the full header set),
  body content, label assignments, and Gmail's internal timestamps.
- Sync cursors (the Gmail `historyId`) and per-account health signals
  (last successful/failed sync times, consecutive failure counts,
  and stream counters: per feed, how many read streams were served,
  how each ended, and how many follow streams are open — counts
  only, never client identities, token material, or content).
- A bounded record of the most recent Pub/Sub push delivery
  identifiers (the platform's `messageId`s, at most 500 per
  account), kept only so a redelivered notification is recognized
  and dropped instead of processed twice. Delivery identifiers
  only — no message content.
- OAuth refresh tokens, **envelope-encrypted** (per-tenant data key
  wrapped by an operator-held key-encryption key); only ciphertext is
  stored. Access tokens are minted in memory and never stored.
- An audit record of binds, rejections, revocations, purges, and
  re-baselines. Audit records contain identifiers and timestamps,
  never message content and never tokens.

No other Google data classes are cached in Phase 1. The connect
flow requests one further data scope — `calendar.readonly` — for
the Phase 2 calendar module (permission step pulled forward on
Nov 30, 2026; see docs/privacy-calendar-module.md). No calendar
data is cached until that module is enabled for an account.
Identity scopes (`openid`/`email`) are also requested.

## Where it is stored, and by whom

- **Cloudflare** — the collector Worker and per-account Durable
  Objects. Each account's Object holds a complete mirror of that
  account's cached items, plus cursors and health signals.
- **Google Cloud / Firestore** — the durable cache, token ciphertext,
  registry, audit log, and reader-key hashes, in the operator's own
  dedicated project, `(default)` database, `nam5` multi-region.
- Every cached item is written to both stores together (Firestore
  first, then the account Object's mirror, in the same operation),
  and every read is served from the Durable Object mirror alone.
  Firestore is read only by the operator's rebuild command, which
  re-establishes a mirror and verifies it against the durable
  store; no reader or routine process reads Firestore.
- Ingestion and reading use **separate service accounts**
  (writer: `roles/datastore.user`; reader: `roles/datastore.viewer`).
  Reader applications never touch Firestore; they use the reader API
  with per-tenant, revocable, hash-stored keys.

## Retention

Retention is module configuration (§13.1). The mail retention is
**30 days**: cached messages older than the configured limit are
trimmed by the sync engine. (The 30-day retention was ruled by
Andrew on December 11, 2026, superseding the 3-day retention ruled
on Nov 30, 2026. It is held as configuration — the
CM_MAIL_RETENTION_DAYS variable, default 30 — and a host may
configure a different limit.)

## Deletion and revocation (§9)

- Deleting or modifying a message in Gmail deletes or updates the
  cached copy on the next sync (history-delta propagation, verified
  hourly by reconciliation).
- Revoking access — in the collector or at Google — freezes the
  account immediately: nothing new is ingested. The stored refresh
  token is destroyed, and the cached data is purged as lowest-
  priority background work. A dead refresh token (revocation at
  Google) triggers the same freeze-and-purge path automatically.
- Destroying a tenant's key material crypto-shreds its token
  ciphertext.

## Limited Use conformance

The collector's use of data obtained through Google APIs adheres to
the Google API Services User Data Policy, including the Limited Use
requirements: restricted-scope (Gmail) data is used only to provide
the caching/sync features described here, is not transferred to any
third party except the storage providers named above as necessary to
operate the service, is not used for advertising, and is not read by
humans except with the account holder's consent, for security
investigation, or as required by law.

## Consent surface (reviewed in this pass, §16)

The OAuth consent screen names the app "Catchment Mirror", links the
operator's homepage and privacy policy, and lists the data scopes
the connect flow requests (`gmail.readonly`, and `calendar.readonly`
once the operator adds it to the consent screen — a deployment
step). The connect flow's confirmation page states, per feed, what
will be cached and for how long, and asks whether the account is
shared — before anything syncs.
