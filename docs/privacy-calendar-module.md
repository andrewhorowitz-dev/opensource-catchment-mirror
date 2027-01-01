# Module data-handling statement — Calendar module (Phase 2)

This is the §16 privacy deliverable for the calendar module: the
statement a host's privacy policy incorporates for this module's
data handling. It describes the mechanism as designed in spec
§3.2; each host remains responsible for its own policy page and
its own verification.

**Status (updated Dec 12, 2026).** The permission step was
pulled forward at Andrew's direction: the collector's connect
flow requests the calendar scope now (§14.4), ahead of the
module wiring. The module itself is now built and wired into
the collector (Phase 2): per-calendar sync state, push channels,
the gated pull, retention, and the reader API all run through
the same machinery as mail. No calendar data is cached until
the updated Worker is deployed AND the operator has switched
the calendar feed on (the CM_CALENDAR_STATE variable, §19) —
and an account's data is cached only while that account's own
granted consent includes the calendar scope. The switch is
sequenced after the operator console steps (Calendar API
enabled; scope added to the consent screen) and the fresh
consent each connected account already granted (Dec 1, 2026).

**Per-account disablement (Dec 15, 2026).** Enablement is also
per-account: the operator's CM_ACCOUNT_FEEDS configuration
(§19) can switch a single account's calendar feed off while
the deployment-wide feed stays on, and the switch is
narrowing-only — it can never enable a feed the global switch
or the account's own consent leaves off. In this deployment,
calendar collection is disabled altogether for
andrewhorowitz3@gmail.com and andrew@andrewlabresearchstudio.com —
accounts that hold no calendars of their own: no calendar data
is collected from them, while their mail collection under the
mail module statement is unaffected. fourpshot@gmail.com
remains calendar-enabled.

**Per-account include lists (Dec 27, 2026).** Where the
operator configures an include list for an account
(CM_ACCOUNT_CALENDAR_INCLUDES, §19), collection from that
account is limited to the listed calendars: a calendar the
list does not name is not collected, however it appears on
the account, and a calendar newly appearing on the account
is not collected unless the operator adds it to the list.
In this deployment, fourpshot@gmail.com's list names its
Primary, Alexis, Bailey, Maybes, Molly, Family, and Logistics
calendars only; the other two accounts are named with empty
lists, so no calendar data is collected from them under this
rule either.

## What is cached

For each connected Google account with the calendar feed enabled,
the collector caches events from the account's **primary calendar
plus any additional calendars the operator has configured by ID**
— never a sweep of every calendar the account can see — as
delivered by the Google Calendar API under the read-only scope
`https://www.googleapis.com/auth/calendar.readonly`:

- Event titles, descriptions, start/end times, locations,
  attendee email addresses, recurrence rules, and event status.
- Per-calendar sync cursors (`syncToken`) and notification-channel
  registrations (including the highest notification sequence
  number processed per channel, kept only so a redelivered
  notification is recognized and dropped instead of processed
  twice), and per-account health signals (last
  successful/failed sync times, consecutive failure counts, and
  stream counters — per feed, streams served, how each ended, and
  followers open; counts only, never client identities, token
  material, or content).
- OAuth refresh tokens, **envelope-encrypted** (per-tenant data
  key wrapped by an operator-held key-encryption key); only
  ciphertext is stored. Access tokens are minted in memory and
  never stored. (The same token serves every feed the account has
  consented to; custody is the mail module statement's custody.)
- An audit record of binds, rejections, revocations, purges, and
  re-baselines. Audit records contain identifiers and timestamps,
  never event content and never tokens.

The module never writes to Google Calendar: the scope is
read-only and no write path exists.

Kid-related calendar content (the Kids calendar, per-kid mirrors,
any event naming the account holder's children) is the named
sensitivity class of spec §13.3: shortest retention in the cache,
excluded from any tenant-facing surface, and purged when source
access is revoked or the source item is deleted.

## Where it is stored, and by whom

- **Cloudflare** — the collector Worker and per-account Durable
  Objects. Each account's Object holds a complete mirror of that
  account's cached items, plus cursors and health signals.
- **Google Cloud / Firestore** — the durable cache, token
  ciphertext, registry, audit log, and reader-key hashes, in the
  operator's own dedicated project, `(default)` database, `nam5`
  multi-region.
- Every cached item is written to both stores together (Firestore
  first, then the account Object's mirror, in the same operation),
  and every read is served from the Durable Object mirror alone.
  Firestore is read only by the operator's rebuild command, which
  re-establishes a mirror and verifies it against the durable
  store; no reader or routine process reads Firestore.
- Ingestion and reading use **separate service accounts**
  (writer: `roles/datastore.user`; reader: `roles/datastore.viewer`).
  Reader applications never touch Firestore; they use the reader
  API with per-tenant, revocable, hash-stored keys.

## Retention

Retention is module configuration (§13.1). Calendar carries
no §13.2 system-max ceiling (the one-week entry was removed on
Dec 12, 2026 — it was the module default, never a ruled
ceiling). This deployment configures 30 days: cached events
are **trimmed once they are more than 30 days past their
end** (`CM_CALENDAR_RETENTION_DAYS`, in days; where a host
declares nothing, the module default is one week).
Cancelled-event tombstones (below) trim on the same schedule.
(Mail's 30-day rule is the same length but measured from the
message's arrival; calendar's runs from the event's end.)

## Deletion and revocation (§9)

- Modifying an event in Google Calendar updates the cached copy
  on the next sync (sync-token delta propagation, verified by
  reconciliation). Deleting (cancelling) an event replaces the
  cached copy with a **content-free tombstone** — event ID,
  calendar ID, status, and timestamps only; no title,
  description, location, or attendees survive — so the deletion
  is recorded and reader apps stop serving the event, and the
  tombstone itself is trimmed on the retention schedule above.
  A calendar being unshared triggers a purge of that calendar's
  cached events.
- Revoking access — in the collector or at Google — freezes the
  account immediately: nothing new is ingested. The stored refresh
  token is destroyed, and the cached data is purged as
  lowest-priority background work. A dead refresh token
  (revocation at Google) triggers the same freeze-and-purge path
  automatically.
- Destroying a tenant's key material crypto-shreds its token
  ciphertext.

## Limited Use conformance

The collector's use of data obtained through Google APIs adheres
to the Google API Services User Data Policy, including the
Limited Use requirements: Google Calendar data is used only to
provide the caching/sync features described here, is not
transferred to any third party except the storage providers
named above as necessary to operate the service, is not used for
advertising, and is not read by humans except with the account
holder's consent, for security investigation, or as required by
law.

## Consent surface (reviewed in this pass, §16)

The OAuth consent screen names the app "Catchment Mirror", links
the operator's homepage and privacy policy, and lists
`calendar.readonly` among its data scopes once the operator adds
it (a deployment step). The connect flow's confirmation page
states, per feed — calendar included — what will be cached and
for how long, notes that calendar caching starts when the feed is
enabled for the account, and asks whether the account is shared —
before anything syncs.

---

## Website disclosure addition — DRAFT for review, not published

The block below is the proposed addition to the Catchment Mirror
section of the operator's published privacy page. Per §16 it is
published in the same pass as the Phase 2 deployment — when
calendar collection begins — not before. It has **not** been
published by the change that introduced this file.

> **Calendar.** With your permission (the Google Calendar
> read-only scope), Catchment Mirror also mirrors calendar
> events from connected accounts — from the primary calendar
> and any additional calendars the operator has configured —
> including event titles, descriptions, times, locations, and
> attendee email addresses, into the same cache, so reader
> apps can read the cache instead of Google Calendar.
> Catchment Mirror never changes anything in your Google
> Calendar. Cached events are kept until 30 days after the
> event has ended, and then trimmed. Deleting an event in
> Google Calendar replaces the cached copy with a content-free
> record of the deletion (no title or details), which is
> trimmed on the same schedule, and revoking access freezes
> the account at once and purges the cached calendar data and
> the stored token. Calendar data is used only to provide
> these caching and sync features; it is not sold, not used
> for advertising, and not transferred to third parties other
> than the storage providers named above, as necessary to
> operate the service. Catchment Mirror's use of information
> received from Google APIs adheres to the Google API Services
> User Data Policy, including the Limited Use requirements.
