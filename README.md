# catchment-mirror

A common, reused sync subsystem that keeps a cache of a connected Google
account's data current — mail, calendar, tasks, and notes — so that reader
apps and jobs consume the cache instead of each polling Google on their own.

It is built from:

- **Per-feed sync modules** (`src/feeds/`) — one per Google data class,
  imported individually by each host, so a host carries only the scopes of
  the feeds it uses.
- **A Durable Object coordinator per tenant-account** (`src/core/`) — a
  single-writer layer that serializes syncs, holds the sync cursors and a
  hot cache, and owns the hourly reconciliation wake-up (jittered ±5
  minutes, so instances never wake in lockstep).
- **A freshness contract** — freshness is computed from live health
  signals, never assumed from a fixed TTL. A feed that is not fresh reads
  as *unknown*, never as "all quiet."
- **A read contract** — every read is served from the cache; a timeout
  resolves to one of two distinguishable errors, `WORK_IN_PROGRESS`
  (retry soon) or `SOMETHING_WORSE` (retry later). An empty answer
  dressed as data is impossible by contract.
- **Retention ceilings enforced in the common code** — mail 3 days,
  completed tasks 3 days, calendar events a week past their end, notes
  30 days unmodified. A host may configure lower limits, never higher.
- **Deletion and modification propagation for every data class**, and
  revocation semantics on top: on revocation a notice issues, the
  account freezes at once — nothing new, no updates — except deletions,
  which always continue. The purge itself is the lowest-priority work in
  the queue, behind active users' work and new-user backfill, and bulk
  bursts are chunked so they can never starve ordinary work.

The design document is [docs/spec-v2.md](docs/spec-v2.md).

## Status

Designed to be multi-tenant; **currently in private use** by its author.
This repository is private during the build phases. Publication as an
open-source package is a separate, later decision, gated on a security
pass (see spec §18–§19).

## Code, not compliance

This package is the sync *mechanism* only. It contains no credentials,
no tenant configuration, and no deployment wiring. **Anyone who deploys
it needs their own Google OAuth client and their own verification** for
the scopes they request — importing this code shares no compliance
status with anyone. Clients of a deployment hold no keys beyond their
Google OAuth consent; account identity is keyed by the Google `sub` ID.

## Layout

- `src/core/` — coordinator, read contract, freshness, retention,
  queue tiers and burst chunking, jitter.
- `src/feeds/` — `mail/` (Phase 1), `calendar/`, `tasks/`, `notes/`
  (interfaces and module mechanics for the later phases).
- `src/store/` — the tenant-scoped durable-store interface, with an
  in-memory implementation for tests. The Firestore implementation is
  deployment wiring and lands with Phase 1.
- `test/` — unit tests mirroring the pure logic.

## Development

```sh
npm ci
npm run typecheck
npm test
```

## License

No license file yet. Licensing is a publication-phase decision (spec
§18) and will be chosen when — and if — the package is published.
Until then, all rights are reserved by the author.
