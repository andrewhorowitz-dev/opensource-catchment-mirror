# catchment-mirror
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/andrewdhorowitz-dev/opensource-catchment-mirror/badge)](https://scorecard.dev/viewer/?uri=github.com/andrewdhorowitz-dev/opensource-catchment-mirror) [![CI](https://github.com/andrewdhorowitz-dev/opensource-catchment-mirror/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewdhorowitz-dev/opensource-catchment-mirror/actions/workflows/ci.yml) [![License](https://img.shields.io/github/license/andrewdhorowitz-dev/opensource-catchment-mirror)](LICENSE) [![Scorecard](https://github.com/andrewdhorowitz-dev/opensource-catchment-mirror/actions/workflows/scorecard.yml/badge.svg)](https://github.com/andrewdhorowitz-dev/opensource-catchment-mirror/actions/workflows/scorecard.yml)

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-catchment-mirror.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-catchment-mirror?ref=badge_shield)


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
- **Retention enforced in the common code, configured per module** —
  defaults: mail 30 days, completed tasks 3 days, calendar events a
  week past their end, notes 30 days unmodified. The mail retention —
  30 days — was ruled by Andrew on Dec 11, 2026 (superseding his
  Nov 30, 2026 3-day ruling, which had resolved the spec's open
  question at §13.2/§20.1); it ships as configuration via the
  CM_MAIL_RETENTION_DAYS variable with the 30-day default — see
  `src/core/retention.ts`.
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

Phase 0 (core mechanisms) and Phase 1 (the mail collector: OAuth
connect flow, envelope-encrypted token custody, Gmail watch/history
ingestion, the Firestore store, the reader API, the health surface,
and the first reader adapter — the daily digest, built but not cut
over) are built. Deployment is a separate, operator-run step:
the operator's runbook and deployment values are kept with the
operator, outside this repo. The module's
data-handling statement is [docs/privacy-module.md](docs/privacy-module.md);
the breach-response note is [docs/breach-response.md](docs/breach-response.md).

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
  in-memory implementation for tests and the Firestore REST
  implementation (`firestore-rest.ts`) used by the collector host.
- `src/auth/` — OAuth connect flow, invite codes, audit log, and the
  envelope-encrypted token vault.
- `src/google/` — the Gmail REST client and the Pub/Sub OIDC verifier.
- `src/host/` — the collector Worker: configuration, per-account
  engine, push webhook, reader API, health surface, work queue.
- `src/readers/` — reader adapters (the daily digest is the first).
- `tools/` — operator tooling (the worksheet Step 9 verification
  harness).
- `test/` — unit tests mirroring the pure logic, plus integration
  tests layering the host components with fakes at every boundary.

## Development

```sh
npm ci
npm run typecheck
npm test
```

## License

MIT (see LICENSE). Copyright (c) 2026 Andrew Horowitz. The license was
aligned across the collector repos on Dec 1, 2026; this repository
stays private, and publication remains a separate decision (spec §18).


[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-catchment-mirror.svg?type=large)](https://app.fossa.com/projects/git%2Bgithub.com%2Fandrewhorowitz-dev%2Fopensource-catchment-mirror?ref=badge_large)

FOSSA verification: checks confirmed live 2026-12-08.
