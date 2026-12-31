# Gatekeeper service

The fleet's shared authentication machinery — device enrollment
with Android key attestation, challenge/response, check-in
verdicts on master freshness, the global-password bypass, the
owner faces, and owner tickets — running as its own Worker.

Extracted from `services-fleet-hooks` (fleet-hooks breakup
Step 1, Dec 31, 2026). The extraction moved code only, not data:
the gate store is the same Cloud SQL `gk_documents` table,
reached through the same `GK_HYPERDRIVE` config re-bound here,
and the Firestore faces use the same google-bridge path
(gb-firebase / gb-integrity). Caller URLs never changed:
`hooks.andrewlabresearchstudio.com/gatekeeper/*` and
`/owner-ticket*` route to this Worker, and fleet-hooks' Home
Helper / Bridge enrollment legs reach the device collection
through the `GATEKEEPER` service binding
(`POST /internal/device-candidates`, token-gated, fail-closed).

Layout:

- `worker.js` — the Worker. Its sections are verbatim copies of
  the fleet-hooks receiver sections (markers preserved) so the
  test suites below drive the exact deployed code; the header
  comment records the bindings, their deposit homes, and the
  two Andrew-owned deposits (signer SA, owner token).
- `tests/` — the receiver gatekeeper suites (plain node, take
  the worker path as argv): `gatekeeper_test.mjs`,
  `gatekeeper_sql_store_test.mjs`, `owner_ticket_test.mjs`,
  `pairing_ticket_test.mjs`.
- `deploy/deploy_gatekeeper.py` — the deploy: Cloudflare API
  PUT with full-binding preservation, binding-name-set and
  deployed-bytes read-back assertions. Secret values enter only
  through the deploy environment; nothing secret lives in this
  repo.
- `wrangler.toml` — the intended shape, for operators.

Run the suites:

```sh
for t in gatekeeper/tests/*.mjs; do node "$t" gatekeeper/worker.js; done
```
