# Breach-response note — token custody (§14.1)

A written note, part of the build deliverables: who is notified, in
what order, within what window, if the collector's token custody or
cache is compromised.

## Scope of a breach

The crown jewels are the refresh tokens (stored only as envelope
ciphertext) and the key-encryption key (an operator-side Worker
secret, never in Firestore). A compromise of Firestore alone exposes
ciphertext and cached mail content; a compromise of the KEK together
with the ciphertext exposes the tokens themselves.

## Response sequence

1. **Freeze first (immediate, before investigation).** Set the
   ingestion epoch switch off (`CM_INGESTION_ENABLED=false`) and
   redeploy: reads refuse as SOMETHING_WORSE and no new data is
   ingested. Freeze every affected account at the Durable Object
   (`/revoke` path) — freezing never deletes evidence.
2. **Rotate and revoke (within hours).** Rotate the KEK secret and
   re-wrap or destroy tenant DEKs; destroy affected tenants' key
   material (crypto-shred). Revoke the OAuth client's grants for
   affected accounts at Google; where token exposure is confirmed or
   cannot be ruled out, rotate the OAuth client secret and the
   service-account keys.
3. **Notify the operator (same day).** The operator is the first and,
   in the current private deployment, only tenant: notification is
   same-day, in person, with the affected accounts, the exposure
   class (ciphertext only vs. tokens), and the actions taken.
4. **Notify affected account holders (within 72 hours of
   confirmation).** If a future tenant's accounts are affected, that
   tenant is notified within 72 hours of the breach being confirmed,
   with what data was exposed and what was done. Where the law of the
   tenant's jurisdiction sets a shorter window, the shorter window
   governs.
5. **Purge and rebuild.** Purge affected caches (tier-3 purge path),
   re-baseline from Google after re-consent, and record the incident
   in the audit log (identifiers and timestamps only).
6. **Post-incident review.** A written review lands with the incident
   record: cause, blast radius, which controls held, and the fixes —
   each fix becoming a tracked task, per the standing concern-capture
   rule.

## Standing controls that bound a breach

- Per-tenant DEKs: one tenant's key compromise exposes no other
  tenant's tokens.
- Split service accounts: the external reader path (Worker reader
  lookups and the reader API) runs on the viewer service account and
  cannot write; the push identity holds no roles at all. (The
  per-account Durable Object's internal read service runs under the
  ingest identity — a tracked hardening item, not a property this
  note claims.)
- Tokens never appear in logs, error messages, health output, or
  queue payloads — so log compromise is not token compromise.
- Reader keys are stored as hashes and are revocable per key.
