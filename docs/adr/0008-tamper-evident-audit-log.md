# ADR 0008: Tamper-evident audit log and evidence packs

- **Status:** accepted
- **Date:** 2026-12-01

## Context

The audit log is the record of who verified a scope, accepted a risk, approved a notice or ran a
test. It was append-only in the admin interface, but anyone with access to the database could
edit, delete or reorder an event without leaving a trace. Auditors asking for evidence of NIST CSF
2.0 outcomes and CIS Controls v8 controls also had to assemble it from several exports, with
nothing to show that the files were complete and unchanged.

## Decision

1. **One hash chain per organization**, and one for the platform. Each event stores its position
   (`sequence`), the hash of the event before it (`previous_hash`) and the SHA-256 of its own
   canonical content (`hash`): position, time, action, actor, target, address, details and the
   previous hash, serialised as sorted JSON. The hash is computed from what the database returns
   after the write, so SQLite and PostgreSQL verify the same way. The organization and the actor
   are hashed as they were (`chain`, `actor_ref`), so deleting a user or an organization does not
   break the chain.
2. **A head per chain** (`AuditChainHead`) holds the newest position and hash. Appends lock it, so
   a chain never forks, and the deletion of the newest events is noticed.
3. **Verification** walks a chain in order and names the first event that fails: changed (its hash
   no longer matches), missing (a gap in the positions), reordered or inserted (the link to the
   previous hash is wrong), or the newest ones gone (the head is ahead).
   `manage.py verify_audit_chain` checks every chain and exits with an error if one is broken; the
   *Audit log* page shows the organization's chain as intact or where it broke.
4. **Retention keeps the chain verifiable.** The daily purge deletes the oldest events of a chain,
   up to the last one past the retention period, and appends an `audit.anchor` event recording the
   last deleted position and its hash. Verification starts from that anchor. Deleting old events
   any other way breaks the chain.
5. **Evidence packs.** One ZIP per organization: the report (HTML and JSON), the findings and posture
   checks (CSV), one file per CSF 2.0 subcategory and per CIS control listing every piece of
   evidence for and against it, the verification of the audit chain, a `manifest.json` with the
   SHA-256 and size of every file and the chain's head, and `SHA256SUMS` for `sha256sum -c`. Only
   the standard library is used (`hashlib`, `json`, `zipfile`).

## Limits and alternatives

- A hash chain without a secret detects changes by anyone who cannot rewrite every later event and
  the head. Someone who can rewrite the whole table can recompute it. That is why the head leaves
  the database: it is shown on the page and written into every evidence pack, and a pack handed to
  an auditor fixes the history up to that point.
- **HMAC with a server key** would stop that recomputation only while the key stays secret, and the
  key would sit next to the database it protects. Rejected for now; publishing the head is simpler
  and verifiable by anyone.
- **Signing each event or anchoring heads in an external service** (a transparency log, a
  timestamping authority) gives stronger guarantees but needs a dependency or a third party. It
  remains an option for deployments that need it.
- **Write-once storage** (a database role without UPDATE or DELETE, or WORM storage) complements
  this design at the operator's side and is recommended in production.

## Consequences

- Every audit write takes a row lock on its chain's head: writes to one organization's log are
  serialized. SQLite (development and tests) reports a concurrent writer as locked; a write outside a
  larger transaction retries for up to a second, and the syslog receiver handles messages one at a
  time.
- Existing events were chained by a migration, in the order they were written.
- The hash format is versioned (`"v": 1` in the hashed content); a new format needs a new version.
- Since [ADR 0025](0025-signed-rules-and-receipts.md) the chain also holds the hash of the connections of each
  test, and the platform has a signing key.
