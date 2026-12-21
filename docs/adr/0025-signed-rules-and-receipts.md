# ADR 0025: A signing key, signed rules of engagement and receipts of fixes

- **Status:** accepted
- **Date:** 2026-12-20

## Context

The rules of engagement were "signed" by a name and a date in a row of the database: whoever could
write to the database could raise the level or widen the hours, and the egress guard would obey. The
activity record is a hash chain (ADR 0008), but the list of connections of each test was outside it.
And "we fixed it" still travelled to insurers and customers as a screenshot. The research is R40 in
[research.md](../research.md).

## Decision

### One key

- The platform has one Ed25519 key in use. The first signature makes it.
- Its private part is in the database, encrypted with a key derived from `DJANGO_SECRET_KEY`, as the
  secrets of the second step are (`core/sealing.py`). A key file would be one more thing for a small
  organization to create, protect and back up, and the application would read it all the same.
- A row counts as a key of the platform only if it opens with that secret. A public key written
  straight into the database is never trusted.
- `manage.py signing_key --new` replaces it: the old private part is erased, and what it signed stays
  good. `--leaked` also stops trusting everything the old one signed.
- There is one algorithm, and no field of a file or a row chooses it (R40.4). The type of what is
  signed goes in front of it (DSSE, R40.1), so a signature of the rules is never one of a receipt.

### Rules of engagement

- Accepting the rules on the page signs their canonical content, with the organization, the scope and
  its value. The guard checks it before each connection. If it does not match, nothing is sent, the
  refusal is logged with its reason, and an administrator must read the rules and sign again.
- The second administrator's approval of level 3 has a signature of its own over that of the rules.
- Rules signed before this version keep working: the migration signs them once, as they are. The
  printed rules say from which day a change would show. After the migration there is no exception for
  unsigned rows, because erasing a signature would be the way to use it.

### Connections

When a run ends, the SHA-256 of every row of its probe log, refusals included, goes into the
organization's chain as `testing.connections_sealed`. The page of the run says whether the list is
still the same. The first event counts, so a second one cannot cover a change.

### Receipts

- A receipt is a DSSE envelope with one signature over a small JSON document. The bytes that were
  checked are the bytes that are read, so nothing has to be written in a canonical form again.
- It is made only by an administrator, only for a TCP service that a retest found fixed. The proof
  comes from the activity record and the sealed list of connections, not from the finding's row, and
  the whole chain is verified first.
- It keeps what a test saw apart from what a person said, and states its limits: that day, that
  problem, that system, no guarantee.
- It does not say which system it is unless someone ticks a box that explains it. For the same reason
  it leaves out the fingerprint of the connections: with the date in hand, anyone could try every
  address until one matched. It has the hash of the event in the activity record instead, which
  covers a value nobody outside knows.
- Anyone checks it: on a public page, with `manage.py verify_receipt`, or with one file that needs
  only Python and `cryptography` (`receipts/check_receipt.py`). The platform runs that same file.
- When the problem comes back, the receipt's page inside the platform says "do not use". The public
  page does not, and says that it cannot tell: otherwise a stranger with an old file could ask us
  whether the door is open again.

## Limits and alternatives

- Whoever controls the server, or has both the database and `DJANGO_SECRET_KEY`, can sign anything.
  The signature stops someone with the database alone, and changes made after a file was handed out.
- Putting back an older copy of a whole row, with its own valid signature, is not noticed by the
  signature. The activity record has the date of each signing.
- The date is the platform's own. A trusted clock, a public log or a blockchain would need an outside
  service, and would tell it that something was signed.
- An in-toto statement (R40.2) needs the digest of a file as its subject. A closed port has none.
- One key per organization would let each be replaced alone. One is enough while one operator runs
  the platform, and the receipt names the organization.
- No list of withdrawn receipts is published. The receipt says to look at its date.
