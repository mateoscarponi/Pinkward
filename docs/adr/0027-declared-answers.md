# ADR 0027: What a person declares is kept apart from what was checked

- **Status:** accepted
- **Date:** 2026-12-20

## Context

Insurers and customers ask questions that nobody can answer from outside: a second step for mail,
backups that survive an attack, a plan for the worst day. They also run their own scans (R48.5), so
an answer that mixes what was seen with what somebody believes is found out, and the person who
signed the form pays for it. The research is R48 in [research.md](../research.md).

## Decision

### A record of its own

`insurance.Declaration` holds one answer per organization and question: yes, partly, no or not
known, a short note, who said it, when, and until when it counts, a year at most. The ten questions
are a closed list in `insurance/questions.py`, in our own words.

- Only an administrator of the organization answers. A consultant's grant is never an
  administrator's (ADR 0019), so a consultant cannot answer for a client.
- The person ticks that they can speak for the organization. Their name and the date are shown next
  to the answer, with the sentence that they stand behind it and the platform does not.
- A "partly" must say which part is missing.
- After its date, an answer counts as no answer, and the page says who gave it and that it expired.
  "Not known" is no answer either.
- Every answer goes in the audit log, without the note.

### It proves nothing else

A declaration is not evidence in `reports/services.py`: it never makes a control of a framework
*supported*, never closes a finding and never moves the score.

### Three states, never mixed in one row

| State | When |
|-------|------|
| **Verified** | The platform looked, with the scope and the date. A problem it saw is enough. That nothing was seen counts only if every proven network, domain or name was looked at lately: 90 days for networks, 30 for settings |
| **Declared** | A person said so, and the answer has not expired |
| **Not checked** | Anything else, with the reason |

For some questions a clean look proves nothing: the platform recognises many sign-in pages and
flaws, not all of them. Those rows stay *Not checked* when nothing is seen, and say why.

A problem whose risk was accepted is still open, so it is counted and named as accepted. There is no
score, and no row says that the organization is compliant or can be insured.

## Consequences

- The answers of the vendor register (ADR 0018), also written by people, still count for the
  controls about vendors, as before: each control says that it counts only the register. The new
  page does not show them as verified.
- The evidence pack carries the page as `insurance.json`, covered by the hashes of its manifest, so a
  reader can tell whether *Declared* was changed to *Verified* after it was handed out.
- An insurer's own scan can see something else, from another place or on a system that is not yours.
  The page says what to do then.
