# ADR 0026: Files of other tools

- **Status:** accepted
- **Date:** 2026-12-20
- **Builds on:** [ADR 0001](0001-owner-verified-access.md), [ADR 0014](0014-cloud-connector.md)
- **Research:** sections 41, 42 and 43 of [research.md](../research.md)

## Context

Many small organizations already have results of good free tools, or a provider who sends them. The
results stay in files nobody follows. Reading them directly from a cloud or a code host would mean
keeping a credential for each one, and a stolen Pinkward would then open all of them.

A file is not proof, though. Anybody can write one, about anybody, and scanners are sometimes wrong.
Their files are also dangerous to keep: they hold requests, answers, settings and even passwords.

## Decision

Pinkward reads **files the owner uploads**. It keeps no credential, registers no application and
calls no cloud or code host for this.

1. **Nothing is accepted on the word of the file.** A service or a name must be inside a verified
   scope. A result about a cloud account must be about an account that is here, and one about an
   office suite about a verified domain. The rest is counted and never stored.
2. **A list of what is kept, not of what is dropped.** Each reader takes a few named fields. New
   fields of a newer version are ignored, so they cannot leak in.
3. **"Reported by a tool" is never "verified".** The change type `reported-by-tool` has one finding
   per tool and check on each asset. A retest of ours is refused, because a closed port says nothing
   about what the other tool looked at. It closes when a newer file says that the check passes, or
   no longer lists it in a file the owner calls complete. `verified_fixed_at` stays empty.
4. **The same file twice changes nothing**, and an older file never reopens or closes anything.
5. **Priority stays ours.** The severity of the tool does not enter the score. A tool that calls it
   critical or high raises it to Urgent through a visible rule (`tool-calls-it-serious`), and a flaw
   that attackers use raises it as always.

6. **Azure and Google Cloud are read from lists** that the providers' own read-only commands print
   (`cloud/files.py`, `cloud/providers/azure.py`, `google.py`). They become the same `Snapshot` as
   AWS (ADR 0014), so the analysis, the inventory and the findings are shared. Nobody can prove here
   that a subscription is theirs, so an administrator declares it, with a line in the activity
   record. Like everything a cloud account reports, its addresses are never tested or looked up
   without a verified scope. A missing list is *not known* and closes nothing. What a newer list
   closes is not *verified fixed*.
7. **Keys left in code have their own page** (`reposecrets/`), because a repository has no proof of
   ownership here. Only the place of each key is kept.

## Consequences

- Somebody has to run the tool and upload the file again. The pages give the exact command.
- What the file does not cover is not known, and the page says so.
- A format can change. Each reader names the version it was checked with, and refuses a file it does
  not recognise with a plain message.
- Not done: Greenbone and Nessus files, whose terms on the texts of their checks we did not verify,
  and keeping results about scopes that are not verified yet.
