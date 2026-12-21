# ADR 0003: Transparent prioritisation model

- **Status:** accepted
- **Date:** 2026-11-27

## Context

Owners need to know what to fix first. CVSS alone ignores whether a weakness is being exploited and
what the asset controls (R4.3). SSVC frames the decision with four questions: Is it exploited? Is it
exposed? Can it be automated? What is the human impact? (R4.4, R4.5). SSVC's published decision
tables are licensed for non-commercial use (CC BY-NC 4.0), which is incompatible with this project's
Apache-2.0 licence, so they are not embedded.

## Decision

Use an original, additive model informed by the SSVC decision points:

| Input | Values (points) |
|-------|-----------------|
| Exploitation evidence | none (0), public (1), active (2) |
| Exposure | controlled (0), open (1) |
| Automatable | no (0), yes (1) |
| Human impact | low (0), medium (1), high (2), very high (3) |

The score is the sum, from 0 to 7:
- **Immediate**: 6 or more, *or* active exploitation with open exposure and high or very high impact.
- **Urgent**: 4–5.
- **Planned**: 2–3, and any active-exploitation finding that would otherwise score lower.
- **Monitor**: 0–1.

Recommended response windows (3, 14 and 60 days) borrow three numbers of CISA's BOD 26-04. They
do not reproduce its table, which decides by exposure, KEV, automation and technical impact, and
adds a forensic triage. EPSS orders findings within a priority but never changes the priority.

Exploitation is *active* when the fingerprint cites in-the-wild abuse or a related CVE is in KEV.
Human impact starts from the fingerprint baseline, goes up one level for life-safety sectors, and the
owner's asset criticality overrides it.

## Consequences

- The model is monotonic: more evidence or more impact never lowers the priority. A test checks this
  over all 48 input combinations.
- Every finding stores its inputs and the rule that fired, so the user interface can explain every
  priority.
- It is simpler than SSVC and not equivalent to it; the documentation says so.

## Amendment (2026-12-01): exposure chains and the breakdown

Scoring each finding alone misses chains: an administration panel next to an exploited flaw on the
same host, or remote access next to a building controller, is worse than either one. Combination
rules now raise priorities after the score is computed:

- The rules are data, in `knowledge/combinations.yaml`, validated strictly at start-up and in CI
  like the fingerprints (ADR 0004). Each names its conditions, how far it raises ("to" a minimum
  priority, or "by" a number of levels) and its evidence.
- A rule only raises, never past Immediate, and when several match, the highest result wins:
  they do not add up. The model stays monotonic.
- Each finding keeps the priority it had on its own (`base_priority`) and the rules that matched,
  with the findings they combined it with, so its page shows the chain in plain language. A chain
  that is broken (a finding fixed or accepted) stops raising the others.
- Every decision stores the points of each input and what KEV added, and EPSS is shown as what it
  is: the order within a priority, never points.
- One order everywhere: priority, then EPSS, then score, then the oldest, then the database id.

## Amendment (2026-12-20): more sources, the same model

- *Active* now also means a flaw of the service itself that ENISA's EU KEV lists, or that CISA's
  analysts mark as attacked in the CVE record; *public* also means that they know a public example.
  The level is the strongest evidence; sources that agree do not add up (D24.1).
- An organization may follow the table of BOD 26-04 for problems with a known flaw, and set 24, 48
  or 72 hours for what is open to the internet and attackers already use. Both change deadlines
  only, never the priority (D24.3, D24.4).
