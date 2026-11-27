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

Recommended response windows (3, 14 and 60 days) reuse the buckets of CISA's BOD 26-04 remediation
timelines. EPSS orders findings within a priority but never changes the priority.

Exploitation is *active* when the fingerprint cites in-the-wild abuse or a related CVE is in KEV.
Human impact starts from the fingerprint baseline, goes up one level for life-safety sectors, and the
owner's asset criticality overrides it.

## Consequences

- The model is monotonic: more evidence or more impact never lowers the priority. A test checks this
  over all 48 input combinations.
- Every finding stores its inputs and the rule that fired, so the user interface can explain every
  priority.
- It is simpler than SSVC and not equivalent to it; the documentation says so.
