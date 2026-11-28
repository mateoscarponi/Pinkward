# Impact analysis: how this tool should make the ecosystem safer

> **Update 2026-11-28.** The project now serves any organization and adds owner-authorized active
> testing ([ADR 0006](adr/0006-owner-authorized-active-validation.md)). Section 12 extends this
> analysis to those changes; the original sections below still apply to industrial, building and
> medical systems, which remain the highest-harm part of the surface.

"Defensive" is not enough. A tool that shows exposed industrial devices can help an attacker as
easily as a defender. This document reasons through who is affected, which harms matter, how the
tool is supposed to reduce them, and how each feature avoids becoming an attacker's shortcut.
The conclusions decide what gets built and in what order.

References such as `R2.1` point to [`research.md`](research.md).

---

## 1. Who is affected

| Actor | What they lose today | What they need | What they cannot afford |
|-------|----------------------|----------------|-------------------------|
| Small operators: rural water utilities, municipalities, fuel retailers, building managers, clinics | Service outages, physical damage, regulatory exposure, and the cost of manual operations after an incident (R2.1, R2.2, R1.6) | To know which of their devices are reachable from the internet, and exactly what to do about it, in plain language | Commercial attack-surface or OT-security platforms; a security team; consultants for routine questions |
| People who depend on those services | Safe drinking water, heating, power, fuel safety, health care (R2.6, R2.8) | Operators who act before an incident | Any direct influence on the operator |
| National and sector CERTs, especially outside the US | Capacity: they receive daily exposure data (R3.4) but lack the people to triage, find owners, notify and follow up | A workflow that turns feeds into prioritised, deliverable notices and measures the outcome | Building custom tooling; US-only government services (R10.8) |
| Vendors and integrators | Reputation and, from 2027, regulatory liability under the CRA (R9.6) | Evidence of how their products are deployed insecurely in the field | Running their own Internet-wide measurement |
| Researchers, students and educators | Access to realistic data and to a safe place to practise | Open, privacy-preserving aggregates and a lab that touches no real device | Legal risk from experimenting on real systems (R9.1) |
| The open-source security community | Fragmented, duplicated knowledge about OT protocols | A reusable, reviewable knowledge base | Maintaining yet another closed dataset |
| Small and medium companies without a security team | Ransomware and data breaches that start at an exposed gateway, database or administration page (R11.1, R11.2) | To see their whole internet-facing surface from their domain in minutes, and to know it is fixed | Commercial attack-surface platforms and penetration tests every quarter |
| Managed security providers (MSSPs) and IT providers | Time spent on manual checks for every client | Repeatable, evidenced tests limited to what each client has proven it owns | Legal risk of testing a system the client does not own |
| **Attackers** | Nothing today: search engines and default passwords already give them targets (R2.4, R3.2) | Lists of exposed, weak devices, and working exploits | — |

The last row is the design constraint. Everything the tool does must help the rows above it
while giving the last row nothing it does not already have.

## 2. Harms to prevent, in order of severity

| Rank | Harm | Evidence | Severity | Scale |
|------|------|----------|----------|-------|
| 1 | Loss of life or injury: manipulated chemical dosing, disabled safety systems, loss of heating in winter | R2.6, R2.12, R1.6 | Catastrophic | Local, but whole communities |
| 2 | Environmental damage: fuel leaks or overfills hidden by manipulated tank gauges; wastewater discharge | R2.8, R2.9 | Severe, long-lasting | Local to regional |
| 3 | Loss of essential services: water, power, heating, health care | R2.1, R2.2, R2.6, R2.11 | Severe | Thousands of people per incident |
| 4 | Exposure of health data from medical imaging servers | R9.10 | Severe for individuals | Millions of records |
| 5 | Economic harm to small organisations: incident response, manual operation, fines | R1.6, R2.2 | Moderate to existential for small operators | Many small organisations |
| 6 | Harm caused by the tool itself: target lists, false accusations, privacy leaks, harassment of operators | Dual-use risk (section 5) | Depends on design | Potentially global |

Harm 6 is the one the project fully controls, so it is treated as non-negotiable.

## 3. Theory of change

Each chain reads: *if the tool does X, then actor Y can do Z, which reduces harm W*. Weak links are
named explicitly.

**Chain A: owner self-service.** If an operator can verify that they control a network or domain
and immediately see what the internet sees, *then* they can remove the exposure or change default
credentials without waiting for anyone, *which* closes the entry point used in R2.1, R2.2 and R2.8.
- *Weak link:* the operator may not know how to act. **Response:** every finding comes with
  ordered, plain-language steps based on R1.4, not a CVE dump.
- *Weak link:* the operator may never sign up. **Response:** Chain B reaches them through their
  CERT or provider.

**Chain B: CERT-coordinated notification.** If a CERT can load the data it already receives
(R3.4, R3.5), find the right contact (R5.2, R5.3) and send direct, specific notices, *then* more
owners act, *which* reduces exposure at country scale.
- *Weak link:* notifications have modest effects (6.8% for ICS in R10.1, with low reachability in
  R10.2). **Response:** detailed messages to direct contacts, which performed best in R10.1;
  reminders tied to remeasurement; and a self-service link so the recipient can verify the fix.
- *Weak link:* abuse contacts are often ISPs, not operators. **Response:** notices are written so
  that an ISP can forward them unchanged, and the CERT dashboard shows which contacts never respond.

**Chain C: defend what cannot be removed yet.** If an owner cannot take a device off the internet
this week, *then* they still get detection rules for their own sensors and guidance for decoys
inside their network, *which* turns a silent compromise into an early alert.
- *Weak link:* small operators often have no sensor. **Response:** firewall-log Sigma rules work
  without new hardware. Suricata/Zeek and Malcolm are optional (R7.2, R7.3).

**Chain D: measurement makes progress visible.** If time to remediation is measured per service and
published as privacy-preserving aggregates, *then* CERTs, regulators and researchers can see what
works, *which* improves notification practice and funding decisions over time (R10.3–R10.5).
- *Weak link:* metrics can be gamed or can re-identify organisations. **Response:** minimum group
  sizes, no IPs or names in public data, and documented definitions (section 8).

## 4. The dual-use test

For every capability: *how would an attacker use it?* If the answer is "it helps", the capability
is redesigned or dropped.

| Capability | How an attacker would try to use it | Design response | Residual risk |
|------------|-------------------------------------|-----------------|---------------|
| Exposure search | Run it against a country, sector or vendor to build a target list | **There is no search.** Collection only runs against verified scopes. Importers drop rows outside them before storage. | Someone can fork the code and remove the checks, but they gain nothing over the search engines they already use. The tool adds no offensive capability. |
| Ownership verification | Claim a victim's network | Proofs require control of DNS, reverse DNS, the HTTPS origin, or a CERT attestation by a second person. Challenges expire, and every attempt is audited. | A compromised DNS account could pass a proof, but then the attacker already controls the victim's infrastructure. |
| Fingerprint knowledge base | Use it as a list of targeting dorks | Entries describe how to **classify** data you already hold and how to fix it. There are no search queries, no exploit steps and no default-credential lists. | Port numbers are public facts (R1.9); listing them gives no uplift. |
| Vulnerability context (KEV/EPSS) | Pick the most exploitable victims | Shown only to the verified owner of the asset. Public statistics never combine vulnerability and location below the minimum group size. | None beyond public KEV/EPSS data. |
| Notices | Send fake notices to phish operators, or harass them | Two-person approval; recipients only from authoritative sources; fixed templates; the sender's identity and verification link always included; rate limits; audit log. | A malicious instance operator could abuse their own users; mitigated by open code and by recipients verifying the sender's identity. |
| Public statistics | Re-identify organisations, or find countries with weak sectors | Country × sector × category aggregates only, suppressed below k = 10, with no time series finer than a month. | Country-level weakness is already public (R3.6). |
| Detection rules | Learn which rules to evade | Rules use public, documented keywords (R7.1) and are generated for the owner's own address ranges. | Attackers can read Suricata docs anyway. Detection works best layered. |
| Decoy guidance | Fingerprint decoys to avoid them | Guidance emphasises customisation and internal placement, which is what fingerprinting research recommends (R6.4–R6.6). | Sophisticated actors may still detect low-interaction decoys. Decoys are a tripwire, not a wall. |
| Indicator export (STIX) | Burn defenders' observations | Exports only contain what the owner's own decoys observed, labelled with TLP (R5.6, R7.5). | Sharing decisions stay with the owner. |

## 5. A commons that grows with use

Three effects make the ecosystem better as more people use the tool:

1. **The knowledge base improves for everyone.** Each fingerprint links exposure → ATT&CK technique
   → mitigation → plain-language remediation → detection rules → decoy guidance → references. A
   contribution made for one utility immediately helps every other user. Entries are YAML, reviewed
   in pull requests and validated by tests.
2. **Every remediation reduces shared exposure.** Exposed devices are a shared problem: they feed
   botnets (R3.2) and give attackers footholds in critical infrastructure (R2.4). Each verified fix
   lowers the baseline that national statistics measure.
3. **Outcome data improves notification practice.** Measuring remediation time per channel, per
   sector and per message type turns notification from guesswork into evidence, extending R10.1–R10.5
   with data from regions they did not cover.

## 6. Access and education

- **Plain language first.** Findings explain what the device is, why exposure matters and what to do,
  before any CVE identifiers.
- **Training mode.** A synthetic dataset (documentation IP ranges only) lets students, new analysts
  and CERT trainees practise the whole defender workflow: verify, import, prioritise, remediate,
  notify, measure. No real device is involved and there is no legal risk (R9.1).
- **Free and self-hostable.** No paid data source is required. Shadowserver reports, the owner's own
  inventory and public KEV/EPSS data are enough.

## 7. Sustainability

- **Licence:** Apache-2.0, permissive with an explicit patent grant, so CERTs, governments and
  companies can adopt it (R10.9).
- **Low running cost:** one PostgreSQL database, one Valkey/Redis instance and one container image.
- **Open formats:** YAML knowledge base, CSV/JSON imports, STIX 2.1 exports, Suricata and Sigma rules.
  Nothing is locked into the platform.
- **Governance:** contribution guide, code of conduct, security policy and ethics policy from day one,
  plus reviewable decision records (`docs/adr/`).

## 8. How impact is measured

All metrics are computed inside each deployment. Public metrics are aggregates that respect a
minimum group size of 10.

| Metric | Definition | Visible to |
|--------|------------|------------|
| Open exposures | Findings on non-decoy assets whose service was seen in the latest observation | Owner |
| Time to remediation | From the first observation of an exposed service to the first observation without it, or to an owner-confirmed fix verified by a later observation | Owner; aggregated publicly |
| Remediation rate at 30 and 90 days | Share of findings remediated within 30 and 90 days of first observation | Owner; aggregated publicly |
| Notice outcomes | Share of notices acknowledged, and of noticed findings remediated within 30 days, by channel | CERT; aggregated publicly |
| Knowledge-base coverage | Number of fingerprints, and the share with remediation steps, detection rules and references | Public |

**First-year targets for a deployment** (to be validated with real users): 50% of verified-owner
findings with priority *Immediate* remediated within 30 days. For CERT-noticed findings, a remediation
rate at 30 days above the 6.8% baseline reported for ICS notifications in R10.1.

## 9. Reality check: what already exists

| Existing effort | What it does well | Gap this project fills |
|-----------------|-------------------|------------------------|
| Shadowserver reports and dashboard (R3.4–R3.6) | Free daily exposure data for network owners and CSIRTs; public aggregates | Turning a CSV into prioritised, plain-language action for a small operator, and measuring the result |
| IntelMQ (R10.6) | CSIRT feed collection, processing and automated notifications | OT-specific prioritisation, remediation guidance and owner self-service |
| CISA Cyber Hygiene (R10.8) | Free scanning and reports | US-only eligibility |
| CISA CSET (R10.7) | Structured self-assessment against standards | Live exposure data and remediation tracking |
| Malcolm and ICSNPP (R7.2, R7.3) | Deep traffic visibility inside OT networks | Outside-in exposure management; this project recommends them as the next step |
| Commercial OT and attack-surface platforms | Rich features | Cost and closed data |

**The gap:** a free, open, OT-aware workflow that goes from *exposure data* to *verified fix* for small
operators and under-resourced CERTs, and that is safe by design against misuse.

## 10. Evaluation of the starting hypotheses

| # | Idea | Protects | How the attacker fails | Abuse prevention | Impact | Cost | Measurable | Decision |
|---|------|----------|------------------------|------------------|--------|------|------------|----------|
| H-1 | Ownership-verified access (proof of control, inspired by ACME challenges) | Everyone whose data would otherwise be visible | The tool cannot produce target lists | Core control | High | Medium | Yes (verified scopes) | **Build first** (iteration 2) |
| H-2 | Exposure → notice → remediation loop with public metrics | Operators reached through CERTs | Footholds close faster | Two-person approval, authoritative contacts | High | Medium | Yes (time to remediation) | **Build** (iteration 4) |
| H-3 | Passive verification and remediation plans instead of exploits | Operators | Fixes close the entry points used in R2.1, R2.2, R2.8 | No device contact at all | High | Medium | Yes | **Build** (iteration 3) |
| H-4 | Decoys inside the owner's network | Operators who cannot remove exposure yet | Intrusions trip an alarm early | Guidance only, internal placement | Medium | Low | Partly | **Build guidance + log import** (iteration 5) |
| H-5 | Detection rule generator | Operators with a firewall or sensor | Malicious writes and logins get detected | Rules for own ranges only | Medium | Low | Partly | **Build** (iteration 5) |
| H-6 | Blocklist of attacker infrastructure | Everyone | Known C2s get blocked | — | Low here | High to maintain | Hard | **Drop**: abuse.ch and Shadowserver already do this well. Replaced by "are my own addresses listed as malicious?" on the roadmap. |
| H-7 | Vendor feedback on insecure deployment patterns | Future customers | Fewer insecure defaults ship | Aggregates only, coordinated disclosure | High long-term | Medium | Yes | **Roadmap**: needs real aggregate data first; aligns with CRA and ETSI EN 303 645 (R9.6, R9.7) |
| New | Decoy-aware metrics | Data quality | — | Prevents false notices to honeypot operators | Medium | Low | Yes | **Build** (iteration 5) |
| New | Training mode with synthetic data | Students, new analysts, CERT trainees | Defenders get trained without real targets | No real data | Medium | Low | Yes (usage) | **Build** (iteration 3) |

**Order:** secure foundation → H-1 → H-3 + training data → H-2 + metrics → H-5 + H-4 + decoy-aware
metrics → validation.

## 11. What this project deliberately does not do

- No traffic of any kind to systems outside a verified scope; no Internet-wide search.
- No exploits, proof-of-concept code, brute force or credential lists. Level 3 simulations are
  limited to one attempt per account with a vendor default, never a list.
- No screenshots of remote desktops or HMIs.
- No storage of medical images or patient data.
- No public lists of exposed devices, IP addresses or organisation names.
- No self-service sign-up: instance operators provision accounts.

## 12. Broader scope and active validation (2026-11-28)

**Why broaden.** The original design served only organizations that already receive exposure
reports. Most companies have none, so they got no value in their first session. The same exposure
patterns, a gateway with a known-exploited flaw (R11.1) or a management interface on the internet
(R11.2), affect every sector. Industrial, building, camera and medical systems become knowledge
packs among others, with the strongest protections.

**Chain E: test yourself safely.** If an owner can run graded tests against assets it has proven
it owns, *then* it can confirm a fix the same day and check that its detection rules fire, *which*
turns "we think it is closed" into evidence and shortens the time an exposure stays open.
- *Weak link:* active traffic can disrupt fragile devices. **Response:** protected packs stay
  passive by default, rate limits and maintenance windows apply, and an emergency stop halts all
  tests.
- *Weak link:* a wrong ownership proof now directs traffic at someone else. **Response:** the
  egress guard re-checks every destination, shared infrastructure gets host-name checks only, and
  level 3 needs a second person.

**Dual-use test for the new capabilities.**

| Capability | How an attacker would try to use it | Design response | Residual risk |
|------------|-------------------------------------|-----------------|---------------|
| Active tests | Point the platform at a victim | No test runs without a verified scope, and the egress guard re-resolves and re-checks each destination before every connection | A forked copy without the guard offers nothing that free scanners do not |
| Controlled simulation (level 3) | Turn it into a password guesser | One attempt per account, vendor defaults only, never a list, second-person approval, audited | None beyond public vendor documentation |
| Surface discovery | Map a victim's subdomains | Discovery starts only from a verified domain, and candidates stay hidden from other organizations | Certificate transparency is public anyway |
