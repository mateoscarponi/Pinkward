# ADR 0016: Compliance mapping

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Organizations that answer to HIPAA, PCI DSS, SOC 2 or ISO/IEC 27001 ask the same question of every
security tool: what does this say about our controls? The executive report already maps findings,
checks and drills to NIST CSF 2.0 and CIS Controls v8, but auditors, customers and insurers ask in
the language of these four frameworks. Answering loosely does harm in two ways: a team can come to
believe it complies when the platform has seen a small part of what a framework asks, and a tool
can copy text from standards that are sold under licence.

## Decision

### 1. One reviewed data file per framework

`knowledge/compliance/` holds one YAML file per framework, reviewed as data like the knowledge
packs (ADR 0004) and validated at start-up (system check E007) and in CI:

| File | Framework | Edition followed |
|------|-----------|------------------|
| `hipaa-security-rule.yaml` | HIPAA Security Rule, 45 CFR Part 164 Subpart C | The rule in force; the 2025 proposal is not final (R15.1, R15.2) |
| `pci-dss.yaml` | PCI DSS | v4.0.1, June 2024 (R15.3) |
| `soc2.yaml` | SOC 2 Trust Services Criteria | 2017 criteria with points of focus revised in 2022; common criteria only (R15.4) |
| `iso-27001.yaml` | ISO/IEC 27001:2022 Annex A | Third edition; its 2024 amendment is about climate action (R15.5) |

Each file names the framework's edition, owner, official source and the date it was checked, and
lists only the controls the platform's evidence speaks to. A control has:

- **the framework's own identifier**, checked against that framework's shape: a section of 45 CFR
  164.308 to 164.316, a requirement under principal requirements 1 to 12, one of the 33 common
  criteria, one of the 93 Annex A controls;
- **a title in our own words**, 10 to 100 characters. Identifiers are facts; the frameworks' text
  is not ours to copy. A test compares every title with the official short titles;
- **the kinds of evidence** that count for or against it;
- **a note** where the evidence says less than the title suggests: PCI DSS 11.3.2 counts only a
  scan by an approved scanning vendor, and the platform cannot tell how sign-in is checked behind a
  remote-access service.

NIST CSF 2.0 and CIS Controls v8 stay in `reports/frameworks.py`: findings and knowledge packs
already carry their codes.

### 2. A closed vocabulary of evidence

The files map kinds of evidence, not findings, so that a new fingerprint needs no mapping of its
own. There are 29 kinds: eight base kinds, one per posture check and one per surface-change type.

| Item | Kinds |
|------|-------|
| A finding on an exposed service | `service`; `access-service` for remote access, web administration and cloud consoles; `data-store` for databases; `known-vulnerability` when it has CVEs |
| A finding from monitoring (ADR 0007) | its change type, or the posture check that got worse |
| A fix that a retest confirmed | `verified-fix` |
| A posture check | that check |
| A detection drill | `drill` |
| The signed rules of engagement (ADR 0006) | `rules-of-engagement` |
| The verified inventory | `inventory` |

Every file must use each kind or list it as unmapped with a reason (`check:bimi`: a brand logo in
inboxes is not a control). A new check or change type therefore fails validation until each
framework says what it means for it.

### 3. Four states, never "met"

Each control of each framework is in one of four states, computed from the evidence the reports
already collect:

| State | When |
|-------|------|
| **Open problems** | An open finding, a failed check or a missed drill counts against it |
| **Risk accepted** | No open problem, but a finding whose risk two people accepted |
| **Supported** | Only fixes, passed checks, detected drills, the signed rules or the inventory count for it |
| **No evidence yet** | Nothing the platform holds counts for or against it |

The platform never says a control is met, and an accepted risk is never support: a control with
one is not shown as supported. The same rule now applies to the NIST CSF and CIS views, where an
accepted risk used to count as "met"; it is listed apart in the evidence pack.

Controls with open problems come first, ordered by the most urgent priority among them, as the
explainable model ranks findings (ADR 0003), then by how many problems they have.

### 4. Where it shows

- **Executive report:** one section per framework, with a visible note that it is guidance and not
  a certification, the framework's source and the date it was checked, a table of controls with
  their state, open problems (and the most urgent priority), accepted risks and fixes, and what
  counts for each control in plain words.
- **Finding page:** the controls of each framework the finding counts against.
- **Exports:** `hipaa`, `pci_dss`, `soc2` and `iso_27001` columns in the findings and posture CSVs,
  and every framework in the report's JSON.
- **Evidence pack:** one file per mapped control under `evidence/<framework>/`, with every item,
  the framework's edition and source and the guidance note, covered by the manifest's hashes.

### 5. Training data

The training organizations need nothing new and nothing leaves the platform: their findings,
checks, drills and signed rules already fill each framework, with open problems, supported
controls and controls without evidence. Accepting the risk of a training finding with the two
training administrators shows how an accepted risk is counted.

## Security limits

| Risk | Handling |
|------|----------|
| The report is taken for a certification | "Guidance, not a certification" on the report, the evidence pack, each control's file and the finding page; no "met" or "compliant" state; the scope limits said on the page |
| An overclaim: a control looks supported when it is not | An accepted risk is never support; notes where the evidence is narrower than the control; controls are mapped only where the platform's evidence speaks to them (the rules of engagement are not mapped to PCI DSS penetration testing, for example) |
| A wrong or stale mapping | One file per framework, reviewed as data; identifiers validated against each framework's shape; every kind of evidence accounted for; edition, source and date checked shown with the section |
| Copyright | Identifiers only, titles in our own words, tested against the official short titles; no framework text in the repository |

## Update of 2026-12-20: three more files

| File | Framework | Edition followed |
|------|-----------|------------------|
| `nis2.yaml` | NIS2, the points of Article 21(2) | Directive (EU) 2022/2555; no national law and not Regulation (EU) 2024/2690 (R48.1) |
| `cisa-cpg.yaml` | CISA Cross-Sector Cybersecurity Performance Goals | Version 2.0, December 2025 (R48.2) |
| `cyber-essentials.yaml` | UK Cyber Essentials | Requirements v3.3, April 2026; it numbers only its five themes, so an identifier is its section and the theme (R48.3) |

The rules above are the same for them. CIS Implementation Group 1 is left out: the CIS Controls
are under CC BY-NC-ND and their terms refuse works derived from any part of them (R48.4). A list
of which safeguards belong to the group is such a part.

## What stays out

- Assessments and certifications. Only a Qualified Security Assessor (or a self-assessment under
  the card brands' rules), a CPA firm's SOC 2 examination, an accredited certification body or the
  covered entity's own risk analysis decide compliance. The mapping has not been reviewed by any
  of them.
- The SOC 2 categories other than security (availability, processing integrity, confidentiality,
  privacy), the HIPAA Privacy and Breach Notification Rules, the parts of each framework about
  policies, people, buildings and suppliers, and controls the platform cannot observe.
- The proposed HIPAA Security Rule update until it is final, and the text of any framework.
- Uploading an organization's own policies or evidence for controls the platform cannot see.

## Consequences

- No new dependency and no migration: the mapping is data, the states are computed when a report
  is made.
- A new posture check or change type must be mapped or listed as unmapped in every file before
  the platform starts.
- When a framework publishes a new edition, its file changes in one reviewed commit, with the new
  edition and the date it was checked.
