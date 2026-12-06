# ADR 0018: Vendor remote access register

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Many organizations let outside companies in: the IT provider patches the servers over a VPN, a help
desk uses a remote support tool, the company that maintains the building or industrial controllers
signs in with a shared account, a payments or software vendor calls the organization's systems with
an API key. These accesses are rarely watched. They outlive the work they were made for, nobody
reviews them, and whoever holds a forgotten vendor account reaches what it reaches. CISA and its
partners describe remote monitoring and management (RMM) tools being abused this way (R17.1, R17.2).
PCI DSS asks that third-party remote access be on only while needed and that accounts be reviewed
(R17.3); NIST CSF 2.0, CIS Controls v8, ISO/IEC 27001, SOC 2 and the HIPAA Security Rule ask for a
known list of suppliers, reviewed access and evidence of how suppliers protect themselves (R17.4 to
R17.8).

The platform already knows which exposed services are ways in that vendors use: the
`remote-access` and `industrial-and-building` knowledge packs (VPN gateways, Remote Desktop, BACnet,
Modbus, Siemens S7 and others) say so in their remediation advice. What it does not know is who uses
them, until when, and whether anyone still checks.

## Decision

### 1. A register of what people record

The `vendors` app keeps, per organization:

| Model | What it holds |
|-------|---------------|
| `Vendor` | A company outside the organization: its name (unique per organization), what it does, an optional security contact and notes. |
| `VendorAccess` | One way a vendor gets in: the method (VPN account, remote support tool, shared account, API key, or another way), what for, which account, tool or key (its name, never the secret), the systems it reaches, the person who answers for it, since when, until when, how often it is reviewed and when it last was; active or ended. |
| `AccessReview` | Someone went through the checks of one access: which ones they confirmed, out of how many, and whether to keep it (with a new end date if needed) or end it. |
| `VendorEvidence` | A file someone uploaded about a vendor: a SOC 2 report, an ISO/IEC 27001 certificate, a PCI DSS attestation of compliance, a penetration test summary, a security questionnaire, a signed agreement or another file, with the period it covers. |

The systems an access reaches are chosen only from the organization's verified assets (services,
host names, addresses, domains, cloud storage and code repositories; never a decoy set up to catch
attackers). Forms refuse what looks like a password or a key where a name belongs.

### 2. Methods and their checks as reviewed data

`knowledge/vendor_access.yaml` holds the five methods, each with a short plain explanation, three to
eight checks a review goes through (for example: the account is named, not shared; it asks for a
second factor; it reaches only the systems listed; its sign-ins were read) and sources (R17.1 to
R17.10). It also names the knowledge packs whose services vendors use as a way in. The file is
validated at start-up (system check E008) and in CI.

### 3. Findings from the register, prioritised like the others

Two change types (ADR 0007) follow the register, one finding per access:
`change:vendor-access-expired:<access>` when an active access is past its end date, and
`change:vendor-access-unreviewed:<access>` when its review is late. Both go through the
prioritisation model of ADR 0003 with inputs written in `knowledge/changes.yaml`, map to CSF
GV.SC-07 and PR.AA-05 and to CIS Controls 6 and 15, and carry three remediation steps.

A finding sits on one system the access reaches: first one whose open finding belongs to a pack of
the vendor access file (a way in), then any service, then a host name, an address or a domain. The
combination rule `lapsed-vendor-access-on-remote-or-industrial-host` raises both findings by one
level when the lapse lands on a host that offers remote access or speaks an industrial protocol, and
the attack path map (ADR 0017) draws the chain.

A finding closes only when the register changes: a review, a later end date, or the end of the
access. Nothing can test it, so `schedule_retest`, the scheduled retests and the validation engine
refuse it, and the finding page offers no **Report as fixed**: it links to the access instead. A fix
reported through a ticket (ADR 0015) is undone at the next check while the register still shows the
lapse. When the access no longer reaches any verified system, its finding closes.

### 4. Reminders with the scheduler

A daily task (`vendors.check_accesses`) refreshes every access's findings and chains, then reminds
the person in charge 14 days before a review or an end date and again when either passes. Each
reminder goes out once per state and date, by e-mail through the instance's relay, to the person in
charge while they belong to the organization, or else to its administrators. A training
organization's reminders are recorded, never sent; `VENDOR_REMINDER_EMAILS=false` does the same for
an instance. A failed send is tried again the next day. Every reminder is in the activity record.

### 5. Evidence kept, never opened

Analysts upload PDF, PNG or JPEG files up to 10 MB (`VENDOR_EVIDENCE_MAX_BYTES`), at most 30 an hour
per person (`VENDOR_EVIDENCE_UPLOADS_PER_HOUR`) and 200 MB per organization
(`VENDOR_EVIDENCE_QUOTA_BYTES`). The first bytes must match the extension (R17.9); the name is reduced
to letters, digits, spaces, dots, hyphens and underscores. The bytes are stored in the database as
they came, with their SHA-256, and never parsed, previewed or turned into thumbnails. Only analysts
and administrators download a file: as an attachment, with `Content-Type: application/octet-stream`,
`X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox` and
`Cache-Control: private, no-store`. Only an administrator deletes one. Uploads, downloads and
deletions are in the activity record with the file's fingerprint.

### 6. What the register proves

The summary report and the compliance views (ADR 0008, ADR 0016) count, from metadata only: each
active access within its dates and reviewed on time (CSF GV.SC-04 and GV.SC-07, CIS 15, evidence
kind `vendor-register`), each vendor's latest current report or certificate (GV.SC-07,
`vendor-assurance`) and its agreement (GV.SC-05, `vendor-agreement`); an out-of-date report is a gap.
The four compliance files map these kinds where the frameworks ask for them: HIPAA 164.308(a)(4) and
164.308(b)(1), PCI DSS 7.2.4, 8.2.7, 12.8.1, 12.8.2 and 12.8.4, SOC 2 CC6.2 and CC9.2, and ISO/IEC
27001 A.5.18 to A.5.22.

### 7. Connected to the knowledge packs

A finding of a remote access or industrial service shows the vendors whose active access reaches it,
and offers to record one. The register lists the ways in with an open problem that no vendor access
reaches, to ask "which vendor uses this?".

### 8. Training data

The logistics training scenario gets four made-up vendors on its documentation addresses: an IT
provider's VPN account past its end date on the SSL VPN gateway, a help desk's remote support tool
with a late review on the Remote Desktop server (which raises both findings), an older support tool
ended months ago, a payments company's API key in order with two small PDF files that say they are
training files, and a refrigeration contractor's shared account on the Modbus gateway that the
recorded cloud account reports, ending in nine days.

## Security limits

- **Nothing of a vendor's is scanned, tested or looked up** (ADR 0001): not its addresses, its
  domains, its remote support tool, its VPN or its API. No DNS query, no connection, no sign-in.
  Everything the register holds is what the organization recorded, and the only systems involved
  are the organization's own verified assets. The vendor's name and contact are text.
- **No secret is stored.** The register keeps the name of an account, tool or key, never the
  password or the key; forms refuse values that look like one.
- **Files are never opened.** No parser, previewer or virus scanner reads them, so a malicious file
  cannot attack the platform through them; a person who downloads one opens it on their own
  computer, as with any attachment, and the download headers stop the browser from showing it.
- **One organization's register is its own.** Every query is filtered by the organization of the
  page, objects of another organization answer 404, and a form cannot choose another
  organization's vendor, system or person.
- **Roles.** Everyone in the organization reads the register; analysts change it and download files;
  administrators delete files.

## What stays out

- Turning an access off at the vendor or in the VPN, the support tool or the directory: the
  platform records that someone did it and reminds them, but holds no credentials to do it.
- Reading a vendor's report: the platform does not extract dates, opinions or exceptions from a
  SOC 2 report; people type the period it covers.
- Questionnaires sent to vendors, vendor portals and security ratings bought from third parties.
- Discovering vendors from sign-in logs or network traffic.

## Consequences

- A lapsed vendor access becomes a problem to fix with a deadline, raised when it lands on remote
  access or an industrial controller, instead of a line in a spreadsheet nobody opens.
- The register only knows what people record: an access nobody writes down is invisible, which is
  why the register lists the ways in no vendor access covers.
- The evidence files make the database larger; the size limit and the quota keep that bounded, and
  deleting a vendor or an organization deletes its files.
