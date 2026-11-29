# ADR 0002: Passive-only data collection

- **Status:** superseded by [0006](0006-owner-authorized-active-validation.md)
- **Date:** 2026-11-27

## Context

Active scanning and exploitation of third-party systems is a crime in most jurisdictions
(R9.1, R9.3). It can also disrupt fragile OT processes, and it is unnecessary: ethical scanning
projects already deliver exposure data to network owners and CSIRTs for free (R3.4, R3.5).

## Decision

The platform never initiates connections to the devices it reports on. Data come from:
- files the owner provides (Shadowserver reports, their own inventory);
- search-engine records requested only for verified scopes.

The only outbound connections are:
- to public data services (KEV, EPSS, RDAP, DNS, Shodan API);
- to the owner's own HTTPS origin, to check an ownership proof or read `security.txt`;
- to the configured SMTP relay.

## Consequences

- No exploit, scanner, banner-grabber or credential tester will be accepted into the codebase
  (see `ETHICS.md`).
- A passive view cannot see firmware versions, so CVE matches are labelled "possible" until the
  owner confirms them.
- Freshness depends on the data sources. Owners re-import, or schedule Shodan refreshes for their
  verified scopes.
