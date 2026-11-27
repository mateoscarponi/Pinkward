# ADR 0001: Owner-verified access to exposure data

- **Status:** accepted
- **Date:** 2026-11-27

## Context

Data about internet-exposed industrial devices is dual-use. Owners need it to fix their systems
(R2.3), and attackers use the same kind of data to pick targets (R2.4). Tools that let anyone
search for exposed devices hand attackers ready-made target lists.

## Decision

Detailed exposure data are collected and displayed only for **scopes** (CIDR networks or domains)
whose control the organization has proven. Proof methods are:
- a DNS TXT record;
- an HTTPS file;
- a reverse-DNS TXT record;
- an attestation by a staff member other than the requester.

Proofs expire and are re-checked. Everyone else sees only aggregate statistics.

The approach is inspired by how ACME certificate authorities validate control of an identifier
with a random, expiring challenge.

## Consequences

- The platform cannot be used as a search engine for victims (abuse case A1).
- Small operators whose addresses belong to an ISP cannot always publish DNS records. The
  attestation path, typically handled by the CERT running the instance, covers them.
- Every importer and connector must enforce the scope lock, which adds code but is centralised in
  one function.
