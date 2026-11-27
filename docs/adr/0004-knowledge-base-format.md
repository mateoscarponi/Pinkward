# ADR 0004: YAML knowledge base with strict validation

- **Status:** accepted
- **Date:** 2026-11-27

## Context

Most of the defensive value comes from protocol knowledge: what a service is, why its exposure
matters, how to fix it, and how to detect abuse. That knowledge must be easy for practitioners to
review and contribute, and impossible to turn into an attack list.

## Decision

- One YAML file per fingerprint in `knowledge/fingerprints/`, loaded with `yaml.safe_load`.
- A strict schema validator rejects unknown keys and bad enumerations. It also rejects malformed or
  legacy ATT&CK IDs (`T0812`, `T0855`), duplicate Suricata SIDs and fingerprints without remediation
  steps. The validator runs at start-up and in CI.
- Content rules:
  - fingerprints describe classification of data already in scope;
  - no search-engine queries, exploit steps or credential lists;
  - every claim of active exploitation cites a research reference.

## Consequences

- Contributions are reviewable as plain text in pull requests.
- The schema has to evolve with migrations of the YAML files, which the validator makes explicit.
