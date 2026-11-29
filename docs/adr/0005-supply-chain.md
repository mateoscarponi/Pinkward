# ADR 0005: Supply-chain controls

- **Status:** accepted
- **Date:** 2026-11-27

## Context

Software supply-chain failures are A03 in the OWASP Top 10:2025 (R8.1). A security tool that ships
compromised dependencies would harm the people it is meant to protect.

## Decision

- Runtime and development dependencies are compiled with `pip-compile --generate-hashes` and
  installed with `--require-hashes` (R8.11). The runtime set is deliberately small.
- GitHub Actions are pinned to full commit SHAs. Workflows have read-only default permissions.
- CI runs:
  - linting and tests;
  - `manage.py check --deploy` with production settings;
  - `pip-audit`;
  - CodeQL;
  - a CycloneDX SBOM;
  - OpenSSF Scorecard when the repository is public.
- Dependabot proposes updates for pip, GitHub Actions and Docker.
- No front-end CDNs: all static assets are served by the application, so the CSP can stay strict.

## Consequences

- Updating a dependency requires re-compiling the lock files; Dependabot automates most of it.
- Signed releases and SLSA provenance (R8.6) are planned for the first tagged release.
