# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Research foundation, impact analysis, design, threat model and architecture decision records.
- Secure-by-default Django settings that refuse insecure production configuration.
- Organizations with roles and tenant isolation.
- Append-only audit log for authentication events, with retention-based purging.
- Rate-limited login, strict Content-Security-Policy and additional security headers.
- Hash-pinned dependencies, container image and Compose stack.
- CI with linting, tests, deployment checks, dependency audit, SBOM, CodeQL and Scorecard.
- Scopes (networks and domains) with ownership proofs: DNS TXT, HTTPS file, reverse-DNS TXT for every
  /24, and staff attestation with a two-person rule. Proofs expire and are re-checked on a schedule;
  owners are warned when a renewal needs them, and every lapse is audited.
- SSRF-safe HTTPS client: IP pinning, TLS verification for the original host name, no redirects,
  size and time limits.
