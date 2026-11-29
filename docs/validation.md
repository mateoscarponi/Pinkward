# Validation report

Date: 2026-11-27. Scope: the `main` line of development including ownership verification, passive
analysis, notices, metrics, detection and decoys. Everything was run locally on Python 3.13 with
SQLite; CI repeats the test suite on PostgreSQL with Python 3.12 and 3.13.

## 1. Summary

| Check | Result |
|-------|--------|
| Automated tests | 213 passed |
| Line and branch coverage | 93.9% (CI minimum: 80%) |
| `manage.py check --deploy` with production settings | No issues (one documented, silenced warning: HSTS preload is an operator decision) |
| Pending migrations | None |
| `pip-audit` on hash-pinned runtime dependencies | No known vulnerabilities |
| CycloneDX SBOM (runtime) | Generated, 32 components |
| Knowledge-base schema and system check | 17 fingerprints, 22 Suricata rules, all valid |
| Browser walk-through of the running application | All pages rendered; no Content-Security-Policy violations, including the admin site |

## 2. Adversarial review

Each row is an attempt to misuse the platform, the control that stops it, and the test that
proves it. Abuse cases refer to [`threat-model.md`](threat-model.md).

| # | Attempt | Result | Evidence |
|---|---------|--------|----------|
| 1 | Build a target list by importing a file that mixes other people's devices with your own (A1, A3) | Rows outside verified scopes are dropped **before storage**; only a count is kept | `test_out_of_scope_rows_are_never_stored`; the training data includes such a row, and it is discarded |
| 2 | Import data while the scope is expired | Refused | `test_expired_scopes_do_not_accept_data` |
| 3 | Claim a network by approving your own attestation (A2) | Refused | `test_staff_cannot_attest_their_own_request`, `test_attestation_rules` |
| 4 | Reuse an old challenge, or hammer the verifier | Expired challenges are rejected; checks are rate limited | `test_expired_challenge_cannot_be_verified`, `test_checks_are_rate_limited` |
| 5 | Make the HTTPS proof or `security.txt` fetch reach internal services (A7) | Non-public resolutions, IP literals and unsafe paths are refused; the checked address is pinned; redirects are not followed | `tests/test_netsafe.py` (10 address classes, including the cloud metadata address) |
| 6 | Read another organization's scopes, assets or findings | 404, so existence is not even disclosed | `test_scopes_of_other_organizations_are_invisible`, `test_other_organizations_assets_are_invisible` |
| 7 | Plant JavaScript in a device banner (A5) | Rendered escaped; no template can disable escaping; strict CSP | `test_asset_detail_is_audited_and_escapes_banners`, `test_templates_never_disable_autoescaping` |
| 8 | Send a phishing "notice" (A4) | Fixed template, author cannot approve, analysts cannot send, per-recipient rate limit | `test_two_person_rule_and_full_lifecycle`, `test_views_enforce_roles`, `test_sending_is_rate_limited_per_recipient` |
| 9 | Notify about another organization's findings | Refused | `test_findings_from_other_organizations_are_refused` |
| 10 | Re-identify an organization from public statistics (A6) | Opt-in only; cells need 10 or more findings from 3 or more organizations | `test_public_statistics_require_opt_in_and_minimum_groups`, `test_small_cells_are_suppressed`, `test_public_pages_never_show_addresses_or_names` |
| 11 | Leak exposure data or internal addresses through STIX sharing | Only globally routable decoy sources are exported, with TLP markings | `test_stix_bundle_exports_only_public_sources` |
| 12 | Get your own decoy reported as an exposure | Decoys produce no findings and are excluded from rules and metrics | `test_decoys_produce_no_findings`, `test_coverage_lists_only_own_non_decoy_assets` |
| 13 | Brute-force a login | Rate limited per address and per username; failures audited without storing the typed username | `test_login_is_rate_limited`, `test_failed_login_stores_only_a_username_hash` |
| 14 | Remove the safeguards in a fork (A8) | Not preventable for open source. Accepted, because the active tests (ADR 0006) are narrower than common open-source scanners and the code contains no exploits, credential lists, brute force or global search. | Code review; `test_knowledge_base_contains_no_targeting_content` |

## 3. Application security self-review

This is a self-review against the areas covered by OWASP ASVS 5.0, not a formal assessment.

| Area | Status |
|------|--------|
| Authentication | Django password hashing and validators (minimum 12 characters); rate-limited login; no self-service sign-up. **Gap:** MFA is delegated to a reverse proxy or identity provider. |
| Sessions | HttpOnly, SameSite=Lax and Secure (production) cookies; 8-hour lifetime; logout by POST only. |
| Access control | One tenant-resolution path; role checks for viewer, analyst and administrator; two-person rule for notices and attestations. |
| Input handling and output encoding | ORM only; CSV and JSON parsed with strict validation and length limits; YAML through `safe_load`; auto-escaping enforced by test. |
| Configuration | Production refuses debug mode, missing secrets and wildcard hosts; HSTS and HTTPS redirect; strict CSP, Permissions-Policy, COOP and CORP. |
| Outbound requests | One SSRF-safe client for user-supplied hosts; TLS verification everywhere; timeouts and size limits on every download. |
| Data protection | Minimised storage (banner excerpts of 256 characters, no payloads, no medical content); retention purges for audit and decoy data. |
| Logging | Append-only audit log for authentication, proofs, imports, sensitive views, notices and exports. |
| Supply chain | Hash-pinned dependencies, SHA-pinned Actions, `pip-audit`, SBOM, Dependabot, CodeQL and Scorecard workflows. |

## 4. Quality

- **Classification.** On the synthetic training data (`load_training_data --scenario water`), all
  9 in-scope services were assigned the expected fingerprint: Modbus, Unitronics, tank gauge,
  BACnet, VNC, camera, OPC UA, Telnet and S7. This is a sanity check, not an accuracy measurement.
  A labelled real-world dataset is needed (see section 6).
- **Prioritisation.** The model is proved monotonic over all 48 input combinations
  (`test_model_is_monotonic_over_all_48_combinations`). Every finding stores the inputs and the rule
  that fired.
- **Detection content.** Suricata rules use only documented keywords. Sigma rules are validated for
  the required fields and keep stable identifiers across exports. False-positive rates on real
  traffic have not been measured yet.

## 5. Impact measurement, demonstrated on the training scenario

Reproduce it with `python manage.py load_training_data --username <your-user> --scenario water`.

| Step | Result |
|------|--------|
| Day 1 snapshot (10 rows) | 8 kept, 1 discarded as outside the verified scopes, 1 invalid; 8 findings opened (6 Immediate, 2 Urgent) |
| Day 15 snapshot | 4 findings resolved (Modbus, Unitronics, VNC, OPC UA), 1 new exposure (S7) |
| Organization metrics | 5 open, 4 resolved, median time to remediation **14.0 days** |

The metrics from [`impact.md`](impact.md) section 8 can all be computed from stored data. The
first-year targets stated there (50% of Immediate findings remediated within 30 days for owners, and
a 30-day remediation rate above the 6.8% ICS notification baseline for CERT notices) still need real
deployments to be validated.

## 6. Known limitations and next steps

- MFA is not built in; deploy behind an identity provider or reverse proxy that enforces it.
- The search-engine connector (Shodan for verified scopes) is designed but not implemented yet.
- Signed releases and SLSA build provenance are planned for the first tagged release.
- Classification accuracy and detection false-positive rates need a labelled real-world dataset,
  ideally from a CERT pilot.
- Roadmap items from the impact analysis: aggregate, model-level vendor feedback (CRA and ETSI
  EN 303 645), and a check of whether an organization's own addresses appear on public
  malicious-infrastructure lists.
- A map view was deliberately left out: tables are more accessible and need no third-party scripts
  under the strict CSP.
