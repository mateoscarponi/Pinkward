# Validation report

Date: 2026-11-29. Scope: the whole platform on `main`, after the twelve feature pull requests were
merged one by one and reviewed together: ownership verification, passive analysis, notices,
metrics, detection and decoys, surface discovery, posture checks, active validation, detection
drills and reporting. Everything was run locally on Python 3.13 with SQLite; CI runs the same suite
on PostgreSQL 17 with Python 3.12 and 3.13.

## 1. Summary

| Check | Result |
|-------|--------|
| Automated tests | 1,228 passed locally (2026-12-06, with the vendor access register), none of them able to reach past the computer, call a model or reach AWS; green on PostgreSQL in CI |
| Line and branch coverage | 96.3% (2026-12-06, now measuring the attack path map and the vendor register too, which the coverage settings had left out; CI minimum: 80%) |
| `manage.py check --deploy` with production settings | No issues (one documented, silenced warning: HSTS preload is an operator decision) |
| Pending migrations | None |
| `pip-audit` on hash-pinned runtime dependencies | No known vulnerabilities |
| CycloneDX SBOM (runtime) | Generated, 35 components (botocore and jmespath added with the cloud connector) |
| Knowledge base | 26 fingerprints in 8 packs and 27 Suricata rules, all valid; the 35 cited sources were checked and are reachable, and so were the 2 added with look-alike domains and the 2 RFCs the DMARC change types cite (2026-12-05) |
| CI workflows | Parsed strictly by a test (`tests/test_workflows.py`); every action pinned to a commit |
| Browser walk-through of the running application | Local mode with both training scenarios; 113 pages reached from the organizations list, all rendered with HTTP 200, none with an inline script, style or event handler under the strict CSP, and no console errors; every form and action exercised end to end, including both two-person approvals, a background test run ended by the emergency stop, and discovery in the background |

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
| 15 | Use the platform as an attack launcher against an address outside your verified scopes (ADR 0006, TB6) | Refused before any packet is sent, and the refusal is logged; only the egress guard opens sockets | `test_guard_allows_only_verified_addresses_at_the_signed_level`, `test_only_the_egress_guard_opens_sockets_in_test_code`, `test_refusing_a_value_that_is_not_an_address_is_logged_and_raised` |
| 16 | Reach a shared hosting or CDN address through one verified host name | HTTP checks on that host name only, on ports 80 and 443; port tests need the address block verified | `test_shared_infrastructure_gets_http_on_the_verified_host_name_only`, `test_domain_scope_runs_http_only` |
| 17 | Swap the address between the check and the connection (DNS rebinding) | The host name is resolved again before each connection, and the socket goes to the checked address | `test_real_connect_goes_to_the_checked_address` |
| 18 | Raise testing to level 3 alone | A second administrator must approve; any change of the rules clears the approval | `test_effective_level_needs_signature_and_second_approval` |
| 19 | Disrupt fragile industrial or medical equipment | Protected packs stay passive without a maintenance exception, and protected ports get no HTTP | `test_level2_run_confirms_issues_and_skips_protected_ports`, `test_protected_ports_get_no_http_even_with_an_exception` |
| 20 | Keep testing after something goes wrong | The emergency stop ends every run; windows and rates apply per scope | `test_run_needs_signed_rules_and_stops_on_emergency_stop`, `test_guard_enforces_window_protection_rate_and_stop` |
| 21 | Guess passwords through level 3 | One credential the owner supplies, used once and never stored; no lists | `test_simulation_needs_level3_and_never_stores_the_password` |
| 22 | Run intrusive templates through the optional engine | Binary pinned by SHA-256 and version; intrusive, denial-of-service, fuzzing, brute-force and remote-code-execution templates excluded | `test_external_engine_is_pinned_and_excludes_intrusive_templates` |
| 23 | Forge a drill confirmation, or count a late one | HMAC-signed webhook; syslog from allowed sources only; one confirmation per drill; nothing counts after 24 hours, by any channel | `test_webhook_confirms_with_a_valid_signature_only`, `test_messages_confirm_launched_drills_once`, `test_an_alert_after_the_deadline_is_kept_but_never_counts` |
| 24 | Use discovery to map someone else's infrastructure | Starts only from a verified domain; anything outside verified scopes stays a candidate and is never tested | `test_discovery_needs_a_verified_domain`, `test_discovery_confirms_in_scope_assets_and_keeps_the_rest_as_candidates` |
| 25 | Spot one organization's change by comparing public statistics over time (A6) | A monthly snapshot, frozen until the next one | `test_published_figures_stay_frozen_for_the_month` |
| 26 | Keep seeing or scoring a scope after its proof lapsed | Hidden everywhere, posture and the score included; the lapse is audited and flagged on the dashboard | `test_every_lapse_is_audited_and_flagged`, `test_a_lapsed_scope_stops_showing_and_scoring_its_results`, `test_the_dashboard_lists_scopes_that_lapse_or_lapsed` |
| 27 | Use local mode, which needs no sign-in, from another computer or a web page (A9) | Refused outside development and with any host name but this computer's; requests from other addresses get 403; `runlocal` listens on loopback only; `check --deploy` reports it | `test_local_mode_is_refused_outside_development`, `test_local_mode_is_refused_with_a_public_host_name`, `test_requests_from_another_computer_are_refused`, `test_runlocal_refuses_without_local_mode_or_on_a_public_address`, `test_deploy_checks_flag_local_mode` |
| 28 | Keep a stopped test running by resuming at once | A run the emergency stop ended stays ended; only new runs may start | `test_a_run_ended_by_the_emergency_stop_stays_ended_after_a_resume` |
| 29 | Turn surface monitoring into findings, or checks, on names you do not own (ADR 0007) | Names outside the verified scopes stay candidates: listed for the owner, never checked, tested or turned into findings | `test_a_new_host_outside_the_verified_scopes_stays_a_candidate` |
| 30 | Make one failed lookup report the whole surface as gone, or a check that could not run read as worse | Names gone only after two missed runs; certificate-log outages keep their names; empty MX or NS answers need confirming; "could not check" keeps the previous verdict | `test_a_certificate_log_outage_never_reports_names_as_gone`, `test_a_host_counts_as_gone_after_two_misses_and_its_finding_closes`, `test_a_check_that_could_not_run_keeps_its_verdict_and_explanation` |
| 31 | Mix the synthetic training data with live answers about the real `example.com` | Training organizations answer discovery and posture checks from recordings; a test blocks every socket while they run | `test_training_organizations_never_reach_the_internet` |
| 32 | Hide a finding by accepting its risk alone, or for ever | A second administrator must approve; the requester cannot, even by posting the form; at most 365 days, then it reopens with a retest | `test_nobody_can_approve_their_own_risk_acceptance`, `test_an_ended_acceptance_reopens_the_finding_and_schedules_a_retest` |
| 33 | Let a reported fix sit unconfirmed past its deadline | It goes back to open, once, and a retest is scheduled within the rules of engagement | `test_a_missed_deadline_reopens_an_unconfirmed_fix_and_schedules_one_retest`, `test_retests_wait_for_the_testing_window` |
| 34 | Edit, delete or reorder audit events in the database | The organization's chain breaks at the first affected event; the command and the page say where | `test_changing_an_event_breaks_the_chain_at_that_event`, `test_deleting_an_event_breaks_the_chain`, `test_reordering_events_breaks_the_chain`, `test_deleting_the_newest_events_is_noticed` |
| 35 | Hide old events by deleting them as if the purge had | Only the purge leaves the anchor that lets what remains verify | `test_the_purge_leaves_an_anchor_and_the_chain_still_verifies`, `test_deleting_old_events_without_the_purge_breaks_the_chain` |
| 36 | Change a file of an evidence pack after handing it out | Its SHA-256 no longer matches the manifest and `SHA256SUMS` | `test_the_evidence_pack_holds_the_report_the_evidence_and_a_manifest` |
| 37 | Use the search-engine connector to look up an address you do not own | Refused before any request: only addresses of verified scopes are asked about, one at a time, never by search | `test_an_address_outside_the_verified_scopes_is_never_asked_about` |
| 38 | Store third-party data from an answer about a shared address, or leak the API key | Rows outside the verified scopes are dropped before storage; the key never reaches the database, the page or an error message | `test_a_run_imports_what_is_in_scope_and_marks_what_nobody_else_knew`, `test_the_http_client_never_leaks_the_key` |
| 39 | Use the look-alike check to watch a brand you do not own | Questions are built only from the registrable names of verified domain scopes, never from typed text; names that imitate none of them are dropped before storage | `test_brands_are_the_registrable_verified_domains`, `test_own_and_unrelated_names_are_left_out`, `test_certificate_answers_are_read_into_lookalikes` |
| 40 | Make the platform contact, or tip off, a look-alike's owner | Only certificate logs, the configured DNS resolver and, when a person asks, RDAP registries are queried; takedown contacts never come from the look-alike's own servers; a training check opens no connection at all | `test_takedown_contacts_come_from_registries_only`, `test_rdap_finds_the_registrar_and_the_host`, `test_a_training_check_never_opens_a_connection` |
| 41 | Send a takedown request alone, or slip exposure data into one | Fixed template with the evidence, look-alike findings only, the same two-person approval, never sent by itself | `test_takedown_requests_follow_the_two_person_workflow`, `test_takedown_requests_hold_lookalikes_only` |
| 42 | Overload the public certificate logs | At most 30 questions per check for all brands, two seconds apart, 8 MB per answer, and three failures in a row stop the check | `test_questions_share_one_budget_and_rotate`, `test_collect_stops_when_the_logs_stop_answering` |
| 43 | Use *Find my networks* to map an organization you do not belong to, or to look up typed text | Searches start only from the organization's own addresses that pass the connector rule, never from typed text; RIPEstat is asked only about an AS that carries the organization's name; non-members get 404 and only analysts search | `test_the_search_starts_from_the_organizations_own_addresses`, `test_members_see_the_networks_and_only_analysts_search` |
| 44 | Add a block you do not hold through the registry and reverse-DNS proof | All four conditions must hold at once (size, no shared provider, the registry names you, reverse DNS leads to your verified domains and none elsewhere); a refusal names the condition, and a block proven only this way cannot vouch for another | `test_every_refusal_names_the_condition_that_failed`, `test_a_block_proven_only_this_way_is_not_an_anchor`, `test_shared_and_large_blocks_cannot_be_added` |
| 45 | Use the check of a whole network to probe outside the signed rules: past the window, after the stop, on protected equipment or faster than allowed | Every probe asks the egress guard and is written to the probe log; a refusal ends the run at that address; a closed window or the stop keep the cursor and discard the slice | `test_every_probe_goes_through_the_guard_and_the_probe_log`, `test_a_refusal_ends_the_run_where_it_happened`, `test_a_closed_window_ends_the_run_and_keeps_the_cursor`, `test_the_emergency_stop_ends_a_sweep` |
| 46 | Make a test run close the *Not in your inventory* finding it should confirm | Addresses only an outside view has seen are not test targets, and outside views never close these findings | `test_known_addresses_leave_out_what_only_outside_views_saw`, `test_a_listed_service_closes_the_finding` |
| 47 | Overload the public registry and routing services | At most 50 addresses, 25 registry lookups, 3 AS numbers and 50 announced blocks per search, one search at a time and 10 an hour; errors keep their type only | `test_the_search_caps_its_lookups`, `test_announced_blocks_are_capped_per_search`, `test_find_my_networks_starts_one_search_at_a_time`, `test_source_errors_keep_only_their_type` |
| 48 | Let a test ask a real service | The suite refuses every connection and name lookup that leaves the computer, and fails the test that tries one | `test_the_suite_never_reaches_the_network` |
| 49 | Store reports about someone else's domain, or have the mailbox hand live data to a training organization | A report is stored only when its domain is, or is under, a domain the organization verified and still holds; the rest is counted and dropped. The mailbox routes each report to the organizations that verified its domain, never to a training one | `test_only_reports_about_verified_domains_are_stored`, `test_an_expired_domain_stores_nothing`, `test_the_mailbox_routes_reports_and_never_deletes` |
| 50 | Attack the XML parser with a document type, entity expansion or an external reference | defusedxml refuses all three and the file is refused with a reason | `test_document_types_and_entities_are_refused` |
| 51 | Exhaust memory or disk with a compression bomb, a huge file, a nested or encrypted archive, or a report with millions of rows | 5 MB per file before reading; decompression in a stream stopped at 20 MB; at most 10 zip members, none nested or encrypted; 20,000 rows per report; nothing written to disk | `test_compressed_files_cannot_grow_past_the_limit`, `test_a_file_too_large_is_refused_before_reading`, `test_an_encrypted_member_is_refused`, `test_too_many_rows_refuse_the_report`, `test_unusable_files_are_refused_with_a_reason` |
| 52 | Push an organization to quarantine or reject on thin or forged evidence | The path needs 14 days of reports from at least 2 receivers, every sender of its own passing and a decision on every large unknown sender, and 14 days at quarantine before reject; it only proposes the record, which a person publishes | `test_the_path_asks_for_enough_evidence`, `test_the_path_from_none_to_reject` |
| 53 | Make a shared mail service count as the organization's own because it is well known | The catalog names a service and never makes it *yours*; only a person's decision does, and it is audited | `test_known_services_are_named_and_training_ones_only_in_training`, `test_people_decide_which_senders_are_theirs` |
| 54 | Read another organization's senders, decide as a viewer, or send a decision about a made-up sender | 404 for non-members and for domains no longer verified; viewers read but cannot upload or decide; a decision must name a sender in a known form | `test_pages_of_another_organization_or_an_expired_domain_are_not_found`, `test_viewers_read_but_cannot_upload_or_decide`, `test_a_decision_must_be_readable` |
| 55 | Read the mailbox without TLS, or leak its password or the server's words | Off without settings; implicit TLS with a verified certificate; the password lives in the environment only; errors keep their kind only | `test_the_mailbox_is_off_without_settings`, `test_the_default_connection_uses_verified_tls`, `test_mailbox_errors_keep_their_kind_only` |
| 56 | Flood the uploads, or keep the addresses that sent mail for ever | 30 uploads an hour per organization, 20 files each; reports deleted after 180 days by the daily job | `test_uploads_are_rate_limited`, `test_retention_deletes_old_reports_and_the_daily_job_refreshes` |
| 57 | Have the assistant send an organization's addresses and names to a model provider | Off until an administrator turns it on, with the built-in provider as the default; a provider that sends data elsewhere needs a second confirmation; names, addresses and e-mail addresses become placeholders first, and the page shows what was sent | `test_the_assistant_is_off_until_an_administrator_turns_it_on`, `test_a_hosted_provider_needs_its_configuration_and_a_confirmation`, `test_a_hosted_draft_sends_only_redacted_sources_and_restores_them`, `test_redaction_hides_addresses_names_and_the_organization` |
| 58 | Get a model to invent a command, a setting, a weakness or a link, to cite nothing, or to skip the primary fix | The checks refuse the answer and keep it as *Failed* with its reasons; CI replays a recorded answer for each mistake | `test_each_recorded_answer_is_judged_by_the_right_check`, `test_a_failed_answer_is_kept_with_its_reasons_and_not_shown`, `test_each_check_catches_its_problem` |
| 59 | Point the hosted provider at an internal address, another port, another host or a redirect | Only an https address on port 443 with a host name, set in the environment; requests go only to the host a connector registered, through the SSRF-safe client; Ollama only on loopback | `test_outside_apis_reach_only_the_hosts_their_connector_registered`, `test_only_plain_https_addresses_with_a_host_name_are_accepted`, `test_post_json_reaches_only_registered_hosts_and_sends_json`, `test_ollama_must_be_on_this_computer` |
| 60 | Smuggle a header or another method through the client, or read the key in an error | Methods other than GET and POST, header names that are not tokens and values with line breaks are refused; the client's own headers cannot be replaced; errors keep the HTTP status or the error type | `test_https_request_refuses_other_methods_and_unsafe_headers`, `test_https_request_posts_a_body_with_the_callers_headers`, `test_hosted_failures_become_reasons_without_secrets` |
| 61 | Run up the bill with drafts | One pending draft per finding and 20 model drafts an hour per organization; tokens, size and time bounded | `test_one_draft_at_a_time_per_finding_and_an_hourly_limit`, `test_hosted_transport_errors_and_oversized_answers` |
| 62 | Change the assistant's settings, ask for or review drafts without the role, or read another organization's drafts | Administrators change settings, analysts ask and review, viewers read; 404 for non-members | `test_only_administrators_change_the_settings`, `test_viewers_read_drafts_but_cannot_ask_or_review`, `test_drafts_of_another_organization_are_not_found` |
| 63 | Take an old or unreviewed draft for checked advice | Every draft is labelled *Draft* until reviewed, both decisions are audited, and the page says when the finding's priority changed since | `test_an_analyst_gets_an_offline_draft_to_review`, `test_reviewing_and_discarding_are_audited`, `test_a_draft_says_when_the_finding_changed` |
| 64 | Connect a role that trusts the platform without the external ID, so another customer could read the account | The connection test asks for the role without the external ID first and refuses a role that AWS lets in; no check runs before a passed test, and another role needs a new test | `test_a_role_passes_the_test_only_when_it_requires_the_external_id`, `test_a_failed_test_says_why_and_is_recorded`, `test_changing_the_role_means_testing_the_connection_again` |
| 65 | Read an account with credentials of another one, or with the platform's own keys for another organization | Every read compares the account the credentials answer for; the platform's keys read directly only for the organization named in the environment | `test_credentials_of_another_account_read_nothing`, `test_the_platforms_keys_read_only_the_organization_they_belong_to`, `test_the_ways_in_depend_on_the_platform` |
| 66 | Use a broad role to read files or change the account | Every session carries the read policy as its session policy and lasts 15 minutes; only read calls exist, and the policy has no wildcard or object read | `test_a_role_session_is_short_and_limited_to_the_reads`, `test_the_policies_allow_only_reads_and_trust_only_the_platform_with_the_external_id`, `test_the_readme_shows_the_minimal_read_policy` |
| 67 | Make the connector reach another host, or AWS while it is not configured | botocore's client is replaced; requests go through netsafe to the AWS endpoints only, one label at most in front, and to none while the keys are missing; a refusal is not retried | `test_the_guard_lets_through_aws_endpoints_only_while_the_connector_is_configured`, `test_live_calls_are_signed_by_botocore_and_sent_only_through_the_guard`, `test_api_requests_reach_only_registered_hosts_and_keep_the_query`, `test_botocore_sends_through_the_guard_and_its_errors_become_botocore_errors` |
| 68 | Close a finding by making a read fail, by cutting a list, or by no longer reading a region | Closing needs a complete read of the same service and region; buckets also need the whole list and the account's settings | `test_an_incomplete_read_closes_nothing`, `test_a_list_cut_at_the_limit_leaves_its_region_unread`, `test_without_the_whole_list_of_buckets_the_account_storage_stays_unread`, `test_without_the_account_settings_no_bucket_is_judged` |
| 69 | Connect, test, check, change or remove an account without the role, or open another organization's account | Administrators connect, test, change and remove; analysts check, six an hour; viewers read; 404 for other organizations | `test_viewers_see_the_account_and_what_its_check_read`, `test_analysts_start_checks_within_limits`, `test_administrators_connect_test_change_check_and_remove_accounts` |
| 70 | Close a finding without fixing it, by closing its ticket as done | A close only reports a fix and schedules a retest; only the retest closes the finding as verified fixed, and the ticket reopens with a comment if the problem is still there | `test_closing_an_issue_reports_a_fix_and_only_a_retest_confirms_it` |
| 71 | Accept a risk, or make the platform and the team fight, by closing a ticket without a fix | Nothing changes in the platform, which does not reopen the ticket either; reopening it in the tracker withdraws a fix reported there | `test_closing_without_a_fix_or_reopening_never_fights_the_team` |
| 72 | Forge, replay or inflate a tracker's message | The signature is checked with the integration's secret before parsing (ASCII only, constant time); each delivery identifier is applied once, even when two arrive together; older changes are ignored; a signed webhook's time must be within 15 minutes; bodies above 512 KB, unknown, turned-off and training integrations are refused; 120 a minute | `test_the_endpoint_reads_nothing_it_cannot_trust`, `test_jira_and_signed_webhooks_tell_the_platform_back`, `test_the_same_message_twice_at_once_is_applied_once`, `test_signatures_match_the_documented_test_vectors` |
| 73 | Read a token, chat address or secret from the platform | Environment only, under each integration's own names; pages show only whether each one is set; nothing is stored, logged or put in an error | `test_secrets_live_in_the_environment_under_the_integrations_reference`, `test_pages_show_the_setup_but_never_a_secret` |
| 74 | Aim an integration at an internal service, another organization's host, or a domain whose proof lapsed | Fixed hosts per kind; webhook hosts inside a verified domain or the operator's list; the integration's own destination computed again before every request; the outbound guard, HTTPS on 443, no redirects | `test_the_guard_lets_through_only_configured_integrations_at_their_own_hosts`, `test_each_request_goes_to_the_integrations_own_host_checked_again`, `test_the_guard_refusing_or_a_silent_host_are_handled` |
| 75 | Plant a `javascript:` link or a path in a tracker's answer | Issue numbers and Jira keys are validated, and the platform builds every link and path itself | `test_github_issues_follow_their_findings`, `test_a_refused_message_fails_alone_and_odd_answers_are_refused` |
| 76 | Flood a tracker, or keep sending while it asks the platform to slow down | 25 new tickets and 20 messages per integration a minute, 200 an hour; growing waits with jitter, 10 tries; when asked to slow down, the whole integration waits, a connection test included | `test_new_findings_come_a_few_at_a_time_and_one_can_be_sent_by_hand`, `test_each_integration_gets_a_few_messages_a_minute_and_an_hour`, `test_a_tracker_that_asks_to_slow_down_gets_nothing_until_the_time_it_gave`, `test_a_busy_tracker_is_tried_again_until_the_platform_gives_up` |
| 77 | Create a ticket twice when an answer is lost | Before a create is tried again, the platform looks for its marker; a signed webhook carries the same `webhook-id` on every try | `test_a_create_whose_answer_was_lost_is_found_instead_of_made_twice`, `test_teams_and_webhooks_get_their_own_shapes` |
| 78 | Add, change, test or remove an integration without the role, or send what training only simulates | Administrators manage integrations; analysts send now and send a finding by hand; viewers read; training integrations never send and their simulations are limited | `test_an_administrator_adds_tests_changes_and_removes_an_integration`, `test_limits_on_buttons_and_sending_one_finding_from_its_page`, `test_training_integrations_answer_from_recordings_and_never_send`, `test_simulations_have_limits_and_say_what_they_cannot_do` |
| 79 | Make a control look supported: an accepted risk counted as support, a typo in an identifier, a new check or change type left out of a framework | An accepted risk counts on neither side, in every framework; identifiers are validated against each framework's shape; every kind of evidence must be mapped or listed as unmapped with a reason, or the platform does not start | `test_an_accepted_risk_is_never_counted_as_support`, `test_a_framework_file_is_refused_when_it_breaks_a_rule`, `test_the_four_frameworks_load_and_account_for_every_kind_of_evidence`, `test_the_system_check_names_a_broken_framework` |
| 80 | Take the compliance view for a certification, or copy a framework's text into the platform | "Guidance, not a certification" on the report, the evidence pack and each finding's page; no "met" state; titles in our own words, compared with the official short titles | `test_the_executive_report_says_it_is_guidance_not_a_certification`, `test_exports_and_the_evidence_pack_carry_each_framework`, `test_titles_are_our_own_words_not_the_frameworks_short_titles` |
| 81 | See another organization's attack paths, or a node of them, by changing the address or guessing a key | Both views resolve the organization by membership; a key must match a strict pattern and is looked up in the organization's own graph only: the details answer 404 and the map ignores it | `test_another_organization_is_never_drawn_or_explained`, `test_an_unknown_node_is_not_found`, `test_people_who_are_not_signed_in_are_sent_to_sign_in` |
| 82 | Run other code on the map's page: a script from elsewhere, a script changed on the server, or markup in a finding's title | The only script is the platform's own, served from the platform with its SHA-384 as Subresource Integrity; the CSP keeps `script-src 'self'` without `'unsafe-inline'`; titles are escaped; the script checks that the details it asked for carry their header | `test_the_only_script_is_the_platforms_own_pinned_by_its_hash`, `test_the_script_tag_carries_the_files_hash`, `test_the_hash_follows_the_file`, `test_the_script_reaches_nothing_but_the_platform` |
| 83 | Draw problems the owner never verified, or closed and accepted ones, on the map | Only findings inside a verified scope or a connected cloud account, open or mitigated | `test_closed_accepted_and_unverified_problems_are_not_drawn` |
| 84 | See or change another organization's vendors, accesses or files by changing the address or a form's values | Every query is filtered by the page's organization: objects of another organization answer 404, and forms offer and accept only the organization's own vendors, verified assets and members | `test_nothing_of_another_organization_can_be_reached`, `test_systems_and_vendors_of_another_organization_cannot_be_chosen` |
| 85 | Upload a script or a disguised file, and have the platform or a colleague's browser run it | Only PDF, PNG and JPEG files whose first bytes match their extension; never parsed or previewed; served only to analysts as an `application/octet-stream` attachment with a sandboxing CSP, `nosniff` and `no-store`; names reduced to safe characters | `test_an_upload_is_refused_with_a_plain_reason`, `test_the_name_of_an_upload_is_made_safe`, `test_uploading_and_downloading_a_file` |
| 86 | Fill the database with uploads | 10 MB per file, never more read; 200 MB per organization; 30 uploads an hour per person | `test_an_upload_has_a_size_limit_and_a_quota`, `test_uploads_are_rate_limited` |
| 87 | Make a lapsed vendor access disappear: report it fixed, close its ticket, or retest it | No retest is scheduled or run, and the engine refuses one; *Report as fixed* is refused; a fix reported elsewhere is undone while the register shows the lapse; it closes only on a review, a later end date or the end of the access | `test_a_register_finding_is_never_retested`, `test_a_register_finding_cannot_be_reported_as_fixed`, `test_a_fix_reported_elsewhere_is_undone_while_the_register_shows_the_lapse` |
| 88 | Keep a vendor's password or key in the register, or make the platform probe a vendor | Forms refuse values that look like a password or a key; nothing of a vendor's is scanned, tested or looked up | `test_a_secret_is_never_kept_where_a_name_belongs`, `test_the_access_form_refuses_what_does_not_belong` |
| 89 | Flood people with reminders, or send mail from a training organization | Once per state and date, to the person in charge or else the administrators; a training organization or `VENDOR_REMINDER_EMAILS=false` records without sending | `test_a_reminder_goes_once_to_the_person_in_charge`, `test_a_training_organization_never_sends_mail`, `test_reminders_by_mail_can_be_turned_off` |
| 90 | Reach another organization's pages, files or exports from a consultant's or a member's account, by its address or by putting its ids in one's own | Every organization URL checks membership or a grant, and every page reads only the organization of the page; a test reads every organization URL from the URL configuration and fails on one without the check | `test_every_organization_url_checks_membership_or_a_grant`, `test_nobody_of_one_organization_reaches_another_by_its_address`, `test_nothing_of_another_organization_is_reached_through_its_ids`, `test_no_page_download_or_menu_shows_another_organization` |
| 91 | Become an administrator of an organization through a consultant grant, or let oneself in | Grants are viewer or analyst only (a database constraint), only the organization's administrators give them, the admin site shows them read only, and a consultant never sees the grants page | `test_a_grant_can_never_name_an_administrator`, `test_read_and_work_reaches_an_analyst_page_but_never_an_administrator_page`, `test_a_consultant_never_sees_the_list_of_grants`, `test_closing_a_consultant_in_the_admin_ends_every_grant_at_once` |
| 92 | Keep a consultant's access after the work ends | An end date at most 365 days away; access stops at the end of its last day, and at once when taken back or when the account is closed; the daily check closes the grant in the record | `test_access_stops_at_once`, `test_the_last_day_is_included`, `test_the_daily_check_closes_lapsed_grants_and_closed_accounts` |
| 93 | Act through a grant without the organization seeing it | Every grant, change and end is in the organization's chain, and what a consultant does carries a mark shown in the activity record | `test_an_administrator_lets_a_consultant_in_and_it_is_recorded`, `test_what_a_consultant_does_is_marked_in_the_activity_record`, `test_the_consultant_changes_only_the_organization_that_let_them_in` |

### Found by the local mode review

Using the whole platform from a browser, as one person on one computer, found:

- A test run outside its window refused every planned probe one at a time, pausing between them,
  for minutes, and then reported "no open services". It now ends at the first refusal, says why,
  and the page refuses to start it outside the window.
- A run ended by the emergency stop could continue if testing was resumed before its next probe.
- Discovery and test runs ran inside the request when no broker was configured, holding the page
  for up to three minutes; discovery did so in every deployment.

### Found by the integration review

Merging the pull requests one by one, with CI running on PostgreSQL for the first time, found
problems that no single pull request showed. Each was fixed with a test:

- The CI workflow had never run: an unquoted `sqlite:///:memory:` made the YAML invalid.
- On PostgreSQL, the egress guard crashed while logging the refusal of a value that is not an
  address, and the syslog receiver closed its caller's connection inside a transaction. In-memory
  SQLite hid both.
- Posture results of a lapsed scope still counted in the score, and posture checks never ran on a
  schedule. Drills past their 24-hour deadline could still be confirmed, and expired only when
  someone opened their page.
- Monthly granularity of public statistics was documented but not implemented.
- Discovery resolved its first 200 names alphabetically. KEV and EPSS freshness, audit retention
  and lapsing proofs were invisible or depended on manual steps.
- Statements written for the passive platform (level 3 with vendor defaults, "no scanning") and a
  "MITRE ATT&CK for ICS" label on IT services no longer matched the code.

## 3. Application security self-review

This is a self-review against the areas covered by OWASP ASVS 5.0, not a formal assessment.

| Area | Status |
|------|--------|
| Authentication | Django password hashing and validators (minimum 12 characters); rate-limited login; no self-service sign-up. **Gap:** MFA is delegated to a reverse proxy or identity provider. |
| Sessions | HttpOnly, SameSite=Lax and Secure (production) cookies; 8-hour lifetime; logout by POST only. |
| Access control | One tenant-resolution path; role checks for viewer, analyst and administrator; two-person rule for notices, attestations and level 3 testing. |
| Input handling and output encoding | ORM only; CSV and JSON parsed with strict validation and length limits; YAML through `safe_load`; auto-escaping enforced by test. |
| Configuration | Production refuses debug mode, missing secrets and wildcard hosts; HSTS and HTTPS redirect; strict CSP, Permissions-Policy, COOP and CORP. |
| Outbound requests | One SSRF-safe client for user-supplied hosts, and one egress guard for all test traffic; integrations reach only their own host, checked again before each request; TLS verification everywhere; timeouts and size limits on every download. |
| Data protection | Minimised storage (banner excerpts of 256 characters, no payloads, no medical content, level 3 credentials never stored); daily retention purges for audit and decoy data and for messages from trackers, and a retention period for surface photos, where 0 keeps everything instead of deleting it. Integration tokens, chat addresses and signing secrets live in the environment only. |
| Logging | Tamper-evident audit log (a SHA-256 chain per organization) for authentication, proofs and their lapses, imports, sensitive views, notices, risk acceptances, exports, drill confirmations and late alerts, and every integration change, failed message and ticket changed in a tracker; a probe log of every test connection, refusals included. |
| Supply chain | Hash-pinned dependencies, SHA-pinned Actions, `pip-audit`, SBOM, Dependabot, CodeQL and Scorecard workflows. |

## 4. Quality

- **Classification.** On the synthetic training data (`load_training_data --scenario water`), all
  9 in-scope services were assigned the expected fingerprint: Modbus, Unitronics, tank gauge,
  BACnet, VNC, camera, OPC UA, Telnet and S7. This is a sanity check, not an accuracy measurement.
  A labelled real-world dataset is needed (see section 6).
- **Prioritisation.** The model is proved monotonic over all 48 input combinations
  (`test_model_is_monotonic_over_all_48_combinations`). Every finding stores the inputs, their
  points and the rule that fired. Combination rules only raise and never add up
  (`test_a_rule_only_raises_and_never_past_immediate`); each rule has a test, a broken chain stops
  raising (`test_a_broken_chain_stops_raising_the_other_finding`), and the order is stable
  (`test_the_final_order_is_stable`).
- **Remediation assistant.** The built-in provider's draft for every knowledge entry (every
  fingerprint, every change type and each of its checks) passes all five checks and cites every
  step of the plan; recorded answers of a hosted and a local model are judged by the check made for
  their mistake (`tests/test_assistant_evals.py`). No test calls a model: how well a real model's
  drafts read has not been measured yet.
- **Cloud connector.** Every recorded answer is checked against botocore's description of the call
  (`test_the_recordings_have_the_shapes_aws_answers_with`), and the same reader reads an account
  built in moto, an AWS simulator, through the real botocore clients
  (`test_the_reader_understands_aws_answers`). How S3 judges public access was written from AWS's
  documentation (R13.1) and covered case by case; it has not been compared with a real account.
- **Ticket and chat integrations.** Every service is imitated at the last step of the outbound
  guard by a fake that answers in the shapes its documentation shows (R14.1 to R14.6), and the
  signatures are checked against GitHub's and Jira's published test values, and Standard Webhooks
  signatures against the specification's definition. No test reaches GitHub, Jira, Slack or Teams:
  how a real tracker's workflow and limits behave has not been tried yet.
- **Compliance mapping.** Every identifier in the four framework files matches its framework's
  shape, every kind of evidence is accounted for in each file, and the report orders each
  framework's controls by state and by the explainable model's priority
  (`test_each_framework_shows_open_problems_first_by_priority`). Whether each control is the right
  one for its evidence is our reading of the official sources (R15.1 to R15.5); no auditor has
  reviewed it.
- **Attack path map.** No two nodes of a column overlap, every service sits between its problems,
  and the path through a node is the same in the server and in the script (`path_of`). Measured in
  the desktop app's Chromium on a synthetic organization of 650 problems in documentation ranges,
  600 of them drawn: 1,460 nodes, page ready in 0.25 s from a local server, about 1.3 ms to light a
  path on hover, 1.9 ms per arrow key, 16 ms to choose a node and 94 ms for its details; with the
  357 chains the engine then computed for it, 1,687 nodes ready in under 0.5 s.
- **Vendor access register.** Each state of an access, each way its finding opens, moves, reopens
  and closes, the chain with a remote access problem on the same host, reminders once per date,
  the evidence counted in the reports and the training register are tested
  (`tests/test_vendors.py`). The register knows only what people record, and whether its review
  checks fit a given vendor is our reading of CISA's guidance and the frameworks (R17.1 to R17.10),
  not an audit.
- **Consultants.** A test reads the 115 organization URLs from the URL configuration and fails on
  one without the membership or grant check. With both training organizations loaded, every URL
  is requested with the other organization's address and real ids, by GET and POST, every row of
  that organization, in every table that leads to one, is compared before and after, and every
  page and download a consultant and a member can open is searched for the other organization's
  marks (`tests/test_consulting.py`). These tests found that the drill webhook created settings
  on an unsigned request; it now only reads. A second factor for consultants depends on the
  identity provider in front of the platform, which the tests do not cover.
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
- The search-engine connector (ADR 0009) has been exercised with recorded answers only; it
  needs a run with a real Shodan key on a verified network.
- *Find my networks*, the registry and reverse-DNS proof and the check of a whole network
  (ADR 0011) have been exercised with recorded answers only; they need a first run on networks
  an organization owns, with its operators watching.
- The DMARC report reader (ADR 0012) has been exercised with synthetic reports in both formats
  and a simulated mailbox; it needs reports from real receivers and a first run against the
  operator's IMAP server.
- The remediation assistant (ADR 0013) has been exercised with its built-in provider and with
  recorded answers of a hosted and a local model; it needs a run with a real model, reviewed by
  people who know the systems. Redaction hides the names the platform knows and every address
  and e-mail pattern; it was tested on the synthetic scenarios only.
- The cloud connector (ADR 0014) has read a recorded account and moto's simulation only; it needs a
  first read of a real account with the documented role, and the two policies should pass IAM
  Access Analyzer's policy validation in that account.
- The ticket and chat integrations (ADR 0015) have been exercised against imitations of GitHub,
  Jira, Slack, Teams and a signed webhook only; they need a first run with a test repository, a
  Jira project with its own workflow, and a Slack and a Teams channel. Jira tokens belong to the
  platform's own operator: a hosted offering for several companies would need an OAuth 2.0 app
  first (R14.3).
- The HIPAA, PCI DSS, SOC 2 and ISO/IEC 27001 mappings (ADR 0016) are our own reading of the
  official sources and have not been reviewed by a Qualified Security Assessor, a CPA firm or a
  certification body. The PCI DSS and SOC 2 documents were not downloaded (a licence agreement and
  a download stand in the way): their identifiers were checked against the publishers' other
  pages and secondary sources, and should be checked against the documents before anyone relies
  on them.
- Signed releases and SLSA build provenance are planned for the first tagged release.
- Classification accuracy and detection false-positive rates need a labelled real-world dataset,
  ideally from a CERT pilot.
- Active tests and drills have been exercised against synthetic data and local fakes only; they
  need a pilot on networks the organization owns, starting with a maintenance window for any
  protected equipment.
- Roadmap items from the impact analysis: aggregate, model-level vendor feedback (CRA and ETSI
  EN 303 645), and a check of whether an organization's own addresses appear on public
  malicious-infrastructure lists.
- A geographic map of devices was deliberately left out: tables are more accessible and need no
  third-party scripts or map tiles under the strict CSP. The attack path map (ADR 0017) is drawn by
  the platform's own code and lists its chains as a table too; it was tried with a keyboard in one
  Chromium-based browser and has not yet been tried with screen readers by the people who use them.
