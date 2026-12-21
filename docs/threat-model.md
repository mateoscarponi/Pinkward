# Threat model

> **Update 2026-11-28 (ADR 0006).** The platform may now send active test traffic to verified
> assets. The new top risk is the platform being used as an attack launcher; see
> "Active validation" below. Earlier sections still apply.

Scope: the Pinkward application, its background workers and its data. Method: STRIDE per
component, plus abuse cases (how the tool itself could be misused) and a LINDDUN-style privacy
review. Controls reference [`design.md`](design.md) and the tests that enforce them.

## System and trust boundaries

```mermaid
flowchart LR
  U["Browser (user)"] -- "HTTPS (TB1)" --> W["Web app (Django)"]
  W --> DB[("PostgreSQL")]
  W --> Q[("Valkey: broker + cache")]
  Q --> K["Workers (Celery)"]
  K -- "TB2" --> EXT["Public services: KEV, EPSS, lists of package names, RDAP, DNS, Team Cymru, RIPEstat"]
  K -- "TB3" --> OWN["Owner HTTPS origins (ownership proofs, security.txt)"]
  K -- "TB4" --> SMTP["SMTP relay"]
  F["Uploaded CSV / JSON files"] -- "TB5" --> W
  K -- "TB6 (ADR 0006)" --> G["Egress guard"] --> T["Owner's verified assets (active tests)"]
  K -- "TB7 (ADR 0013)" --> LM["Language model: Ollama on this computer"]
  K -- "TB8 (ADR 0014)" --> AWS["Cloud provider API (AWS), read-only"]
  K -- "TB9 (ADR 0015)" --> TR["Trackers and chat: GitHub, Jira, Slack, Teams, signed webhooks"]
  TR -- "TB9: signed messages back" --> W
  PR["Programs and AI assistants with a pass"] -- "TB10 (ADR 0029)" --> W
```

| Boundary | What crosses it | Main concern |
|----------|-----------------|--------------|
| TB1 | User requests | Authentication, tenant isolation, CSRF, XSS |
| TB2 | Requests to public data services | Integrity of external data, availability |
| TB3 | Requests to host names supplied by users | SSRF and DNS rebinding |
| TB4 | Outbound notices | Spoofing and abuse of the platform as a mailer |
| TB5 | Files supplied by users | Parser abuse, injection, out-of-scope data smuggling |
| TB6 | Active test traffic to the owner's verified assets (ADR 0006) | The platform used against a third party; disruption of fragile devices |
| TB7 | Redacted finding sources sent to a language model, and its answers (ADR 0013) | Exposure data reaching a third party; prompt injection; invented advice |
| TB8 | Signed read-only calls to the cloud provider's API with the platform's or a role's temporary keys, and its answers (ADR 0014) | Theft of the keys; reading another customer's account; changing the account; a failed read taken for a fix |
| TB9 | Remediation tasks sent to a team's tracker or chat, their answers, and signed messages back about tickets (ADR 0015) | Theft of tokens and chat addresses; forged or replayed messages closing findings; the platform aimed at an internal service; flooding a tracker |
| TB10 | Questions of programs with a pass, and the answers they take away (ADR 0029) | A stolen pass; another organization's data; planted text that gives an AI orders; the maker of an AI program receiving the data |

## Assets

| Asset | Why it matters |
|-------|----------------|
| Exposure data (assets, observations, findings) | In the wrong hands, a target list |
| Verified scopes | Define who may see what |
| Notices and contacts | Could be abused for phishing or harassment |
| Audit log | Accountability; contains IP addresses (personal data) |
| Secrets (`DJANGO_SECRET_KEY`, model API key, AWS keys, tracker tokens, chat webhook addresses and integration signing secrets, SMTP and DMARC mailbox credentials, the single sign-on secret, database password) | Platform compromise |
| Public statistics | Must not re-identify organisations |

## Adversaries

1. Anonymous internet user.
2. Authenticated user of another organization.
3. Malicious or careless member of the same organization.
4. Someone trying to use the platform to find or contact targets.
5. A hostile device, honeypot or data feed that plants malicious content in banners or files.
6. Network attacker between the platform and external services.
7. A malicious instance operator (residual risk: see the end of this document).

## STRIDE

| Component | Threat | Control | Verified by |
|-----------|--------|---------|-------------|
| Login | **S**poofing: credential stuffing, brute force | Rate limit per IP and per username; strong password validators; audited failures with hashed usernames | `tests/test_auth.py` |
| Org-scoped views | **I**nformation disclosure across tenants | Single resolution path (`org_member_required`); 404 for non-members | `tests/test_orgs.py` and per-app tests |
| Ownership proofs | **S**poofing: claiming someone else's scope | Random expiring tokens; DNS records read from several validating resolvers that must agree, no aliases to other zones; HTTPS check; every proof checked again daily and closed within days when it is gone; attestation by a different staff member; size limits | `tests/test_scopes_verification.py`, `tests/test_scopes_views.py` |
| HTTPS proof and security.txt fetcher | **E**levation via SSRF; **T**ampering via DNS rebinding | Resolve and reject non-global IPs; connect to the pinned IP with SNI and Host of the original name; no redirects; size and time limits | `tests/test_netsafe.py` |
| Importers | **T**ampering: smuggling out-of-scope rows; parser abuse | Scope lock before storage; strict column handling; row and size limits; nothing evaluated | `tests/test_inventory_import.py`, `tests/test_importers.py` |
| Files of scanners | **T**ampering: results about other people's systems, entity bombs, very deep JSON; **I**nformation disclosure: passwords inside requests, answers and settings | Same scope lock, or a cloud account that passed its test; `defusedxml`; only named fields are taken; never shown as verified (ADR 0026) | `tests/test_scanner_files.py` |
| Reports of keys in code | **I**nformation disclosure: the report holds the keys, names and messages | Only place, rule and date are taken; a path with the key or an address in it is dropped; keyed fingerprint of the place; tests look for the key in every table and on the page | `tests/test_reposecrets.py` |
| Lists of a cloud account | **S**poofing: declaring somebody else's account; **T**ampering: a false or partial list | Only an administrator declares, and it is audited; entries of another account are refused; nothing in it is tested; a missing list closes nothing; closed is never verified | `tests/test_cloud_lists.py` |
| Banner rendering | **T**ampering/**E**levation via stored XSS from device responses | Auto-escaping everywhere (a test fails if any template disables it); strict CSP with no inline script; banners truncated and stripped of control characters | `tests/test_security_headers.py` |
| Notices | **S**poofing: fake notices; **R**epudiation | Two-person approval; fixed templates; recipients only from authoritative sources; audit trail of every transition | `tests/test_notices.py`, `tests/test_contacts.py` |
| Celery and Valkey | **T**ampering via deserialisation | JSON-only serialisation; Valkey password; never published on the host network | settings, `docker-compose.yml` |
| External data (KEV, EPSS, RDAP, RIPEstat) | **T**ampering in transit | TLS verification always on; no `verify=False` anywhere | code review + CodeQL |
| Whole app | **D**enial of service | Upload size limits, a limit on the work one cloud list may ask for, request timeouts, bounded Celery task time | settings |
| Audit log | **R**epudiation; tampering by administrators or anyone with database access | Append-only in the admin interface; a SHA-256 hash chain per organization (ADR 0008) shows a changed, deleted or reordered event; the purge leaves an anchor; the head hash is published in every evidence pack | `tests/test_audit.py`, `tests/test_audit_chain.py` |
| Look-alike domains (ADR 0010) | **E**levation: the platform used to watch someone else's brand, or to send takedown requests in its name | Names to watch come only from verified domain scopes; certificate logs and public DNS only, nothing is sent to the look-alike; a takedown request needs a second administrator, is sent by a person, and is addressed only to the abuse contacts that RDAP lists for the registrar and the hosting provider | `tests/test_lookalikes.py` |
| Network discovery (ADR 0011) | **E**levation: mapping someone else's networks | Searches start only from the organization's own addresses under the connector rule, never from typed text; RIPEstat is asked only about an AS that carries the organization's name; at most 50 addresses, 25 registry lookups, 3 AS numbers and 50 announced blocks per search, 10 searches an hour; candidates are seen by members only and never tested | `tests/test_networks.py` |
| Registry and reverse-DNS proof (ADR 0011) | **S**poofing: claiming a block that is not yours | Administrators only; four conditions at once (size limits, no shared provider, a registrant that names the organization, reverse names that lead to verified domains and none elsewhere); renewed at expiry; audited with the evidence. Residual: a resolver that lies could fake reverse names, as for every DNS-based proof | `tests/test_networks.py` |
| DMARC report files (ADR 0012) | **D**enial of service and **E**levation through hostile files: XML entity expansion, external entities, compression bombs | defusedxml with document types, entities and external references refused; each file at most 5 MB, inflated in a stream capped at 20 MB, at most 10 zip members, no nested archive or encrypted member, nothing written to disk; at most 20,000 rows per report; 20 files per upload and 30 uploads an hour | `tests/test_dmarc.py` |
| DMARC reports | **T**ampering: forged reports push an organization to block its own mail, or hide spoofing | Reports are stored only for verified domains, once per reporter and id; the path needs 14 days and two receivers and only proposes a record, which a person publishes; the reporters of every report are listed. Residual: anyone can mail a report to a public `rua` address, and a forged one can dilute a sender's figures with made-up passing mail, so a finding may close early | `tests/test_dmarc.py` |
| DMARC mailbox | **I**nformation disclosure of the mailbox password; **T**ampering in transit | Off unless set in the environment; never stored, logged or shown; implicit TLS with a verified certificate; read-only except the read flag; errors keep their kind only | `tests/test_dmarc.py` |
| Remediation assistant (ADR 0013) | **I**nformation disclosure: an organization's exposure data sent to a model provider | Off by default, with the built-in provider (no model) as the default; a provider that sends data elsewhere needs an administrator and a second confirmation; the organization's name, addresses, host names and e-mail addresses become placeholders before sending; the draft's page shows exactly what was sent; every request is audited with its destination and size | `tests/test_assistant.py` |
| Remediation assistant | **T**ampering: prompt injection through finding data, or an answer with an invented command, weakness or link, or without the right fix | Banners and typed text are never sources; answers are data, held to a JSON schema and five checks (run as evals in CI over recorded answers) and rendered escaped, never run; *Draft* until a person reviews it; a draft never changes a finding | `tests/test_assistant.py`, `tests/test_assistant_evals.py` |
| Remediation assistant | **E**levation through the platform's requests (SSRF), or **I**nformation disclosure of the key | The endpoint comes from the environment only; HTTPS on port 443 to that host alone, public addresses only, the checked address pinned, TLS verified, no redirects; header names and values validated; Ollama on loopback only; the key is never stored, logged or shown, and errors keep the HTTP status or error type | `tests/test_assistant.py`, `tests/test_netsafe.py` |
| Remediation assistant | **D**enial of service and cost: repeated drafts | Analysts only; one draft at a time per finding; 20 model drafts an hour per organization; 16,000 tokens, 1 MB and 120 seconds per answer | `tests/test_assistant.py` |
| Cloud connector (ADR 0014) | **E**levation: one customer makes the platform read another customer's account (the confused deputy) | An external ID per account, made by the platform; the connection test refuses a role that accepts the platform without it; every check compares the account the session answers for; the platform's own keys read directly only for the organization named in the environment | `tests/test_cloud.py` |
| Cloud connector | **T**ampering: the platform changes something in the account, or reads its files | Only read calls exist in the code; every session carries a session policy with the 13 reads, so even a role with broader rights reads only these; no object is listed or read | `tests/test_cloud.py` |
| Cloud connector | **I**nformation disclosure of the keys; **E**levation through the platform's requests (SSRF) | Keys in the environment only, never stored, logged or shown, and errors keep the AWS error code; AWS's files, profiles, metadata endpoints and configured endpoints ignored; requests through netsafe, to the AWS endpoints only and only while the connector is configured | `tests/test_cloud.py`, `tests/test_netsafe.py` |
| Cloud connector | **T**ampering: a failed or cut read closes a real finding, or a forged answer hides one | A finding closes only after a complete read of its service and region; errors and cut lists are shown with the permission they needed; answers come over TLS from AWS's own endpoints | `tests/test_cloud.py` |
| Cloud connector | **D**enial of service: a huge account, or repeated checks and tests | One check at a time per account, six an hour, ten tests an hour; 15 minutes per check; 5 MB and 30 seconds per answer; 1,000 buckets and 2,000 of each other resource per region | `tests/test_cloud.py` |
| Ticket and chat integrations (ADR 0015) | **S**poofing and **T**ampering: a forged or replayed message closes a finding | The signature is checked with the integration's secret before the body is parsed (constant-time comparison, ASCII only); each delivery identifier is applied once; older changes than the last applied are ignored; a signed webhook's `sent_at` must be within 15 minutes; a close only reports a fix, and only a retest verifies it | `tests/test_integrations.py` |
| Ticket and chat integrations | **I**nformation disclosure of tokens, chat addresses and secrets | Environment only, under each integration's own names; never stored, shown, logged or put in errors; pages say only whether each one is set | `tests/test_integrations.py` |
| Ticket and chat integrations | **E**levation through the platform's requests (SSRF) | Fixed hosts per kind; webhook hosts inside a verified domain or the operator's list; the integration's own destination checked again before every request; the outbound guard, HTTPS on 443, no redirects, no private addresses | `tests/test_integrations.py`, `tests/test_netsafe.py` |
| Ticket and chat integrations | **T**ampering: a tracker answer injects a link or a path | Issue numbers and keys are validated; the platform builds every link and path; links are never shown for training | `tests/test_integrations.py` |
| Ticket and chat integrations | **D**enial of service against a tracker, or the platform banned by one | 25 new tickets and 20 messages per integration a minute, 200 an hour, 50 a minute in all; growing waits with jitter, 10 tries; the whole integration waits when asked to slow down; the inbound endpoint takes 120 messages a minute per integration, 512 KB each | `tests/test_integrations.py` |
| Compliance mapping (ADR 0016) | **T**ampering: a wrong or edited mapping makes a control look supported | One reviewed file per framework; identifiers validated against each framework's shape; every kind of evidence mapped or listed as unmapped with a reason; the files load at start-up (`knowledge.E007`) and in CI; edition, source and date checked shown with each framework | `tests/test_compliance.py` |
| Attack path map (ADR 0017) | **I**nformation disclosure across tenants through a node's key; **T**ampering with the page's script | Both views resolve the organization by membership; keys match a strict pattern and are looked up in the organization's own graph only (404 otherwise); only open, visible findings are drawn; the only script is the platform's own, pinned by its SHA-384, with the CSP unchanged and no inline code | `tests/test_attack_paths.py` |
| Call-back drills (research R51) | **I**nformation disclosure: a drill used to single out a worker, or its word read by who practises | No field for a name, only a wide area and counts; the word only for analysts, erased with the result and never in the activity record; numbers, addresses and keys refused in the rule | `tests/test_callbacks.py` |
| Declared answers (ADR 0027) | **R**epudiation and **S**poofing: an answer nobody stands behind, or a consultant who answers for a client | Administrators of the organization only, never a grant; name and date next to the answer; every answer audited; it expires within a year and never supports a control | `tests/test_insurance.py` |
| Vendor access register (ADR 0018) | **I**nformation disclosure across tenants: another organization's vendors, accesses or files | Every query filtered by the page's organization; objects of another organization answer 404; forms offer only the organization's own vendors, verified assets and members | `tests/test_vendors.py` |
| Vendor access register | **T**ampering and **E**levation through an uploaded file: a script or a disguised file run by the platform or the browser | PDF, PNG or JPEG only, signature checked against the extension, 10 MB, 200 MB per organization, 30 uploads an hour per person; safe names; never parsed or previewed; downloaded only by analysts, as an `application/octet-stream` attachment with `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff` and `no-store` | `tests/test_vendors.py` |
| Vendor access register | **I**nformation disclosure of vendors' secrets; probing a vendor | Only names of accounts, tools and keys are kept, and forms refuse values that look like a password or a key; nothing of a vendor's is scanned, tested or looked up, and its findings are never retested | `tests/test_vendors.py` |
| Consultants (ADR 0019) | **I**nformation disclosure across tenants: a consultant, or a member, reaches an organization that did not let them in | One resolution path for every organization page, which accepts a membership or an active grant for that organization only; a test walks every organization URL with real data of two organizations, by GET and POST, and compares every row of the other one | `tests/test_consulting.py` |
| Consultants | **E**levation: a grant that makes a consultant an administrator, or a consultant who lets others in | Viewer or analyst only, enforced by a check constraint; only the organization's administrators grant, change or end; grants are read only in the admin site; the grants page answers 404 to consultants | `tests/test_consulting.py` |
| Consultants | **S**poofing of a consultant account, which reaches several organizations | Access ends at its date, at once when taken back or when the account is closed; an organization can ask for a second step, which covers its consultants (ADR 0023); what a consultant does is marked in each organization's record | `tests/test_consulting.py` |
| Help programs (ADR 0032) | **E**levation and **I**nformation disclosure: a program looks at an organization that did not ask, or at more than it agreed to | Only an administrator of the organization joins it; the program's people get 404 on every organization page and on other programs; counts only; what was fixed before joining, and what is no longer proven, is left out; leaving erases its line at once | `tests/test_programs.py` |
| Help programs | **I**nformation disclosure: totals that give one organization away, by subtraction or between two looks | Frozen months; thresholds of the public statistics; unnamed organizations left out when too few; rounding to 5. Residual: a program that gave its code to one organization knows who joined, and months differ by whoever came or went | `tests/test_programs.py` |
| Help programs | **R**epudiation: who looked at the figures | Every look and download in the record of each organization they count | `tests/test_programs.py` |
| Sign-in (ADR 0023) | **S**poofing with a stolen password | Second step with codes that work once; no session before it; sessions that never gave it are closed; the admin site has no form of its own; five wrong codes stop the page | `tests/test_second_step.py` |
| Web pages (ADR 0024) | **T**ampering: a hostile page that sends the reader elsewhere, fills the memory, or speaks to an analyst or an AI assistant | Redirects only inside proven domains, other hosts never contacted; 1 MB, 150 items and 120-character pieces at most; escaped on one screen; findings, and so the assistant, never repeat a word of it | `tests/test_pages.py` |
| Sign-in | **S**poofing with a fake sign-in page | Passkeys only answer the platform's own address, and each answer works once | `tests/test_passkeys.py` |
| Sign-in | **T**ampering: an intruder removes the second step or turns off the organization's rule | A confirmation from the last five minutes, with the second step itself if there is one; every change audited | `tests/test_second_step.py` |
| Sign-in | **I**nformation disclosure: codes read from a copy of the database | Keys and recovery codes encrypted with a key that is only in the environment | `tests/test_second_step.py` |
| Single sign-on (ADR 0023) | **S**poofing: an address nobody verified, a reused address, a token for another person or application, an answer from another browser | Linked by issuer and `sub`; an e-mail links once, only if verified, to one account; one-time state and PKCE; issuer, audience, expiry and person checked | `tests/test_single_sign_on.py` |
| Single sign-on | **E**levation: whoever runs the provider takes over the platform | Operators' accounts are never opened or linked; the second step is still asked for | `tests/test_single_sign_on.py` |
| Single sign-on | **E**levation through the platform's requests (SSRF); **I**nformation disclosure of the client secret | netsafe, only the hosts the operator named, no redirects; private addresses only if the operator allows them, never loopback or cloud metadata | `tests/test_single_sign_on.py` |
| Evidence packs | **T**ampering: a file of a pack is changed after it was handed out | `manifest.json` and `SHA256SUMS` list the SHA-256 of every file; members only; every export audited | `tests/test_audit_chain.py` |
| Rules of engagement (ADR 0025) | **T**ampering and **E**levation: someone with the database raises the level, widens the hours, moves the rules to another network or approves level 3 | Ed25519 signature over the whole content, the scope and the organization, checked by the egress guard before each connection; the approval has its own; no exception for unsigned rows | `tests/test_signatures.py` |
| Signing key | **S**poofing: a false key in the database or in a file; a stolen key | A key counts only if it opens with the platform's secret; never read from the file being checked; one algorithm; replaced private keys erased; a leaked key's signatures refused. Whoever controls the server can still sign | `tests/test_signatures.py`, `tests/test_receipts.py` |
| Probe log | **R**epudiation: connections of a test changed or deleted later | Hash of all the rows of each run in the organization's chain when it ends | `tests/test_signatures.py` |
| Receipts of fixes | **T**ampering and **S**poofing: a changed or invented receipt, or a signature made for something else | DSSE envelope with a type of its own, strict reading, made only from sealed records after verifying the chain | `tests/test_receipts.py` |
| Receipts of fixes | **I**nformation disclosure: which system it is, or that the problem is back | Address and name hidden by default; no hash that could be guessed; the public page never says whether it came back; tenant checks as on every page | `tests/test_receipts.py` |
| API for programs (ADR 0029) | **S**poofing with a guessed, stolen or old pass | 256 random bits, only the hash kept, constant-time comparison; an end within 90 days; ended at once by an administrator, or when its maker leaves; first use of each day in the chain with its address | `tests/test_api.py` |
| API for programs | **I**nformation disclosure across tenants, or through a browser session | The organization is the pass's own and no address names one; sessions open nothing; each address marked with its permission and walked by a test; traps left out | `tests/test_api.py` |
| API for programs | **T**ampering: an order for an AI hidden in a name, a record or a note | Three kinds of text in separate fields; banners never given; typed text only if the maker of the pass ticked it; plans from the knowledge base. The labels lower the risk, they do not end it | `tests/test_api.py` |
| MCP program (ADR 0029) | **I**nformation disclosure of the pass | One HTTPS address, checked; no redirect followed; the pass comes from the environment and is never printed | `tests/test_api.py` |
| Question before touching (ADR 0030) | **E**levation: a yes for a system of someone else, through a name, a redirect or a strange spelling | The guard's own rules; one spelling; names looked up once and only under proven domains; every address must pass; level 3 is not in the list | `tests/test_gate.py` |
| Question before touching | **R**epudiation of what a program asked | Each question in the hash chain before the answer leaves | `tests/test_gate.py` |
| Question before touching | A program that does not ask, or ignores a no | Not stopped here. The page says so, and to use a container without internet or a firewall | Accepted, ADR 0030 |
| Signed scope file (ADR 0030) | **T**ampering, or one kind of signed file used as another | DSSE with its own type; at most 14 days and level 2; it cannot be taken back, and the page says so | `tests/test_gate.py` |
| Risk acceptance | **E**levation and **R**epudiation: one person hides a finding by accepting its risk, for ever | A second administrator must approve; nobody approves their own request; at most 365 days; the finding reopens with a retest when it ends; every step audited | `tests/test_remediation_lifecycle.py` |
| Response deadlines | **D**enial of service: missed deadlines trigger a burst of tests | One action per missed deadline; retests only within signed rules and their window, through the egress guard; none for training data | `tests/test_remediation_lifecycle.py` |

## Abuse cases

| ID | Abuse | Control | Residual |
|----|-------|---------|----------|
| A1 | Build a target list of exposed water utilities | No search feature; collection only for verified scopes; public statistics aggregated with k ≥ 10 | None added beyond public search engines |
| A2 | Claim a victim's network with a forged proof | Proof requires control of DNS, reverse DNS or the HTTPS origin, or a second person's attestation | Compromised DNS accounts are out of scope |
| A3 | Upload a CSV containing other people's devices to store or view them | Scope lock drops out-of-scope rows before storage and records only a count | — |
| A4 | Use notices to phish operators | Two-person approval, authoritative recipients, fixed text, sender identity, rate limits | A malicious instance operator |
| A5 | Plant JavaScript in a device banner to attack the analyst | Escaping, CSP and sanitisation (see STRIDE) | — |
| A6 | Re-identify an organisation from public statistics | Opt-in, minimum group size, coarse dimensions, monthly granularity enforced by a snapshot frozen for the month (no live figures to difference) | Small countries with one large utility: suppressed by k |
| A7 | Make the platform request internal addresses (SSRF) | SSRF-safe client | — |
| A8 | Remove the safeguards in a fork | Open-source code cannot prevent this. Since ADR 0006 the platform sends test traffic, but deliberately less than common open-source scanners: a connection and banner, one TLS handshake and web request, read-only checks and one login with a credential the owner supplies. There are no exploits, credential lists, brute force or internet-wide search to unlock. | Accepted: a fork gains less than freely available tools already offer |
| A9 | Reach a local-mode instance, which needs no sign-in, from another computer or a malicious web page | Settings refuse `LOCAL_MODE` outside development and with any host name but `localhost`, `127.0.0.1` and `[::1]` (no DNS rebinding); the middleware refuses requests from non-loopback addresses; `runlocal` binds to loopback only; every change is a POST behind CSRF protection; `check --deploy` reports it as an error | Anyone with an account on the same computer can use it, as with any local development server |
| A10 | Use the remediation assistant to send an organization's data to a model, or to draw attack instructions out of it | Off by default; an administrator turns it on and the only models it can ask run on the same computer; no chat box, so nothing typed reaches a model; names and addresses hidden first; an answer with a command that is not in the knowledge base is refused | What the model on that computer keeps of the redacted text |
| A12 | Close a finding without fixing it by closing its ticket, or by forging a tracker's message | A message back must carry the integration's signature; closing a ticket as done only reports a fix and schedules a retest, which reopens the ticket if the problem is still there; closing it without a fix changes nothing, since accepting a risk takes two people in the platform | Someone with write access to the tracker can close tickets as done: each one is retested |
| A13 | Present the report as a certification, or hide a weakness behind an accepted risk, to an auditor, a customer or an insurer | "Guidance, not a certification" on the report, every control's file in the evidence pack and each finding's page; no "met" or "compliant" state; an accepted risk is never counted as support and the pack lists it; the pack's hashes and audit chain show what the platform saw and when; the insurance page never mixes what was verified with what a person declared, and has no score | Someone can still misquote a printed page; the pack lets the reader check it |
| A11 | Use the platform to read or change a cloud account that is not yours | The role must require the account's external ID, which the platform makes and shows only to that organization's members; account numbers are checked at every read; only read calls exist, each session limited by the read policy | An owner who gives the role broader rights: each session still reads only the 13 documented actions |

## Privacy review (LINDDUN-style)

| Threat | Where | Mitigation |
|--------|-------|------------|
| Identifiability | IP addresses are personal data (R9.5) | Shown only to verified owners; never in public data; audit IPs purged after the retention period |
| Identifiability | DMARC reports list the addresses and envelope domains that sent mail in the organization's name | Members of the organization only; failure reports (`ruf`), which carry message content, are never read; reports deleted after `DMARC_RETENTION_DAYS` (180) |
| Disclosure | The remediation assistant can send a finding's sources to a model provider | Opt-in per organization; names, addresses and e-mail addresses become placeholders; what was sent is shown and audited; the built-in provider sends nothing |
| Identifiability | Cloud resource names and the `Name` tag can contain people's names | Only identifiers, the `Name` tag, regions, addresses and settings are kept, for the organization's members; no other tag, object or log is read; only the latest check keeps its list of resources |
| Identifiability | Messages from trackers name the person who closed or reopened a ticket | Only a user name is kept, for the organization's members; messages are deleted after `INTEGRATION_EVENT_RETENTION_DAYS` (180) |
| Disclosure | Tickets carry finding details into a tracker or chat that more people read | The administrator picks the destination and the level of detail: *brief* sends only the title, priority, deadline and a link back, with no address, reasons or plan, for channels many people read; chat hears only news |
| Disclosure | The public list of breaches could learn whose domain is looked at | The whole list is fetched, the same for everyone; people look up their own domain themselves and only counts are written down, never an address |
| Linkability | Combining aggregates over time | Monthly granularity; suppression below k = 10 |
| Disclosure | Medical servers could leak patient data | No images or patient metadata are ever stored or displayed |
| Unawareness | Organizations unaware their data feed statistics | Public statistics are opt-in per organization |
| Non-compliance | Retention without purpose | Retention settings applied by a daily purge job (0 keeps everything, never deletes all); data minimisation in importers |

## Assumptions and residual risks

- The instance operator is trusted to provision accounts and attest scopes honestly. Their actions
  are audited, but they could misuse their own instance.
- TLS termination is provided by a reverse proxy in front of the application.
- DNS answers are as trustworthy as the configured resolver. Operators should use a validating
  resolver.
- A passive view cannot see firmware versions. CVE matches stay "possible" until the owner confirms them.
- The mappings to HIPAA, PCI DSS, SOC 2, ISO/IEC 27001, NIS2, CISA CPG 2.0 and Cyber
  Essentials are our reading of each framework and have not
  been reviewed by a Qualified Security Assessor, a CPA firm or a certification body (ADR 0016).

## Active validation (ADR 0006)

| Component | Threat | Control | Verified by |
|-----------|--------|---------|-------------|
| Test engine | **E**levation: the platform used to attack a third party | Egress guard re-resolves every destination and refuses anything outside the organization's active verified scopes; no target accepted from free text | `tests/test_validation.py` |
| Test engine | **T**ampering via DNS rebinding between check and connect | Connect to the address that was checked; re-check before each connection | `tests/test_validation.py` |
| Shared infrastructure | **E**levation: port tests against a CDN or hosting provider because one host name was verified | Port tests need the address block itself verified; host-name scopes get HTTP checks only | `tests/test_validation.py` |
| Check of a whole network (ADR 0011) | **E**levation and **D**enial of service: walking a block reaches third parties or fragile devices | Verified IPv4 networks with signed rules only; level 1 whatever the rules allow; 16 addresses per run; every probe through the egress guard (scope, window, protected packs, rate, emergency stop, probe log); a refusal stops the run; blocks of shared providers cannot be proven by registry and reverse DNS | `tests/test_network_check.py` |
| Fragile devices | **D**enial of service against controllers or medical devices | Protected packs stay at level 0; rate limits; maintenance windows; emergency stop | `tests/test_validation.py` |
| Level 3 simulation | **R**epudiation; misuse as a password guesser | One attempt per account, vendor defaults only, second-person approval, every probe audited | `tests/test_validation.py` |
| Ownership attestation | **S**poofing now authorizes traffic, not only visibility | Second-person attestation, size limits, expiry, audit; rules of engagement signed per scope | `tests/test_scopes_verification.py` |
| Surface discovery | **I**nformation disclosure: mapping someone else's domain | Seed is always a verified domain scope; results stay inside the organization; candidates are never tested | `tests/test_discovery.py` |
| Automatic discovery | **D**enial of service: repeated verification saves flooding the queue | One queued run per domain at a time (cache lock), only the first verification triggers it, weekly monitoring otherwise | `tests/test_discovery.py` |
| Surface monitoring (ADR 0007) | **I**nformation disclosure: photos keep IP addresses and names over time | Same tenant resolution as every page; changes of a lapsed scope are hidden; photos purged after `SURFACE_SNAPSHOT_RETENTION_DAYS`; no traffic beyond discovery and posture | `tests/test_monitoring.py` |
| Surface monitoring | **T**ampering: a flaky source makes a surface look gone, or a forged change opens findings | Names gone only after two missed runs; empty MX or NS answers need confirming; candidates never open findings; change types validated at start-up | `tests/test_monitoring.py` |
| Manual monitoring runs | **D**enial of service: repeated "Run now" | Analysts only; one run per organization at a time; the weekly run skips organizations already running | `tests/test_monitoring.py` |
| Surface discovery | **D**enial of service through huge certificate-transparency answers | 30 s timeout, 8 MB cap, 500 names, 200 resolutions, 25 RDAP lookups per run | `tests/test_discovery.py` |
| Cipher probes | **D**enial of service or intrusion through the TLS probes | One ClientHello per weak family, read until the ServerHello and closed; nothing a client from a decade ago would not send; confirmed assets only | `tests/test_netsafe.py` |
| Posture checks | **E**levation: checks aimed at a third party | Run only on confirmed assets inside verified scopes; the TLS probe and HTTPS client refuse non-public addresses and connect to the checked address | `tests/test_posture.py`, `tests/test_netsafe.py` |
| Posture checks | **T**ampering: hostile servers return huge or malicious responses | Body limits (512 KB for a home page, 32 KB for other files), short timeouts, no redirects except to the same site for `security.txt`; summaries are fixed text and evidence is rendered escaped | `tests/test_posture.py` |
| External engine | **T**ampering: a swapped binary runs with the platform's privileges | Off unless configured; version and SHA-256 pinned and checked before every run; no shell; fixed arguments; intrusive tags excluded. Residual risk: the engine resolves host names itself, so the guard authorizes each target immediately before the run | `tests/test_validation.py` |
| Level 3 credential | **I**nformation disclosure of the owner's credential | Never stored, never logged; only its length is audited; one attempt | `tests/test_validation.py` |
| Drill syslog receiver | **S**poofing: forged syslog confirms a drill that was never detected | Only allowed sources are read (loopback by default); 64-bit random tokens seen only in drill traffic and the owner's alerts; only drills still waiting can be confirmed, once; 8 KB and rate limits per source | `tests/test_drill_syslog.py` |
| Tripwire address (`/t/<token>`) | **T**ampering and **D**enial of service: anybody can call it, with any content | One fixed answer for every token and method; the body is never read; only address, day, count and 100 printable characters of the program's name are kept; 60 counted hits a minute per address, 300 addresses a day; nothing is fetched, followed or sent back | `tests/test_tripwires.py` |
| Tripwire text to copy | **T**ampering: text that breaks out of the web server configuration it goes in | The path takes only letters, numbers, dots, dashes, underscores and slashes; addresses are always the platform's own | `tests/test_tripwires.py` |
| Drill webhook | **S**poofing: forged confirmations inflate detection coverage | HMAC-SHA256 over the body with a per-organization secret, constant-time comparison, unknown organizations answer like bad signatures, 120 requests per minute, 64 KB body limit | `tests/test_drills.py` |
| Network drills | **D**enial of service or confusion on fragile devices | Sent through the egress guard at level 1; protected equipment gets a bare connection only, inside a maintenance exception | `tests/test_drills.py` |
| Exports | **T**ampering: CSV injection when a report is opened in a spreadsheet | Cells that start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with a quote | `tests/test_reports.py` |
| Exports | **I**nformation disclosure: reports leave the platform | Members only, same tenant resolution as every page, every export audited | `tests/test_reports.py` |
