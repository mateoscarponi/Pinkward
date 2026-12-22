# Design

This document describes the architecture and the main design decisions. Decision IDs (`D…`)
and research IDs (`R…`) refer to [`research.md`](research.md). The reasoning about purpose and
misuse is in [`impact.md`](impact.md); the security analysis is in
[`threat-model.md`](threat-model.md).

## Goals

1. Show any organization what the internet can see of **its own** systems, test them safely, and
   explain how to fix them.
2. Make every finding actionable: a priority, plain-language steps, detection rules, and a way to
   confirm the fix.
3. Help CERTs turn exposure data into deliverable notices and measure the outcome.
4. Give an attacker nothing they do not already have.

## Non-goals

Any traffic outside a verified scope, Internet-wide search, denial of service, brute force,
exploitation, changes to tested systems, screenshots of remote systems, and public lists of exposed
devices. Active tests on verified assets follow
[ADR 0006](adr/0006-owner-authorized-active-validation.md), which supersedes ADR 0002.

## Architecture

```mermaid
flowchart LR
  subgraph Sources["Data the owner already has or is entitled to"]
    SS["Shadowserver report CSV"]
    INV["Own inventory CSV"]
    SH["Own check of verified networks (no outside company)"]
    CL["Own cloud accounts (AWS): a read-only role"]
  end
  subgraph Platform
    SC["Scope lock: drop anything outside verified scopes"]
    KB["Knowledge base: fingerprints (YAML)"]
    VI["KEV + EPSS (bulk sync)"]
    PR["Prioritisation model"]
    RM["Remediation plans"]
    NT["Notices (two-person approval)"]
    MT["Metrics (k-anonymous public stats)"]
    DT["Detection rules + decoy guidance"]
  end
  OWN["Verified owner / CERT"]
  TK["Team's tracker or chat (GitHub, Jira, Slack, Teams, a signed webhook)"]
  SS --> SC
  INV --> SC
  SH --> SC
  CL --> PR
  SC --> KB --> PR
  VI --> PR
  PR --> RM --> OWN
  RM --> TK
  TK --> RM
  PR --> NT --> OWN
  RM --> MT
  KB --> DT --> OWN
```

The application is a Django 5.2 LTS monolith with Celery workers for background jobs,
PostgreSQL for storage and Valkey (or Redis) as broker and cache. There are no external
front-end dependencies, so a strict Content-Security-Policy is possible. The only script, the
attack path map's, is the platform's own and is pinned by its hash (ADR 0017).

### Modules

| App | Responsibility | Iteration |
|-----|----------------|-----------|
| `core` | Security headers, rate limiting, tamper-evident audit log, SSRF-safe HTTP client, shared utilities | 1–2, 14 |
| `orgs` | Organizations (tenants), memberships, roles, tenant isolation | 1 |
| `scopes` | Networks and domains an organization claims, and proofs of control | 2 |
| `knowledge` | Fingerprint knowledge base, organized in packs, loader and validator; compliance framework files | 3, 6, 23 |
| `inventory` | Assets of every kind, observations, importers, scope lock, surface discovery | 3, 6, 7 |
| `vulns` | KEV and EPSS synchronisation | 3 |
| `remediation` | Findings, prioritisation, remediation steps | 3 |
| `notices` | Contact discovery and the notice workflow | 4 |
| `metrics` | Remediation tracking and public aggregate statistics | 4 |
| `posture` | Mail, TLS, HTTP, security.txt, DNSSEC and dangling-alias checks | 8 |
| `validation` | Testing policies, egress guard, levels 1–3, retest, emergency stop, check of a whole network | 9, 18 |
| `drills` | Detection drills, alert confirmation webhook, coverage by technique | 10 |
| `reports` | Posture score history, executive report, NIST CSF 2.0 and CIS v8 mapping, view of seven other frameworks, exports | 11, 23 |
| `callbacks` | The rule to check a request by another way, and its drills by hand (research R51) | 41 |
| `insurance` | What insurers ask: answers from stored evidence, and what an administrator declares, kept apart | 31 |
| `monitoring` | Dated photos of the surface, the changes between them, weekly monitoring and its findings | 12 |
| `lookalikes` | Domains that imitate the verified ones: certificate logs, public DNS, findings, takedown requests | 17 |
| `brandaudit` | Addresses and phone numbers that AI assistants give as the organization's, read from pasted answers | 27 |
| `receipts` | Signed receipts of verified fixes, the public page that checks them and the stand-alone program | 40 |
| `api` | Passes for programs, the read-only JSON API and the stand-alone MCP program | 46 |
| `gate` | The question other programs ask before touching a system, the never list and the signed scope file | 47 |
| `packages` | Names in uploaded dependency files, compared with the whole public lists of PyPI and npm | 30 |
| `disclosure` | The `security.txt` file and policy an organization publishes, and the reports people send it, written down by hand | 29 |
| `leaks` | Breaches of other companies that hold the organization's addresses: counts written down by hand, no address kept | 37 |
| `accounts` | The second step at sign-in, recovery codes and optional single sign-on | 31 |
| `networks` | The organization's networks from registry and routing records, and their proof by registry record and reverse DNS | 18 |
| `dmarc` | DMARC aggregate reports from uploads or a mailbox, who sends mail in the domain's name, the guided path to `p=reject`, findings | 19 |
| `assistant` | Plain-language drafts of a finding and its fix from the knowledge base, with citations, checks, redaction and interchangeable providers | 20 |
| `cloud` | Read-only cloud connector, AWS first: accounts, the read through the egress guard, exposure rules, inventory and findings | 21 |
| `integrations` | Remediation tasks in GitHub Issues, Jira, Slack, Teams or a signed webhook, kept in step both ways | 22 |
| `attack_paths` | The attack path map: hosts, services, problems and exposure chains laid out on the server, with the platform's own script pinned by its hash | 24 |
| `vendors` | The vendor access register: vendors, their ways in, reviews, reminders, findings for lapsed accesses, evidence files kept and never opened | 25 |
| `consulting` | Consultants across organizations: grants that each organization gives, the portfolio, the daily close of lapsed grants | 26 |
| `programs` | Help programs that organizations join by themselves: consent, monthly counts that name nobody, totals in CSV | 52 |
| `detection` | Suricata and Sigma rule generation | 5 |
| `intel` | Decoy event import, STIX 2.1 export, tripwires ([ADR 0031](adr/0031-tripwires.md)) | 5, 16 |

## Tenancy, roles and accounts

- **Organization kinds:** asset owner/operator, CERT/CSIRT, research. **Sector** feeds the
  human-impact estimate (life-safety sectors: water, energy, health care, chemical, fuel,
  transportation, food).
- **Roles:** viewer (read), analyst (import, edit plans, draft notices) and administrator (manage
  scopes, approve notices).
- **Isolation:** every organization-scoped view resolves the organization through
  `orgs.access.org_member_required`. Non-members get 404 (`D8.1`).
- **Consultants:** a person outside the organization reaches it only through a grant that one of
  its administrators gives: the viewer or analyst role, never administrator, until a date
  ([ADR 0019](adr/0019-consultant-mode.md)). A test walks every organization URL and fails on a
  view without the check.
- **Help programs:** an organization's administrator may let a program count its problems, never see
  them ([ADR 0032](adr/0032-help-programs.md)). Running one opens no page of any organization.
- **Accounts** are created by the instance operator. There is no self-service sign-up, which keeps
  the set of people who can hold verified scopes small and accountable.

## Ownership verification (`scopes`)

A **scope** is a CIDR network or a DNS domain. Detailed data are collected and shown only for
scopes with a valid, unexpired proof. The design borrows the ACME idea of proving control of an
identifier with a random challenge ([ADR 0001](adr/0001-owner-verified-access.md)).

| Method | Scope type | What the owner does | Why it proves control |
|--------|-----------|---------------------|-----------------------|
| DNS TXT | Domain | Publish `exposure-ownership=<token>` at `_exposure-ownership.<domain>` | Only the domain's DNS operator can publish it |
| HTTPS file | Domain | Serve the token at `https://<domain>/.well-known/exposure-ownership/<challenge-id>` | Only the operator of the HTTPS origin can serve it. The file is fetched from an address that every resolver gives for the domain, and an alias to somebody else's server is refused |
| Reverse DNS TXT | CIDR | Publish the TXT record at the reverse-DNS name of the network address, for every /24 in the scope | Reverse zones are delegated to the address holder. Classless (RFC 2317) delegations work because resolvers follow the CNAME. |
| Registry record and reverse DNS | CIDR | Nothing to publish: an administrator presses *Check and add* on a network found by *Find my networks*, or picks the method on the scope page | Every condition at once: the registry names the organization, the block is not a shared provider's, and reverse names of its addresses lead back to the verified domains and nowhere else (reverse zones are run by the block's holder; [ADR 0011](adr/0011-network-discovery.md)) |
| Attestation | Any | A staff member other than the requester records why the organization controls the scope (for example a CERT mandate or confirmation from the ISP) | Accountable human decision, fully audited |

- Tokens are 32 random bytes (`secrets.token_urlsafe`). Challenges expire after 7 days; proofs are
  valid for 90 days (attestations for 365).
- DNS records are read from three resolvers, one by one (`scopes/resolvers.py`, setting
  `OWNERSHIP_RESOLVERS`): at least two must answer, all that answer must agree, and an alias to a
  zone outside the scope is refused, because its owner would be answering (R20.1 to R20.3). The
  resolvers validate DNSSEC, so a forged answer in a signed zone is no answer, and the page says
  whether the zone is signed.
- Automated proofs are checked again every day (the registry method, every week). When the record
  is gone the proof ends in three days, and in fourteen when nobody answered: a domain that was
  sold stops being testable within days, not months.
- A scope shows a warning when its renewal needs someone: an attestation in its last 30 days, or
  an automated proof whose re-check failed. A lapse hides the scope's data and stops collection
  and tests, so every lapse is also recorded in the audit log.
- Size limits stop anyone from claiming huge ranges: both reverse-DNS methods cover IPv4 /20 to /32
  and IPv6 /48 to /128; attestations cover IPv4 /16 or smaller and IPv6 /32 or smaller.
- HTTPS proofs use the SSRF-safe client (`D8.3`): resolve, reject non-global addresses, pin the
  checked IP, verify TLS for the original host name, no redirects, a 4 KB limit and short timeouts.

## Data collection (`inventory`)

**Scope lock.** Every importer passes rows through one function that accepts a row only if its
IP lies inside an active CIDR scope, or its host name inside an active domain scope, of the
importing organization. Everything else is discarded **before** storage and only counted. A
mixed or malicious file therefore cannot be used to store other people's data.

| Source | Format | Notes |
|--------|--------|-------|
| Shadowserver reports (R3.4, R3.5) | CSV | Native parser for the Accessible ICS report and other scan reports that share its core columns |
| Owner inventory | CSV with documented columns | For operators who know their public addresses |
| nmap (R41.2) | XML | Open ports and what answers; only a name somebody asked for counts for the scope |
| nuclei, Prowler (R41.1, R41.3) | JSON Lines, JSON-OCSF | Kept as *reported by a tool*, never as verified ([ADR 0026](adr/0026-files-of-other-tools.md)) |
| Own check of a verified network | Level-1 check (ADR 0011) | Pinkward connects to its own verified addresses, inside the signed rules; no outside search engine (ADR 0020) |

**Asset kinds.** An asset is a network service (address, port, transport) or a named item of the
attack surface: `domain`, `hostname`, `ip`, `certificate`, `email_domain`, `cloud_storage` or
`code_repository`. Services are unique per organization by address, port and transport; named
assets by kind and identifier. A database constraint makes each kind carry its identity.

**Minimisation.** Stored per observation: IP, port, transport, protocol, vendor, product,
version, host name, country, time, source, and a banner excerpt cut to 256 printable characters
and always rendered escaped. Never stored: full banners, raw responses, screenshots, credentials,
medical content.

**Decoys.** Owners can mark an asset as a decoy. Decoys produce no findings, notices or metrics
(`D6.3`).

## Surface discovery (`inventory.discovery`)

Discovery starts **only** from a verified domain scope, never from free text. It uses public
records and sends no traffic to the organization's systems:

| Source | What it gives | Limits |
|--------|---------------|--------|
| Certificate transparency (crt.sh JSON) | Host names under the domain that appeared in unexpired certificates | 30 s, 8 MB, 500 names; wildcards and names outside the domain dropped |
| DNS | MX and NS host names of the domain; the targets of every CNAME alias; CNAME, A and AAAA of each host name | 200 host names resolved: the domain, its MX, NS and SPF hosts, then the names closest to the domain; the run notes how many were left out; non-public addresses dropped |
| DNS TXT (SPF policy) | Host names (`a`, `mx`, `include`, `exists`, `redirect`) and address ranges (`ip4`, `ip6`) allowed to send the domain's mail | 40 terms; macros skipped; hosts outside the domain kept as mail providers, never as assets |
| RDAP | Network block, holder name and handle for each address | 25 lookups per run, through the IANA bootstrap |

Each result becomes an asset (`domain`, `hostname`, `email_domain` or `ip`). It is **confirmed**
when it lies inside an active scope of the organization, and a **candidate** otherwise, for
example a mail provider or a hosting address. Candidates are never tested, appear only on the
organization's own *Attack surface* page, and come with the scope that would promote them: the
RDAP block when it is within proof size limits, the single address otherwise, or the registrable
domain. A signal re-evaluates every discovered asset whenever a scope is verified, expires or is
deleted. CNAME targets are kept for the dangling-record check of the posture checks.

**Address blocks.** The page groups addresses by the RDAP block that holds them, adds the ranges
named in the SPF policy, and offers to verify each block when a proof can cover it (IPv4 /20 or
smaller, IPv6 /48 or smaller). Verified blocks are what allow port tests at level 1 and above.

**From domain to surface in minutes.** The first time a domain scope becomes verified, a signal
queues its discovery as a background task, after the database commit, so the owner who has just
published the TXT record sees the surface without another click. Surface monitoring re-runs
discovery for every verified domain each week (see below). The dashboard shows the three steps
(add the domain, publish the record, see the surface) until they are done.

## Posture checks (`posture`)

Checks every organization needs, run on confirmed domains and host names. They read only what the
domain publishes: DNS records, its registration dates, the TLS handshake a browser performs, the
home page with its headers and two well-known files.

| Check | Applies to | Fails or warns when | Source | CSF 2.0 · CIS v8 |
|-------|-----------|---------------------|--------|------------------|
| SPF | Domain | No record, several records, `+all`, no `-all`/`~all` | RFC 7208 | Protect · 9 |
| DMARC | Domain | No policy, `p=none`, partial quarantine, testing mode (`t=y`) | RFC 9989 | Protect · 9 |
| SPF limit | Domain | More than 10 DNS lookups or 2 empty ones, an include without a record (fail); 9 or 10 (warn) | RFC 7208 | Protect · 9 |
| DMARC reports | Domain | No address, an address that does not accept them (warn) or does not exist (fail) | RFC 9990 | Detect · 9 |
| DKIM | Domain | Informational: keys can only be guessed by selector | RFC 6376 | Protect · 9 |
| MTA-STS | Domain | No record, unreadable policy, not in `enforce` mode, a mail server left out | RFC 8461 | Protect · 3 |
| TLS reports | Domain | MTA-STS without them, or no valid address | RFC 8460 | Detect · 9 |
| CAA | Domain | Informational when nothing limits who may issue certificates | RFC 8659 | Protect · 3 |
| Domain registration | Domain | Ends within 45 days (warn) or 14 (fail); asked to the registry (RDAP) | RFC 9083 | Identify · 1 |
| Domain lock | Domain | On hold or being released (fail); being moved, or not locked against it (warn). Same answer of the registry; country domains that say nothing are *not known* | RFC 8056, ICANN | Protect · 12 |
| Name servers | Domain | One that does not exist (fail), only one (warn); informational when all are under one domain | RFC 2182 | Protect · 12 |
| BIMI | Domain | Informational | BIMI Group | Protect · 9 |
| DNSSEC | Domain | No DS record at the parent | RFC 4033 | Protect · 12 |
| TLS | Host name | Untrusted or expiring certificate; TLS 1.0 or 1.1 still accepted; broken cipher suites accepted (NULL, export, anonymous, RC4: fail); weak suites accepted (3DES, static RSA) or no forward secrecy (warn) | RFC 9325 (BCP 195) | Protect · 3 |
| HTTP headers | Host name | Missing HSTS (fail), CSP, nosniff, Referrer-Policy, frame protection, short HSTS | OWASP Secure Headers | Protect · 16 |
| security.txt | Host name | Missing, no Contact, expired | RFC 9116 | Identify (ID.RA-08) · 17 |
| Dangling alias | Host name | CNAME target no longer resolves (subdomain takeover) | Microsoft guidance | Identify · 1 |

The page *Certificates* lists the current certificates of the proven names, from the logs discovery
reads and from what the TLS check sees, with a guess of how each is renewed (research section 45).

To learn which cipher suites a server still accepts, the probe sends one TLS 1.2 ClientHello per
weak family, listing that family's IANA codes, and reads only the suite the server picks in its
ServerHello before closing the connection. The result does not depend on which suites the local
crypto library still implements. A server that offers only weak suites fails instead of being
reported as unreachable. When DNS does not answer, the check could
not run: silence is never read as a missing record. Every check that does not pass, including one that could not run, gives
a first fix.

The TLS probe resolves the name, refuses non-public addresses and connects to the checked address,
like the HTTPS client. Each result keeps the date it first failed, so time to fix can be measured.
The posture score is the share of checks passed (a warning counts half; information and errors are
not counted).

Checks run every day for every organization (`posture.run_scheduled_checks`), and on demand. A
failure in one organization does not stop the others. The network checks run before any database
transaction opens, and the results are then saved together. The page and the score show only
confirmed assets in a scope that is still verified, the same rule as every other view: a lapsed
scope keeps its history but stops counting.

## Outside view without a third party (`inventory.outside`)

Implements [ADR 0020](adr/0020-no-outside-search-engine.md), which replaced the search-engine
connector of ADR 0009. No outside company is asked what it sees.

- **Address rule.** `authorize(organization, address)` runs before an address is looked up or
  tested: it must lie inside a verified network of the organization, or be an address that a name
  under one of its verified domains points to. Anything else raises `OutOfScope`.
- **Not in your inventory.** A service that only the check of a whole network (ADR 0011) has seen
  (`DISCOVERY_SOURCES`; no observation from the inventory, a report or a test) opens a finding of
  the change type `not-in-inventory` (`knowledge/changes.yaml`), with its plan; it closes when
  another source sees the service.

## Surface monitoring (`monitoring`)

Implements [ADR 0007](adr/0007-surface-monitoring.md). Discovery and the posture checks each take
a photo of the surface; monitoring keeps the photos and says what changed between them.

**Photos.** After every discovery run and every posture run, a `SurfaceSnapshot` stores what the
latest run of each source saw, per organization: for each verified domain, its names (with their
sources, addresses and alias targets, and whether they are inside a verified scope), its addresses
and its mail and name servers; and the latest status of every posture check, with certificate
expiry dates. A photo is the previous one with the observed part replaced, so each one is complete
and any two can be compared. A domain whose scope lapsed is dropped from the next photo.

Public sources fail now and then, so a photo keeps what it could not observe:

| Situation | What the photo does |
|-----------|---------------------|
| Certificate logs did not answer | Names found only there stay, and so do the companies known to issue certificates for each name |
| A name is missing from one discovery | It stays; it is gone after two misses in a row |
| A name was not resolved (the 200-name limit) | It keeps the addresses it had |
| An MX or NS answer is empty | The previous servers stay until a second run confirms it |
| A check could not run | Its previous verdict stays as its *settled* status |

**Comparison.** `monitoring.compare` is a pure function of two photos. It reports, each in plain
language with a first fix:

| Change | Finding (priority from ADR 0003) |
|--------|----------------------------------|
| New host name inside a verified scope | *New host name*: none + open + not automatable + low = Monitor |
| New name outside the verified scopes | None: it stays a candidate, never checked, tested or turned into a finding |
| Name gone, or pointing elsewhere (alias target if it has one, addresses otherwise) | None: reported, and an open *New host name* finding closes |
| New name servers, or mail servers replaced | *Name servers changed*, *Mail servers changed*: public (R11.9) + open + high = Urgent |
| Certificate from a company never seen for that name (or, for a new name, for the domain) | *Certificate from a new company*: public (R11.9) + open + medium = Planned |
| Certificate expiring within 30 days | *Certificate expires soon*: none + open + medium = Planned |
| Check that got worse (pass, needs attention, fails) | *DMARC got worse* and so on, with inputs per check; a dangling alias is Urgent |
| Check fixed, certificate renewed | None: the matching finding closes as *verified fixed* |

A TLS check that fails only because of its certificate's date is reported as the certificate, not
twice. The first photo of a domain, or of the checks, is a baseline: verifying a domain never
reports its surface as new.

**Findings.** The change types, their model inputs, plans and ATT&CK mappings are data in
`knowledge/changes.yaml`, validated strictly at start-up and in CI like the fingerprints. A finding
refers to its type with a key such as `change:new-host` or `change:check-regressed:dmarc` and
stores what changed (`Finding.change`); its page shows it. A finding closes by itself when its
cause is gone, or, for changes only the owner can judge (a new host, new servers), at the next
photo after the owner reported it as fixed. A cause that comes back reopens the finding. Findings
count in the score and the reports, but not in the public statistics.

**Schedule and pages.** The weekly beat entry `monitoring.run_scheduled_monitoring` starts one
`MonitoringRun` per organization with a verified domain: discovery of each domain, then the
posture checks, then the comparison with the photo taken before the run. Analysts start the same
run from the *Changes* page, which compares the latest photo with the one 7, 30 or 90 days older
and lists the photos and runs. The dashboard shows *What changed since* the photo of a week ago.
Photos are kept `SURFACE_SNAPSHOT_RETENTION_DAYS` days (180; 0 keeps all), the latest always.

**Training data.** Organizations created by `load_training_data` are marked as training: their
discovery and posture checks answer from recordings (`inventory/training.py`) instead of the
internet, so synthetic data never mix with live answers about the real `example.com`. The
logistics scenario can carry a week of monitoring (`--history`), recorded through the same
pipeline; local mode adds it.

## What AI assistants say (`brandaudit`)

Assistants sometimes answer "where do I sign in?" with an address that belongs to nobody (R22.1).
The page offers five fixed questions with the organization's name in them. A person asks them in any
assistant and pastes the answer. **Pinkward calls no AI service**: there is no key, no cost, and
nothing about the organization leaves the platform.

- `reading.py` finds domains and phone numbers with regular expressions. The text of the answer is
  read once and not stored; `BrandClaim` keeps each address and number.
- `services.places` compares them with the verified domains and what people declared as theirs
  (`BrandFact`), and public DNS says whether the others have an owner. Names on services where
  anyone can publish are set apart. Nothing is sent to a suggested site, and pages show it as text,
  never as a link.
- *Watch it* hands a name to the look-alike domains below, with the technique `ai-answer`: weekly
  DNS, the usual finding when it can hold a site or send mail, and the takedown request.

## Package names (`packages`)

- `reading.py` reads a dependency file as data (`json`, `tomllib`, short patterns; 5 MB and 5,000
  names at most) and says for each name where it comes from: the public registry, an own index,
  several at once, or a folder or address. The file, the addresses in it and any password are not
  kept.
- `lists.py` fetches the whole list of names of a registry and keeps six bytes of hash for each, in
  256 rows per registry (`PackageBucket`), with the day a name appeared for those that came after
  the first reading. No registry is asked about one name (`D30.1`).
- `resemblance.py` finds names one slip away from the 1,000 most downloaded packages.
- `services.judge` writes the verdict of each name when a file arrives and after each daily refresh;
  `verdicts.py` holds the words and the fix of each. What could not be compared is *not known*.
- The results stay on their page. A `Finding` needs an asset, and a name in a file is not one
  (`D30.6`).

## Your web pages (`pages`)

Implements [ADR 0024](adr/0024-reading-your-own-web-pages.md).

- `reader.py` asks for one page as one kind of visit, through `probes.http_request` and the egress
  guard. It follows redirects only inside the proven domains and reads 1 MB at most.
- `markup.py` reads the page with the standard `html.parser`: scripts, links with how hidden they
  are, visible text, hidden text, and text in comments and attributes.
- `signs.py` turns the visits into things a person should decide about (`Found`), with fixed rules.
- `services.read_page` makes three visits, a fourth if they differ, and brings the `PageItem` rows up
  to date. `WatchedPage.baseline_at` is the first time somebody decided: what appears later is new.
  Each domain's reading is a `TestRun` of kind `pages`, with its probe log.
- `pages.check_due_pages` runs every hour and reads the pages not read since yesterday whose hours
  are open.
- `chatbots.py` recognises chat widgets in the same reading, with the marks of
  `knowledge/chat_widgets.yaml`, and keeps what a person said of each one (R50).
- `findings.py` keeps at most two findings per page, `change:page-tampered:<id>` and
  `change:page-script-new:<id>`. They never repeat a word of the page.

## Look-alike domains (`lookalikes`)

Implements [ADR 0010](adr/0010-lookalike-domains.md): domains registered to look like the
organization's own, found in certificate logs and described from public DNS, without ever
contacting them.

**Variants.** `lookalikes.variants` is pure code over the data in `knowledge/lookalikes.yaml`
(endings, words, look-alike characters, letters of other alphabets that look Latin, two-label
public suffixes and keyboard rows). For a brand (`example` of `example.com`) it generates, by
technique, the names an attacker would pick: a letter missing, doubled or swapped, a neighbouring
key, another vowel, a hyphen, an extra letter, look-alike characters (`1` for `l`, `rn` for `m`),
letters of other alphabets (in punycode), the name with a word (`example-login`) and other endings.
`classify` recognises a name seen in the logs as one of them and explains how in plain words; a
test checks that every generated variant classifies back to its own technique.

**A check.** `lookalikes.services.run_check`:

| Step | What happens | Limits |
|------|--------------|--------|
| Brands | The registrable domains of the verified domain scopes | Never text a person typed |
| Questions | A name search (`%example%`) per brand of five or more characters, then one question per variant under any ending (`examp1e.%`): the most deceptive half every week, the rest in turns | `LOOKALIKE_MAX_CT_QUERIES` (30) per check, two seconds apart, 8 MB per answer, three failures in a row stop it |
| Names | Each name of each certificate classified; own names and non-matches dropped | 200 look-alikes per check, newest certificates first |
| DNS | Name servers, addresses (public ones), mail servers (a null MX means none) and SPF | `LOOKALIKE_MAX_DNS_CHECKS` (50) per check: new look-alikes first, then the oldest checks; none for look-alikes marked as ours |
| Findings | Status and finding of every look-alike brought in line, then the combination rules | One transaction |

**Statuses and findings.** A look-alike with a web address or mail servers is *active* and has a
finding `change:lookalike-domain:<id>` on the domain it imitates: Planned from the change type,
raised by three combination rules that read its signals (`mail`, `address`, `new_certificate`,
younger than `LOOKALIKE_RECENT_CERTIFICATE_DAYS`): mail servers or an address with a new
certificate make it Urgent, both make it Immediate. Without address or mail it is *watched*; after
two DNS checks in a row without records it is *gone*. A person marks it *ours* or *harmless*
(with a reason); either closes the finding, and a harmless one reopens when it gets a newer
certificate, an address or mail servers. Every decision is audited.

**Takedown requests.** For an active look-alike, *Prepare a takedown request* lists the abuse
contacts of its registrar (RDAP via `dns.json`) and of the host of its first address (RDAP via the
IP bootstrap), never the look-alike's own. The notice workflow (`notices`) gains a kind:
a *takedown request* holds look-alike findings only, renders the fixed `takedown.txt` template with
the evidence, defaults to TLP:CLEAR and needs the same second administrator before a person sends
it.

**Schedule and pages.** The weekly monitoring run checks look-alikes after discovery and the
posture checks; analysts start a check from the *Look-alike domains* page (*Your name and keys*),
which lists look-alikes that need attention, are watched, were decided or are gone, and the recent
checks. Training organizations answer from recordings (`lookalikes/training.py`, `.test` names and
documentation addresses), loaded with the monitoring history.

## Finding the organization's networks (`networks`)

Implements [ADR 0011](adr/0011-network-discovery.md): the address blocks around the organization's
own addresses, from public records that need no account, and a proof that a block is its own.

**Sources** (`networks/sources.py`). RDAP through the IANA bootstrap (the registered block, its
name and the entity with the `registrant` role, with its handle); Team Cymru's IP to ASN mapping
over DNS (`origin`, `origin6` and `AS<n>.asn.cymru.com` TXT records: the routed prefix, the origin
AS and its name); RIPEstat's `announced-prefixes` (every prefix an AS announces, JSON capped at
2 MB and 500 prefixes); and DNS for reverse names. Every source returns plain data; callers keep
only the type of an error. `NETWORK_ANNOUNCED_PREFIXES` turns RIPEstat off (its terms ask for
written permission for commercial products) and `RIPESTAT_SOURCEAPP` identifies regular users.

**Search.** *Find my networks* (an analyst, at most 10 an hour per organization, in the
background) and every weekly monitoring run start from the organization's addresses that pass the
address rule (`inventory.outside.authorize`): inside a verified network or pointed to by
a name under a verified domain, at most 50. Each one gets a routing lookup and, up to 25, a
registry lookup. When an AS name holds every word of the organization's name and the AS is not a
shared provider's, RIPEstat lists its prefixes: up to 3 AS numbers and 50 announced blocks per
search. Blocks known only from routing get their registry record afterwards, within the same cap.
Each block is stored as a `NetworkCandidate` (how it was found, holder and handle, AS, up to 20 of
the organization's addresses in it), and each search as a `NetworkSearch` with its counts, errors
and trigger.

**Status.** *Verified* when an active scope of the organization holds the block; *shared* when
its holder, network name, AS name or AS number matches a provider in `knowledge/networks.yaml`;
*too large* beyond the proof limits; *not proven* after a failed check; otherwise *may be yours*.
The provider list (cloud, content delivery and hosting, by AS number and name words) and the
legal-form words ignored in names are validated at start-up and in CI (`knowledge.E005`).

**Proof** (`check_ownership`, method `registry_rdns`). An administrator presses *Check and add*;
four conditions must hold at that moment: the size limits of the reverse-DNS proof; no shared
provider; a registrant with the handle of a network verified another way, or whose name holds
every word of the organization's name; and reverse DNS of up to 16 addresses (the known ones
first, then spread evenly) with at least 2 names under a verified domain that resolve back to the
same address and none under another domain. Success creates the scope and a verified proof with
the evidence; the proof is re-checked before expiry like any automated method. A failure marks the
candidate *not proven* and names the condition that failed. A network can be checked
`OWNERSHIP_CHECKS_PER_HOUR` (20) times an hour, the same limit as a proof check.

**Pages.** *Find my networks* (*What is exposed*) lists the networks with their holder, AS,
the organization's addresses in each and their status, and the recent searches; a network's page
shows what the public records say, the four conditions with their results, the reverse names that
were read and, once verified, the link to its rules of engagement. Training organizations answer
from recordings (`networks/training.py`: documentation AS numbers and prefixes, reverse names
under the scenario's domains), loaded with the monitoring history.

## Who sends mail in your name (`dmarc`)

Implements [ADR 0012](adr/0012-dmarc-reports.md): the DMARC aggregate reports that receivers send
to a domain's owner, read for the verified domains only, and the guided path from `p=none` to
`p=reject`.

**Reading** (`dmarc/reports.py`). Files come from the *Mail in your name* page (an analyst, up to
20 files per upload and 30 uploads an hour per organization) or from the mailbox. A file is XML,
gzip or zip, told apart by its first bytes, and at most `DMARC_MAX_FILE_BYTES` (5 MB) as received.
Compressed data is inflated in a stream that stops at `DMARC_MAX_XML_BYTES` (20 MB); a zip may
hold at most 10 members, never an encrypted member or a nested archive, and only its XML members
are read. Nothing is written to disk. defusedxml parses each document with document types,
entities and external references refused (R11.15). A report needs an id, a reporter, a policy
domain and a plausible date range (at most 366 days, none of it more than two days ahead), and
at most `DMARC_MAX_RECORDS` (20,000) rows; a row with an invalid address, count or result is
skipped and counted. The RFC 9990 format and the older RFC 7489 one are both read.

**Storing** (`dmarc/services.py`). A report is stored only when its policy domain is, or is under,
an active verified domain of the organization; any other is counted as outside and dropped. A
report is stored once per organization, reporter and report id. Each import is a `ReportImport`
with its counts and its first 20 errors, audited as `dmarc.import`. The daily job `dmarc.refresh`
deletes reports older than `DMARC_RETENTION_DAYS` (180) and brings every domain's findings in line
with its reports and its current policy.

**Mailbox** (`dmarc/mailbox.py`). Off unless `DMARC_IMAP_HOST`, `DMARC_IMAP_USER` and
`DMARC_IMAP_PASSWORD` are set in the environment. The hourly job `dmarc.read_mailbox` connects
with implicit TLS (port 993) and a verified certificate, reads at most 50 unread messages of at
most 10 MB, imports their report attachments for every organization that verified the domain
(never a training organization), marks each message read and never deletes one. Each run is a
`MailboxRun`; its errors keep their kind only, never the server's words.

**Senders** (`dmarc/senders.py`). Over the last 14 days, rows are grouped into senders: an address
in a verified network; else the first DKIM signer that passed (with its selector when the domain
is the organization's own); else the envelope domain when SPF passed; else the address alone.
`knowledge/mail_senders.yaml` names common mail services by their signing and bounce domains
(validated at start-up and in CI, `knowledge.E006`), but never makes one *yours*: anyone can open
an account at a mail service. A person marks a sender as *yours* or *not yours*
(`SenderDecision`, audited as `dmarc.sender_decided`). Each sender is *passing* (98 % or more of
its mail passes), *forwarded* (most failures carry a receiver's forwarding reason), *yours, but
failing*, *not recognized* or *not yours*.

**Path** (`dmarc/path.py`). Six steps: publish a record, ask for reports, fix your own senders,
move to quarantine, move to reject, done. The current record is the posture check's; `t=y` and a
`pct` under 100 count as one level lower. Going up needs 14 days of reports from at least 2
receivers, every sender of yours passing, and a decision on every unrecognized sender with 1 % or
more of the mail; reject also needs 14 days of reports at quarantine. The page shows what holds
the next step back and the exact record to publish. It never changes DNS.

**Findings** (`dmarc/findings.py`). *Forged mail in your name was delivered*
(`change:dmarc-spoofing`) and *Your own mail fails DMARC* (`change:dmarc-sender-failing`), one of
each per mail domain, on the verified domain's asset, with the signal `enforced`. The rules
`forged-mail-delivered-without-enforcement` and `own-mail-failing-under-enforcement` raise them to
Urgent. They close when the reports of the last 14 days no longer show the problem, and stay as
they are when no report arrived in that time. A posture run that reads a DMARC record refreshes
them through `checks_finished`.

**Pages.** *Mail in your name* (*Your name and keys*) lists the domains with their policy, their step,
their pass rate and what needs attention, then the upload form, the mailbox and the recent
imports. A domain's page shows the path, the senders by status with their addresses and decisions,
and the recent reports; a report's page shows its rows. Training organizations get 14 days of
reports for `example.com` from two receivers (`dmarc/training.py`), built as XML and imported
through the same parser, loaded with the monitoring history.

## Active validation (`validation`)

Implements [ADR 0006](adr/0006-owner-authorized-active-validation.md).

**Rules of engagement.** Each verified scope has a `TestingPolicy`: the requested level, the rules
text, a contact, an optional daily window (UTC), a probe rate (at most the instance ceiling,
`ACTIVE_TESTING_MAX_PROBES_PER_MINUTE`, itself capped at 600), and an optional exception for
protected equipment with a maintenance window. Signing records the administrator and the time;
any change signs again and clears a level 3 approval. The **effective level** is 0 while the
scope is unverified or the rules are unsigned, and 2 while level 3 lacks approval by a second
administrator.

**Egress guard.** `validation/egress.py` is the only module that opens sockets for tests (a test
fails if any other module in the app does). Before every connection it checks, in order: the
instance switch and the organization's emergency stop; that the address is public; that a given
host name still resolves to the address; that an active CIDR scope with a sufficient effective
level contains the address, or that an active domain scope contains the host name and the
connection is an HTTP check on port 80 or 443; the daily window; the protected-equipment
exception; and the probe rate. It then connects to the address it checked. Every decision,
including refusals, is written to the probe log first.

| Level | Probes |
|-------|--------|
| 1 | TCP connection to every TCP port in the knowledge base and a banner read without sending anything; on every open web port, one HTTP request, over TLS where the port expects it, which records the TLS version, cipher and certificate fingerprint and gives the classifier the `Server` header and page title; one HTTP GET on verified host names |
| 2 | Level 1 plus read-only checks: directory listing, published `.git`, Elasticsearch, Docker API and Redis (`PING`) without authentication. An optional external engine runs only when its binary matches a pinned SHA-256 and reports the pinned version, with intrusive, denial-of-service, fuzzing, brute-force and remote-code-execution templates excluded |
| 3 | One HTTP Basic login attempt with a credential the owner supplies (used once, never stored), and one GET to each usual administration-panel location (phpMyAdmin, Tomcat manager, Jenkins, Adminer, WordPress), which submits nothing, so no account can be locked |

Ports used only by protected packs, assets classified there and assets marked safety-critical
stay untested unless a maintenance exception is open. Targets are the addresses already known
inside the scope (from imports, reports, tests and discovery; an address only an outside view
has seen is left to the check of the whole network), at most `ACTIVE_TESTING_MAX_TARGETS`, so a
test run never walks a whole block. Probes are paced to the policy rate. Results enter through the importer with
source `active`, so they pass the same scope lock, classification and prioritisation as imports.

**Check of a whole network** ([ADR 0011](adr/0011-network-discovery.md)). For a verified IPv4
network with rules signed at level 1 or higher, a run of kind `sweep`, always at level 1, walks
the addresses nobody listed: `ACTIVE_TESTING_SWEEP_ADDRESSES` (16, at most 256) per run, from the
cursor on the policy (`sweep_next`). It connects to every knowledge-base TCP port, reads the
banner and identifies web services with one request, all through the egress guard. A protected
port is skipped; any other refusal ends the run at that address and the cursor stays there; a
closed window or the emergency stop discard the slice. An hourly beat entry
(`validation.check_networks`) starts the next slice while the window is open until the block is
covered, and a new pass a week after the last one; administrators start one from the rules page,
which shows the ports, the known addresses and where the cursor stands. Open services enter
through the importer with source `sweep`, an outside view: a service no other source has seen
opens a *Not in your inventory* finding. IPv6 networks are not walked.

**Rules of engagement document.** Each scope has a printable document with the scope, the requested and allowed level, the window, the rate, the contact who can stop the tests, any exception for protected equipment, the limits no signature can change, and both signatures.

**Retest.** A finding on a network service can be retested on its own. The retest connects to that
one service and, at level 2, repeats the check that confirmed the issue. If the issue is gone the
finding becomes *resolved* with `verified_fixed_at` and its evidence; if not, a finding reported as
fixed goes back to *open*.

Only an answer can verify a fix, and an answer that the service is gone verifies only a fix that
somebody reported. From outside, a service that was removed, one stopped for maintenance and one
too busy to accept connections look the same, so a retest confirms what a person said was done and
never guesses it:

- A port that refuses the connection verifies the fix when the finding is *Fix reported*. On a
  finding nobody reported as fixed the result is *no conclusion*, and the page says to report the
  fix and retest. The retests the platform schedules by itself follow the same rule.
- A port that stays silent twice counts only when another service of the same address, already in
  the inventory, answers before and after one more silent try (silent, witness, silent, witness):
  asked once, a witness could answer just as an outage ends. It also needs the reported fix. The
  witness shows that the address can be reached, not that the same machine answered, and the page
  says so. A fix that rests on silence is tested again the next day, not a month later.
- A service that still answers, whose level 2 check no longer finds the problem, is verified with
  or without a report: that is an answer about the problem itself.

Otherwise, and when a level 2 check gets no usable reply, the result is *no conclusion* and the
finding stays as it was: a network problem looks the same as a fix. A finding that comes back loses its `verified_fixed_at`. Training data answers from the
scenario, so nothing is sent, and the label says so: *Verified fixed (practice)*, "the practice
scenario's recorded answer, no connection was opened", in the message, the page, the resolution and
the activity record.

A retest has four answers. *Verified fixed*, *Still present* and *No conclusion* are above. The
fourth is *Closed from outside, not verified yet*: the service is gone, but its flaw is one
attackers use, so the finding waits for a person to look for an intrusion (`remediation/intrusion.py`).
The message, the page and the activity record all use those words.

Three checks can earn *Verified fixed*: a retest, a check of a connected cloud account and the
daily posture checks. `Finding.verified_by` names the one behind a finding, and the label on the
finding's page, the list of tickets and the comment on a ticket carry it.

## Detection drills (`drills`)

A drill checks that a generated rule actually raises an alert. It targets one exposed service
that a generated Suricata or Sigma rule covers.

| Mode | What happens | Needs |
|------|--------------|-------|
| Benign connection | One connection through the egress guard, sending a single line `PINKWARD-DRILL <token>`; for protected equipment the connection is opened and closed without sending anything | Level 1 rules of engagement; administrator |
| Synthetic log event | No traffic. A firewall log line in the fields the Sigma rule reads (`dst_ip`, `dst_port`, `action`), with the token in the message, for the owner to inject into its pipeline | Level 1 rules of engagement; analyst |

The alert is confirmed by a person, or automatically: a SIEM posts `{"token": ...}` as JSON, or a
log forwarder posts raw lines containing the token, to `/hooks/drills/<organization>` with an
HMAC-SHA256 signature of the body (`X-Signature-256`) under a per-organization secret. Drills not
confirmed within 24 hours count as missed: an hourly job marks them, and an alert that arrives
later, by any channel, is recorded in the audit log (`drill.late_alert`) but never turns a miss
into a detection. Both modes need the scope's rules of engagement
signed at level 1 or higher, so drills run only where the organization opted into testing.

**Inbound syslog.** `manage.py drill_syslog` (the optional `drills` profile in Compose) receives
plain syslog over UDP and TCP (RFC 5424 or RFC 3164; RFC 6587 octet counting or one message
per line), so a SIEM or sensor can confirm drills without HTTP. Syslog has no authentication,
so only sources in `DRILL_SYSLOG_SOURCES` (loopback by default) are read, messages are capped
at 8 KB and rate-limited per source, and a message can only confirm a drill still waiting for
its alert, by its unguessable token. Each drill stores the ATT&CK techniques of its service,
so coverage per technique (covered, missed, untested over 90 days) and the median time to detect
can be reported.

## Reports (`reports`)

**Posture score (0–100).** A weighted average of the parts that have data: exposure (50), posture
checks (30) and detection coverage (20). Exposure starts at 100 and loses 25 points per open
Immediate finding, 10 per Urgent, 3 per Planned and 1 per Monitor, never below 0. Posture is the
share of checks passed (a warning counts half). Detection is the share of ATT&CK techniques with a
detected drill in the last 90 days. A daily task stores one snapshot per organization, so the
report can show the trend.

**Executive report.** An HTML page designed to print to PDF: score and trend, key numbers (open,
resolved, median time to fix, median time to detect), the five findings to fix first, and the
framework view. Exports: findings and posture checks as CSV (cells that start like spreadsheet
formulas are neutralised) and the whole report as JSON.

**Evidence pack.** A ZIP built with the standard library: `report.html` and `report.json`, the two
CSV exports, one JSON file per CSF 2.0 subcategory (`evidence/nist-csf-2.0/`) and per CIS control
(`evidence/cis-controls-v8/`) listing every piece of evidence for and against it (findings,
verified fixes, posture checks, drills, signed rules of engagement, the inventory) and the
findings whose risk was accepted, which count on neither side, one JSON file per mapped control
of the other frameworks (`evidence/<framework>/`),
`audit/chain.json` with the verification of the organization's audit chain, `manifest.json` with
the SHA-256 and size of every file and the chain's head, and `SHA256SUMS` for `sha256sum -c`. The
framework view's counts are computed from the same evidence, so the page and the pack agree.

**Framework mapping.** Each finding, posture check, retest, drill and signed testing policy is
evidence for or against an outcome of **NIST CSF 2.0** (CSWP 29, February 2024) and a **CIS
Controls v8** control:

| Evidence | CSF 2.0 | CIS v8 |
|----------|---------|--------|
| Exposed service (finding) | ID.RA-01, PR.IR-01; PR.PS-02 with CVEs; PR.AA-05 for remote access, web and cloud | 4, 12; 7 with CVEs; 6 |
| Verified fix (retest) | RS.MI-02 | — |
| Mail authentication, DNSSEC, HTTP headers | PR.PS-01 | 9, 12, 16 |
| TLS, MTA-STS | PR.DS-02 | 3 |
| security.txt | ID.RA-08 | 17 |
| Dangling alias; inventory | ID.AM-02; ID.AM-01 | 1 |
| Detection drills | DE.CM-01 | 8, 13 |
| Signed rules of engagement | GV.RR-02 | 18 |

Recover has no automated evidence and the report says so. The mapping shows which outcome the
evidence supports; it is not a full assessment.

**HIPAA, PCI DSS, SOC 2, ISO/IEC 27001, NIS2, CISA CPG 2.0 and UK Cyber Essentials** ([ADR 0016](adr/0016-compliance-mapping.md)).
`knowledge/controls.py` loads one file per framework from `knowledge/compliance/`: the framework's
edition, owner, source and the date it was checked, and the controls the platform's evidence
speaks to, each with the framework's identifier, a title in our own words and the kinds of
evidence that count. `reports/compliance.py` turns every item of `evidence` into kinds
(`finding_keys`, `check_keys`: an exposed service, a way in, a data store, a known vulnerability,
a change type, a posture check, a verified fix, a drill, the signed rules, the inventory) and
fills each control:

| State | When |
|-------|------|
| Open problems | An open finding, a failed check or a missed drill counts against it |
| Risk accepted | No open problem, but a finding whose risk two people accepted |
| Supported | Only fixes, passed checks, detected drills, the signed rules or the inventory |
| No evidence yet | Nothing counts for or against it |

The report shows one table per framework, the controls with open problems first by the most
urgent priority among them (ADR 0003), under a visible note that it is guidance and not a
certification. Each finding's page lists the controls it counts against; the CSV exports add
one column per framework (`hipaa`, `pci_dss`, `nis2`...); the JSON report and the evidence pack carry
every framework. The platform never says a control is met, and an accepted risk is never support,
in these views or in the CSF and CIS ones.

The mapping is also visible item by item:
- each finding's page lists its CSF subcategories and CIS controls by name;
- the posture page shows the subcategory and control of every check;
- the report's top risks carry their codes;
- the CSV and JSON exports include them for every finding and check.

The report also lists the latest daily snapshots with each part of the score (exposure, posture
checks, detection and open Immediate and Urgent findings), and the JSON history includes those parts.

## Audit log (`core.audit_chain`)

Implements [ADR 0008](adr/0008-tamper-evident-audit-log.md). Every audit event belongs to a hash
chain: one per organization and one for the platform. An event stores its position, the hash of
the event before it and the SHA-256 of its canonical content (position, time, action, actor,
target, address, details and previous hash, as sorted JSON), computed from what the database
stored. A head row per chain holds the newest position and hash; appends lock it.

| Tampering | How it shows |
|-----------|--------------|
| An event is edited | Its content no longer matches its hash |
| An event is deleted | A gap in the positions |
| Events are reordered or one is inserted | The link to the previous hash is wrong |
| The newest events are deleted | The head is ahead of the last event |
| Old events are deleted outside the purge | The first event left has no anchor |

The daily retention purge removes a chain's oldest events and appends an `audit.anchor` event with
the last removed position and its hash, so the rest still verifies.
`manage.py verify_audit_chain` walks every chain and fails on a break; the *Audit log* page shows
the organization's chain as intact, or the first event that breaks it, with its head hash and,
for administrators, the latest events (addresses are never shown).

The head hash leaves the database in every evidence pack (see *Reports*): someone who can rewrite
the whole table could recompute a chain, but no longer match the heads already handed out.

## Signatures and receipts (`core.signatures`, `receipts`)

Implements [ADR 0025](adr/0025-signed-rules-and-receipts.md). `core.signatures` holds the platform's
Ed25519 key, encrypted with its secret, and signs content with its type in front (DSSE's encoding).
`TestingPolicy.sign` seals the rules of engagement, and `effective_level` is passive when they do not
match. When a run ends, `validation.connections` puts the hash of its probe log in the chain.
`receipts.services` makes a receipt only from those records, and `receipts/check_receipt.py`, which
imports nothing of the platform, checks one here and on anyone's computer.

## Programs that read (`api`)

Implements [ADR 0029](adr/0029-read-only-api-and-mcp.md). `api.access` checks a pass from the start on
each request and gives the view its organization; `token_required` marks each view with its permission
and method, and a test walks them all. `api.data` decides the words: ours, `from_outside` and
`typed_by_people` never share a field. `reports.services.finding_row` is the same row the exports use.
`api/pinkward_mcp.py` imports nothing of the platform: people download it from the page and run it.

## Other programs that ask (`gate`)

Implements [ADR 0030](adr/0030-ask-before-touching.md). `validation.egress.Decider` holds the rules;
`EgressGuard` adds the probe log of one run, and `gate.services` adds the never list, the closed list of
actions and the activity record. `gate/check_scope.py` reads a target in both places, online and in the
file, and works alone beside `receipts/check_receipt.py`. Nothing in `gate` opens a connection.

## Knowledge base (`knowledge`)

One YAML file per fingerprint in `knowledge/fingerprints/<pack>/`. The packs are `web`, `email`,
`remote-access`, `data-stores`, `cloud`, `industrial-and-building`, `medical`, `cameras`,
`file-transfer`, `business-servers`, `ci-cd` and `ai-services`. The folder must match the `pack` key. Assets in the `industrial-and-building` and `medical` packs are
*protected*: they stay at testing level 0 unless an exception is recorded (ADR 0006). Each file is validated against a
strict schema at load time and in CI.

```yaml
id: modbus-tcp
name: Modbus/TCP
pack: industrial-and-building   # web | email | remote-access | data-stores | cloud | ...
summary: Plain-language description of what it is and why exposure matters.
match:                   # how to classify an observation already in scope
  transports: [tcp]
  ports: [502]
  protocols: [modbus]    # protocol names or tags reported by sources
  products: [modbus]     # case-insensitive substrings of vendor/product
  port_only: true        # false: the port alone never classifies (shared web ports)
authentication: none     # none | optional | required
automatable: true
exploitation: {level: active, evidence: R2.6}
human_impact: medium     # baseline; adjusted by sector and asset criticality
attack: {techniques: [T0883, T1692.001], mitigations: [M0930, M0807]}
remediation:             # ordered: removing exposure always comes first (D1.1)
  - {title: ..., detail: ...}
detection:
  suricata: [{sid: 1001001, msg: ..., rule: ...}]
decoy: {conpot_template: plc_modbus, notes: ...}
cves: [{id: CVE-…, vendors: [...]}]   # optional, vendor-scoped
references: [{title: ..., url: ...}]
```

The knowledge base contains **no** search queries, exploit steps or credential lists.
[ADR 0004](adr/0004-knowledge-base-format.md) explains the format. Next to the fingerprints,
`knowledge/changes.yaml` describes the surface changes that open a finding (see *Surface
monitoring*), and `knowledge/compliance/` holds one file per compliance framework (see
*Reports*), with the same strict validation (`knowledge.E007` at start-up). Each compliance file
must map every kind of evidence or list it as unmapped with a reason, so a new check or change type
cannot be forgotten.

**Classification confidence:**
- *High*: the source reports the protocol by name, or vendor/product match.
- *Medium*: the port matches and the transport matches.
- *Low*: only the port matches.

Unregistered vendor ports never yield high confidence on their own (`D1.4`).

## Vulnerability context (`vulns`)

- KEV is synchronised from the official JSON feed and EPSS from the daily CSV, both in bulk and on
  a schedule (`D4.4`). Every open finding is re-prioritised after a sync. The findings page shows
  when each source last updated and warns when one is more than three days old, because stale
  data would quietly miss newly exploited flaws.
- A fingerprint can name vendor-scoped CVEs (for example the two Hikvision camera CVEs in R4.7).
  They are attached to an observation only when the observed vendor matches.
- `knowledge/products.yaml` lists the products attackers go through with every name each one goes
  by, and the fingerprints it can appear under (`D19.1`). Each sync ties the entries of KEV to
  those products, so a finding about FortiOS carries every exploited flaw of FortiOS.
- `vulns/context.py` adds what CISA's Vulnrichment says of each of those flaws: whether its use can
  be automated, its technical impact and the affected versions. A compact copy ships with the
  platform (`vulns/data/cve_context.json`, rebuilt by maintainers with `build_cve_context`) and
  each daily sync fetches only what CISA added since. The list asked for is the whole catalogue,
  never what an organization runs (`D19.3`).
- `knowledge/versions.py` compares the observed version with those ranges: *affected*, *fixed* or
  *unknown*. A fixed flaw leaves the finding, an unknown one stays as possible and does not count
  as proof that the service is being attacked (`D19.2`).

## Prioritisation (`remediation`)

The model is documented in [ADR 0003](adr/0003-prioritization-model.md). In short:

| Input | Values | Source |
|-------|--------|--------|
| Exploitation evidence | none (0) · public (1) · active (2) | Fingerprint evidence; an exploited flaw of this version, or one the source reported, raises it to active; one whose version is unknown, to public |
| Exposure | controlled (0) · open (1) | Open when observed from the internet; controlled only if an administrator records a compensating control |
| Automatable | no (0) · yes (1) | Fingerprint (for example, no authentication) |
| Human impact | low (0) · medium (1) · high (2) · very high (3) | Fingerprint baseline, +1 for life-safety sectors, or the owner's asset criticality |

The score is the sum (0–7):
- **Immediate**: 6 or more, or active exploitation with open exposure and high or very high impact.
- **Urgent**: 4–5.
- **Planned**: 2–3, and any finding with active exploitation that scores lower.
- **Monitor**: 0–1.

Recommended response windows (3, 14 and 60 days) borrow three numbers of CISA's BOD 26-04 (R4.4).
Every finding stores its inputs and the rule that fired, so the priority can always be explained.

**The breakdown.** Every decision stores the points of each input (exploitation 0–2, exposure 0–1,
automatable 0–1, human impact 0–3), which add up to the score, and what KEV added: a related flaw
in the catalog makes exploitation *active*, worth up to two more points than the fingerprint's
baseline. EPSS adds no points: it orders findings of the same priority, and the page says so with
the probability and percentile of the highest-scored flaw. The finding's page shows each input,
its points and why, the score and the rule it reached, and the finding's place in the list
("number 3 of 12").

**Exposure chains.** After the score, combination rules look at what else is open, either on the
same finding (*service*) or on the same address (*host*), and can only raise a priority. They are
data in `knowledge/combinations.yaml` (version 1), validated at start-up and in CI:

| Rule | Looks for | Raises |
|------|-----------|--------|
| Administration panel and an exploited flaw on the same host | `web-admin-panel`, `firewall-management`, `build-server` or `exposed-business-server`, and a KEV-listed flaw on one address (R11.2, R4.1) | to Immediate |
| Data store that may answer without a password, on a public address | A data store whose authentication can be off, on a public address (R11.3) | to at least Urgent |
| Remote access beside an industrial or building protocol | A remote-access service and an industrial or building protocol on one address (R1.4) | by one level |

A condition can ask about a finding's fingerprint, its pack, what its entry says about logins, a
KEV-listed flaw, and whether its address is public (documentation ranges count where training
data are allowed). A host rule matches when every condition is met by an open finding on the same
address, and raises every finding that met one. When several rules match, the highest result
wins; they never add up, and nothing ever goes past Immediate. Each finding keeps its own
priority (`base_priority`) and the rules that matched it, with the findings of each chain, so its
page explains the chain in plain language and links to the others. The rules are applied again
whenever findings change (imports, reprioritisation after a KEV or EPSS sync, retests, accepted
risks, reopenings), always from the base priority: a chain broken by a fix or an accepted risk
stops raising the others. `examples/training/exposure-chains.csv` shows two chains on the training
company.

**One order.** Findings are listed everywhere (list, overview, report, position on a finding's
page) by priority, then the highest EPSS probability, then score, then the oldest, then the
database id, so the order is stable and two findings never swap places between pages.

## Remediation lifecycle (`remediation.lifecycle`)

```mermaid
stateDiagram-v2
  [*] --> Open: seen
  Open --> Mitigated: reported fixed
  Mitigated --> Resolved: confirmed (retest, snapshot, monitoring)
  Mitigated --> Open: deadline passed or retest still finds it
  Open --> Accepted: requested with reason and end date, approved by a second administrator
  Accepted --> Open: acceptance ended (retest scheduled) or reopened
  Resolved --> Open: seen again
```

**Response targets (SLA).** Each organization sets how many days each priority has: 3, 14 and 60
by default (three numbers borrowed from BOD 26-04), none for Monitor unless it sets one, and a higher priority
never gets more time than a lower one. A finding's deadline is the start of its current open
period (first seen, or reopened) plus the target for its priority, so a reprioritisation moves it
at once. Open findings are *within target*, *due soon* (the last quarter of their time, at least a
day) or *overdue*; accepted ones have no running deadline. The list filters by these states and by
acceptances waiting for approval, and the overview counts the overdue ones.

**Risk acceptance by two people.** An analyst or administrator asks to accept a risk with a reason
of at least 20 characters and an end date at most 365 days ahead. Nothing changes until an
administrator other than the requester approves; the requester can only withdraw, and nobody can
approve their own request. Every request, decision, withdrawal and expiry is audited. Risks
accepted before this rule got an end date 90 days after the upgrade.

**When time runs out.** An hourly job (`remediation.enforce_deadlines`):

1. reopens findings whose acceptance ended the day before, with a fresh deadline;
2. acts once on every missed deadline: a fix reported but not confirmed goes back to open;
3. schedules a retest in both cases, and runs the retests that are due.

A network service is retested through the egress guard (ADR 0006) at the next moment its rules of
engagement allow: now, or when the daily window opens; without signed rules at level 1 or higher,
the finding says that no retest can be scheduled. A finding opened by surface monitoring is checked
again by a monitoring run of its organization. Training organizations get no scheduled retests:
their documentation addresses never answer.

## Attack path map (`attack_paths`)

Implements [ADR 0017](adr/0017-attack-path-map.md): the exposure chains of the prioritisation
engine drawn as a graph to move through (D16.1 to D16.5).

**The graph** (`attack_paths/graph.py`). `build` reads the organization's open, visible findings
in the platform's order and makes four kinds of node: a host for each address (its services and
the address itself) or named asset, a service for each address and port, a problem for each
finding, and a chain for each combination rule that matched, named by its rule and its findings.
Priorities and chains come from each finding's stored decision; a host, service or chain takes
the priority of its most urgent problem, and a chain counts the problems it raised. Filters keep a
priority and above, one host, or only problems in a chain; at most 600 problems are drawn, the
most urgent first. `path_of` gives the nodes on the paths through a node, and `details` what its
panel shows: a problem's score input by input and its chains, what a chain did to each of its
problems, a host's or service's problems.

**The layout** (`attack_paths/layout.py`). One column per kind. Each problem has a row of its own,
grouped by host and service, and each service and host sits in the middle of its rows, so those
edges never cross; a chain sits at the average height of its problems, pushed down to avoid
another; each edge is a curve from the right side of a node to the left side of the next. Hosts
are ordered by priority, number of problems and address. The sizes are repeated in
`static/css/app.css` for the column headers, and a test keeps them equal.

**The page** (`attack_paths/views.py`, `templates/attack_paths/`). *Attack paths* (under *Fix it*)
draws the map as SVG with the filters, a status line, the keyboard help, the details panel and the
chains as a table. Every node is a link to `?node=<key>`, so the map works without JavaScript;
`attack-paths/node/<key>/` answers the details panel alone, with the header
`X-Attack-Path-Details`. On wide screens the details stay beside the map, on narrower ones they
follow it. Keys are matched against a strict pattern and looked up in the organization's own
graph only.

**The script** (`static/js/attack-paths.js`, `core/templatetags/scripts.py`). The page's only
script, the platform's own, added with `{% script %}`, which writes its SHA-384 as Subresource
Integrity. It makes the map one stop in the tab order (roving `tabindex`), moves with the arrow
keys, lights the path of the node hovered, focused or chosen, loads the details without a reload
and keeps `?node=` in the address. Zoom changes the drawing's size and one CSS custom property.

## Vendor access register (`vendors`)

Implements [ADR 0018](adr/0018-vendor-remote-access.md): who outside the organization can get in,
how, to which systems and until when, recorded by people and never looked up (D17.1 to D17.5).

**The register** (`vendors/models.py`, `services.py`). A `Vendor` has accesses
(`VendorAccess`): a method, what for, the name of the account, tool or key, the verified assets it
reaches, the member who answers for it, its start and end dates, how often it is reviewed and when
it last was. `state` says `expired`, `overdue`, `ending` or `review_soon` (within 14 days), `ok`
or `ended`. A review (`AccessReview`) records the checks confirmed out of those of its method
(`knowledge/vendor_access.yaml`, system check E008) and keeps the access, with a new end date if
given, or ends it. Every change is audited (`vendors.vendor_added`, `vendors.vendor_changed`,
`vendors.access_added`, `vendors.access_changed`, `vendors.access_reviewed`, `vendors.access_ended`)
and followed by `refresh_access`.

**Findings** (`vendors/findings.py`). `sync` opens, moves, reopens or closes
`change:vendor-access-expired:<id>` and `change:vendor-access-unreviewed:<id>` from the register's
state; `anchor` puts the finding on a reached asset whose open finding belongs to a pack of the
vendor access file, then on a service, then on a name. The change types are `RECORDED`
(`knowledge/changes.py`): `schedule_retest`, `run_due_retests` and `validation.engine.retest` refuse
them, and the finding page links to the access instead of offering a retest or a reported fix. The
rule `lapsed-vendor-access-on-remote-or-industrial-host` raises a lapse on remote access or an
industrial host together with that host's problem.

**Reminders** (`vendors/services.py`, `tasks.py`). Every day `vendors.check_accesses` refreshes each
organization's findings and chains and sends each due reminder once per state and date
(`reminders` on the access), to the person in charge or the administrators, never for a training
organization or with `VENDOR_REMINDER_EMAILS` off; each is audited as `vendors.reminder`.

**Evidence** (`vendors/uploads.py`). PDF, PNG or JPEG only, the signature matching the extension,
at most `VENDOR_EVIDENCE_MAX_BYTES` (10 MB) read, `VENDOR_EVIDENCE_QUOTA_BYTES` (200 MB) per
organization and `VENDOR_EVIDENCE_UPLOADS_PER_HOUR` (30) per person; the name is reduced to safe
characters; the bytes and their SHA-256 are kept in the database and never opened. Analysts
download a file as an `application/octet-stream` attachment with a sandboxing CSP, `nosniff` and
`no-store`; administrators delete one; both are audited.

**Pages** (`vendors/views.py`, `templates/vendors/`). *Vendor access* (under *What is exposed*)
shows the accesses that need attention, the vendors, and the ways in with an open problem that no
active access reaches. A vendor's page lists its accesses and evidence; an access's page shows its
state, the systems it reaches with their open problems, its findings, its reviews and the checks
of its method. A finding of the remote access or industrial packs lists the vendors that reach its
system. The summary report and the compliance views count the register through
`reports.services.vendor_evidence`. The logistics training organization gets four vendors
(`vendors/training.py`).

## Consultants (`consulting`)

Implements [ADR 0019](adr/0019-consultant-mode.md): people outside an organization who advise it,
such as a managed security service provider.

**Accounts and grants** (`consulting/models.py`, `services.py`). The instance operator marks an
account as a `Consultant`, with its firm, in the admin site; closing it ends all its grants at once.
An administrator of the organization gives a `Grant` on its *Consultants* page: read only (viewer)
or read and work (analyst), never administrator (a check constraint), with a purpose and an end
date at most `CONSULTANT_GRANT_MAX_DAYS` (365) days away; one open grant per consultant and
organization. Every grant, change and end is audited in the organization's chain
(`consulting.access_granted`, `access_changed`, `access_revoked`, `access_expired`,
`access_closed`), the operator's changes as `consulting.consultant_saved`. Every day
`consulting.close_lapsed_grants` closes the grants past their end date and those of closed accounts.

**Access** (`consulting/access.py`). `orgs.access.get_membership` asks for an active grant only when
the person is not a member, and turns it into a membership for that request only, with the grant
attached. `core.audit.record` adds `"consultant": true` to what a consultant does, and the activity
record tags it. A consultant never sees the Consultants page (404), and the menu hides it.

**Portfolio** (`consulting/services.py`, `templates/consulting/portfolio.html`). `/portfolio/`
compares the organizations of a consultant's active grants, each read alone with the functions of
its own pages: open findings by priority, overdue and due soon (`remediation.views.deadline_counts`),
the share fixed by their deadline in 90 days (`remediation.sla.met`), and the Security score with
its 30-day change and 90-day line (`reports.services`). Sorted by attention, score, late findings or
name; nothing is added up across organizations.

**Tests** (`tests/test_consulting.py`). Every organization URL in the URL configuration must carry
`tenant_minimum_role`, which `org_member_required` sets, except the signed drill webhook. With both
training organizations loaded, every URL is requested with the other organization's slug and real
ids, by GET and POST; every row of that organization, in every table that leads to one, must stay
the same, and no page or download of the consultant's organization may show anything of it.

**Training data** (`consulting/training.py`). Twelve weekly Security scores per training
organization, and the local consultant account (`local-consultant`) with a grant on each.

## Help programs (`programs`)

Implements [ADR 0032](adr/0032-help-programs.md): a program that helps many organizations, each of
which joined by itself (D52.1 to D52.6).

**Joining** (`programs/models.py`, `services.py`). The instance operator creates a `Program` and its
staff in the admin site. A `Participation` is made only by an administrator of the organization, from
the program's code, on `/orgs/<slug>/programs/`: until when (365 days at most) and whether to show the
name. One open participation per organization and program. The steps go in the organization's chain:
`programs.joined`, `changed`, `left`, `expired`, `program_closed` and `figures_read`. The operator's
go in the platform's: `programs.program_saved` and `code_changed`.

**Figures** (`programs/figures.py`). `watched` turns the findings an organization can see into
problems with a length, from the later of joining and first seen, using the rows of `Fix` for fixes
and returns. `metrics.compute.time_to_fix` makes the estimate for both pages. `totals` applies the
thresholds of the public statistics and rounds to 5.

**Months** (`services.publish`). Every day `programs.run_daily` ends the participations past their date
and freezes last month's `ProgramMonth`, which the first look at the page also does. Organizations that
show their name keep their own line in their participation, erased when they leave or hide it.

**Program page** (`/programs/<id>/`). For the program's staff only, 404 for the rest: the totals of
twelve months, the named lines, the code and `totals.csv`.

**Training data** (`programs/training.py`). One training program that the logistics company joined with
its name; its totals stay hidden, as one organization is too few.

## Remediation assistant (`assistant`)

Implements [ADR 0013](adr/0013-remediation-assistant.md): a plain-language explanation of a
finding and its fix, written only from the knowledge base and the explanation of the priority,
with the sources of every sentence (D12.1 to D12.5).

**Sources** (`assistant/context.py`). Numbered `S1`, `S2`… in a fixed order: what the knowledge
entry says the problem is; what the inventory detected (address and port, protocol, product,
version, host name, and a note when the service answers on an unusual port); what changed, for
surface changes; each step of the finding's plan, with the change's values filled in; the
priority with its rule, the points of each input, and the KEV and EPSS facts with CISA's required
action; and each exposure chain that matched. Banners, notes typed by people and other findings are
never sources. The product and the version are what the service says of itself (for a web service
the tests do not recognize, the product is the page's title), so they stand between « and » as text
from outside: the model is told it is data, the checks never let it vouch for a command or an
address, and it is left out when it reads like one.

**Providers** (`assistant/providers.py`). *Built-in*, the default, writes the draft with fixed
rules and no model: it names the detected product and version, puts a weakness attackers already
use first, keeps the knowledge base's steps in order and says which port the service actually
answers on. *Local* asks an Ollama server on loopback (`ASSISTANT_OLLAMA_URL`,
`ASSISTANT_OLLAMA_MODEL`),
whose model list is read at most once a minute. The model gets fixed instructions and must
answer with a JSON schema: what is going on, why it has this priority, and the steps, each
item with the ids of its sources.

**Redaction** (`assistant/redaction.py`). Before a model sees anything, the organization's name,
every IPv4 and IPv6 address, the values of its scopes, the asset's name, the names a change
mentions, any name under a verified domain and every e-mail address become `[ORGANIZATION]`,
`[ADDRESS-n]`, `[NAME-n]` and `[EMAIL-n]`, numbered in order of appearance. The mapping stays with
the draft and is applied back to the answer; the draft's page shows the exact message and
instructions that were sent.

**Checks** (`assistant/checks.py`). Every answer is normalized, then checked against the original
sources before it is shown: its shape (at most 12 steps, 8 items in the other parts and 700
characters an item), its citations (every item cites only sources that exist), the fix (the steps
cite the plan, its first step included), commands (anything between backticks, or that reads like
a shell command, a system path or a flag, must be in a source) and facts (every CVE and web
address must be in a source). A failed answer is kept as *Failed* with its reasons and is never
shown as advice. `tests/test_assistant_evals.py` runs the same checks in CI over recorded answers
(`assistant/recordings/`) and over the built-in draft of every knowledge entry.

**Drafts** (`assistant/services.py`). Off until an administrator turns the assistant on for the
organization and picks a provider; one that sends data elsewhere needs a second confirmation. An
analyst asks for a draft from the finding's page. Built-in drafts are written at once; model
drafts in the background (`assistant.write_draft`), at most `ASSISTANT_DRAFTS_PER_HOUR` (20) per
organization and one at a time per finding, each bounded by `ASSISTANT_MAX_TOKENS` (16,000, hidden reasoning included), 1 MB
and 120 seconds; one still pending after 15 minutes is marked failed. A draft stays *Draft* until
an analyst marks it reviewed or discards it, and never changes the finding, its plan or its
priority; the page says when the priority changed after it was written. Every step is audited:
`assistant.settings_changed`, `assistant.draft_requested` (provider, model, destination, size and
how many values were hidden), `assistant.draft_answered`, `assistant.draft_reviewed` and
`assistant.draft_discarded`.

**Pages.** The finding's page shows the latest draft under the plan, each sentence with links to
its numbered sources, which are listed with their origin. *Remediation assistant* (under *Fix it*)
holds the settings, the providers with what each one sends, and the recent drafts; a draft's page
shows the answer, the checks and what left the platform. Acronyms carry their meaning on first
use. Training organizations have the built-in assistant on, and the logistics scenario comes with
two drafts, one of them reviewed (`assistant/training.py`).

## Cloud accounts (`cloud`)

Implements [ADR 0014](adr/0014-cloud-connector.md): what an organization's AWS accounts expose,
read from the accounts' own API with read-only credentials (D13.1 to D13.4).

**Credentials** (`cloud/services.py`). The platform's identity is in the environment only
(`CLOUD_AWS_ACCESS_KEY_ID`, `CLOUD_AWS_SECRET_ACCESS_KEY`, `CLOUD_AWS_SESSION_TOKEN`). An
administrator connects an account by its number; the platform makes an external ID for it, and
the account's page shows the trust policy (the platform's identity, read with `GetCallerIdentity`,
and that external ID) and the read policy. Once the role's ARN is pasted, *Test the connection*
asks for the role without the external ID, which AWS must refuse, then with it, and compares the
account the session answers for. A check assumes the role for 15 minutes with the read policy as
its session policy. With `CLOUD_AWS_KEYS_ORGANIZATION`, the keys read that one organization's
account directly.

**Reading** (`cloud/providers/aws.py`). botocore builds, signs and parses the calls of ADR 0014,
section 1, from a session that reads no file or profile; its HTTP client is replaced by
`GuardedHttp`, which sends through `netsafe.api_request`. netsafe lets the connector
(`register_api("aws", ...)`) reach the regional endpoints of STS, EC2, Elastic Load Balancing,
RDS, S3 and S3 Control in the 34 regions of the commercial partition, with one more label for a
bucket or an account number, and only while keys are configured. Pages of 100, at most 1,000
buckets and 2,000 of each other resource per region, 5 MB and 30 seconds per answer, three tries
with a growing wait when AWS throttles. The reader keeps, per call, how many requests it made, the
error code and the permission it needed, and which services and regions it read completely. What
a provider returns is defined in `cloud/providers/base.py`, so Azure and Google Cloud need a
reader and nothing else.

**Exposure** (`cloud/analysis.py`). Buckets that S3 itself lets anyone reach (bucket policy, access
control list, Block Public Access of the bucket and of the account, ACLs turned off); running
machines whose public address a security group opens to `0.0.0.0/0` (IPv4) or `::/0` (IPv6) on a
sensitive port, from EC2.19's 24 and the knowledge base's own; databases with a public address,
and whether a rule opens their port too. Groups open to anyone that nothing public uses are listed
apart, without a finding. A finding's fix names the group and the rules to remove.

**Findings** (`cloud/findings.py`). Each bucket, public address, internet-facing load balancer and
public database becomes an asset tied to its account (`Asset.cloud_account`), shown like an asset
of a verified scope (`inventory.models.visible`) and never tested. Three change types open findings
through the model of ADR 0003, raised by the signals `writable`, `critical_port` and `reachable`
(`knowledge/combinations.yaml`). A finding closes as verified fixed when a later check read its
service and region completely and no longer sees it, and reopens if it comes back.

| Situation | What the check does |
|-----------|---------------------|
| A call failed, or a list was cut at its limit | Nothing in that service and region closes; the check is *Done, with gaps* |
| The list of buckets, or the account's Block Public Access settings, could not be read | No bucket finding closes, and no bucket is judged without the account's settings |
| A region is no longer read | Its findings stay open |
| The credentials answer for another account | Nothing is read; the check fails |
| A finding was reported fixed, but the check still sees it | It is open again, with a note |

**Checks** (`cloud/tasks.py`). A daily job checks every enabled account that is ready; an analyst
can start one (six an hour per account, one at a time), and a finding's retest is a check of its
account. Connecting, testing, changing and removing are for administrators, and every step is
audited (`cloud.account_connected`, `cloud.connection_tested`, `cloud.account_updated`,
`cloud.account_removed`, `cloud.check_started`). Only the latest check keeps what it read.

**Pages.** *Cloud accounts* (under *What is exposed*) lists the accounts with their last check,
the form to connect one and what the role may read. An account's page shows its findings, what the
last check read (buckets, machines and their groups, spare addresses, load balancers, databases,
unused open groups), every call with its permission and result, and the steps to create the role
with both policies. *What the internet sees* lists the assets of each account. The training
organization connects a recorded account (`cloud/recordings/aws`) and checks it once
(`cloud/training.py`).

## Tickets and chat (`integrations`)

Implements [ADR 0015](adr/0015-ticket-and-chat-integrations.md): each remediation task where the
team works, kept in step with its finding in both directions (D14.1 to D14.5).

**Integrations** (`integrations/models.py`, `services.py`). An administrator adds one of five
kinds with a priority threshold and a level of detail; each gets a random reference that names its
environment variables (`integrations/secrets.py`), which are never stored. `services.problems`
says what is missing, and `services.destination` computes the one host an integration may reach:
GitHub's API, its Jira site, `hooks.slack.com`, a Teams workflow host, or a webhook host inside a
verified domain or `INTEGRATION_WEBHOOK_HOSTS`. `apps.py` registers the `integrations` API with
netsafe, whose hosts are those of enabled, configured integrations, and `transport.send` checks
the integration's own destination again before every request.

**Sync** (`integrations/sync.py`, `tasks.py`). Every minute `reconcile` opens tickets for new
findings at or above the threshold (25 per integration, most urgent first) and queues at most one
message per ticket from `next_step`: create, update the priority or deadline, comment, close (a
verified fix or an accepted risk) or reopen. `deliver_due` sends what is due, at most 20 messages
per integration a minute, 200 an hour and 50 in all; each message is written at that moment
(`content.py`) and skipped if no longer needed. Each kind (`kinds.py`) turns a message into its
API calls and checks what comes back.

| Answer | What happens |
|--------|--------------|
| 2xx | Sent; the ticket remembers what it was told |
| 5xx, or no answer | The message waits 1, 2, 4… minutes (give or take a fifth, up to 6 hours, 10 tries); the integration's other messages wait for the next minute |
| 429, a rate-limited 403, 502 to 504, or a `Retry-After` | The whole integration waits until the time given, longer each time in a row, an hour at most; a connection test waits too |
| 401, another 403, 404 of the repository or project, 410, a redirect, the guard's refusal | The integration pauses until an administrator presses *Try again* |
| Another 4xx, or an answer that makes no sense | That message fails; the ticket waits until the failed messages are sent again |

**Messages back** (`views.inbound`, `sync.receive`). `POST /hooks/integrations/<reference>` is
exempt from CSRF and accepts 120 messages a minute per integration, at most 512 KB each; the
signature is checked before the body is parsed, and each message is applied once by its delivery
identifier (`InboundEvent`, unique per integration). *Done* reports a fix and schedules a retest,
*without a fix* changes nothing, and *reopened* withdraws a fix reported through the tracker. A
daily job deletes messages older than `INTEGRATION_EVENT_RETENTION_DAYS` (180), with the tracker
user names they hold.

**Pages.** *Tickets and chat* (under *Fix it*) lists the integrations and the form to add one. An
integration's page shows its state (working, waiting, paused, not set up), its tickets, the
messages sent and received, its environment variables (set or missing, never their values) and the
setup steps in its own tool. A finding's page shows its ticket in each integration and lets an
analyst send it by hand. Adding, testing, changing, resuming and removing are for administrators;
every step is audited (`integration.created`, `integration.tested`, `integration.updated`,
`integration.resumed`, `integration.removed`, `integration.finding_sent`,
`integration.delivery_failed`, `integration.ticket_changed`). The training organization's GitHub
repository and Slack channel answer from recordings (`integrations/recordings`), and its pages
have buttons that play what the tracker would send back (`integrations/training.py`).

## Notices (`notices`)

- **Contacts (`D5.1`):** `security.txt` on the owner's domain, the RDAP `abuse` role for the IP
  block via the IANA bootstrap, the RFC 2142 mailboxes as a fallback, or a manually entered contact
  with a source note. Training organizations answer from recorded contacts. A look-alike domain's
  contacts are its registrar's and its host's, from RDAP only (ADR 0010).
- **Kinds:** an *exposure notice* to the owner of exposed systems, or a *takedown request* about
  look-alike domains to a registrar or host (its own template, TLP:CLEAR by default). One notice
  holds one kind.
- **Workflow:** draft → pending approval → approved → sent → acknowledged → closed (remediated,
  expired or cancelled). The approver must be an administrator **other than the author**. Sending
  happens only from the approved state.
- **Content (`D10.1`):** who is writing and why, what was observed (service, port, time, source),
  why it matters in plain language, the first three remediation steps, how to confirm the fix, the
  TLP label (default TLP:AMBER+STRICT), and how to reply or opt out. Never exploit details.
- Rate limits per organization and recipient; every transition is audited.

## Metrics (`metrics`)

- **Time to remediation** per finding: first seen → first observation without the service, or →
  owner-confirmed fix verified by a later observation. Fixes and accepted risks are counted apart:
  the median days to fix, the share fixed within the target, and the median days to accept are
  separate figures, and an accepted risk never counts as remediated.
- **Public statistics:** organizations opt in (off by default). Aggregates by country, sector and
  category; any cell with fewer than 10 findings is suppressed; monthly granularity; no IPs, names
  or vendors below the minimum group size.
  Monthly granularity is enforced, not just labelled: the first request of a month computes the
  previous month's figures, with every finding as it stood when the month began, and stores them
  (`PublicSnapshot`). They stay frozen until the next month, so two requests can never be compared
  to spot one organization's change, and anonymous visitors never trigger a recomputation.

## Detection, decoys and sharing (`detection`, `intel`)

- Suricata rules come from fingerprint templates using only documented keywords (R7.1). An
  address-groups snippet (`PROTECTED_ASSETS`, `ADMIN_NETWORKS`) is generated from the owner's verified
  scopes.
- Sigma rules for firewall logs, one per fingerprint present, validated for the required fields
  (R7.4).
- Decoy guidance: internal placement, customisation, licence notes (`D6.1`–`D6.4`).
- Decoy logs (Conpot JSON lines, or a generic JSON-lines schema) become indicator objects in a STIX
  2.1 bundle with official TLP markings. **Exposure data are never exported.**

## Project site (`site/`)

Static pages built with Astro, one per subject, set like a paper ledger: cream paper, ink, burgundy
and brass, and square corners. The first page opens on a model of a small company at night. The ward
carries a light and shows what is around it, one open door after another; outside the company's fence
it sees nothing, which is the project's rule drawn as a picture. It works with a mouse, a finger or
the keyboard, and looks by itself if nobody touches it.

The model is the project's own: distance functions in `site/model/scene.glsl.js`, lit by a small path
tracer that runs in Chrome (`python site/model/render.py`, on a computer with a graphics card). It
leaves four pictures per layout in `site/src/ground/`: night, day, open sky, and which way each
surface faces with its height. `site/src/scripts/lamp.js` uses them to move a lamp over the ground in
WebGL with real shadows, and draws only when something changes. Without WebGL the day shows through a
soft hole; without JavaScript it's day and every label is on the page. Where things stand is in
`site/model/views.js`, which the page reads too.

The other pages keep the parts that can be tried
by hand: a retest that ends in a seal, an interactive level picker, the egress guard with a working
emergency stop, an alarm drill, the activity record as a hash chain and the architecture. The pages
under `/docs/` are made from this repository's Markdown files at build time.

Newsreader, Public Sans and DM Mono are self-hosted (SIL Open Font License 1.1, licence texts in
`site/src/fonts/`), pinned by SHA-256 in `site/src/fonts/SHA256SUMS`. Every page carries a strict CSP
in a meta tag (`default-src 'none'`, scripts, styles, images and fonts from the same origin only, no
inline code) and makes no third-party requests. All data are synthetic. There is one light look,
shared with the app and the tutorial (`colors.md`), and `prefers-reduced-motion` shows the final
states. A test reads the built pages and checks the CSP, the absence of inline code and third-party
resources, the font hashes and licences, that every local link, anchor and ARIA reference resolves,
that external links are HTTPS with `noopener noreferrer`, that only documentation addresses appear,
that no owner of the repository is written in the code, the 200 KB script budget, and WCAG AA contrast
for every text colour on every surface. The CI builds the site and runs that test; a GitHub Pages
workflow with SHA-pinned actions deploys it when `PAGES_ENABLED` is set.

The pages are written for owners, not specialists, in the tutorial's plain language: short sentences,
everyday words, and the app's own labels (Retest this finding, Verified fixed, Immediate). They don't
sell: they say that nobody pays, how early the project is and when to look elsewhere. Every acronym
is expanded in an `<abbr>` title or in plain words, and the test fails on any that is not. The demo
uses the default training scenario (`load_training_data`, Saltmarsh Logistics). The level picker says
in plain words what each level does, matching `validation.engine`.

## Security controls

| Risk (OWASP Top 10:2025) | Control |
|--------------------------|---------|
| A01 Broken access control | Single tenant-resolution path; 404 for non-members; consultant grants (viewer or analyst, never administrator, until a date) checked in the same path; two-person approval for notices; a test walks every organization URL with real data of two organizations |
| A02 Security misconfiguration | Secure-by-default settings; production refuses insecure values; `check --deploy` in CI |
| A03 Software supply chain | Hash-pinned dependencies, SHA-pinned Actions, Dependabot, `pip-audit`, CycloneDX SBOM, CodeQL, Scorecard |
| A04 Cryptographic failures | TLS verification always on; HSTS; secure cookies; tokens from `secrets` |
| A05 Injection | ORM only; auto-escaping everywhere (enforced by a test); strict CSP, and the only script the platform's own; banner sanitisation; YAML loaded with `safe_load`; XML parsed with defusedxml, without document types or entities; a language model's answers are checked and rendered escaped, never run |
| A06 Insecure design | Threat model and abuse cases; scope lock; egress guard and testing levels (ADR 0006) |
| A07 Authentication failures | Rate-limited login; strong password validators; short sessions; second step at sign-in that an organization can require (ADR 0023) |
| A08 Software or data integrity | Celery JSON only; the page's only script pinned by its SHA-384 (Subresource Integrity); signed releases on the roadmap |
| A09 Logging and alerting | Tamper-evident audit log (a SHA-256 chain per organization, ADR 0008) for authentication, proofs, imports, notice transitions, risk acceptances and sensitive views |
| A10 Exceptional conditions | Bounded timeouts and sizes on all I/O; importers report rejected rows instead of failing silently |

## Deployment

`docker compose` runs `web` (gunicorn), `worker`, `beat`, PostgreSQL and Valkey. Only the web
port is published, on the loopback interface, and a TLS reverse proxy is expected in front.
Valkey requires a password. Containers run as a non-root user.

## Decision records

| ADR | Title |
|-----|-------|
| [0001](adr/0001-owner-verified-access.md) | Owner-verified access to exposure data |
| [0002](adr/0002-passive-only-collection.md) | Passive-only data collection (superseded by 0006) |
| [0003](adr/0003-prioritization-model.md) | Transparent prioritisation model |
| [0004](adr/0004-knowledge-base-format.md) | YAML knowledge base with strict validation |
| [0005](adr/0005-supply-chain.md) | Supply-chain controls |
| [0006](adr/0006-owner-authorized-active-validation.md) | Owner-authorized active validation |
| [0007](adr/0007-surface-monitoring.md) | Surface monitoring with dated photos |
| [0008](adr/0008-tamper-evident-audit-log.md) | Tamper-evident audit log and evidence packs |
| [0009](adr/0009-search-engine-connector.md) | A search-engine connector for verified scopes (superseded by 0020) |
| [0010](adr/0010-lookalike-domains.md) | Look-alike domains from certificate logs |
| [0011](adr/0011-network-discovery.md) | Finding the organization's networks without a search-engine account |
| [0012](adr/0012-dmarc-reports.md) | Reading DMARC aggregate reports and the guided path to enforcement |
| [0013](adr/0013-remediation-assistant.md) | A remediation assistant that drafts only from the knowledge base |
| [0014](adr/0014-cloud-connector.md) | A read-only cloud connector, AWS first |
| [0015](adr/0015-ticket-and-chat-integrations.md) | Ticket and chat integrations |
| [0016](adr/0016-compliance-mapping.md) | Compliance mapping: seven frameworks beyond NIST CSF and CIS |
| [0017](adr/0017-attack-path-map.md) | Attack path map |
| [0018](adr/0018-vendor-remote-access.md) | Vendor remote access register |
| [0019](adr/0019-consultant-mode.md) | Consultants across organizations |
| [0020](adr/0020-no-outside-search-engine.md) | No outside search engine (supersedes 0009) |
| [0023](adr/0023-second-step-and-single-sign-on.md) | A second step at sign-in and optional single sign-on |
| [0024](adr/0024-reading-your-own-web-pages.md) | Reading your own web pages |
| [0025](adr/0025-signed-rules-and-receipts.md) | A signing key, signed rules of engagement and receipts of fixes |
| [0026](adr/0026-files-of-other-tools.md) | Files of other tools |
| [0027](adr/0027-declared-answers.md) | What a person declares is kept apart from what was checked |
| [0029](adr/0029-read-only-api-and-mcp.md) | A read-only API and a small program that joins an AI to it |
| [0030](adr/0030-ask-before-touching.md) | Other programs ask before they touch a system |
| [0031](adr/0031-tripwires.md) | Tripwires that only listen |
| [0032](adr/0032-help-programs.md) | Help programs that each organization joins by itself |
