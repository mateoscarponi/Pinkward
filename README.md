# Breakwater

**See what attackers see, test it safely, fix it and prove it's fixed.**

Attack-surface management and owner-authorized security testing for any organization: web sites,
mail, remote access, databases, cloud services, and the cameras, building systems, factory and
medical equipment that are often forgotten.

Most breaches start with something that was reachable from the internet and should not have
been: a remote-access gateway with a known flaw, a database without a password, an
administration page, a controller on a public address. Recent incidents started exactly there:
- heating cut to more than 600 apartment buildings in Ukraine in winter 2024;
- water utilities forced into manual operation in 2023 and 2024;
- tank gauges tampered with in 2026, with the risk of hiding fuel leaks.

The research behind these examples is in [`docs/research.md`](docs/research.md).

Breakwater helps an organization, and the CERTs (computer emergency response teams) and security
providers that support it, find that exposure, test it without risk, understand it in plain
language, close it and prove that it stays closed.

## What it does

- **Proves ownership before anything else.** Detailed data and every test are limited to networks
  and domains your organization has proven it controls: a text record in its DNS (the internet's
  name system), a file on its HTTPS web site, a reverse-DNS record, public registry and reverse-DNS
  records that already name you, or an attestation by your CERT.
  Everyone else sees aggregates.
- **Maps your surface in minutes.** Type your domain, publish one DNS TXT record, and Breakwater
  starts by itself: it lists your host names, mail servers, aliases and address blocks from
  certificate logs, DNS (including your SPF mail policy) and registry records. Anything outside
  your verified scopes waits as a candidate until you prove it is yours.
- **Watches it change.** Every discovery and posture run leaves a dated photo of the surface, and
  a weekly run compares them: new host names, DNS changes, new mail or name servers, certificates
  that expire within 30 days and checks that got worse. The overview says what changed since last
  week, each change in plain words with its first fix; the important ones open a finding with the
  usual priority model and close by themselves when the cause is gone.
- **Spots domains that pretend to be you.** It looks in the public certificate logs for names
  registered to look like your verified domains (a swapped letter, a "1" for an "l", letters from
  another alphabet, your name with "login") and reads their public DNS records to see whether they
  can host a site or send mail. The dangerous ones become findings with the usual priority model;
  you mark the rest as yours or harmless, and prepare a takedown request for the registrar that a
  second person approves. Nothing is ever sent to the look-alike itself.
- **Finds your networks, with no account anywhere.** From the addresses you already have, it
  reads public registry records (RDAP) and routing records (BGP, through Team Cymru and RIPEstat)
  to list the address blocks that may be yours, and leaves out cloud and hosting blocks shared
  with other customers. A block is added only when the registry names you and its reverse DNS
  (the name each address points back to) leads to your verified domains. Then, inside your signed
  rules, a level-1 check walks the addresses nobody listed, a slice at a time, and marks every
  service it finds there as *Not in your inventory*.
- **Needs no outside search engine.** Breakwater finds what is exposed with its own check, so no
  key, account or third party is needed, and your addresses are never sent to another company
  ([ADR 0020](docs/adr/0020-no-outside-search-engine.md)).
- **Checks the basics every company needs.** Mail authentication (SPF, DKIM, DMARC, MTA-STS),
  TLS versions, cipher suites and certificates, web security headers, `security.txt`, DNSSEC and aliases that point nowhere, each with a
  plain-language result and the first fix.
- **Shows who sends mail in your name.** DMARC is the DNS record that tells mail receivers what
  to do with mail that claims to come from your domain but fails its checks, and where to send a
  daily report about it. Upload those reports (or let Breakwater read the mailbox they arrive in)
  and it lists every server and service that sent mail as you: yours and passing, yours but
  failing, forwarded by a mailing list, or forging you. Then it walks you from `p=none` (watch
  only) to `p=reject` (refuse forged mail), and proposes the next record only once the reports
  show it will not block your own mail.
- **Covers the whole surface, in packs.** Knowledge packs for web, email, remote access, data
  stores, cloud, cameras, building and factory systems, and medical equipment. Each entry explains
  what the service is, why its exposure matters and how to fix it.
- **Turns exposure data into a plan.** It imports the reports that ethical scanning projects
  already send to network owners (for example Shadowserver), or your own inventory. Findings are
  matched against the Known Exploited Vulnerabilities catalog of CISA (the US Cybersecurity and
  Infrastructure Security Agency) and the Exploit Prediction Scoring System (EPSS) published by
  FIRST, the global forum of incident response teams, and prioritised with a transparent model. You
  get ordered, plain-language remediation steps, and every finding shows why it stands where it
  does: the points of each input, what CISA's catalog added, and the exposure chains (an
  administration panel next to an exploited flaw, remote access next to a building controller)
  that raised it. The chains are rules in a versioned data file.
- **Draws how your problems connect.** *Attack paths* lays out every host, its services, their
  problems and the chains between them in four columns, coloured and labelled by priority. Choose
  a node to see why it has its priority and the path through it; filter by priority or host. It
  works from the keyboard and without JavaScript, stays fluid with 600 problems, and its only
  script is the platform's own, pinned by its hash.
- **Keeps track of how vendors get in.** *Vendor access* is a register of the outside companies
  that can reach your systems: by VPN, a remote support tool, a shared account or an API key,
  to which systems, who answers for each access, until when, and when it was last reviewed. It
  reminds the person in charge before each review and end date, opens a problem to fix when an
  access lapses (raised when it lands on remote access or an industrial controller), and keeps
  the reports vendors send you, such as a SOC 2 report, without ever opening them. It never scans
  or looks up anything of a vendor's.
- **Lets the consultants who advise you in, on your terms.** An administrator can let a
  consultant, such as a managed security provider, see the organization (read only) or also work
  on it (like an analyst), never as an administrator, for a purpose and until a date, and take
  it back at once. Everything they do is in your activity record. A consultant gets a portfolio
  that compares the organizations they advise: open problems by priority, late ones, fixes made
  on time and how the Security score moves.
- **Reads what your cloud account exposes, without changing anything in it.** Connect an Amazon
  Web Services (AWS) account through a read-only role, and it lists the storage buckets anyone can
  open, the firewall rules (security groups) that let the whole internet reach remote
  administration or a database, the public addresses of your machines and load balancers, and
  the databases with a public address. Each one joins your inventory and opens a prioritised
  finding, which closes as *Verified fixed* when a later check no longer sees it. The role may make
  13 reads of how things are set up, and never reads a file.
- **Sends each fix where your team already works, and keeps it in step.** Each finding above the
  priority you choose becomes an issue in GitHub or Jira, a message in Slack or Microsoft Teams,
  or a signed message to your own system. The platform updates the ticket when the priority or the
  deadline changes, closes it when a retest verifies the fix and reopens it if the problem comes
  back. When someone closes it as done in the tracker, that only reports a fix: a retest decides.
  Tokens stay in the server's environment, and every message back must be signed.
- **Explains each finding in plain words, and shows where every sentence comes from.** An
  optional assistant writes what is going on, why the finding has its priority and what to do
  first with the product you actually run, citing the knowledge base and the explanation of the
  priority beside every sentence. The built-in version uses no AI model and sends nothing
  anywhere; a hosted model, or one on your own computer (Ollama), can write it instead, after
  names and addresses are hidden. Every answer is checked for invented commands, weaknesses and
  links, and stays a *Draft* until a person reviews it.
- **Holds you to a deadline.** Each priority has a response target you set (3, 14 and 60 days by
  default), and every finding shows whether it is within target, due soon or overdue. Accepting a
  risk takes a reason, an end date and a second administrator; when the acceptance or the deadline
  runs out, the finding reopens by itself and a retest is scheduled.
- **Tests itself safely, and proves the fix.** Graded tests on what you have proven you own:
  open ports, read-only weakness checks and single-attempt login simulations, each behind signed
  rules of engagement. One click retests a finding and marks it *Verified fixed* with evidence.
- **Speaks to management and auditors.** A posture score with its trend, a printable executive
  report, evidence mapped to the Cybersecurity Framework 2.0 of the US National Institute of
  Standards and Technology (NIST CSF 2.0) and to the CIS Controls v8 of the Center for Internet
  Security, and CSV and JSON exports. One click downloads an evidence pack: the report, the
  evidence behind every outcome and control, and a manifest with the SHA-256 of each file.
- **Points to the controls your auditors ask about.** The same evidence linked to the HIPAA
  Security Rule (the US health-data rule), PCI DSS 4.0.1 (the payment card industry's standard),
  SOC 2 (the Trust Services Criteria a CPA firm examines) and ISO/IEC 27001:2022 Annex A: for
  each control, open problems first by priority, what fixes and passed checks support, and where
  there is no evidence yet. Identifiers only, in our own words, and always marked as guidance,
  not a certification.
- **Keeps a log nobody can quietly rewrite.** Every audit event carries the hash of the one before
  it, per organization, so a changed, deleted or reordered event shows; the retention purge leaves
  an anchor, and `manage.py verify_audit_chain` and the *Audit log* page say where a chain breaks.
- **Coordinates notices.** CERTs can find the authoritative contact (the `security.txt` file of a
  web site, or the `abuse` contact in RDAP, the public registry of who holds each address block),
  draft a short notice, have a second person approve it, and track the outcome.
- **Measures what matters.** Time to remediation per finding, plus opt-in public statistics that
  suppress any group smaller than ten.
- **Checks that your alarms ring.** Detection drills send one harmless connection, or give you
  one synthetic log line, that your rules should catch, then measure time to detect and coverage
  by ATT&CK technique.
- **Helps you defend what you cannot remove yet.** Suricata and Sigma rules generated for your own
  address ranges, and guidance for decoys inside your network.

## Safe by design

Active tests run only on assets your organization has proven it owns, through four levels: passive,
safe active, non-intrusive checks and controlled simulation. An egress guard re-checks every
destination before each connection, level 3 needs a second person, and factory, building and
medical equipment stays passive unless you schedule a maintenance window. Denial of service, brute
force, exploits and any test outside a verified scope are not possible, by design. See
[`ETHICS.md`](ETHICS.md) and the architecture decision record
[ADR 0006](docs/adr/0006-owner-authorized-active-validation.md).

## How it works

```mermaid
flowchart LR
  A["Verify scope<br/>(DNS / HTTPS / reverse DNS / attestation)"] --> B["Import data<br/>(Shadowserver CSV, own inventory)"]
  B --> C["Scope lock<br/>drops anything outside verified scopes"]
  C --> D["Classify<br/>open knowledge base"]
  D --> E["Prioritise<br/>KEV, EPSS, exposure, human impact"]
  E --> F["Remediate<br/>step-by-step plan"]
  E --> G["Notify<br/>two-person approval"]
  F --> H["Measure<br/>time to remediation"]
  D --> I["Detect<br/>Suricata / Sigma rules"]
```

## Project status

| Area | Status |
|------|--------|
| Research, impact analysis, design and threat model | Done |
| Secure foundation: settings, tenancy, audit log, CI | Done |
| Ownership verification: DNS, HTTPS, reverse DNS, registry and reverse DNS, staff attestation | Done |
| Passive analysis: scope-locked imports, knowledge base, KEV/EPSS, prioritisation, remediation plans | Done |
| Notices (two-person approval, RDAP and security.txt contacts) and remediation metrics with k-anonymous public statistics | Done |
| Detection rules (Suricata, Sigma), decoy guidance and STIX 2.1 export | Done |
| Validation: adversarial review, security self-review, supply-chain checks | Done |
| Broader scope: knowledge packs for any organization, generalized assets, ADR 0006 | Done |
| Surface discovery from a verified domain (certificate transparency, DNS, RDAP) | Done |
| Posture checks: email authentication, TLS, HTTP headers, DNSSEC, dangling DNS records | Done |
| Surface monitoring: dated photos, weekly comparison and findings for important changes | Done |
| Remediation lifecycle: deadlines per priority, two-person risk acceptance, automatic reopening and retests | Done |
| Tamper-evident audit log (SHA-256 chain per organization) and evidence packs with a hash manifest | Done |
| Explainable priorities: points per input, exposure chains from a versioned rules file, one stable order | Done |
| Active validation with testing levels, egress guard and retest | Done |
| Detection drills and detection coverage by ATT&CK technique | Done |
| Executive reports mapped to NIST CSF 2.0 and CIS Controls v8 | Done |
| Landing page (`site/`) with an interactive, synthetic demo | Done |
| "Not in your inventory" findings from its own check, with no outside search engine | Done |
| Look-alike domains: certificate logs and public DNS, prioritised findings, two-person takedown requests | Done |
| Network discovery without accounts: registry and routing records, ownership proof, level-1 check of whole networks | Done |
| DMARC reports: uploads or a mailbox, who sends mail in your name, guided path to `p=reject` | Done |
| Remediation assistant: cited drafts from the knowledge base, built-in, hosted or local model, redaction, checks and evals in CI | Done |
| Cloud connector, AWS first: read-only role with an external ID, public storage, open firewall rules, public addresses and databases, verified fixes | Done |
| Ticket and chat integrations: GitHub Issues, Jira, Slack, Teams and signed webhooks, kept in step both ways, retest before closing | Done |
| Compliance mapping: HIPAA Security Rule, PCI DSS 4.0.1, SOC 2 and ISO/IEC 27001:2022 Annex A, guidance not certification | Done |
| Attack path map: hosts, services, problems and exposure chains as a graph, keyboard use, filters, own script pinned by its hash | Done |
| Vendor remote access register: ways in, reviews, reminders, findings for lapsed accesses, evidence kept and never opened | Done |
| Consultant mode: grants per organization, never administrator, until a date; portfolio; isolation tests over every organization URL | Done |
| Signed releases and build provenance | Planned |

## Quick start

### With Docker

```bash
cp .env.example .env        # then edit every value marked "change-me"
docker compose up --build
docker compose exec web python manage.py createsuperuser
```

The web service listens on `127.0.0.1:8000`. In production, put a TLS reverse proxy in front of it
and set `DJANGO_BEHIND_TLS_PROXY=true`.

### For development

Requires Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/dev.txt
cp .env.example .env               # set DJANGO_ENV=development and a DJANGO_SECRET_KEY
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

### On your own computer, without signing in

Local mode serves the platform to this computer only, as a local administrator, with no account
or password. Add `LOCAL_MODE=true` to a development `.env` (`DJANGO_ENV=development`), then:

```bash
python manage.py runlocal          # http://localhost:8765/
```

The first run creates the database, both training scenarios and two local administrators: some
steps, such as approving a notice or level 3 testing, need a second person, and the header
switches between them. Test runs, discovery and monitoring work in the background, and the
periodic jobs (KEV and EPSS, posture checks, the score history, the weekly monitoring) run inside
the server. Saltmarsh Logistics comes with a week of surface monitoring, so the overview already
shows what changed since last week, plus its networks found from recorded registry and routing
records, a first check of its office network, two weeks of DMARC reports, two explanations from
the remediation assistant, a recorded AWS account with its first check, and a GitHub repository
and a Slack channel that answer from recordings, where two issues were already closed by its team.
Settings refuse local mode outside development or with any host name but this computer's, and it
answers only requests from this computer.

No search-engine key is needed: *Find my networks* and the check of a whole network find the
services nobody listed, from Breakwater itself.

DMARC reports can be uploaded on the *Mail in your name* page. To have Breakwater read them from
the mailbox your DMARC record sends them to, set the mailbox in the environment; it connects with
implicit TLS on port 993, marks what it read and never deletes anything.

```bash
DMARC_IMAP_HOST=imap.your-provider.example
DMARC_IMAP_USER=dmarc-reports@your-domain.example
DMARC_IMAP_PASSWORD=change-me
```

The remediation assistant is off until an administrator turns it on for an organization, on the
*Remediation assistant* page; its built-in provider needs nothing more. To let an AI model write
the drafts instead, set a hosted endpoint or a local Ollama model in the environment and restart.
A hosted model also needs a second confirmation on that page, and only redacted text is sent.

```bash
ANTHROPIC_API_KEY=your-key-here                          # a hosted model: key, endpoint and model
ASSISTANT_HOSTED_URL=https://api.provider.example/v1/messages
ASSISTANT_HOSTED_MODEL=model-id
ASSISTANT_HOSTED_HEADERS={"api-version": "2026-01-01"}   # extra headers, if its API needs them
ASSISTANT_OLLAMA_MODEL=your-model                        # or a model Ollama serves on this computer
```

The cloud connector is off until the platform has an AWS identity of its own in the environment;
AWS's configuration files and profiles are never read. That identity only assumes roles: each
organization connects its account on the *Cloud accounts* page, creates a role with the trust
policy shown there (the platform's identity and the account's own external ID) and the minimal
read policy below, pastes the role's ARN and tests the connection. Only for a platform that serves
one organization, `CLOUD_AWS_KEYS_ORGANIZATION` lets the keys read that organization's account
directly.

```bash
CLOUD_AWS_ACCESS_KEY_ID=your-key-id      # an identity that may call sts:AssumeRole, nothing more
CLOUD_AWS_SECRET_ACCESS_KEY=your-secret
```

The minimal read policy of the role (ADR 0014), which every session also carries as its session
policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ExposureReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAddresses",
        "ec2:DescribeInstances",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "elasticloadbalancing:DescribeLoadBalancers",
        "rds:DescribeDBInstances",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketLocation",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:ListAllMyBuckets"
      ],
      "Resource": "*"
    }
  ]
}
```

Ticket and chat integrations read their secrets from the environment, under names that carry each
integration's reference, which its page shows with the steps to set it up in the tool. Restart the
platform after setting them:

```bash
INTEGRATION_7KQ2M9XD_TOKEN=github_pat_your-token    # GitHub: a fine-grained token, Issues read and write
INTEGRATION_7KQ2M9XD_SECRET=your-webhook-secret     # optional: to hear when issues close or reopen
INTEGRATION_3HD8W2PL_USER=you@example.com           # Jira: the account's e-mail address
INTEGRATION_3HD8W2PL_TOKEN=your-api-token           # and its API token
INTEGRATION_5RT6Y7UI_URL=https://hooks.slack.com/services/your-webhook  # Slack or Teams: the address
```

Try it with synthetic data (documentation address ranges only, see [`examples/`](examples/)):

```bash
python manage.py load_training_data --username <your-user>
```

The default scenario is Saltmarsh Logistics, the fictional company of the landing page: the same
verified scopes, discovered names, six exposed services and priorities as its demo, with rules of
engagement signed at level 2. `--scenario water` loads a water utility's industrial devices from two
report snapshots instead.

Run the checks:

```bash
ruff check . && ruff format --check .
pytest --cov
```

## Landing page

A static page in [`site/`](site/) shows how the system works with synthetic data: a fictional
company on documentation addresses. It has no build step, no trackers and no third-party code:
its fonts are self-hosted and pinned by hash, and a strict Content-Security-Policy blocks anything
else. Every acronym is explained where it appears. It walks through what Breakwater never does,
how it works, the main screens drawn in HTML, a small demo with a retest, an alarm drill, who it is
for, sourced public figures, where to check each claim in this repository, the architecture with a
tamper-evident activity record, questions and an honest comparison, three ways to start, and the
hard limits. Motion plays once and ends in the state the page already shows; a *Pause motion*
switch, or the system's reduced-motion setting, shows every final state at once. The demo uses the
training company of `load_training_data`.
References to files in this repository are plain text until the page knows the public repository
address (a `repository` meta tag, or GitHub Pages), and then become links.
Preview it locally:

```bash
python -m http.server 8766 --bind 127.0.0.1 --directory site
```

The `Landing page` workflow publishes it to GitHub Pages once the repository variable
`PAGES_ENABLED` is `true`.

## First-run tutorial

[`tutorial/`](tutorial/) teaches every function to someone who has never used Breakwater and does
not work in security: fourteen short modules that follow the product's flow, with spotlights on
real screenshots, captioned videos recorded from the app, guided simulations, quizzes, a glossary,
a journey map, search and a printable cheat sheet, in English and Spanish. It uses the training
company only and works offline.

```bash
python tutorial/serve.py           # http://127.0.0.1:8768/, next to runlocal on :8765
```

In local mode the header's **Learn** link opens it. Screenshots and videos are made by scripts
against a throwaway instance, so they can be regenerated when the app changes; see
[`tutorial/README.md`](tutorial/README.md).

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/research.md`](docs/research.md) | Verified sources and the design decisions derived from them |
| [`docs/impact.md`](docs/impact.md) | Stakeholders, harms, theory of change, dual-use analysis, metrics |
| [`docs/design.md`](docs/design.md) | Architecture, data model, verification, prioritisation, notices |
| [`docs/threat-model.md`](docs/threat-model.md) | STRIDE, abuse cases and privacy review |
| [`docs/validation.md`](docs/validation.md) | Adversarial review, security self-review, quality and impact checks |
| [`docs/adr/`](docs/adr/) | Architecture decision records |
| [`docs/guides/detection-and-deception.md`](docs/guides/detection-and-deception.md) | Using the detection bundle, placing decoys, sharing indicators |

## Security and responsible use

Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md). Read
[`ETHICS.md`](ETHICS.md) before deploying an instance or contributing.

## Contributing

Contributions are welcome, especially knowledge-base entries written by people who operate the
systems they describe. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](LICENSE).
