<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/pinkward-dark.svg">
  <img src="docs/img/pinkward.svg" width="112" height="112" alt="The Pinkward mark: a winged ward that watches the ground around it">
</picture>

# Pinkward

**See your own systems the way an attacker does. Test them safely, fix what is open and prove it stays closed.**

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
![Python 3.12 | 3.13](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue.svg)
![Django 5.2 LTS](https://img.shields.io/badge/django-5.2%20LTS-0c4b33.svg)
[![Accessibility: WCAG 2.1 AA](https://img.shields.io/badge/accessibility-WCAG%202.1%20AA-7a1f2b.svg)](ACCESSIBILITY.md)

Pinkward is an open source project to help people protect what is theirs: a shop, a clinic, a school,
a town, a company of any size. It is free, you run it on your own computer or server, and nobody
sells it: there is no paid version, no account to open and no data sent to us. If it helps you, use
it. If you can make it better, [come and help](CONTRIBUTING.md).

**[Quick start](#quick-start)** · [Project site](https://pinkward-cs.vercel.app/) ·
[Tutorial, English and Spanish](https://pinkward-cs.vercel.app/tutorial/) ·
[Every feature](docs/features.md) · [What it will never do](ETHICS.md) · [Security policy](SECURITY.md) ·
[Accessibility](ACCESSIBILITY.md)

It covers attack-surface management and owner-authorized security testing: web sites,
mail, remote access, databases, cloud services, and the cameras, building systems, factory and
medical equipment that are often forgotten.

Most breaches start with something that was reachable from the internet and should not have
been: a remote-access gateway with a known flaw, a database without a password, an
administration page, a controller on a public address. Recent incidents started exactly there:
- heating cut to more than 600 apartment buildings in Ukraine in winter 2024;
- water utilities forced into manual operation in 2023 and 2024;
- tank gauges tampered with in 2026, with the risk of hiding fuel leaks.

The research behind these examples is in [`docs/research.md`](docs/research.md).

Attackers are also getting faster, and AI tools make them faster still. In 2025 flaws were
exploited, on average, about a week *before* a fix was available
([Mandiant M-Trends 2026, as reported by Help Net Security](https://www.helpnetsecurity.com/2026/03/24/mandiant-m-trends-2026/)).
Knowing what you expose, and closing it, has to take days, not quarters.

Pinkward helps an organization, and the CERTs (computer emergency response teams) and security
providers that support it, find that exposure, test it without risk, understand it in plain
language, close it and prove that it stays closed.

![A finding in Pinkward: why it has its priority, input by input, and the exposure chain that raised it](tutorial/media/captures/finding-vpn-why.jpg)

<sub>Every finding shows why it stands where it does: the points of each input, what CISA's catalog
of exploited flaws added and the exposure chain that raised it. The data is made up: Saltmarsh
Logistics is the training company.</sub>

## What it does

It follows one loop, from "is this ours?" to "it is fixed, and here is the proof":

| Step | What Pinkward does |
|------|----------------------|
| **Prove** | Nothing is shown in detail or tested until your organization proves it controls a domain or network: a DNS record, a file on its HTTPS site, reverse DNS, registry records that name you, or a CERT's attestation. |
| **Map** | Lists your host names, mail servers and address blocks from certificate logs, DNS, registry (RDAP) and routing (BGP) records, with its own check and no outside search engine. Reads a cloud account (AWS) through a read-only role, and Azure and Google Cloud from lists you upload. Spots look-alike domains registered to pass as yours, and shows what AI assistants say about you. |
| **Check** | Mail authentication (SPF, DKIM, DMARC, MTA-STS) and who sends mail in your name, TLS and certificates, web security headers, DNSSEC and dangling DNS records, each with the first fix. Changes in your own web pages, keys left in your code and the names of the packages you use. Graded tests (four levels, signed rules of engagement, an egress guard) on what you own. |
| **Prioritise** | Ranks findings with CISA's Known Exploited Vulnerabilities catalog, FIRST's EPSS, exposure and human impact, in a transparent model that shows its points. Exposure chains and an attack path map show how problems connect. |
| **Fix** | Plain-language steps, deadlines per priority, risk acceptance that needs a second administrator, tickets in GitHub, Jira, Slack or Teams kept in step both ways, and an optional assistant that cites the knowledge base for every sentence. |
| **Prove it's fixed** | A retest marks a finding *Verified fixed* with evidence, and a signed receipt you can hand to others. A hash-chained activity record, evidence packs with a SHA-256 manifest, and reports mapped to NIST CSF 2.0, CIS Controls v8, HIPAA, PCI DSS, SOC 2, ISO/IEC 27001, NIS2, CISA CPG 2.0 and UK Cyber Essentials. |
| **Defend and coordinate** | Detection drills by ATT&CK technique, Suricata and Sigma rules, notices to third parties with two-person approval, a register of vendor remote access, a consultant mode for the security providers who advise you, a read-only API for your own programs, and a yes-or-no answer for AI agents before they touch a system. |

It covers web sites, mail, remote access, databases and cloud services, and the cameras, building,
factory and medical equipment that are often forgotten. **[Every feature in detail](docs/features.md).**

## Quick start

### With Docker

```bash
cp .env.example .env        # then edit every value marked "change-me"
docker compose up --build
docker compose exec web python manage.py createsuperuser
```

Open `http://localhost:8000/` and sign in with the administrator you just created. The web
service listens on `127.0.0.1` only, and the example settings are made for that first look. Before
real use, put a TLS reverse proxy in front of it and change the four lines of `.env` marked
*real use*: your host name, its HTTPS origin, the redirect to HTTPS and the proxy header.

### For development

Requires Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/dev.txt
cp .env.example .env               # see below
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

In `.env`, set `DJANGO_ENV=development`, a `DJANGO_SECRET_KEY` and
`DJANGO_ALLOWED_HOSTS=localhost,127.0.0.1`, and delete `DATABASE_URL`, `REDIS_URL` and
`CELERY_BROKER_URL`: those point at the Docker services. Without them the platform uses SQLite
and runs background jobs in the web process.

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
services nobody listed, from Pinkward itself. DMARC mailboxes, the remediation assistant's AI
model, the AWS cloud connector and the GitHub, Jira, Slack and Teams integrations are optional;
their settings are in [`docs/configuration.md`](docs/configuration.md).

Try it with synthetic data (documentation address ranges only, see [`examples/`](examples/)):

```bash
python manage.py load_training_data --username <your-user>
```

The default scenario is Saltmarsh Logistics, the fictional company of the project site: the same
verified scopes, discovered names, six exposed services and priorities as its demo, with rules of
engagement signed at level 2. `--scenario water` loads a water utility's industrial devices from two
report snapshots instead.

Run the checks:

```bash
ruff check . && ruff format --check .
pytest --cov
```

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

## First-run tutorial

[`tutorial/`](tutorial/) teaches every function to someone who has never used Pinkward and does
not work in security: 39 short lessons that follow the app's menu, with spotlights on
real screenshots, captioned videos recorded from the app, guided simulations, quizzes, a glossary,
search and a printable summary, in English and Spanish. It uses the training
company only and works offline.

```bash
python tutorial/serve.py           # http://127.0.0.1:8768/, next to runlocal on :8765
```

In local mode the header's **Tutorial** button opens it at the lesson of the current screen. Screenshots and videos are made by scripts
against a throwaway instance, so they can be regenerated when the app changes; see
[`tutorial/README.md`](tutorial/README.md).

## Project site

[`site/`](site/) holds the pages that present the project: what it checks, how it works, what it will
never do, a demo with made-up data, how to install it, questions, how to help, and the documents of
this repository, readable without knowing GitHub. It is built with [Astro](https://astro.build/) into
plain files: no trackers, no cookies, no third-party code, self-hosted fonts pinned by hash and a
strict Content-Security-Policy. Every acronym is explained where it appears, and the system's
reduced-motion setting shows every final state at once.

```bash
cd site
npm ci
npm run build                      # writes site/dist
python serve.py                    # http://127.0.0.1:8770/, with the tutorial under /tutorial/
```

Once it is built, `runlocal` serves it too, and *About the project* in the application opens it.
Links to the code use `REPOSITORY_URL` or, without it, the `origin` of your copy, so a fork links to
the fork. The `Project site` workflow publishes it to GitHub Pages, with the tutorial, once the
repository variable `PAGES_ENABLED` is `true`. On Vercel, importing the repository is enough
(`vercel.json` and `site/publish.sh`).

## Documentation

| Document | Contents |
|----------|----------|
| [`docs/features.md`](docs/features.md) | Every feature in detail |
| [`docs/configuration.md`](docs/configuration.md) | Optional features and their settings: DMARC mailbox, assistant, AWS, tickets and chat |
| [`docs/research.md`](docs/research.md) | Verified sources and the design decisions derived from them |
| [`docs/impact.md`](docs/impact.md) | Stakeholders, harms, theory of change, dual-use analysis, metrics |
| [`docs/design.md`](docs/design.md) | Architecture, data model, verification, prioritisation, notices |
| [`docs/threat-model.md`](docs/threat-model.md) | STRIDE, abuse cases and privacy review |
| [`docs/validation.md`](docs/validation.md) | Adversarial review, security self-review, quality and impact checks |
| [`docs/adr/`](docs/adr/) | Architecture decision records |
| [`docs/guides/detection-and-deception.md`](docs/guides/detection-and-deception.md) | Using the detection bundle, placing decoys, sharing indicators |

## Project status

Version 0.1.0, before 1.0. Every area below is built and tested (over 1,200 tests, coverage above 95%); signed releases are next.

<details>
<summary>Status by area</summary>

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
| Project site (`site/`) with an interactive, synthetic demo | Done |
| "Not in your inventory" findings from its own check, with no outside search engine | Done |
| Look-alike domains: certificate logs and public DNS, prioritised findings, two-person takedown requests | Done |
| Network discovery without accounts: registry and routing records, ownership proof, level-1 check of whole networks | Done |
| DMARC reports: uploads or a mailbox, who sends mail in your name, guided path to `p=reject` | Done |
| Remediation assistant: cited drafts from the knowledge base, built-in rules or a local model, redaction, checks and evals in CI | Done |
| Cloud connector, AWS first: read-only role with an external ID, public storage, open firewall rules, public addresses and databases, verified fixes | Done |
| Ticket and chat integrations: GitHub Issues, Jira, Slack, Teams and signed webhooks, kept in step both ways, retest before closing | Done |
| Compliance mapping: HIPAA Security Rule, PCI DSS 4.0.1, SOC 2, ISO/IEC 27001:2022 Annex A, NIS2 Article 21, CISA CPG 2.0 and UK Cyber Essentials, guidance not certification | Done |
| Attack path map: hosts, services, problems and exposure chains as a graph, keyboard use, filters, own script pinned by its hash | Done |
| Vendor remote access register: ways in, reviews, reminders, findings for lapsed accesses, evidence kept and never opened | Done |
| Consultant mode: grants per organization, never administrator, until a date; portfolio; isolation tests over every organization URL | Done |
| Help programs: organizations join by themselves, monthly counts that name nobody, honest time to fix | Done |
| Signed releases and build provenance | Planned |

</details>

## Security and responsible use

Please report vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md). Read
[`ETHICS.md`](ETHICS.md) before deploying an instance or contributing.

## Contributing

The project has no money to ask for, only things to do, and most of them need no code: say what you
didn't understand, correct a translation, describe a device you work with, check a claim. If you do
write code, start with [`CONTRIBUTING.md`](CONTRIBUTING.md). Everyone is welcome under the
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](LICENSE).
