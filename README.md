# Breakwater

**Owner-verified exposure management for industrial, building, IoT and medical devices.**

> See what attackers can see. Fix it. Prove it is fixed.

Tens of thousands of PLCs, HMIs, tank gauges, building controllers and medical imaging servers are
reachable from the public internet, many with default or no passwords. Recent incidents started
exactly there:
- heating cut to more than 600 apartment buildings in Ukraine in winter 2024;
- water utilities forced into manual operation in 2023 and 2024;
- tank gauges tampered with in 2026, with the risk of hiding fuel leaks.

The research behind these examples is in [`docs/research.md`](docs/research.md).

Breakwater helps the **owners** of those systems, and the **CERTs** that support them, find that
exposure, understand it in plain language, close it and measure that it stays closed. It does this
without ever touching the devices and without helping anyone else find them.

## What it does

- **Proves ownership before showing anything.** Detailed data are visible only for networks and
  domains your organization has proven it controls: a DNS TXT record, an HTTPS file, a reverse-DNS
  record, or an attestation by your CERT. Everyone else sees aggregates.
- **Turns exposure data into a plan.** It imports the reports that ethical scanning projects already
  send to network owners (for example Shadowserver), or your own inventory. Each exposed service is
  classified with an open knowledge base, matched against CISA KEV and FIRST EPSS, and prioritised
  with a transparent model. You get ordered, plain-language remediation steps.
- **Coordinates notices.** CERTs can find the authoritative contact (`security.txt`, RDAP `abuse`),
  draft a short notice, have a second person approve it, and track the outcome.
- **Measures what matters.** Time to remediation per exposed service, plus opt-in public statistics
  that suppress any group smaller than ten.
- **Helps you defend what you cannot remove yet.** Suricata and Sigma rules generated for your own
  address ranges, and guidance for decoys inside your network.

## What it will never do

No scanning or probing of third-party systems. No exploits or credential testing. No Internet-wide
search. No screenshots of remote systems. No public lists of exposed devices. See
[`ETHICS.md`](ETHICS.md) and [ADR 0002](docs/adr/0002-passive-only-collection.md).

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
| Ownership verification: DNS, HTTPS, reverse DNS, staff attestation | Done |
| Passive analysis: scope-locked imports, 17-fingerprint knowledge base, KEV/EPSS, prioritisation, remediation plans | Done |
| Notices (two-person approval, RDAP and security.txt contacts) and remediation metrics with k-anonymous public statistics | Done |
| Detection rules (Suricata, Sigma), decoy guidance and STIX 2.1 export | Done |
| Validation: adversarial review, security self-review, supply-chain checks | Done |
| Search-engine connector for verified scopes, signed releases | Planned |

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

Try it with synthetic data (documentation address ranges only, see [`examples/`](examples/)):

```bash
python manage.py load_training_data --username <your-user>
```

Run the checks:

```bash
ruff check . && ruff format --check .
pytest --cov
```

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

Contributions are welcome, especially knowledge-base entries written by people who operate these
systems. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](LICENSE).
