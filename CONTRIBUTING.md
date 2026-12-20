# Contributing

Thank you for helping. Contributions from people who run, secure or study the systems Breakwater
looks at (web sites, mail, remote access, cloud accounts, and the building, factory and medical
equipment that is often forgotten) are especially valuable.

Before you start, read [`ETHICS.md`](ETHICS.md). Contributions that cross its hard limits will be
declined, however well written.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --require-hashes -r requirements/dev.txt
cp .env.example .env               # see below
python manage.py migrate
pytest
```

In `.env`, set `DJANGO_ENV=development` and a `DJANGO_SECRET_KEY`, and delete `DATABASE_URL`,
`REDIS_URL` and `CELERY_BROKER_URL`, which point at the Docker services. Without them the platform
uses SQLite and runs background jobs in the web process. The tests need no `.env`: they use
`config/settings_test.py`.

## Checks that must pass

```bash
ruff check .
ruff format --check .
pytest --cov                       # coverage must stay at or above 80%
python manage.py makemigrations --check --dry-run
```

## Security rules for code

- Organization-scoped views must use `orgs.access.org_member_required`.
- Never disable template auto-escaping (`|safe`, `autoescape off`) and never add inline scripts; a
  test enforces this.
- Requests to any host supplied by a user go through the SSRF-safe client in `core.netsafe`. Never
  use `verify=False`.
- Use the ORM. Raw SQL needs a very good reason and parameterised queries.
- Load YAML with `yaml.safe_load` only.
- Data imported from outside must pass the scope lock before it is stored.

## Adding a knowledge-base fingerprint

Fingerprints live in `knowledge/fingerprints/` as one YAML file each (see `docs/design.md`). A good
entry:

- describes how to *classify* data an owner already has, never how to find devices;
- gives remediation steps in plain language, starting with removing internet exposure;
- maps to current ATT&CK for ICS technique and mitigation IDs;
- cites public, verifiable references for every claim, especially for active exploitation;
- includes detection templates that use only documented Suricata keywords.

Search queries, exploit steps and credential lists will not be accepted.

## Dependencies

Edit `requirements/*.in`, then regenerate the lock files:

```bash
pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements/base.txt requirements/base.in
pip-compile --generate-hashes --allow-unsafe --strip-extras -o requirements/dev.txt requirements/dev.in
```

Keep runtime dependencies to a minimum.

## Commits and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`,
  `test:`, `ci:`, `refactor:`, `chore:`).
- Keep pull requests focused, describe the security impact, and add tests for new behaviour.
