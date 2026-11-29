# Ethics and responsible use

Breakwater exists to reduce harm to the people who depend on industrial, building, IoT and medical
systems. Every feature has to pass one test: **it must help the owner and give an attacker nothing
they do not already have.** The full reasoning is in [`docs/impact.md`](docs/impact.md).

## Principles

The four principles of the Menlo Report guide the project:

| Principle | What it means here |
|-----------|--------------------|
| Respect for persons | Owners see their own data; nobody else does. People are contacted only through authoritative channels, with a clear purpose and a way to reply. |
| Beneficence | Maximise remediation; minimise any information that could enable harm. When in doubt, a feature is not built. |
| Justice | Free and self-hostable, so small operators and under-resourced CERTs get the same protection as large organisations. |
| Respect for law and public interest | Passive by design; no access to third-party systems; data minimisation and retention limits; transparent methods. |

## Hard limits

These are not configurable and will not be accepted in contributions:

1. No scanning, probing, banner grabbing or any connection to the devices being reported on.
2. No exploits, proof-of-concept code, credential testing or default-password lists.
3. No Internet-wide, country-wide, sector-wide or vendor-wide search for exposed devices.
4. No screenshots of remote desktops, HMIs or cameras.
5. No storage or display of medical images or patient data.
6. No public lists of exposed devices, IP addresses or organisation names.
7. No sending of notices without approval by a second person.

## Data handling

- IP addresses are treated as personal data. Detailed records are visible only to verified owners
  and are removed by retention jobs.
- Importers keep only the fields needed for remediation and drop anything outside verified scopes
  before storage.
- Public statistics are opt-in per organization and suppress any group smaller than ten.

## For instance operators

If you run an instance for others (for example as a CERT):

- Provision accounts yourself, and remove them when people leave.
- Attest ownership only after you have checked it, and write down how you checked.
- Put the application behind TLS, enable MFA at your identity provider or reverse proxy, and
  configure the retention settings.
- Publish a contact for questions about notices you send, and honour opt-out requests.
- Follow the terms of service of every data source you connect, including any paid API.

## Legal note

The design avoids conduct that computer-crime laws penalise, such as unauthorised access to systems,
and follows data-protection principles such as minimisation and protection by design. It is not
legal advice. Check the law where you operate. The sources considered are listed in section 9 of
[`docs/research.md`](docs/research.md).
