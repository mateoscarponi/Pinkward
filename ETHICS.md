# Ethics and responsible use

Pinkward helps organizations see what attackers see of them, test it safely and fix it. Every
feature has to pass one test: **it must help the owner and give an attacker nothing they do not
already have.** The full reasoning is in [`docs/impact.md`](docs/impact.md), and the rules for
active testing are in [ADR 0006](docs/adr/0006-owner-authorized-active-validation.md).

## Principles

The four principles of the Menlo Report guide the project:

| Principle | What it means here |
|-----------|--------------------|
| Respect for persons | Owners see and test their own systems; nobody else does. People are contacted only through authoritative channels, with a clear purpose and a way to reply. |
| Beneficence | Maximise remediation; minimise any information or traffic that could cause harm. When in doubt, a feature is not built. |
| Justice | Free and self-hostable, so small companies and under-resourced CERTs get the same protection as large organizations. |
| Respect for law and public interest | Safe by design: active tests only with proven ownership and signed rules of engagement; data minimisation and retention limits; transparent methods. |

## Hard limits

These are not configurable and will not be accepted in contributions:

1. Nothing outside a verified scope is ever touched. Every connection passes the egress guard.
2. No Internet-wide, country-wide, sector-wide or vendor-wide search for exposed systems.
3. No denial of service, brute force, fuzzing, state changes, data writes or persistence on a
   tested system. No exploit code and no credential lists.
4. No storage or display of patient data or medical images.
5. No public lists of exposed systems, IP addresses or organization names.
6. Level 3 tests and notices to third parties always need approval by a second person.
7. No striking back. Whoever touches a decoy or a tripwire gets one fixed, harmless answer. Nothing
   is ever run on their computer, sent to it or fetched from it, no answer carries orders for their
   AI agent, and nobody is looked into. Tripwires go only in places the organization proved are its
   own, and are never advertised.

**What these limits can and cannot promise.** They are built into the code, and every test
checks them, so the platform will not cross them for any user. They cannot stop the person who
runs an instance and controls its code and database: on your own instance you are the
administrator. An attestation is a statement by an administrator, not a technical proof, and in
local mode (`runlocal`) one person can act as both administrators. Attestations and the
two-person rule protect instances that several people share; on a single-person instance they
are a record of what was decided, and the rules of engagement you sign remain your
responsibility.

## Safe by design

- Every scope starts at level 0 (passive). Higher levels need signed rules of engagement.
- Factory, building and medical equipment stays passive unless an administrator records an
  exception with a maintenance window.
- Rate limits, maintenance windows and an emergency stop apply to every organization, and every
  probe is audited.

## Data handling

- IP addresses are treated as personal data. Detailed records are visible only to verified owners
  and are removed by retention jobs.
- Importers and tests keep only the fields needed for remediation and drop anything outside
  verified scopes before storage.
- Public statistics are opt-in per organization and suppress any group smaller than ten.

## For instance operators

If you run an instance for others (for example as a CERT or a managed security provider):

- Provision accounts yourself, and remove them when people leave.
- Attest ownership only after you have checked it, and write down how you checked. An attestation
  now authorizes traffic, not only visibility.
- Put the application behind TLS, ask everyone for the second step at sign-in, and
  configure the retention settings.
- Publish a contact for questions about notices you send, and honour opt-out requests.
- Follow the terms of service of every data source you connect, including any paid API, and of
  any hosting or cloud provider whose services you test.

## Legal note

The design avoids conduct that computer-crime laws penalise, such as access to systems without
authorisation, and follows data-protection principles such as minimisation and protection by
design. It is not legal advice. Check the law where you operate, and keep the signed rules of
engagement as your record of authorisation. The sources considered are listed in section 9 of
[`docs/research.md`](docs/research.md).
