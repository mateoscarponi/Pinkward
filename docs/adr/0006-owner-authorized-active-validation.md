# ADR 0006: Owner-authorized active validation

- **Status:** accepted
- **Date:** 2026-11-28
- **Supersedes:** [ADR 0002](0002-passive-only-collection.md)

## Context

ADR 0002 limited the platform to passive data: reports from ethical scanning projects, the owner's
own inventory, and search-engine records for verified scopes. That kept the platform safe, but it
had three costs:

- **It only served organizations that already receive exposure reports.** A typical company has
  no Shadowserver subscription and no inventory file, so it got nothing in its first session.
- **It could not prove a fix.** "Fixed" depended on someone re-importing data days later.
- **It could not test defences.** Detection rules were generated but never exercised.

Testing systems you own, with the authority to do so, is lawful and is ordinary defensive
practice: penetration tests, vulnerability scans and detection exercises are standard controls in
NIST CSF 2.0 (ID.RA, DE.CM) and CIS Controls v8 (controls 7 and 18). The computer-crime laws in
the research (R9.1, R9.3) penalise access **without authorisation**. What made active traffic
dangerous in ADR 0002 was not the traffic itself, but the absence of proof that the target belongs
to the person asking for it. The platform already has that proof: every scope is verified before
any data is shown (ADR 0001).

## Decision

The platform may send active traffic, **only** to assets inside a verified scope of the
organization that requests it, and only through a graded engine with guardrails that are not
configurable.

### Testing levels

| Level | What it does | Who can enable it |
|-------|--------------|-------------------|
| 0 · Passive | Imports, public records, DNS and certificate transparency. No traffic to the asset beyond what any visitor of a public web site sends. | Default for every scope |
| 1 · Safe active | TCP connection to the ports listed in the knowledge base, banner read, TLS handshake, one HTTP request per path. | Administrator, after signing the rules of engagement |
| 2 · Non-intrusive checks | Checks that read state without changing it (version and configuration checks). Optional external engines are pinned by version and hash and run without intrusive, denial-of-service, fuzzing, brute-force or remote-code-execution templates. | Administrator, after signing the rules of engagement |
| 3 · Controlled simulation | Narrow checks such as one login attempt with a credential the owner supplies, never a list, so no account can be locked out; and one request to each usual administration-panel location. | Administrator, **and** approval by a second administrator |

### Guardrails that are not configurable

1. **Egress guard.** Before every connection, the destination is resolved again and must fall
   inside an active, verified scope of the organization that owns the test. Otherwise the
   connection is not made and the attempt is audited.
2. **Shared infrastructure.** Addresses of content-delivery networks, hosting and software
   providers receive HTTP checks on the verified host name only. Port tests need the address block
   itself to be verified (reverse DNS or attestation; RDAP only suggests which block to verify).
3. **Protected packs.** Assets classified in the `industrial-and-building` or `medical` packs stay
   at level 0 unless an administrator records an exception with a maintenance window, because a
   scan can crash a controller or a medical device.
4. **Rate limits, maintenance windows and an emergency stop** per organization, plus an audit
   record for every probe sent.
5. **Rules of engagement** per scope, signed by an administrator, stating the window, the level and
   a contact. Level 3 needs a second administrator.

### Forbidden for ever

- Any traffic outside a verified scope, including "just one packet".
- Internet-wide, country-wide, sector-wide or vendor-wide search.
- Denial of service, load testing, brute force, fuzzing, state changes, writing data, persistence
  or lateral movement in the tested system.
- Storage of patient data or medical images.
- Public lists of exposed systems.

## What changes in the threat model

Under ADR 0002 the worst outcome was a leak: exposure data reaching the wrong person. With active
validation the platform can also *act*, so the threat model ([`threat-model.md`](../threat-model.md))
changes in six ways.

| Change | Before (ADR 0002) | After (this ADR) | Main control |
|--------|-------------------|------------------|--------------|
| New trust boundary | The platform only fetched public data and the owner's proof files | Test traffic leaves the platform towards the owner's systems (boundary TB6) | Egress guard on every connection |
| New top abuse case | Someone uses the platform to *find* targets | Someone uses the platform to *attack* a target: the platform as an attack launcher | Verified scope, signed level and the egress guard, re-checked before every connection |
| Ownership proofs | Protected privacy: who may see which data | Also protect third parties: a wrong proof or attestation would direct traffic at someone else | Two-person attestation, size limits, expiry, rules of engagement per scope |
| DNS rebinding | A concern for proof fetches only | Also for tests: a name could resolve to a third party between the check and the connection | Re-resolve before each connection and connect to the address that was checked |
| Shared infrastructure | Not applicable | One verified host name on a CDN or hosting address must not open that address to port tests | Host-name scopes get HTTP checks on ports 80 and 443 only; port tests need the address block verified |
| Harm to the tested system | Not possible: no traffic | Active traffic can disrupt fragile devices such as controllers and medical equipment | Protected packs stay passive without a maintenance exception; rate limits; emergency stop |

New assets to protect: the testing policies and their signatures, the probe log (the record of
every connection, including refusals), and the credential an owner supplies for a level 3
simulation, which is used once and never stored. New insider risk: an administrator raising the
level alone, which the signature, the second-person approval for level 3 and the audit log address.

## Consequences

- The threat model gains a new top risk: **the platform as an attack launcher**. The egress guard
  is the main control and is tested on every code path that opens a socket.
- Ownership verification is now safety-critical, not only a privacy control. A wrongly attested
  scope would direct traffic at someone else's systems. Attestations keep their two-person rule
  and their size limits.
- "Verified fixed" becomes a real state: a retest of a single finding records its evidence.
- Detection rules can be exercised with benign traffic (detection drills).
- Contributions that add scanners or checks must declare their level and pass the same review as
  knowledge-base entries. The `ETHICS.md` hard limits still reject exploits, credential lists and
  anything that changes the tested system.

## Amendment (2026-11-29)

The first version of the levels table described level 3 as "one login attempt per account with a
vendor default password". Trying vendor defaults needs a list of default credentials, which
[`ETHICS.md`](../../ETHICS.md) rules out, and it is the one check here that a fork could turn into
password guessing. The implementation therefore sends a single credential that the owner supplies
for their own system, uses it once and never stores it, as the rest of this record already said
("the credential an owner supplies for a level 3 simulation"). The table now says the same.
