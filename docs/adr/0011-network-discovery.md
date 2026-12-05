# ADR 0011: Finding the organization's networks without a search-engine account

- **Status:** accepted
- **Date:** 2026-12-05
- **Amends:** [ADR 0009](0009-search-engine-connector.md) (what counts as an outside view)

## Context

An organization usually verifies its domains first. The addresses those domains point to sit in
address blocks, and the blocks often hold more than the organization listed: a second office
range, an IPv6 block nobody wrote down, a build server on the next address. Until now Breakwater
showed the block that holds each address (RDAP) and left the rest to the search-engine connector
(ADR 0009), which needs a paid Shodan key. Most organizations will not have one.

Two questions stay open without it: **which blocks are ours?** and **what runs on the parts of
them nobody listed?** Both can be answered from open data and from the organization's own level-1
check (ADR 0006), with no account anywhere.

## Sources (no account, no key)

| Source | What it answers | Limits and terms |
|--------|-----------------|------------------|
| **RDAP** at the regional registries, found through the IANA bootstrap (R11.13) | The registered block that holds an address, and who registered it (the entity with the `registrant` role, and its handle) | Already used by discovery and notices. Registries rate-limit, so lookups are capped per search |
| **Team Cymru IP to ASN mapping**, over DNS: `origin.asn.cymru.com`, `origin6.asn.cymru.com`, `AS<n>.asn.cymru.com` (R3.8) | The BGP prefix that routes an address, its origin AS, and the AS name | Free, no account. DNS is the interface Team Cymru recommends for individual and recurring lookups: addresses that send many single WHOIS queries are null-routed. Built from 50+ BGP peers, refreshed every 4 hours |
| **RIPEstat Data API**, `announced-prefixes` (R3.9) | Every prefix an AS announces | No account. At most 8 requests at the same time from one address; registration with a `sourceapp` identifier is asked above 1000 requests a day (`RIPESTAT_SOURCEAPP`). Its terms (article 3.3) do not allow commercial products built on it without the RIPE NCC's written permission: an operator who sells a service with Breakwater asks for it or turns this source off (`NETWORK_ANNOUNCED_PREFIXES=false`) |

Considered and left out: PeeringDB (it lists networks, not their prefixes), IRR route objects
(declared by anyone, often stale: not evidence), Hurricane Electric's BGP pages (no API, and
scraping is not allowed), and full routing tables (RouteViews, RIS dumps: open, but hundreds of
megabytes to refresh; a possible offline source later).

## Decision

### 1. Candidate networks

*Find my networks* (its own page, and every weekly monitoring run) starts from the addresses the
organization already has, under the search-engine rule of ADR 0009: inside a verified network, or
pointed to by a name under a verified domain. Nothing a person types is ever looked up. Per
search, at most 50 addresses:

- Team Cymru gives the routed prefix and origin AS of each one;
- RDAP gives the registered block and its registrant, at most 25 lookups;
- when the AS name carries the organization's name (every word of it, legal forms such as Ltd or
  GmbH aside) and the AS is not a shared provider's, RIPEstat lists its other prefixes: at most
  3 AS numbers and 50 announced blocks per search.

Each block becomes a **candidate network** with how it was found, its holder, its AS and the
organization's addresses inside it. A candidate is only a suggestion: nothing is sent to it, and
only the organization's members see it. Errors keep their type only, never a remote message.

### 2. Shared providers are never added

Blocks of cloud, content-delivery and hosting providers are shared by thousands of customers.
`knowledge/networks.yaml` lists them by AS number and by name words (Amazon, Microsoft, Google,
Cloudflare, Akamai, Fastly, DigitalOcean, OVHcloud, Hetzner and others), validated at start-up and
in CI like the rest of the knowledge base. A candidate held or routed by one of them is marked
*shared* and cannot be added this way. The organization's own addresses there keep the existing
rule: web checks of verified host names only (ADR 0006).

### 3. A new proof: registry record and reverse DNS

An administrator adds a candidate as a verified network with **Check and add**. Every condition
must hold at that moment (method `registry_rdns`, renewed at expiry like the other automated
proofs, and also offered on the scope page for a network typed by hand):

1. **Size.** IPv4 /20 to /32 or IPv6 /48 to /128, the limits of the reverse-DNS TXT proof.
2. **Not shared.** Neither the holder nor the origin AS is a listed provider.
3. **The registry names the organization.** The RDAP registrant has the same handle as the
   registrant of a network the organization verified another way, or its name holds every word
   of the organization's name.
4. **Reverse DNS points to the organization.** Of at most 16 addresses of the block (the known
   ones first, then spread evenly), at least 2 have a reverse name (PTR) under a verified domain
   that resolves back to the same address (forward-confirmed reverse DNS, the consistency RFC 1912
   asks for, R3.10), and **none** has a reverse name under any other domain.

Condition 4 carries the proof. The reverse zone of a block is run by whoever holds it: nobody else
can make its addresses point back to the organization's verified domain, and a hosting provider
that names one customer's address fails the "none elsewhere" rule. Condition 3 keeps a lone
delegated reverse zone from adding a block registered to someone else. A refusal says which
condition failed; the attestation and the reverse-DNS TXT proof remain for every other case.

### 4. The check of a whole verified network

A verified IPv4 network with rules of engagement signed at level 1 or higher (ADR 0006) gets a
**check of the whole network**: a new kind of test run, always at level 1, that connects to the
knowledge-base ports of the addresses nobody listed, reads the banner and identifies web services
with one request. Nothing else.

- **Slices.** 16 addresses per run (`ACTIVE_TESTING_SWEEP_ADDRESSES`, 1 to 256): every closed
  port can cost a connection timeout, so a small slice ends well inside the window. A cursor on
  the rules continues the next run where the last one stopped.
- **Schedule.** An hourly job starts the next slice while the window is open, until the block is
  covered; a week after the last pass it starts again. *Check the whole network* on the rules page
  starts a slice by hand.
- **Guard.** Every probe asks the egress guard first, like any other: active scope, signed level,
  window, protected packs, rate, emergency stop, probe log. A protected port is skipped and the
  check goes on. Any other refusal (the rate limit, a changed scope) ends the run there, and the
  next run starts again at that address; a closed window or the stop discard the slice.
- **IPv6** blocks are too large to walk: their known addresses are tested as before.

### 5. "Not in your inventory" without the search engine

A service found by the check is imported with a new source, `sweep`. Like the search engine, it is
an **outside view**: a service only the outside views have seen opens a *Not in your inventory*
finding, which closes when the inventory, a report or another test sees it. An address only the
outside views know is not a *known* address: scope tests leave it to the check of the whole
network, so a test never closes the finding by seeing the very service it flags.

An unlisted service on an address that also carries a known risk ranks higher through the
explainable model: rule `unlisted-service-with-known-risk` (ADR 0003), because nobody is in charge
of patching a service nobody listed.

### 6. The search-engine connector stays optional and off

Nothing here needs it. Without `SHODAN_API_KEY` it stays off, and the Imports page says that the
check of the whole network answers the same question from the inside.

### 7. Training data

The training scenario answers from recordings: registry, routing and announced-prefix answers for
documentation AS numbers (RFC 5398) and documentation prefixes (RFC 5737 and RFC 3849, R3.11),
reverse names under the scenario's `example.com` domains, and a recorded check of its office
network that opens no socket but sends every probe through the egress guard and the probe log.
They load with the monitoring history (`--history`, and in local mode), so the base scenario
keeps the landing page's six exposed services.

## Security limits

| Risk | Handling |
|------|----------|
| Using the platform to map someone else's network | Searches start only from the organization's own addresses under the ADR 0009 rule; RIPEstat is asked only about an AS that carries the organization's name; candidates are visible to members only and never tested |
| A wrong block becomes testable | All four conditions at once, renewed at expiry; shared providers refused; every addition audited with its evidence |
| Probing third parties inside a hosting block | Shared providers are never added; the "no foreign reverse name" rule; the egress guard still refuses anything outside an active verified network |
| Load on the owner's systems | Level 1 only, inside the signed window and rate, 16 addresses per run, emergency stop |
| Load on public services | Per-search caps (50 addresses, 25 registry lookups, 3 AS numbers, 50 announced blocks), 16 reverse names per check, short timeouts, 10 searches an hour per organization |

## What stays out

- Proving blocks larger than /20 (IPv4) or /48 (IPv6) this way: prove the smaller blocks or attest.
- Walking IPv6 blocks.
- Any reverse lookup of a block before an administrator asks to check it.
- Commercial use of RIPEstat data without the RIPE NCC's permission (the operator's call).

## Consequences

- An organization with only a verified domain gets its networks suggested, proven and checked,
  with no account anywhere.
- "Not in your inventory" no longer depends on a paid key.
- The provider list must be kept current like the rest of the knowledge base.
