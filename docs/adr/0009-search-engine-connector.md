# ADR 0009: A search-engine connector for verified scopes

- **Status:** superseded by [ADR 0020](0020-no-outside-search-engine.md): the connector was removed
- **Date:** 2026-12-01

## Context

Breakwater sees an organization's surface from the inside: its own inventory, the reports it
already receives, discovery from public records, and tests it authorizes. An attacker starts from
the outside, with search engines that scan the whole internet and index every service they find
(R3.7). The exposure that hurts is usually the one nobody listed: a forgotten test server, an
administration page opened for a supplier, a database brought up "for an hour". Comparing what a
search engine sees with what the organization knows finds it.

## Why it stays passive

The engine has already scanned. Asking it what it saw sends **no packet** to the organization's
systems, so this needs no rules of engagement, no testing window and no egress guard (ADR 0006):
the only request goes to the engine's API (trust boundary TB2). What keeps it safe is what is
asked: the platform never sends a search, only a lookup of **one address**, and only of an
address that belongs to a verified scope of the organization (ADR 0001). A query is never built
from text a person typed.

## Decision

1. **A connector interface** in `intel/connectors/base.py`: an engine answers about one address at
   a time and returns import rows. `authorize(organization, address)` runs before every call and
   refuses anything outside the organization's verified scopes: an address inside a verified
   network, or one that a name under a verified domain points to (found by discovery).
2. **Shodan first.** `GET /shodan/host/{ip}` answers about one address, without a search filter;
   the research already covers it (R3.7), the import source existed in the data model since the
   first design, and one key configures it. Censys was considered: its search-first model and its
   move to a new platform API made a per-address, filter-free integration less direct.
3. **The key only in the environment** (`SHODAN_API_KEY`): never in the database, never logged,
   never in an error message (the API puts it in the URL, so only the error type is kept). Without
   it the connector is off, the Imports page says how to turn it on, and the daily job skips.
4. **Bounded cost.** At most `SEARCH_ENGINE_MAX_LOOKUPS` addresses per run (100), one request per
   second, and each answer reused for `SEARCH_ENGINE_CACHE_HOURS` (7 days); errors are retried
   after an hour. Whole networks are walked up to 256 addresses each, known addresses first, so
   a block is covered over a few daily runs.
5. **Same pipeline as every import.** Answers are normalized to import rows (address, port,
   transport, module, product, version, host name, country, date, a 256-character banner excerpt
   and CVE identifiers) and go through the scope lock, classification, prioritisation and the
   exposure chains. A service that no other source (the organization's inventory, a report, a
   test) has seen opens a **Not in your inventory** finding; it closes when another source sees
   it.
6. **Scheduled and on demand.** A daily beat entry, and *Query now* on the Imports page, which
   shows the date of the last query.

## Risks and how they are handled

| Risk | Handling |
|------|----------|
| **Privacy.** An answer about a shared address describes other people's sites; addresses are personal data | Only rows inside the verified scopes are kept; the cache stores no rows, only what was asked and when; other rows are dropped before storage, as for any import |
| **Misuse as a search engine for victims** | No search is ever sent; every address is authorized before the call; queries come only from verified scopes |
| **API cost** | Address lookups only (filtered searches spend query credits), a per-run limit, a 7-day cache and pacing |
| **Stale data.** An engine may report a service it last saw months ago | Services older than `SEARCH_ENGINE_MAX_AGE_DAYS` (90) are left out; each keeps the date the engine saw it; absence from an answer never closes a finding |
| **The key leaks** | Environment only; never stored, logged or shown; error messages keep only the error type |
| **Training data** | Training organizations answer from recordings: no key and no request |

## Alternatives considered

- **Censys, Netlas, FOFA and similar engines.** Same interface, other adapters; none is needed
  for a first version.
- **Network searches (`net:`) for large blocks.** One query per block instead of one per address,
  but each spends query credits and is a search; a possible extension for blocks larger than 256
  addresses, still built only from verified scopes.
- **Scanning the blocks ourselves.** Active validation already does that within signed rules of
  engagement (ADR 0006); the point here is the attacker's view, without sending anything.

## Consequences

- An organization without a key loses nothing; with one, it gets the outside view daily.
- Shodan's terms of service, like every source's, are the operator's to follow (`ETHICS.md`).
- A new finding type, *Not in your inventory*, joins the change types of `knowledge/changes.yaml`
  (ADR 0007).
