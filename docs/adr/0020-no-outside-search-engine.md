# ADR 0020: No outside search engine

- **Status:** accepted
- **Date:** 2026-12-07
- **Supersedes:** [ADR 0009](0009-search-engine-connector.md)

## Context

ADR 0009 added an optional connector that asked a commercial internet search engine what it had
already indexed about the organization's verified addresses. It needed a paid account and an API
key, and it sent the organization's addresses to that company.

Since then Breakwater has gained its own way to answer the same question. *Find my networks* and
the check of a whole verified network (ADR 0011) connect to the organization's own addresses,
inside its signed rules and testing window, and mark every service nobody listed as *Not in your
inventory*. The connector had become a second path to the same result, and the only one that
depended on another company and a key.

## Decision

Breakwater never asks an outside search engine. The connector, its settings, its page section,
its daily task, its recordings and its stored lookups are removed.

- The address rule that every lookup and test goes through stays, as
  `inventory.outside.authorize`: an address is checked only when it lies inside a verified network
  of the organization, or a name under one of its verified domains points to it.
- *Not in your inventory* comes from the organization's own check only
  (`inventory.outside.DISCOVERY_SOURCES == ("sweep",)`). It closes when the inventory, a report or
  a test lists the service.
- A data migration removes what a search engine had said: its imports, its observations and the
  findings only it had opened. Assets stay, since other sources may know them too. The audit log
  is not changed: its old events stay, as the hash chain requires.
- A test fails if the code names a search-engine company again.

## Consequences

- No key, no account and no third party for this part of the platform; the organization's
  addresses are never sent to another company.
- No history: Breakwater knows only what its own checks saw, from the first one on. A search
  engine could show what was exposed weeks before.
- Its own check sees the organization from where Breakwater runs. A firewall that treats that
  address differently from the rest of the internet can hide or show services; running the check
  from outside the organization's network gives the attacker's view.
- Only verified networks are checked. A server outside every verified scope stays unseen until
  someone verifies its block; *Find my networks* suggests the blocks to verify.
- The check sends traffic to the organization's systems, so it runs only inside the signed rules
  and the testing window, at the agreed rate, and the organization's monitoring may see it.
