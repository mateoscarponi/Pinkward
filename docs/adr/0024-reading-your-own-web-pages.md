# ADR 0024: Reading your own web pages

- **Status:** accepted
- **Date:** 2026-12-20

## Context

Whoever breaks into a small site often leaves it looking the same: links and text that only search
engines or AI assistants read, or a script that copies what visitors type. The owner is the last to
know. Finding it means asking for a page in more than one way, which is more than an ordinary
visitor does, and the page itself may be written by an attacker. The research is R38 and R39 in
[research.md](../research.md).

## Decision

### Level 1, through the egress guard

Reading a page is a test of [ADR 0006](0006-owner-authorized-active-validation.md) at level 1: GET
requests to hosts inside a proven domain, only with signed rules, inside their hours and their rate,
each one in the probe log. A person adds up to ten pages by hand; nothing is crawled or guessed. A
redirect is followed only while it stays inside the proven domains. Any other host is written down
and never contacted, not even to look up its address.

### Every request gives our own name

Each page is asked for as an ordinary visit, as one that arrives from a search (a `Referer`) and
with "reading like Googlebot" **after** Pinkward's own name in `User-Agent`. The platform never
claims to be a browser or a search engine: `ETHICS.md` asks for transparent methods. Much of the
code that shows spam to search engines only looks for that word, so the honest form finds it. What
checks the real addresses of a search engine is not found, and the page says so and points to the
free tool that does see it. When visits differ, one more ordinary visit tells a real difference from
a page that changes by itself.

### Scripts of other sites are listed, never fetched

The guard admits only what the organization proved. Fetching a third party's script would need an
exception to that, so what is known of it is what the owner's own page says: host, path without its
query and integrity hash. No script is run. The price is that a script that changes inside, or that
another script loads, is not seen; the page says so.

### A person decides, and changes are problems

Nothing is approved by default. The first reading is a list to go through: who answers for each
script and why it is there. From the first answer on, whatever is new, or has another integrity
hash, opens a finding. Signs with few honest explanations (links outside the screen, spam words
in hidden parts, visits treated differently, orders for AI assistants) open one at once. It
closes when a person says that it is theirs, or when two whole readings a day apart no longer see
it, and neither counts as *verified fixed*. A reading that was cut short, or refused, removes
nothing.

### The page's words stay on one screen

No page is kept. Of a suspicious text, at most 120 characters are, without e-mail addresses, long
numbers or long codes. Findings only say how many signs a page has, because their text reaches the
assistant, tickets and chat, and an order hidden for one AI assistant is as good against another.

## Consequences

- PCI DSS 6.4.3 and 11.6.1 gain evidence for the first time, with notes on what it is not: the page
  as each buyer's browser gets it, or its security headers.
- "No difference seen from this server" is the best result there is. The screen never says *clean*.
- Later, a browser that runs scripts, or fetching third-party scripts to compare them, would each
  need a new decision about the guard.
