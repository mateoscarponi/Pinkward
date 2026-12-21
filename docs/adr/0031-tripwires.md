# ADR 0031: Tripwires that only listen

- **Status:** accepted
- **Date:** 2026-12-20

## Context

A small organization rarely sees that somebody read its files. Something fake that nobody has a
reason to use tells it, for free, if it is placed well. The same idea can go wrong in several ways:
it can bother other companies, fill the day with alarms about robots, open a door in the platform
or turn into striking back. The research is R49 in [research.md](../research.md).

## Decision

### Three fakes, placed by the owner

A page of the web site that does not exist, a list of tools for AI assistants, and an AI key. The
platform writes the text to copy and changes no system. Each one belongs to a domain or host name
that the organization proved; without the proof it is not listened to. The key has no company's
format and belongs to a gateway that does not exist, and every address in it is the platform's own.

### One answer for everybody

`/t/<token>` gives the same short refusal (401) to any token and any method, also after an error.
It needs no session and renders no template. What the visitor sends is not read: only the address,
the day, a count and the first 100 printable characters of the program's name are kept, and they are
deleted with the decoy events (`DECOY_EVENT_RETENTION_DAYS`). A real token writes to the database and
takes a little longer; whoever measures that learns only that the token exists.

Hits from one address on one day are one line, at most 60 a minute are counted, and a tripwire keeps
at most 300 addresses a day. A public page can also report through the syslog receiver of the drills,
which accepts only the listed web servers and gives these lines a limit of their own, so that a flood
cannot hide the alert of a drill.

### Background or problem

What anybody can open is touched by robots every day: it is shown as background and never opens a
problem. What was hidden opens `change:tripwire-touched:<id>`. Its text carries nothing from the
visitor, because it goes to tickets, chat and the assistant.

It tells of something that happened, so no retest can close it and it is never *Verified fixed*. A
person closes it with a note, and another touch brings it back.

### No striking back

The answer never carries orders, programs or traps, and the platform never contacts the address. It
is hard limit 7 of [`ETHICS.md`](../../ETHICS.md).

## Consequences

- The platform must be reachable by whoever uses the tripwire. On one computer or inside a network
  it is not, and the page says so.
- Behind a proxy, the address is the proxy's: the platform does not trust forwarded headers
  (`core.audit.client_ip`).
- A tripwire that nobody touched proves nothing, and the page says that too.
- There are no documents that call home from somebody's computer, no fake cloud accounts and no DNS
  names, and these addresses are not in the STIX export: a public page is also touched by honest
  researchers.
