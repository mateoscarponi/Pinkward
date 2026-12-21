# ADR 0029: A read-only API, and a small program that joins an AI to it

- **Status:** accepted
- **Date:** 2026-12-20

## Context

People want their problems in a spreadsheet, a dashboard or an AI assistant. Without an API they paste
pages or share a password. An API is also one more door to the list of an organization's weak points,
and an AI that reads it can be talked into things by the text it reads. The research is R46 in
[research.md](../research.md).

## Decision

### The API

- `/api/v1/` is plain Django views in the app `api`. No framework: the answers already existed in
  `reports`, and each package is one more thing to trust (ADR 0005).
- It only reads. No address starts a test, a check or an import.
- No address names an organization. It is the pass's own, so no parameter can name another one.
- `api/openapi.json` is written by hand. A test compares it with the real addresses, their permission
  and the fields of the answers.
- An unknown parameter is an error: a mistyped filter must not look like one that found everything.

### The pass

- One organization, an end within 90 days, and permissions from a closed list. There is no "all".
- `pw_<8 letters>_<256 random bits>`. The first part finds the row and is not secret. Only the SHA-256
  of the second is kept, compared in constant time, also when there is no such row. It is shown once,
  in the answer that makes it. A slow hash would add nothing to a secret nobody can guess.
- An administrator makes it and any administrator ends it. It acts as its maker cut down to a viewer.
  On each request the platform looks again at whether that person can still open the organization,
  including the rule of a second step (ADR 0023). If not, the pass stops.
- Only the `Authorization` header counts. A browser session opens nothing there, also in local mode,
  so there is nothing for a hostile page to use and CSRF tokens are not needed.
- Making it, ending it, its first use of each day from each address, and refusals (once an hour) go in
  the hash chain. Every request would drown the rest.
- Training organizations refuse passes, so nobody takes made-up data for real.

### What it says

- Our own text goes in ordinary fields. Text read on the internet goes only in `from_outside`. Text
  typed by people goes only in `typed_by_people`, and only if whoever made the pass ticked it: a
  parameter would let the AI tick it.
- Banners are never given. The plan of a change comes from the knowledge base with neutral words where
  the page has names read on the internet. A name with spaces, which could hold a sentence, is null.
- The title of a problem is the knowledge base's. The title on the page can hold a vendor's name or a
  line of an uploaded report, so it counts as typed.
- Traps for attackers are left out, and so is the problem that opens when one is touched: its title
  says where it is hidden.

### The program for AI assistants

- `api/pinkward_mcp.py` speaks MCP over standard input and output (R46.1 to R46.3). One file, only the
  standard library, on the person's own computer. It opens no port.
- It knows the current revision and the two before it, which most programs still use.
- It sends the pass only to one HTTPS address (or to this same computer), and follows no redirect.
- Its tools are fixed texts. None takes an address of the internet.
- No MCP over the network: that needs an authorization server and one more exposed service, the very
  thing this platform tells people to take down.

## Limits

- **Whatever program reads the answers has them, and the maker of an AI program may receive them.** The
  page says so before a pass is made, and the person must tick that they understand.
- The labels lower the risk of planted orders; they do not end it. A host name without spaces can still
  carry a few words. The page tells people not to join this with tools that send things out (R46.4).
- A stolen pass reads until someone ends it or it runs out. The address it comes from is in the
  activity record. Limiting a pass to some addresses was left out: behind a proxy the platform sees
  only the proxy.
- The limit of requests is per process unless there is a shared cache (`REDIS_URL`).
