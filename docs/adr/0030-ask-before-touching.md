# ADR 0030: Other programs ask before they touch a system

- **Status:** accepted
- **Date:** 2026-12-20

## Context

People let AI agents and testing tools loose on their own systems. An agent can misread a name, follow
a redirect or be talked into touching a system of someone else. Here there is already a written answer
to "may I touch this?": proven scopes, signed rules and the egress guard (ADR 0006 and 0025). Other
programs could not ask. The research is R47 in [research.md](../research.md).

## Decision

### The question

- `POST /api/v1/check` takes a target, a port and an action, and answers yes or no with the reason. It
  never connects. Any other answer than a clear yes is a no.
- The rules are the guard's own. `egress.Decider` decides; `EgressGuard` is the same class plus the log
  of one run. The order, the words and the count of connections a minute are shared, and tests compare
  both.
- There are four actions, in a closed list: `connect` and `http_read` (level 1), `check` and
  `http_check` (level 2). **Level 3 is not in the list, so it is never a yes, even with both
  signatures.** Everything ADR 0006 forbids is out for the same reason. Level 0 touches nothing, so
  there is nothing to ask.
- A target has one spelling: a plain address or a name in small letters. Links, ports, user names,
  octal, hexadecimal and mapped addresses are a no, because two programs can read them differently.
- A name is looked up only under a domain the organization proved, or the question itself could carry
  data out in a DNS query. Every address it has must pass, and the answer lists them.
- For our own tests a system is protected port by port. Here one protected system protects its whole
  address, because we do not see what the other program does next.
- A list of what never to touch wins over the rules, for other programs only. Our own tests keep
  following the signed rules, which this change does not alter.
- Each question is written in the hash chain before the answer leaves. If it cannot be, there is none.
- The pass has one permission, `guard:check`, and cannot also read: a program that touches systems does
  not need the list of weak points.

### The signed file

- For a program that cannot ask, an administrator downloads today's rules signed in a DSSE envelope,
  as the receipts are, good for at most 14 days. `check_scope.py` reads it with no connection.
- It holds at most level 2, and mixes the protected systems with the never list without saying which.

## Limits

- **It stops only programs that ask.** One that does not ask, or ignores a no, touches what it can
  reach. The page says so first, and says what does stop it: a container without internet, or a
  firewall.
- A proxy that enforces the answer was left out. It would be one more exposed service that opens
  connections for others, and a half-made one would give false confidence.
- A yes is for one connection at that moment. A name can change right after, so the program must
  connect to an address of the answer. A redirect is a new question.
- The file cannot be taken back, does not know of the emergency stop and cannot count connections.
- "Harmless question" is the program's word. The answer covers the kind of action, not what it sends.
