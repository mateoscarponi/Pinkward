# ADR 0010: Look-alike domains from certificate logs

- **Status:** accepted
- **Date:** 2026-12-05

## Context

Attackers register domains that look like an organization's own: a missing or swapped letter, a
`1` instead of an `l`, a Cyrillic `а` instead of a Latin `a`, another ending (`.net` for `.com`)
or the name plus a word such as `login`. They use them for phishing pages and for mail that asks
for a payment or a password in the organization's name (MITRE ATT&CK T1583.001 and T1566, R11.10
and R11.11). MITRE's advice for detecting them is to watch for domains with a structure similar to
your own, including under other endings.

Breakwater already reads certificate transparency logs to discover an organization's own names
(ADR 0007). Most phishing sites now use HTTPS, so they need a certificate, and every publicly
trusted certificate is logged (R11.13): the same logs show a look-alike soon after it gets one.
MITRE also suggests tracking newly issued certificates (T1588.004, R11.11).

## Decision

1. **Only from verified domains.** The names to watch come from the organization's verified
   domain scopes (ADR 0001): the registrable domain of each one, its first label (the *brand*) and
   its ending. A query is never built from text a person typed.
2. **Variants are data and code, not guesses.** A pure function generates the variants of a brand
   by technique: a missing, doubled or swapped letter, a neighbouring key, another vowel, an added
   letter or hyphen, look-alike characters (ASCII, and letters of other alphabets written in
   punycode), other endings and the name with a common word. The endings, words, look-alike
   characters (from Unicode's confusables, R11.12) and two-label public suffixes live in
   `knowledge/lookalikes.yaml`, validated strictly at start-up and in CI like the rest of the
   knowledge base (ADR 0004).
3. **Candidates come from the certificate logs only.** A check asks at most
   `LOOKALIKE_MAX_CT_QUERIES` questions (30, two seconds apart). Each brand of five or more
   characters gets a name search for names that contain it (shorter brands would match too much).
   The rest of the budget is shared between the brands, which take turns going first from week to
   week: each question is one variant under any ending (`examp1e.%`), so it finds examp1e.com,
   examp1e.net and examp1e.co.uk at once. Half of a brand's share always goes to the most deceptive
   variants (other alphabets and look-alike characters); the other half walks through the rest a
   window at a time, a different window each week. Each name in an answer is classified by the
   same pure function that generated the variants: a name that matches no technique, or that
   belongs to one of the organization's verified domains, is dropped before anything is stored.
4. **Signals from public records, never from the look-alike's servers.** For each look-alike, at
   most `LOOKALIKE_MAX_DNS_CHECKS` (50) per run: name servers (it is registered), addresses (it can
   serve a web site), mail servers or an SPF policy that sends mail (it can send and receive mail
   in your name; a null MX, RFC 7505, means no mail), and the date of its newest certificate from
   the logs. **Nothing is sent to a look-alike**: no web request, no port test, no mail. These are
   level 0 reads in the sense of ADR 0006 (public records and certificate transparency), so the
   egress guard, which guards connections to targets, is not involved; a test fails if the module
   opens a connection of its own.
5. **Findings through the existing model.** A look-alike that has an address or mail opens a
   finding `change:lookalike-domain:<id>` on the domain it imitates, with the inputs of the change
   type in `knowledge/changes.yaml` (Planned on its own). Three combination rules in
   `knowledge/combinations.yaml` raise it, so the priority is explained like every other one:
   mail servers make it Urgent, an address with a certificate younger than 30 days makes it
   Urgent, and mail with such a certificate makes it Immediate. A look-alike with neither address
   nor mail is listed and watched without a finding.
6. **Weekly, inside monitoring.** The weekly monitoring run (ADR 0007) checks look-alikes after
   discovery and the posture checks; analysts can start a check from the *Look-alike domains*
   page.
7. **People decide what is theirs.** *It's ours* and *Harmless* (with a reason) close the
   finding; every decision is in the audit log, and *Watch it again* undoes it. Registering
   look-alikes of your own name is itself a recommended defence (M1056, R11.11); to monitor one as
   your own, verify it as a domain. A harmless look-alike that gets a new certificate (another log
   entry, newer than the one it had), a web address or mail servers opens again. A look-alike that
   has no DNS records in two checks in a row is *gone* and its finding closes; one that keeps its
   name servers but loses its address and mail goes back to being watched.
8. **Takedown requests take two people and are never sent by themselves.** *Prepare a takedown
   request* finds the registrar's abuse contact (RDAP through the IANA bootstrap for domains,
   R11.13; accredited registrars must keep one) and the hosting provider's (RDAP of its first
   address). The look-alike itself is never asked: no security.txt, no role mailbox. The draft is
   a notice of a new kind, *takedown request*, in the existing workflow: a fixed template with the
   evidence (technique, newest certificate with its log link, DNS records), TLP:CLEAR by default
   because abuse desks pass requests on, and look-alike findings only. A second administrator
   approves it, and a person sends it. When the look-alike is gone, its finding closes and the
   request is marked remediated.
9. **Training data.** The training scenario's look-alikes come from recordings
   (`lookalikes/training.py`): `.test` names (RFC 2606), documentation addresses and made-up
   registry contacts. They load with the scenario's monitoring history (`--history`, which
   `runlocal` uses), so the base scenario still matches the landing page.

## Security and privacy limits

| Risk | Handling |
|------|----------|
| The platform as a search engine for other people's domains | Queries are derived only from verified domains; names that do not imitate them are dropped before storage; look-alikes are shown only to the organization they imitate and never in public statistics |
| Abuse of the certificate log service | At most `LOOKALIKE_MAX_CT_QUERIES` questions per check for all brands together, two seconds apart, 8 MB per answer, and the check stops asking after three failures in a row |
| Traffic to an attacker's infrastructure | None: DNS through the configured resolver, certificate logs, and RDAP servers of registries and address registries when a person prepares a takedown request (rate limited like contact lookups) |
| False accusations | A finding states the technique and the signals, not intent; takedown requests need two people and a fixed template; *Harmless* and *It's ours* are one click |
| Training data describing real domains | Training answers come from recordings (`lookalikes/training.py`) on `.test` names (RFC 2606) and documentation addresses |

## What stays out

- A DNS sweep of every variant. A look-alike with no certificate (for example one used only for
  mail) is found only when it gets one. A sweep would send hundreds of queries a week per brand
  to other people's name servers.
- Registration dates (WHOIS), screenshots or any fetch of the look-alike's pages.
- Automatic takedowns, and brand watching outside DNS (social networks, app stores).
- Other certificate log sources, such as live streams of new certificates.
- Names that only contain the brand inside a longer word (`counterexample.com`), and the full
  domain used inside someone else's name (`example.com.attacker.example`). The name search
  returns them, but they match too many legitimate names to become findings without more
  evidence; a later version could list them for review.

## Consequences

- Organizations can learn about a look-alike as soon as it gets a certificate, often before the
  first phishing mail.
- The certificate log service is a dependency with frequent timeouts; a failed query is retried
  at the next run and never closes anything.
- Combination rules can now ask about a look-alike's signals (`mail`, `address`,
  `new_certificate`), and change types can be keyed by subject, one finding per look-alike.
