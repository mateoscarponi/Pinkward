# ADR 0012: Reading DMARC aggregate reports and the guided path to enforcement

- **Status:** accepted
- **Date:** 2026-12-05
- **Amends:** [ADR 0007](0007-surface-monitoring.md) (the DMARC posture check)

## Context

The posture check (ADR 0007) reads a domain's DMARC record and says whether it asks receivers to
quarantine or reject mail that fails. It cannot say whether moving there is safe. Domains stay at
`p=none` because nobody knows which of their own senders (the newsletter tool, the invoicing app,
the help desk) would be blocked.

The answer is in the aggregate reports that receivers send to the address in the record's `rua`
tag: per day, every address that sent mail with the domain in its From line, how many messages,
and whether SPF and DKIM passed and aligned. RFC 9990 (May 2026, R11.14) defines them; RFC 9989,
which obsoletes RFC 7489 together with it, describes the path: start at `p=none`, read the reports,
fix every legitimate stream, and only then ask for quarantine and reject, which may take months
(sections 5.1.5 to 5.1.7). It also replaces the `pct` tag with `t=y` (testing).

## Decision

### 1. Two ways in, one parser

- **Upload**: an analyst uploads up to 20 files at a time: XML, `.xml.gz` (what RFC 9990 names)
  or `.zip` (what RFC 7489 named and many receivers still send).
- **Mailbox**: an hourly job reads a mailbox over IMAP with implicit TLS (port 993, R11.4),
  certificate verified. Off by default: it runs only when `DMARC_IMAP_HOST`, `DMARC_IMAP_USER` and
  `DMARC_IMAP_PASSWORD` are set in the environment, never in the database. It reads unread
  messages (at most 50 per run, each at most 10 MB), imports their attachments, marks them read
  and never deletes anything. The mailbox is the operator's, like the mail relay of the
  notifications: a report never makes Breakwater contact anything it names.

Both paths go through the same parser:

| Risk | Limit |
|------|-------|
| XML entity expansion, external entities, DTD tricks (RFC 9990 section 8.1) | `defusedxml` with DTDs, entities and external references forbidden (R11.15) |
| Compression bombs | Each file at most 5 MB as received; decompressed in a stream and stopped at 20 MB per report; a zip may hold at most 10 files, never a nested archive or an encrypted member; nothing is written to disk |
| Oversized reports | At most 20,000 rows per report and 10 DKIM results per row; longer strings are cut |
| Malformed data | Addresses, counts, dates and domains are validated; a bad row is skipped and counted; a report without an id, a domain or a valid date range is refused |
| Duplicates | A report is stored once per organization, by reporter and report id (RFC 9990) |

### 2. Only verified domains

A report is stored only when its policy domain is, or is under, a domain the organization
verified (ADR 0001), and is still verified. Any other report is counted as *outside your
verified domains* and dropped before anything is stored. The mailbox routes each report to every
organization that verified its domain. Nothing in a report is looked up: no reverse DNS, no RDAP,
no routing data. Addresses are shown as the receivers reported them.

### 3. Who sends mail in your name

Each row is grouped into a **sender**, from the facts in the report only:

1. an address inside one of the organization's verified networks: *your server*;
2. otherwise the first DKIM signature that passed: by its domain, and by its selector when the
   domain is the organization's own (each selector usually belongs to one service);
3. otherwise the envelope domain when SPF passed;
4. otherwise the sending address alone.

A sender is **yours** when it is your server, signs with your domain's key, is allowed by your
SPF record, or a person marked it as yours. A person can also mark one as *not yours*. A domain
that matches `knowledge/mail_senders.yaml` (the default signing and bounce domains of common mail
services, reviewed as data and validated at start-up and in CI) is named, with a hint, but is
**not** taken as yours: anyone can open an account at a mail service, so only the organization can
say a service sends for it.

Over the last 14 days each sender is:

- **passing**: at least 98 % of its messages pass DMARC;
- **forwarded**: most of its failures carry a receiver's reason for forwarded or mailing-list
  mail (`forwarded`, `mailing_list`, `trusted_forwarder`): nothing to fix at the sender;
- **yours, failing**: a sender of yours under 98 %. Enforcement would block it;
- **not recognized**: failing mail nobody recognized. Spoofing, or a service someone forgot;
- **not yours**: marked so: spoofing. Enforcement is what stops it.

### 4. The guided path

Per verified domain, from the current DMARC record (the posture check's last result) and the
reports:

1. **Publish a DMARC record** (the check fails).
2. **Ask for reports**: a `rua` address, and reports received.
3. **Fix your own senders**, until every condition holds: reports for at least 14 days, from at
   least 2 receivers (one forged report cannot move the path, RFC 9990 section 8.2), every sender
   of yours at 98 % or more, and a decision on every unrecognized sender with 1 % or more of the
   mail.
4. **Move to quarantine**: the exact record to publish, built from the current one with
   `p=quarantine` and without `pct` or `t`.
5. **Move to reject**: the same conditions again, after at least 14 days of reports at
   quarantine.
6. **Done**: receivers reject forged mail.

`t=y` and a `pct` under 100 count as one level lower, as RFC 9989 describes testing mode. The page
proposes records; it never changes DNS. The posture check now also reads `t=y`, and cites RFC
9989.

### 5. Findings, through the explainable model

Two change types, one finding of each per domain the reports are about (a verified domain,
or a domain under it), on the verified domain's asset. The key names that mail domain:

- `change:dmarc-spoofing:<mail domain>`: **forged mail in your name was delivered** (failing mail from
  senders that are not yours, not forwarded, with disposition `none`) in the last 14 days.
  Planned from the change type; rule `forged-mail-delivered-without-enforcement` raises it to
  Urgent while the policy is not enforced. It closes when no forged mail is delivered for 14 days.
- `change:dmarc-sender-failing:<mail domain>`: **your own mail fails DMARC**. Planned; rule
  `own-mail-failing-under-enforcement` raises it to Urgent once the policy is enforced, because
  receivers then quarantine or reject that mail. It closes when every sender of yours passes.

Both carry a new signal, `enforced` (quarantine or reject, not in testing mode), for the rules
(ADR 0003).

### 6. Training data

The Saltmarsh Logistics scenario gets 14 days of reports for `example.com` from two receivers
(`example.org` and `example.net` addresses), built as RFC 9990 XML and imported through the same
parser. They tell a story that matches its posture history (the record went from `p=reject` to
`p=none` a week ago): the mail server passes; an invoicing server in a verified network fails SPF;
a newsletter service (a training-only entry of the catalog, under `example.org`) signs with its
own domain; a mailing list forwards; and two documentation addresses (RFC 5737, RFC 3849) send
forged mail. They load with the monitoring history (`--history`, and in local mode).

## Security limits

| Risk | Handling |
|------|----------|
| Hostile files (bombs, XML attacks) | Section 1: defusedxml, streaming caps, no disk, row caps |
| Forged reports pushing an organization to block its own mail | Two receivers needed; reporters shown; the page proposes, a person publishes |
| Forged reports hiding spoofing | A report cannot erase another's rows, and the reporters are listed. Residual: anyone can mail a report to a public `rua` address, and made-up passing mail can dilute a sender's figures, so a finding may close early |
| Someone else's domain | Only verified domains are stored; the rest is counted and dropped |
| The mailbox password | Environment only, never stored, logged or shown |
| Personal data in reports (sending addresses) | Members of the organization only; reports deleted after 180 days (`DMARC_RETENTION_DAYS`) |

## What stays out

- Failure reports (`ruf`): they carry message content and personal data.
- Lookups of reported addresses (reverse DNS, ownership, reputation).
- Changing DNS records.
- POP3, cleartext IMAP, and deleting messages from the mailbox.
- ARC (authenticated received chain) results: the forwarded status relies on the receivers'
  reasons.

## Consequences

- An organization can see who sends in its name and move to `p=reject` with evidence.
- The catalog of mail services must be kept current like the rest of the knowledge base.
- A shared mail service marked as yours is yours as a whole: another customer of the same service
  who forges your domain counts against its pass rate, and shows in its addresses.
