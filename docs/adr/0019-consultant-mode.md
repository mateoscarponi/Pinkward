# ADR 0019: Consultants across organizations

- **Status:** accepted
- **Date:** 2026-12-06

## Context

Many small organizations have their exposure watched by someone outside: a managed service
provider (MSP), a managed security service provider (MSSP) or an independent consultant who advises
several organizations at once. Until now the only way to let such a person in was to make them a
member of each organization: a role an administrator chose, no purpose, no end date, nothing that
tells the organization's people that this member comes from outside, and nothing that takes the
access back when the work ends. The consultant, for their part, had no view across the
organizations they advise.

A provider's access is a known way in. CISA and the cyber authorities of four other countries
describe attackers who compromise a managed service provider to reach many of its customers at
once, and ask customers to know and watch the provider's presence in their systems, to give it
the least privilege for the least time, to require multi-factor authentication (MFA) on its
accounts and to disable them when the contract ends (R18.1). On this platform a consultant account
that reaches several organizations is worth more to an attacker than a member's, and a mistake in
the tenant checks would hand one organization's exposure to another: the main risk of a
multi-tenant application (R18.2, R18.3).

## Decision

### 1. Consultant accounts, and grants that each organization gives

| Model | What it holds |
|-------|---------------|
| `Consultant` | An account the instance operator marks as a consultant in the Django admin, with the firm's name. That alone opens nothing. Turning it off ends every grant at once. |
| `Grant` | One organization lets one consultant in: *read only* (the viewer role) or *read and work* (the analyst role), for a written purpose, until a date; who gave it and when, when it was last used, and once ended, when, by whom, why and an optional note. |

Only an administrator of the organization gives, changes or ends a grant, from the organization's
**Consultants** page. A grant never makes anyone an administrator: the form offers two levels and a
database constraint refuses any other. It lasts at most 365 days at a time
(`CONSULTANT_GRANT_MAX_DAYS`) and can be extended. One consultant has at most one open grant per
organization; a grant past its end date that the daily check has not closed yet is closed before a
new one is given. The consultant's username or e-mail address names them; an address that two
consultant accounts share names neither. A member of the organization needs no grant.

Each step goes into the organization's own audit chain (ADR 0008):
`consulting.access_granted` with the purpose, level and end date, `consulting.access_changed` with
the old and new values, and `consulting.access_revoked`, `consulting.access_expired` or
`consulting.access_closed`. The operator's changes to consultant accounts go into the platform's
chain (`consulting.consultant_saved`). The Django admin shows grants read only.

### 2. One check for every organization page

Every organization page resolves the organization through `orgs.access.org_member_required`, and
so through `get_membership`. When the person is not a member, it now asks for an active grant: open,
within its dates, for an active consultant and account, for that user and that organization. The
grant becomes a membership for that request only, with the grant's level as its role and the grant
attached; nothing is stored. A member is never treated as a consultant, even with a grant. Nothing
else changes in the pages: every query already reads the organization of the page, so a consultant
sees there what a viewer or an analyst sees, and nothing of any other organization.

Access stops at the end of the grant's last day, at once when an administrator takes it back and
at once when the operator closes the account; a daily task (`consulting.close_lapsed_grants`) then
closes the grant in the record. What a consultant does is recorded as usual in the organization's
chain, with `"consultant": true` in its details, and the activity record shows a *consultant* tag
next to their name. The grants page shows when each consultant last used their access (written at
most every 15 minutes).

A consultant never sees the organization's Consultants page, which answers 404: who else advises
the organization is its own business. Administrators' pages answer 403, as they do to viewers and
analysts.

### 3. The portfolio

`/portfolio/` answers only to an active consultant: one row per organization with an active grant,
each read from that organization alone, with the same functions as its own pages:

- open problems by priority (Immediate, Urgent, Planned, Monitor);
- problems past the deadline the organization set for their priority, and those due soon;
- of the problems fixed in the last 90 days that had a deadline, how many were fixed by it;
- the Security score, its change since the score recorded 30 days before, and a line of the last 90
  days from the daily score snapshots (ADR 0008).

The rows sort by what needs attention first (Immediate problems, then late ones, then Urgent ones,
then the lowest score), by score, by late problems or by name. Nothing is added up across
organizations. A banner names the grants that end within 14 days. The header shows consultants a
*Portfolio* link, the organization switcher lists the organizations they advise ("as a
consultant"), and the organization list has a section for them.

### 4. Isolation tests

`tests/test_consulting.py` reads every URL with an organization in its path from the URL
configuration itself (115 today) and fails if one does not check membership or a grant
(`org_member_required` marks each view with `tenant_minimum_role`). The one exception is named with
its reason: the drill webhook, which a log forwarder calls with the organization's own secret. With
both training organizations loaded with their history, and an object behind every kind of id that an
organization URL takes:

- every URL of organization B, with B's real ids, answers 404 to a consultant of organization A and
  to an administrator of A, by GET and by POST (405 for a method the URL never accepts, before
  anything is read);
- every URL of A with B's ids finds nothing (404; 403 when the consultant's level is too low, before
  anything is read);
- every row of B, in every table that leads to an organization (found from the models, so a new
  table is included without editing the test), is the same afterwards, and B's audit chain verifies;
- every page and download of A that its consultant and its administrator can open, including the
  CSV and JSON exports and the opened evidence pack, and the organization list and the portfolio,
  contains nothing of B: not its name, its address or its marked records.

These tests found that an unsigned request to the drill webhook created the organization's drill
settings, with a fresh secret, before refusing. The webhook now only reads.

### 5. Training data

A local server has a consultant account (`local-consultant`, firm "Tidewater Advisory (training)"),
neither staff nor a member of anything, with two grants recorded by the local administrator: read
and work on the logistics company for 60 days, and read only on the water utility, ending in 10
days so that the banner shows. **Act as Consultant** in the header opens its portfolio.
`load_training_data --history` and local mode add twelve weeks of weekly Security scores, made with
the score's own formula from each organization's numbers today: the logistics company improving as
its settings got better, the water utility slipping as new problems appeared.

## Security limits

- **Never an administrator.** A consultant cannot let anyone in, prove that a domain or network is
  the organization's, connect a cloud account, a tracker or a chat, change the testing policy or
  approve what needs a second administrator.
- **Only what each organization decided.** Marking an account as a consultant opens nothing; only an
  organization's administrators give access to it, and the admin site cannot create a grant.
- **Ends on time.** At the end of the last day, at once when taken back, at once when the account is
  closed; at most 365 days without a new decision.
- **Seen by the organization.** Every grant, change and end, and everything the consultant changes,
  is in the organization's tamper-evident record, marked as a consultant's.
- **A second factor.** The platform leaves sign-in to the identity provider or reverse proxy in front
  of it (see the threat model). Because a consultant account reaches several organizations, the
  Consultants page asks administrators to require MFA for it, as CISA advises for provider accounts
  (R18.1).
- **One organization at a time.** The portfolio reads each organization separately and shows no
  figure that combines them.

## What stays out

- **Integrations run by the consultant for its customers.** A firm that connects trackers or chat
  for many organizations would have to collect each customer's API token, and Atlassian states that
  apps collecting customers' API tokens break its security requirements: an offering that serves
  many companies needs one distributable OAuth 2.0 (3LO) app (R14.3, ADR 0015). Tokens stay per
  organization, set by the instance operator.
- Consultants who sign up on their own or ask for access through the platform, and invitations by
  e-mail.
- Administrator grants, and grants to a whole firm: each person has their own.
- Figures added up across a portfolio, and comparisons between organizations shown to anyone else.
- Messages to the consultant, such as an e-mail summary of the portfolio.

## Consequences

- An organization can let its provider in for a purpose and a time, see what it does, and take the
  access back at once; the provider sees its customers side by side.
- Every organization page asks for a grant when the person is not a member: one more query before
  the 404 a non-member gets.
- A new organization page that skips `org_member_required` fails the tests, and so does a new kind
  of id until the isolation test knows an object behind it.
