# ADR 0015: Ticket and chat integrations

- **Status:** accepted
- **Date:** 2026-12-05

## Context

Breakwater's remediation plan, deadlines and retests live in the platform, but the people who fix
things work in GitHub Issues, Jira, Slack or Microsoft Teams. A finding that nobody sees in their
own tool waits, and a ticket closed in a tracker says nothing about whether the problem is gone.
Teams need each remediation task where they work, kept in step with its finding in both
directions, without giving a tracker the power to declare a risk fixed or accepted.

## Decision

### 1. Five kinds, one task per finding

An administrator adds an integration of one of five kinds, with a priority threshold and a level
of detail (everything needed to fix, or only the title, priority and deadline):

| Kind | What the platform does | What it hears back |
|------|------------------------|--------------------|
| GitHub Issues | Creates, updates, comments on, closes and reopens issues through the REST API, version `2026-03-10` (R14.1) | The `issues` webhook: closed as completed, closed as not planned, reopened (R14.2) |
| Jira Cloud | The same through REST API v3, with descriptions in the Atlassian Document Format and closing through the workflow's transitions (R14.3) | The `jira:issue_updated` webhook, filtered by JQL to the platform's issues (R14.3) |
| Slack | Posts to a channel through an incoming webhook (R14.4) | Nothing: chat only receives |
| Microsoft Teams | Posts an Adaptive Card through a Workflows webhook, since Office 365 connectors were retired (R14.5) | Nothing |
| Signed webhook | Sends one event per change, signed as Standard Webhooks describe (R14.6) | A signed JSON message with `done`, `wont_fix` or `open` |

Each finding at or above the threshold becomes one task with a stable marker,
`BW-<reference>-<finding>`, written into the ticket (an HTML comment in GitHub, a label in Jira,
the event's `task` field in a webhook).

### 2. Secrets in the environment only

Tokens, chat addresses and signing secrets are read from variables named after the integration's
reference, such as `INTEGRATION_7KQ2M9XD_TOKEN`, `_USER`, `_URL` and `_SECRET`. They never reach
the database, pages, the activity record or error messages; the pages say only whether each one is
set. No integration can read another's variables. A random Standard Webhooks secret (`whsec_` and
32 random bytes) is suggested on the page, generated for that visit and never stored.

### 3. Every request through the outbound guard, to its own host

Integrations register with the outbound guard (ADR 0001, ADR 0006) as one API whose hosts are only
those of enabled, configured integrations: `api.github.com`, the organization's
`*.atlassian.net` site, `hooks.slack.com`, a Teams workflow host
(`*.environment.api.powerplatform.com`, or `*.logic.azure.com` for workflows made before
Microsoft moved them, R14.5) and, for a signed webhook, a host inside a domain the organization
verified. An operator can allow more hosts with `INTEGRATION_WEBHOOK_HOSTS`. Before each request
the integration's own destination is computed again, so a domain whose verification lapsed stops
receiving at once, and no integration can reach another's host. Requests use HTTPS on port 443,
never follow redirects, never reach a private address, and stop after 30 seconds, the upper end of
what Standard Webhooks recommends (R14.6). The training organization never sends anything.

### 4. Desired state, one message at a time per ticket

Every minute the sync compares each finding with what its ticket was last told and queues at most
one message per ticket: create, update (priority or deadline), comment, close or reopen. The
message is written when it is sent, from the finding as it is then, and skipped if it is no longer
needed. A ticket closes only when a retest verifies the fix (GitHub: *completed*) or two people
accept the risk (GitHub: *not planned*); a finding that is only no longer seen gets a comment.
Chat hears only news: a new finding, a higher priority, a verified fix, an accepted risk and a
reopening.

Creating twice is avoided where an answer was lost: before trying a create again, the platform
looks for its marker (GitHub's issue list, Jira's search by label, R14.1, R14.3), and Jira issues
already in a *done* status are not moved again. Each queued message has a unique key, and every
try of a signed webhook carries the same `webhook-id`, so the receiver can drop repeats (R14.6).

### 5. Trying again, slowing down and pausing

- **Busy or silent** (5xx, a lost answer): the message is tried again after 1, 2, 4… minutes, at
  most 6 hours apart, give or take a fifth, and at most 10 times, as Standard Webhooks and GitHub
  advise (R14.1, R14.6). The integration's other messages wait for the next minute.
- **Asked to slow down** (429, a 403 that is a rate limit, 502, 503, 504 or any `Retry-After`):
  the whole integration waits until the time given (`Retry-After`, or GitHub's
  `x-ratelimit-reset`), at least a minute, longer each time in a row, an hour at most. Nothing
  else is sent to it meanwhile, a connection test included: GitHub warns that requests made while
  limited may get an integration banned (R14.1).
- **Within the services' limits**: at most 25 new tickets per integration a minute, 20 messages
  per integration a minute, 200 an hour and 50 a minute in all. GitHub allows 80 requests that
  create content a minute and 500 an hour, shared with the token owner's own activity (R14.1);
  Teams throttles more than four requests a second (R14.5).
- **Refused**: a refusal that only a person can fix (401, a 403 that is not a rate limit, 404 for
  the repository or project, 410, a redirect, the guard) pauses the integration until an
  administrator presses *Try again*. Other refusals fail that message alone. After a failure the
  ticket gets nothing new until someone sends the failed messages again.

### 6. Messages back: a report, never a verdict

Trackers tell the platform about tickets through `POST /hooks/integrations/<reference>`, which
reuses the signed-webhook pattern of detection drills: the body is read only up to 512 KB, the
signature is checked before parsing (GitHub `X-Hub-Signature-256`, Jira `X-Hub-Signature` with
`sha256`, the webhook `X-Signature-256` plus a 15-minute window on its `sent_at`), and each message
is applied once by its delivery identifier (R14.2, R14.3). The endpoint answers 120 messages a
minute per integration and refuses unknown, turned-off and training integrations.

- **Closed as done** reports a fix: the finding becomes *Fix reported* and a retest is scheduled.
  Only the retest closes it as *Verified fixed*; if the problem is still there, the ticket
  reopens with a comment that says so.
- **Closed without a fix** changes nothing: accepting a risk takes two people in the platform. The
  platform does not reopen the ticket either; it does not fight the team.
- **Reopened** withdraws a fix reported through the tracker.
- Older messages than the last change applied are ignored. Who changed a ticket (a tracker user
  name) is kept with the message for 180 days (`INTEGRATION_EVENT_RETENTION_DAYS`), then deleted.

### 7. Explainable priorities

Integrations send findings as the explainable model ranks them (ADR 0003): the threshold compares
the finding's priority, new tickets go out most urgent first, and a ticket's text carries the
priority, its deadline and, in full detail, the reasons and the steps to fix.

### 8. Training data

The training organization has a GitHub repository (`saltmarsh-example/infrastructure`) and a Slack
channel that answer from recordings in the shapes the services document: issues are created,
Slack is busy once and gets the message a few minutes later, `dana-ops` closes an issue as done
(its retest is scheduled) and `sam-netops` closes another without a fix (nothing changes). Its
pages replace the endpoint with buttons that play what the tracker would send.

## Security limits

| Risk | Handling |
|------|----------|
| A token or chat address leaks | Environment only, under the integration's own names; never stored, shown, logged or sent elsewhere |
| A forged message closes a finding | Signature checked with the integration's secret before parsing; a close only reports a fix, and only a retest verifies it |
| A replayed or repeated message | One application per delivery identifier; older than the last change ignored; a 15-minute window for the signed webhook |
| The platform pointed at an internal service (SSRF) | Fixed hosts per kind, webhook hosts inside verified domains, destination checked again before every request, the outbound guard, no redirects |
| A tracker answer injects a link or a path | Ticket numbers and keys are validated; the platform builds every link and path itself |
| Flooding a tracker or being banned by it | Per-integration limits a minute and an hour, waits that honour `Retry-After` and rate-limit resets, the whole integration waits when asked |
| A tracker's people in the platform's records | Only a user name, deleted after 180 days; nothing else about them is kept |

## What stays out

- OAuth 2.0 apps for GitHub and Jira. Atlassian recommends API tokens for scripts and manual
  calls, and says apps that collect their customers' API tokens break its security requirements:
  software that serves other companies needs one distributable OAuth 2.0 (3LO) app (R14.3). These
  integrations are for a platform an organization runs for itself, whose operator sets its own
  tokens; a hosted, multi-company offering would need that app first.
- Hearing back from Slack and Teams, Jira Data Center, GitHub Enterprise Server, ServiceNow and
  other trackers, attachments, and assigning tickets to people.
- Reading anything else in the tracker, and letting a tracker accept a risk or confirm a fix.

## Consequences

- No new dependency: requests use the platform's own HTTPS client through the outbound guard.
- Operators set one or two variables per integration and restart the platform; the setup steps
  and the variable names are on each integration's page.
- A large backlog reaches a tracker over hours instead of minutes.
