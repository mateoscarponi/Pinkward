# ADR 0032: Help programs that each organization joins by itself

- **Status:** accepted
- **Date:** 2026-12-20

## Context

A national response team (CERT), a chamber of commerce, a university clinic or a consultant may help
many small organizations at once. Companies that asked to be told about their problems fixed about
half of them within a month in the one program measured in depth (R52.1). Whoever runs such a program
needs to know whether it works, and today the only way in is a consultant's grant (ADR 0019), which
opens everything of one organization to one person.

One place that knows about many organizations is also a target, and a way to look at organizations
that never asked. The research is R52 in [research.md](../research.md).

## Decision

### The organization decides, and only the organization

The instance operator creates a `Program` in the admin site and names the people who run it. That
adds nobody. The program has one invitation code, which its people hand out themselves. An
administrator of an organization writes the code on its *Help programs* page, reads who runs the
program, what it will see and what it will never see, and chooses until when (a year at most) and
whether to show the organization's name. Not showing it is the first choice.

- Leaving takes one button, needs no reason and works at once. So does hiding the name.
- Joining, changing, leaving, reaching the end date and the closing of the program go in the
  organization's own activity record. So does each time somebody opens or downloads figures that
  count it, with their name.
- One code for everybody: a code per organization would tell the program who used it.
- A program cannot add, search, scan or write to an organization, and the platform sends nothing for
  it. A consultant cannot join for a client and does not see the page.
- Training organizations join training programs only.

### Counts, never a problem

The program sees how many problems there were, how many are open, fixed, proven fixed by a test,
accepted as a risk or back again, the share fixed in 7, 30 and 90 days and the day when half were
fixed. The estimate is the one of the *Numbers over time* page: it counts the problems still open.
A problem counts from the day the organization joined, so a program gets neither the past nor the
credit for it. Data of a network or domain that is no longer proven is left out, as on every page.

Details stay behind a consultant's grant, which is another decision.

### Numbers that do not give one organization away

- **Once a month, then frozen**, as the public statistics are. Live totals would show the numbers of
  whoever joined or left between two looks. An organization counts from the first month that begins
  after it joined.
- **The threshold of the public statistics** (`PUBLIC_STATS_MIN_ORGANIZATIONS` and
  `PUBLIC_STATS_MIN_GROUP_SIZE`), on the page as well as in the file. An organization with no problem
  does not count towards it, because it hides nobody.
- **No subtraction.** The named lines are next to the total. If the unnamed organizations with
  problems are fewer than the threshold, they are left out of the total, and the page says so.
- **Rounded** to the nearest 5 (R52.3), and "under 5" instead of a zero that is not one.
- The CSV file has the totals of each month and no name.

### Who sees a program's page

Only the people the operator named, while the program is active; everybody else gets 404, the
operator included. Being one of them opens no page of any organization. An organization that asks for
a second step at sign-in (ADR 0023) shows no line to someone without one.

## What stays out

- Notices from the program to its members, reminders, verified contacts and imports of a CERT's
  feeds spread over its members. They need consent and contacts of their own.
- A comparison between organizations with help and others on a waiting list.
- Programs that people create by themselves, and invitations by e-mail.

## Security limits

- The page says how many take part, live. A program that gave its code to one organization knows who
  joined. The page to join says so.
- Totals of consecutive months differ by whoever joined or left. Rounding and the threshold blur
  this and do not remove it, above all when one organization has most of the problems.
- A total already made keeps counting an organization that left. The page says it before joining.
- The operator of the platform sees who takes part, as everything else on the platform.
- The organizations chose to take part, so the figures do not show how others would do, nor that the
  program is the cause.
