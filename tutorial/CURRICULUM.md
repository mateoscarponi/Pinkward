# Curriculum

Generated from `content/en/` by `scripts/build_docs.py`; edit the content, not this file.

The course follows the app's menu: each group of the menu is a module with the group's
colour, and each screen is a lesson. Every lesson keeps the same rhythm: what the screen is
for (an idea, an everyday comparison, what you touch, what you see after and the usual
mistake), a short video, screenshots with numbered spots, a guided practice where it helps,
a task in the real app ("Try it in Pinkward") and one question. Each module ends with a
quiz made of its lessons' questions. Words in the glossary open a short definition, and
labels in quotes are written exactly as the app shows them.

## Modules

| # | Module | Colour | Lessons | Minutes |
|---|--------|--------|---------|---------|
| 1 | Start here | neutral | Meet Pinkward, Home, your week at a glance, The menu and its colors, Safe by design | 14 |
| 2 | What is exposed | blue | Prove what is yours, Find my networks, What the internet sees, What changed this week, Look-alike domains, Cloud accounts, Vendor access, Open services, Upload your own data | 37 |
| 3 | Safety checks | amber | Security settings, Mail in your name, Safe tests, Alarm drills | 18 |
| 4 | Fix it | red | Problems to fix, Why one comes first, Attack paths, Remediation assistant, Warnings sent, Alarm rules, Traps for attackers | 31 |
| 5 | Prove it | green | Prove it is fixed, Summary report, Standards and controls, Activity record, Numbers over time | 19 |
| 6 | Work with others | neutral | Let a consultant in, The consultant's portfolio, Tickets and chat | 11 |

## Paths

| Path | For | Lessons | Minutes |
|------|-----|---------|---------|
| Quick tour | What Pinkward does, and the routine you will repeat every week. | The 5-minute tour | 5 |
| For owners and managers | What to look at and what to decide. No setup. | 1.1, 1.2, 1.3, 1.4, 4.1, 4.2, 4.3, 5.1, 5.2, 5.3, 5.5, 6.1 | 50 |
| For the IT person | Every screen you will set up and use, step by step. | 1.1, 1.2, 1.3, 1.4, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 3.1, 3.2, 3.3, 3.4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 5.1, 5.2, 5.3, 5.4, 5.5, 6.1, 6.3 | 127 |
| For outside advisors | Working for several organizations, with dated access. | 1.1, 1.3, 1.4, 6.2, 1.2, 4.1, 4.2, 4.3, 4.4, 3.3, 5.2, 5.3, 5.4, 6.1 | 60 |
| Full course | Every screen, in the order of the menu. | 1.1, 1.2, 1.3, 1.4, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 3.1, 3.2, 3.3, 3.4, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 5.1, 5.2, 5.3, 5.4, 5.5, 6.1, 6.2, 6.3 | 130 |

## What's new

- **A clearer menu** (1.3): Four colored groups, plain names, and a Tutorial button on every page.
- **Look-alike domains** (2.5): Domains that imitate yours, and takedown requests approved by two people.
- **Find my networks** (2.2): Blocks that may be yours, and a gentle check of the whole network.
- **Mail in your name** (3.2): Six steps to stop fake mail, without blocking yours.
- **Remediation assistant** (4.4): Plain explanations that cite their sources and never invent commands.
- **Cloud accounts** (2.6): What your Amazon cloud exposes, read without changing anything.
- **Tickets and chat** (6.3): Problems sent to your team's tools, kept in step by themselves.
- **Standards in the report** (5.3): HIPAA, PCI DSS, SOC 2 and ISO 27001, control by control.
- **Attack paths** (4.3): A map of how problems connect, and what to fix first to cut the path.
- **Vendor access** (2.7): Who from outside can get in, until when, with reminders.
- **Consultants and portfolio** (6.1): Dated access for outside experts, and their view of every client.

## 1. Start here (neutral)

What Pinkward is, how to move around, and why it is safe.

### 1.1 Meet Pinkward (4 min)

What Pinkward does, and the practice company you will use.

- Video: `media/video/welcome.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/`: Open Saltmarsh Logistics (training). Then press "Tutorial" at the top: it opens this course.
- Inventory: GS-1, GS-2, GS-3, GS-7, OR-1, OR-2, OR-3, OR-4, OR-5

- **What Pinkward is for** (intro)
  - Idea: Pinkward finds what your company left open on the internet, and helps you close it.
  - Like: Like a night guard who walks around the building, checking every door and window.
  - You touch: The menu on the left: one screen per task, in the order you work.
  - You see: A list of problems, most urgent first, each with a plan in plain words.
  - Usual mistake: Thinking it attacks others. It only looks at what you prove is yours.
- **Why it matters** (text)
  - Most break-ins start with something left open by mistake. Small companies rarely have time to watch.
  - See (blue): What anyone on the internet can find about you.
  - Check (amber): Your settings and alarms, with safe tests you approve.
  - Fix (red): A plan in plain words for each problem, most urgent first.
  - Prove (green): A new check that confirms the problem is gone.
- **Your organizations** (spotlight)
  - The first page lists the organizations you look after. Two are for practice.
  - `organizations > tile` One tile each: Open problems, confirmed domains and your role. Tap it to open the organization.
  - `organizations > tour` The 5-minute tour: This card opens the short tour of this tutorial.
  - `organizations > tutorial` The Tutorial button: It is on every page. It opens the lesson about the screen you are on.
  - `organizations > header` The top bar: Who you are now, and buttons to act as another person.
- **Practice data, real screens** (text)
  - Saltmarsh Logistics is a made-up transport company. Its addresses are reserved for examples.
  - Every check answers from recordings, so nothing reaches a real system. Practise without fear.
  - Saltmarsh Logistics: A transport company with a few months of history. This course uses it.
  - Riverside Water Utility: A water utility on its first day. It shows the empty screens.
  - Tip: In local mode, Pinkward runs only on this computer and you don't sign in.

Question: What is inside Saltmarsh Logistics (training)? → Made-up data that answers from recordings.

### 1.2 Home, your week at a glance (3 min)

The one page that tells you what to fix first and what changed.

- Screen: Home
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/`: Read the five tiles. Then open the first problem of "Fix these first".
- Inventory: GS-8

- **Home, your week at a glance** (intro)
  - Idea: Home sums up your organization on one page: what to fix first and what changed.
  - Like: Like a car's dashboard: a few gauges, and the warning lights that matter.
  - You touch: The five tiles at the top, and the list "Fix these first".
  - You see: The next problem to work on, with its deadline.
  - Usual mistake: Looking only at the score. Start with "Fix these first": it is already in order.
- **The top of Home** (spotlight)
  - Read it from top to bottom, every Monday.
  - `home > tiles` Five numbers: Problems by urgency, late ones, the security score, open doors and what you confirmed.
  - `home > score` Security score: From 0 to 100. It has three parts: how hidden you are, your settings and your alarms.
  - `home > fixfirst` Fix these first: The five most urgent problems, in order. Start your week here.
  - `home > actions` Two shortcuts: "Summary report" for your boss. "See problems to fix" for the full list.
  - Tip: A practice organization also shows a card to start the tour.
- **Further down** (spotlight)
  - Two more cards tell you what moved and whether tests may run.
  - `home-changes > changes` What changed since: Last week's changes, up to five, each with its first fix.
  - `home-changes > testing` Safe tests: Whether tests are allowed now, and how the last one went.
- **A brand-new organization** (hotspots)
  - Riverside Water Utility shows what you see on day one.
  - `water-onboarding > checklist` Three steps to start: Add your website address, prove it is yours, see what the internet sees.
  - `water-onboarding > tiles` Empty for now: Numbers fill in as Pinkward finds things. Empty is normal on day one.

Question: Where should you start each week? → "Fix these first" on Home.

### 1.3 The menu and its colors (4 min)

Four groups, five colors, and how to play two people on one computer.

- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/`: Press "Act as Second admin" at the top, look around, then switch back.
- Inventory: GS-4, GS-5, GS-6, GS-9, GS-10

- **The menu and its colors** (intro)
  - Idea: The menu groups screens by what you do: see, check, fix and prove.
  - Like: Like the aisles of a supermarket, each with a colored sign.
  - You touch: One group at a time, from top to bottom.
  - You see: Each screen keeps its group's color, so you always know where you are.
  - Usual mistake: Reading a color alone. In Pinkward, a color always comes with a word.
- **Four groups, four colors** (spotlight)
  - This tutorial follows the same order and the same colors.
  - `menu > top` Home and Consultants: Home sums everything up. Consultants lets an outside expert in.
  - `menu > exposed` What is exposed · blue: What the internet can see of you: domains, networks, services, cloud.
  - `menu > checks` Safety checks · amber: Settings, mail in your name, safe tests and alarm drills.
  - `menu > fix` Fix it · red: The problems, why each one matters, and the tools to fix them.
  - `menu > prove` Prove it · green: Reports, the activity record and your numbers over time.
- **What each color means** (text)
  - Each color always means the same thing, everywhere.
  - Act now (red): Immediate priority, a failed check, a missed deadline.
  - Soon (amber): Urgent priority, a warning, a deadline coming up.
  - Planned (blue): Planned work, something running, or just information.
  - Keep an eye (gray): Monitor: nothing to do yet.
  - Done (green): A check that passed, or a fix that was proven.
- **Two people, one computer** (spotlight)
  - Some decisions need two people, like a cheque with two signatures.
  - `home > actas` Act as…: Switch to the second administrator or to the consultant. Nobody needs a password here.
  - `home > switcher` Change organization: Pick another organization you look after.
  - Tip: Nobody approves their own request. Switch, then approve as the other person.
- **Who can do what** (text)
  - Each person has a role in each organization.
  - Viewer: Reads everything and changes nothing.
  - Analyst: Uploads data, edits plans, drafts warnings and runs checks.
  - Administrator: Proves domains, signs test rules and approves decisions.
  - Consultant: An outside expert with a dated access. Never an administrator.
  - Watch out: Pages of other organizations look as if they don't exist. That is on purpose.

Question: A tile is red. What does it mean? → Act now: an Immediate problem, a failed check or a missed deadline.

### 1.4 Safe by design (3 min)

The limits nobody can switch off, and the decisions that need two people.

- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/reports/audit`: Open the activity record and read the latest actions, with who and when.
- Inventory: SD-1, SD-2, OP-1, OP-2, OP-3, OP-4, OP-5

- **Safe by design** (intro)
  - Idea: Pinkward only touches what you proved is yours, and only the way you allowed.
  - Like: Like a locksmith who checks only your doors, with your signed permission.
  - You touch: Nothing: these limits are built in, and nobody can switch them off.
  - You see: Every attempt, even a refused one, is written down in the activity record.
  - Usual mistake: Asking it to test a supplier. Systems that aren't yours are never touched.
- **What it will never do** (text)
  - These limits hold for everyone, administrators included.
  - Outside what you proved: Nothing is collected, checked or tested there.
  - Look-alikes and vendors: Never contacted. Only public records are read.
  - Your cloud accounts: Only read, never changed.
  - Search engines: No outside search engine. Pinkward looks for itself, only in your networks.
  - Damage: No flooding, no password guessing, no changes to your systems.
- **A guard at every door** (text)
  - Before each connection, the egress guard checks it against your rules.
  - Is it yours?: The address must be inside a network you proved.
  - Is it allowed?: The level and the hours must match the signed rules.
  - Is it calm?: Never faster than the pace you signed.
  - Is it stopped?: After "Stop all tests now", nothing goes out.
  - Tip: Each answer is written down, refusals included.
- **Decisions for two people** (text)
  - Like a cheque with two signatures, these need a second administrator.
  - Accepting a risk: Living with a problem until a set date.
  - Sending a warning: Takedown requests for look-alike domains too.
  - Level 3 tests: The only level that tries a login, once.
  - Attestations: A person confirming ownership without a record.
- **Work that runs by itself** (text)
  - Pinkward repeats its checks on a schedule, so nothing depends on memory.
  - Every hour: Deadlines, unanswered drills, and the next slice of the whole-network check.
  - Every day: Settings checks, attack lists, scores, cloud accounts, vendor reminders and cleanups.
  - Every week: A new photo: names, settings, look-alikes and your networks.
  - More: Whoever runs Pinkward creates accounts, sets limits, and has an admin page. Passwords and keys live only in its settings, never in the database.

Question: A vendor's server looks weak. Can Pinkward test it? → No. Systems that aren't yours are never touched.

## 2. What is exposed (blue)

Prove what is yours, then see everything the internet can reach.

### 2.1 Prove what is yours (5 min)

Why Pinkward only looks at what you own, and how to prove it.

- Screen: My domains and networks
- Video: `media/video/scopes.webm`, captions in English and Spanish
- Practice: `verify`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/scopes/`: Open example.com and read its proof and its end date.
- Inventory: SC-1, SC-2, SC-3, SC-4, SC-5, SC-6, SC-7, SC-8, SC-9

- **Prove what is yours** (intro)
  - Idea: Pinkward only looks at the domains and networks you proved are yours.
  - Like: Like showing the deed of a house before a locksmith checks its locks.
  - You touch: "Add scope", then use "Prove it is yours" on its page.
  - You see: The row turns Verified, and discovery starts by itself.
  - Usual mistake: Letting a proof lapse. Its data are hidden until you prove it again.
- **My domains and networks** (spotlight)
  - Each domain or network you add here is called a scope.
  - `scopes > table` Their status: Verified, Not verified, Renewal needed or Lapsed, with the date it ends.
  - `scopes > add` Add a scope: Pick Domain for a name like example.com, or Network for a block of addresses.
  - Tip: A new one starts as Not verified. Nothing is collected until you prove it.
- **Four ways to prove it** (compare)
  - Pick the one that matches who can help you.
  - DNS record (best): You add one line at your DNS provider. It is checked in minutes. When: Someone can edit your DNS.
  - File on your website: You put a small text file on your website. When: Your web team can help, but not your DNS team.
  - Reverse DNS record: Proves a block of addresses. Network tests need it. When: You manage the reverse DNS of your addresses.
  - Attestation: A staff member checks another way, and a second person approves. It lasts a year. When: A CERT or a provider acts for the organization.
  - Tip: Networks have one more way, with nothing to publish. See Find my networks.
- **Prove a domain with DNS** (spotlight)
  - Under "Prove it is yours", choose "DNS TXT record" and press "Create challenge".
  - `scope-dns > start` Choose the method: A short note for the reviewer is optional.
  - `scope-dns > record` What to publish: The exact name and value of the TXT record. Copy them as they are.
  - `scope-dns > check` Check now: When the record is live, Pinkward looks it up. The challenge lasts 7 days.
  - Watch out: In the practice organization, skip "Check now": these records were never published.
- **Everything else is thrown away** (text)
  - Data about anything you have not proved is discarded before it is stored.
  - Pinkward only counts how many rows it dropped. This protects other people, and you.
  - Renewal: Automatic proofs are checked again before they end. Attestations warn 30 days before.
  - Lapsed: Its data are hidden, and nothing new is collected or tested.
  - To verify: Names found outside your proofs wait, untouched, until you prove them.
- **Practice: prove a domain** (sim): practice `verify`

Question: What happens to data about a network you have not proved? → It is thrown away before it is stored. Only the count stays.

### 2.2 Find my networks (5 min)

Blocks of addresses that may be yours, and services nobody listed.

- Screen: Find my networks
- Video: `media/video/networks.webm`, captions in English and Spanish
- Practice: `network`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/networks/`: Open the block marked May be yours and read its four conditions.
- Inventory: NW-1, NW-2, NW-3, NW-4, NW-5, SC-10

- **Find my networks** (intro)
  - Idea: Pinkward looks for blocks of internet addresses that may belong to you.
  - Like: Like finding every house on a street that carries your family name.
  - You touch: "Find my networks", then "Check and add" on a block that may be yours.
  - You see: A proven block becomes a verified network, ready for safe tests.
  - Usual mistake: Trying to add a cloud company's block. Blocks shared by many customers are never added.
- **Blocks that may be yours** (spotlight)
  - Found from the addresses you already have. Nothing was sent to these networks.
  - `networks > search` Search now: "Find my networks" searches again. The weekly run does it too.
  - `networks > explain` Where it looks: The public registry and the routing record of each block.
  - `networks > table` Each block: Who registered it, who carries it, and how many of your addresses are inside.
  - `networks > maybe` Its status: May be yours, Verified, or Shared provider.
- **Four conditions, all at once** (text)
  - "Check and add" proves a block only when all four hold at that moment.
  - Small enough: No more than 4,096 addresses.
  - Not shared: Not a cloud, hosting or delivery company's block.
  - Registered to you: The public registry names your organization.
  - Names lead home: At least 2 of its addresses lead back to your verified domains, and none elsewhere.
  - Tip: If one fails, the page says which one. There is nothing to publish or wait for.
- **Is it yours?** (spotlight)
  - A block's page shows the facts behind each condition.
  - `network-candidate > why` Why it may be yours: Which of your addresses led here.
  - `network-candidate > records` Public records: What the registry and the routing record say about it.
  - `network-candidate > yours` The four conditions: Each one with its answer, before you press anything.
  - `network-candidate > add` Check and add: Only administrators can press it.
- **Check the whole network** (spotlight)
  - Inside a verified network, Pinkward can look for services nobody listed.
  - `rules-sweep > sweep` A gentle round: Level 1 only: it knocks on known doors, 8 addresses at a time.
  - `rules-sweep > button` Check the whole network: Starts the next slice. Each run continues where the last one stopped.
  - `rules-sweep > force` Your signed rules: It only runs inside the hours you signed.
  - Tip: You find it on the safe tests page of each verified network.
- **Not in your inventory** (text)
  - A service only this check found becomes a problem with that title.
  - Find the owner: Ask around: who set it up, and is it still needed?
  - Remove or list it: Turn it off, or add it to your inventory.
  - It closes by itself: When your inventory, a report or a test sees it too.
- **Practice: prove a network** (sim): practice `network`

Question: A block belongs to a big cloud company. What happens? → It is marked Shared provider and never added.

### 2.3 What the internet sees (4 min)

Every public name and address that belongs to you, from public records.

- Screen: What the internet sees
- Video: `media/video/surface.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/inventory/surface/`: Find the To verify list and read why each name waits there.
- Inventory: DI-1, DI-2, DI-3, DI-4, DI-5, DI-6

- **What the internet sees** (intro)
  - Idea: From your verified domain, Pinkward lists every public name and address that belongs to you.
  - Like: Like reading the phone book to find every number listed under your name.
  - You touch: "Discover again now", or nothing at all: it repeats every week.
  - You see: Confirmed names, names to verify, address blocks and mail providers.
  - Usual mistake: Thinking it scans you. It only reads public records; nothing is sent.
- **What it found** (spotlight)
  - Every name and address that belongs to you, with where it came from.
  - `surface > discover` Discover again now: Pick a domain and start. The page updates by itself.
  - `surface > confirmed` Confirmed: Names inside your proofs: what each is, where it points, when it was seen.
  - Tip: The first time a domain is verified, discovery starts by itself.
- **Names waiting to be verified** (spotlight)
  - Some names point outside what you proved, like a hosting company.
  - `surface-candidates > candidates` To verify: They wait, never checked or tested. "Verify" adds them to your list, to prove.
  - `surface-candidates > runs` Recent discoveries: When each search ran, and whether it finished.
- **Where the names come from** (text)
  - Three kinds of public records. None of them touches your machines.
  - Certificate logs: Every website certificate is logged in public. New names show up there.
  - The address book: DNS says where each name points and which servers handle your mail.
  - The registry: RDAP says who holds each block of addresses.
  - Tip: Mail providers are listed too. They are third parties, never tested.

Question: A name of yours points to a hosting company's address. Where does it show? → In To verify, untouched until you prove it.

### 2.4 What changed this week (3 min)

A dated photo every week, and what is new, gone or worse.

- Screen: What changed
- Video: `media/video/changes.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/changes/`: Switch between 7, 30 and 90 days, and read the first fix of a change.
- Inventory: MO-1, MO-2, MO-3, MO-4, MO-5

- **What changed this week** (intro)
  - Idea: Every week Pinkward takes a dated photo and tells you what changed.
  - Like: Like comparing two photos of your shop front to spot a new door.
  - You touch: The 7, 30 or 90 days buttons, and "Run monitoring now".
  - You see: Each change in plain words, with its first fix.
  - Usual mistake: Worrying about the first photo. It is the starting point, never reported as new.
- **The changes, newest first** (spotlight)
  - Pick how far back to compare.
  - `changes > period` 7, 30 or 90 days: Compare today with a week, a month or three months ago.
  - `changes > list` Each change: A label, what changed, why it matters and the first fix.
  - `changes > run` Run monitoring now: Takes a new photo now, instead of waiting for the weekly one.
- **Problems that open and close** (text)
  - Some changes open a problem by themselves, and close it when the cause is gone.
  - New name (gray): Monitor: someone added a website or a server.
  - Your domain moved (amber): Urgent: new name or mail servers. Check it was you.
  - Certificate ending (blue): Planned: it ends within 30 days. Renew it, ideally automatically.
  - A check got worse: Its usual priority. It closes when the check passes again.
  - Tip: A name counts as gone only after two weekly photos miss it.

Question: A website certificate ends in 20 days. What does Pinkward do? → It opens a Planned problem with how to renew it.

### 2.5 Look-alike domains (5 min)

Fake domains that imitate yours, how urgent each is, and how to take one down.

- Screen: Look-alike domains
- Video: `media/video/lookalikes.webm`, captions in English and Spanish
- Practice: `takedown`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/lookalikes/`: Open a domain in Needs attention and read how it imitates you. Don't send anything.
- Inventory: LA-1, LA-2, LA-3, LA-4, LA-5

- **Look-alike domains** (intro)
  - Idea: Pinkward finds domains made to look like yours, before someone uses them to fool people.
  - Like: Like a shop down the street with your logo and a misspelled name.
  - You touch: "Check now", then on each one: "It's ours", "Mark harmless" or a takedown request.
  - You see: Each look-alike with how it imitates you and what it already has.
  - Usual mistake: Visiting the look-alike to check it. Pinkward never contacts it, and you shouldn't either.
- **Domains that imitate yours** (spotlight)
  - Found in public records. Nothing is ever sent to them.
  - `lookalikes > explain` How they are made: A swapped letter, a 1 for an l, or your name plus login.
  - `lookalikes > check` Check now: Looks again now. The weekly run does it too.
  - `lookalikes > tabs` Four tabs: Needs attention, Watching, Yours or harmless, and Gone.
  - `lookalikes > table` What each one has: Mail servers, a web address, a fresh certificate: each makes it more dangerous.
  - More: Letters from other alphabets are stored as punycode, the form that starts with xn--.
- **How urgent a look-alike is** (text)
  - What it already has shows how ready it is to fool someone.
  - Only a website (blue): Planned: keep an eye on it.
  - Mail, or a new certificate (amber): Urgent: it can send mail or look trustworthy.
  - Both (red): Immediate: it is ready for phishing.
  - Nothing yet (gray): Watched. Two empty checks in a row mark it Gone.
- **Decide about each one** (spotlight)
  - Its page shows the evidence and three decisions.
  - `lookalike-detail > imitates` How it imitates you: The trick it uses, in plain words.
  - `lookalike-detail > has` What it has: Web address, mail servers, and the date of its newest certificate.
  - `lookalike-detail > ours` It's ours: Closes the problem and stops watching it.
  - `lookalike-detail > harmless` Mark harmless: Needs a reason. It comes back if the domain gets ready to fool people.
  - `lookalike-detail > takedown` Prepare a takedown request: Drafts a formal request to the company that sold or hosts the domain.
  - Tip: Every decision goes to the activity record.
- **A takedown request** (spotlight)
  - Pinkward finds who can suspend the domain, and drafts the message.
  - `takedown > contacts` The right contacts: The abuse mailboxes of the registrar and of the hosting company.
  - `takedown > message` A fixed message: The evidence, the certificate and the records, labelled TLP:CLEAR.
  - `takedown > use` Use this contact: Pick one. It becomes a warning that waits for a second administrator.
  - Watch out: It never goes out by itself. A second administrator approves, then a person sends it.
- **Practice: a takedown with two people** (sim): practice `takedown`

Question: Who sends a takedown request? → A person, after a second administrator approves it.

### 2.6 Cloud accounts (4 min)

What your Amazon cloud account puts on the internet, read without changing anything.

- Screen: Cloud accounts
- Video: `media/video/cloud.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/cloud/`: Read the 13 permissions in plain words, then open the recorded account.
- Inventory: CL-1, CL-2, CL-3

- **Cloud accounts** (intro)
  - Idea: Pinkward reads your Amazon cloud account to see what it puts on the internet.
  - Like: Like an inspector who may look around but carries no keys.
  - You touch: "Check now" on an account. The owner connects it once, with a read-only role.
  - You see: Public storage, open firewall rules, public addresses and databases, each with its problems.
  - Usual mistake: Fearing it will change something. It only reads, with 13 permissions listed in plain words.
- **What your cloud shows** (spotlight)
  - One row per account, and exactly what Pinkward may read.
  - `cloud > explain` We only read: Nothing in the account is changed, tested or looked up.
  - `cloud > accounts` Each account: Regions, last check, public storage, open addresses and public databases.
  - `cloud > reads` What the platform may read: The 13 read-only permissions, one sentence each.
- **One account up close** (spotlight)
  - "Check now" reads the account again and compares it with last time.
  - `cloud-account > check` Check now: In practice it reads one recorded account.
  - `cloud-account > tiles` What it found: Public storage folders, open firewall rules, public addresses and databases.
  - `cloud-account > problems` Its problems: Each one with a priority and a plan, like any other.
- **Connected without a key** (text)
  - The owner creates a role that can only read. Pinkward borrows it for 15 minutes.
  - A read-only role: Like a visitor badge: it opens nothing, it only lets you look.
  - A code for this account: The external ID stops anyone else from borrowing the role.
  - No keys stored: Pinkward never keeps a password or a key of yours.
  - Closes by itself: A problem closes when a later read no longer sees it.
  - Tip: "Test the connection" proves the cloud refuses Pinkward without that code.

Question: What can Pinkward do in your cloud account? → Only read what it exposes, with 13 permissions.

### 2.7 Vendor access (4 min)

Who from outside can get in, to what, and until when.

- Screen: Vendor access
- Video: `media/video/vendors.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/vendors/`: Open an access in Needs attention, read why it is late, then press "Review now".
- Inventory: VA-1, VA-2, VA-3

- **Vendor access** (intro)
  - Idea: A register of the outside companies that can get into your systems, and until when.
  - Like: Like the list of who holds a copy of your office keys.
  - You touch: "Add a vendor" and "Record an access". Later, "Review now" when it is due.
  - You see: Late reviews and ended accesses become problems on the system they reach.
  - Usual mistake: Leaving an access open after the job ends. Always set an end date.
- **Who can get in** (spotlight)
  - Each access says how, to which system, who answers for it and until when.
  - `vendors > add` Add a vendor: Name the company first, then record each of its accesses.
  - `vendors > tiles` Four numbers: Vendors, active accesses, past their end date, and late reviews.
  - `vendors > attention` Needs attention: Past its end date, review late, or ending soon.
- **One access up close** (spotlight)
  - A VPN account, a remote support tool, a shared account or an API key.
  - `vendor-access > facts` The facts: How it gets in, who answers for it, its end date and last review.
  - `vendor-access > reaches` What it reaches: The verified systems it can get into.
  - `vendor-access > review` Review now: Records that someone checked it is still needed.
  - `vendor-access > problems` Its problems: Higher on remote access or industrial machines.
- **Reminders, not surprises** (text)
  - Two weeks before a review or end date, the person in charge gets an email.
  - When it passes: A problem opens on the system it reaches.
  - When it closes: Someone records a review, or ends the access.
  - Their security reports: Kept as received, like a SOC 2 report. Never opened.
  - Watch out: A vendor's own systems are never scanned or tested.

Question: A vendor's access passed its end date. What happens? → A problem opens on the system it reaches.

### 2.8 Open services (4 min)

Every program the internet can reach, and how to tell Pinkward how critical it is.

- Screen: Open services
- Video: `media/video/services.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/inventory/assets/`: Open the database service (Redis) and read what the internet saw.
- Inventory: IM-3, IM-4, KP-1, KP-2, KP-3

- **Open services** (intro)
  - Idea: The programs on your machines that anyone on the internet can reach.
  - Like: Like a list of every door of a building that opens onto the street.
  - You touch: A service's page, and its Context form.
  - You see: What the internet saw, and its problems re-sorted by how critical it is.
  - Usual mistake: Leaving Criticality empty. Marking safety equipment raises its priority and protects it.
- **Every open door** (spotlight)
  - Most urgent first. Only what is inside your proofs.
  - `services > table` Each service: Where it answers, what it is, which device, and when it was last seen.
  - Tip: A service Pinkward can't name shows as Unclassified.
- **One service up close** (spotlight)
  - Here, a database that lets anyone read or change its data.
  - `service-redis > seen` What the internet saw: When, from which source, and a short excerpt of its greeting.
  - `service-redis > context` Context: How critical it is, a protection you already have, or whether it is a trap.
  - Tip: A protection recorded by an administrator makes the exposure controlled, and lowers the priority.
- **Each service has its sheet** (text)
  - The knowledge base knows each kind of service, like a mechanic's manual.
  - What it is: And why leaving it open matters.
  - How to fix it: Closing it to the internet always comes first.
  - Alarms and traps: Rules to detect its misuse, and decoys that imitate it.
  - Protected kinds: Industrial and medical machines are never tested without a maintenance window.

Question: You mark a machine as Safety-critical. What changes? → Its problems rise, and tests leave it alone without a maintenance window.

### 2.9 Upload your own data (3 min)

Add services from a report or your own list, and what happens to each row.

- Screen: Upload data
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/inventory/imports/`: Open the latest upload and find how many rows were thrown away.
- Inventory: IM-1, IM-2

- **Upload your own data** (intro)
  - Idea: Add services from a report or from your own list, in a spreadsheet file.
  - Like: Like handing the inspector your floor plan, so no room is missed.
  - You touch: Choose the kind of file, pick it, and upload it.
  - You see: A summary: rows kept, rows thrown away, and the problems it opened.
  - Usual mistake: Expecting rows outside your proofs to stay. They are thrown away, only counted.
- **Upload data** (spotlight)
  - Two kinds of file: a Shadowserver report, or your own inventory.
  - `upload > upload` Upload a file: Up to 10 megabytes. Tick "This file is a complete snapshot" if it lists everything.
  - `upload > itself` Pinkward looks too: It finds services itself, with the check of the whole network.
  - `upload > recent` Recent imports: Kept, outside your proofs (thrown away), and invalid rows.
- **A complete file closes old rows** (text)
  - If the file lists everything, what is missing from it counts as closed.
  - Each upload shows rows read, kept, thrown away and invalid, with line numbers of errors.
  - More: Your own file needs these columns: ip, port, transport, protocol, vendor, product, version.
  - More: Optional: hostname, observed_at, country, banner and cves.

Question: Your file has 10 rows, and 3 are outside your verified networks. What happens to those 3? → They are thrown away before saving, and only counted.

## 3. Safety checks (amber)

Your settings, mail in your name, safe tests and alarm drills.

### 3.1 Security settings (3 min)

Ten public settings of your domains and websites, checked every day.

- Screen: Security settings
- Video: `media/video/posture.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/posture/`: Find a check that failed and read its What to do.
- Inventory: PO-1, PO-2, PO-3

- **Security settings** (intro)
  - Idea: Pinkward checks the public settings of your domains, like mail protection and encryption.
  - Like: Like checking that every lock is the right kind, without trying to open it.
  - You touch: "Run checks now", or nothing: it runs every day.
  - You see: Each check as Pass, Needs attention or Fail, with what to do.
  - Usual mistake: Starting with warnings. Fix the failures first; a warning counts half.
- **Every setting, checked** (spotlight)
  - It reads only what your domains already publish.
  - `posture > tiles` Four numbers: The settings score, and how many checks are wrong, could be better or are fine.
  - `posture > table` One table per name: What was checked, the result, what it means and what to do.
  - `posture > run` Run checks now: Checks again now, instead of waiting for tomorrow.
- **What it checks** (text)
  - Ten settings, each explained in one plain line on the page.
  - Your mail: Who may send in your name, signatures, and encrypted delivery.
  - Your websites: Encryption, browser protections, and how to report a problem.
  - Your names: Signed address book answers, and aliases that point nowhere.
  - More: Mail: SPF, DKIM, DMARC, MTA-STS and BIMI. Websites: TLS, security headers and security.txt.
  - More: Names: DNSSEC, and aliases that point nowhere.
- **The settings score** (text)
  - The share of checks that pass. A warning counts half.
  - Information, and checks that could not run, are left out. Only names you proved count.
  - Tip: Each row also shows which standard it supports, like NIST CSF 2.0.

Question: How does a warning count in the settings score? → As half a pass.

### 3.2 Mail in your name (5 min)

Stop fake mail in your name, step by step, without blocking your real mail.

- Screen: Mail in your name
- Video: `media/video/mail.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/mail/`: Open example.com and find which of the six steps it is on.
- Inventory: ML-1, ML-2, ML-3, ML-4, ML-5

- **Mail in your name** (intro)
  - Idea: Anyone can put your domain in an email's From line. Pinkward helps providers spot the fakes.
  - Like: Like a wax seal on a letter: whoever receives it checks the seal first.
  - You touch: "Upload" the report files, then follow the six steps of each domain.
  - You see: Who sends mail in your name, who fails, and the next record to publish.
  - Usual mistake: Jumping straight to reject. Fix your own senders first, or your real mail gets blocked.
- **Three checks on every message** (text)
  - Mail providers run them before trusting a message from your domain.
  - The guest list: SPF lists the servers allowed to send for you.
  - The signature: DKIM signs each message, so changes on the way show.
  - The instructions: DMARC tells providers what to do with fakes, and asks them for reports.
  - Tip: We never change your DNS: you publish each record yourself.
- **Mail in your name** (spotlight)
  - One card per verified domain, plus where the reports come in.
  - `mail > explain` In plain words: Why anyone can fake your From line, and how providers check it.
  - `mail > domains` Each domain: Policy now, which step you are on, and what needs attention.
  - `mail > upload` Upload: Report files, up to 20 at a time. Only your verified domains are kept.
  - `mail > mailbox` Reports mailbox: Off until whoever runs Pinkward connects one. Then reports arrive by themselves.
- **Six steps to stop fakes** (spotlight)
  - Each domain walks the same path. Pinkward proposes the next record when it is safe.
  - `mail-domain > tiles` The last 14 days: Messages seen, how many pass, and what needs a decision.
  - `mail-domain > path` Where you are: Publish, ask for reports, fix your senders, quarantine, reject, done.
  - `mail-domain > record` The next record: Ready to copy, only when the evidence is enough.
  - More: Enough evidence means 14 days of reports from at least 2 providers. Every sender of yours must pass.
  - More: And every unknown sender with 1% of the mail or more needs a decision.
- **Who sends in your name** (spotlight)
  - Every line of the reports is grouped into a sender.
  - `mail-senders > failing` Yours and failing: Your own servers whose mail fails. Fix these before moving on.
  - `mail-senders > unknown` Not recognized: Nobody knows them. Mark each one as yours or not yours.
  - Watch out: Reports hold sending addresses. They are kept 180 days and shown only to members.
  - More: A known mail service is named, but counts as yours only if you say so.
- **Two problems it can open** (text)
  - Both close by themselves when the reports show the cause is gone.
  - Forged mail delivered (amber): Urgent while your policy only watches. Closes after 14 days without fakes.
  - Your own mail failing (amber): Urgent once your policy blocks fakes. Closes when all your senders pass.

Question: When does Pinkward propose moving to reject? → After 14 days of reports, with all your senders passing and unknown ones decided.

### 3.3 Safe tests (6 min)

Test your own systems with signed rules, at agreed hours, with a stop button.

- Screen: Safe tests
- Video: `media/video/testing.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/testing/`: Open the office network and read its signed rules. Start a test only between 08:00 and 18:00 UTC.
- Inventory: AV-1, AV-2, AV-3, AV-4, AV-5, AV-6, AV-7, AV-8, AV-9, AV-10, AV-11

- **Safe tests** (intro)
  - Idea: With your signed permission, Pinkward gently tests your own systems, at the hours you chose.
  - Like: Like a fire drill: agreed in writing, at a set time, stoppable at any moment.
  - You touch: Sign the rules of engagement of a network, then "Run a test at level 2".
  - You see: A live log of every connection, including the ones the guard refused.
  - Usual mistake: Testing outside the window. Everything is refused, and the log says why.
- **Safe tests** (spotlight)
  - Your verified networks, the level each allows, and a big stop button.
  - `testing > stop` Stop all tests now: Ends every test at once. Nothing is sent until someone resumes.
  - `testing > scopes` Your networks: Each with its signed level and the level allowed right now.
  - `testing > levels` What each level does: From 0, which sends nothing, to 3, which tries one login.
- **Four levels of testing** (compare)
  - Each level adds a little. You sign the highest one you allow.
  - Level 0 · Only look: Nothing is sent. Public records, uploads and settings checks only. When: Needs a verified domain or network.
  - Level 1 · Knock: Connects to known doors and reads the greeting. One web request at most. When: Needs signed rules.
  - Level 2 · Ask (best): Read-only questions that confirm a problem without changing anything. When: Needs signed rules.
  - Level 3 · Try a login: One login attempt with a password you give, used once and never stored. When: Needs signed rules and a second administrator.
- **Sign the rules** (spotlight)
  - The rules say what, how much and when. Changing anything signs them again.
  - `rules > meta` The network and its level: Which network, the signed level, and what is allowed now.
  - `rules > sign` The form: Level, who can stop the tests, daily hours in UTC, and the pace.
  - `rules > force` In force: The rules signed now, with who signed and when.
  - `rules > run` Run a test: Tests up to 32 addresses you already know, at the signed pace.
  - Tip: "Printable document" gives you a copy of the rules to print or keep.
- **Watch a test live** (spotlight)
  - Every connection is written down as it happens.
  - `test-run > tiles` Four numbers: Connections sent, refused by the guard, open services, and problems confirmed.
  - `test-run > log` The log: Time, address, what was tried, and what answered. Refusals too.
- **What if…?** (whatif)
  - Four things that can happen during a test.
  - What if The window closes mid-test It stops sending at once. The log says the window closed.
  - What if Someone presses "Stop all tests now" Every test ends. Nothing is sent until an administrator resumes.
  - What if The target is delicate equipment It stays at level 0, unless you record a maintenance window.
  - What if You change the rules They must be signed again. A level 3 approval is cleared.
- **Level 3 needs two people** (hotspots)
  - One administrator signs. A different one approves.
  - `level3-approve > meta` Waiting: Level 3 waits until a second administrator approves it.
  - `level3-approve > approve` Approve level 3: Only another administrator sees this button.
  - Watch out: Then one single login attempt is possible, with no password list. No account gets locked.

Question: At 20:00 UTC you start a test, but the rules allow 08:00 to 18:00. What happens? → It is refused, and nothing is sent.

### 3.4 Alarm drills (4 min)

Check that your alarms really go off, and how fast.

- Screen: Alarm drills
- Video: `media/video/drills.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/drills/`: Read the coverage table: which attack tricks your alarms caught.
- Inventory: DR-1, DR-2, DR-3, DR-4, DR-5

- **Alarm drills** (intro)
  - Idea: A drill checks that your alarms really go off when someone uses an open service.
  - Like: Like pressing the test button of a smoke detector.
  - You touch: In "Start a drill", launch one, then answer "Alert received" or "No alert".
  - You see: Which attack tricks your alarms catch, and how fast.
  - Usual mistake: Forgetting to answer. After 24 hours, an unanswered drill counts as missed.
- **Do your alarms work?** (spotlight)
  - Three numbers, then one row per service you can drill.
  - `drills > tiles` Three numbers: Tricks caught in 90 days, tricks with an alarm, and the usual time to alert.
  - `drills > launch` Start a drill: One row per service, with the alarm rule it should trigger.
- **Two kinds of drill** (compare)
  - Both need rules signed at level 1 or higher.
  - A practice log line (best): Sends nothing. You get one line with a code, to feed your alarm system. When: You want to test the alarm rules alone.
  - A harmless connection: Sends one marked line to the service, through the guard. Administrators only. When: You want to test the whole chain, sensor included.
  - Tip: Each trick has an ATT&CK code, so coverage reads like a checklist.
- **Let your alarms answer** (text)
  - Your alarm system can confirm drills by itself, with a signed message.
  - A late alert never turns a miss into a catch.
  - More: Your SIEM sends the code to Pinkward, signed with HMAC. Or it sends a syslog line.

Question: What does a practice log line send to your systems? → Nothing. You feed the line to your alarm system yourself.

## 4. Fix it (red)

What to fix first and why, the paths between problems, and help to fix them.

### 4.1 Problems to fix (6 min)

Every problem, most urgent first, with a plan, a deadline and two ways out.

- Screen: Problems to fix
- Video: `media/video/problems.webm`, captions in English and Spanish
- Practice: `accept`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/findings/`: Filter by Overdue, open one problem and read its plan.
- Inventory: RE-1, RE-2, RE-3, RE-4, RE-5, RE-6, RE-7, RE-8, RE-9

- **Problems to fix** (intro)
  - Idea: Every problem found, most urgent first, each with a plan and a deadline.
  - Like: Like a mechanic's list: brakes first, the scratch on the door later.
  - You touch: The filters, then a problem's page: its plan and "Update status".
  - You see: Plain steps, a deadline, and what happens next.
  - Usual mistake: Marking it fixed and forgetting it. It waits for a new check to confirm.
- **What to fix, most urgent first** (spotlight)
  - Each row: how urgent, the problem, where, its status and its deadline.
  - `findings > filters` Filters: Open, Overdue, Due soon, Waiting for approval, Accepted and Resolved.
  - `findings > table` The list: Always in the same order: priority, then likelihood of attack, then age.
  - `findings > deadline` Deadline: Days left, or how long it is overdue.
- **One problem, one plan** (spotlight)
  - Here, a VPN gateway with a flaw attackers are using now.
  - `finding-vpn > head` What and where: Its priority, the machine, and the service it affects.
  - `finding-vpn > plan` How to fix it: Steps in plain words, closing the door first. Tick each one as you go.
  - `finding-vpn > actions` Buttons: Retest it, explain it, or warn whoever can fix it.
- **On the right side** (spotlight)
  - Three cards keep track of where the problem stands.
  - `finding-vpn-aside > status` Update status: "Report as fixed" when you are done. It waits for a check to confirm.
  - `finding-vpn-aside > deadline` Deadline: When it is due. Administrators set the days per priority.
  - `finding-vpn-aside > tickets` Tickets and chat: Where this problem went in your team's tools.
- **Time to fix** (hotspots)
  - Days you have, by priority. A higher priority never gets more time.
  - `targets > form` Days per priority: Immediate 3, Urgent 14, Planned 60. Monitor has none.
  - `targets > rules` What happens at a deadline: An unconfirmed fix goes back to open, and the problem shows Overdue.
- **What if…?** (whatif)
  - Fix it or live with it: what happens in each case.
  - What if You fixed it "Report as fixed". A retest or the next check confirms it, then it closes.
  - What if You can't fix it this month Ask to accept the risk: a reason, an end date, and a second administrator.
  - What if The deadline passes It shows Overdue. A fix nobody confirmed goes back to open.
  - What if The accepted risk ends It reopens the next day, and a retest is scheduled.
  - Tip: An accepted risk is never counted as fixed.
- **Practice: two people accept a risk** (sim): practice `accept`

Question: You ask to accept a risk. Who approves it? → Another administrator.

### 4.2 Why one comes first (5 min)

Four questions, up to 7 points, and two public sources behind them.

- Screen: Problems to fix
- Video: `media/video/priorities.webm`, captions in English and Spanish
- Practice: `why`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/findings/`: Open the first problem and read the table under "Why it has this urgency".
- Inventory: PR-1, PR-2, PR-3, PR-5, PR-6

- **Why one comes first** (intro)
  - Idea: Each problem gets a priority from four questions, and the page shows the math.
  - Like: Like triage at a hospital: the most serious case first, for clear reasons.
  - You touch: "Why it has this urgency", on any problem's page.
  - You see: Each question, its points, and where the points came from.
  - Usual mistake: Reading the chance of attack as points. It only sorts problems of equal priority.
- **Four questions, up to 7 points** (text)
  - The answers add up. The total sets how urgent the problem is.
  - Is it under attack?: Up to 2 points, if the flaw is on the KEV list.
  - Is it open to everyone?: 1 point, unless a protection controls it.
  - Can a program do it alone?: 1 point if the attack is automatable.
  - Who gets hurt?: Up to 3 points: from low to very high human impact.
  - More: 6 or more is "Immediate", 4–5 "Urgent", 2–3 "Planned", 0–1 "Monitor".
  - More: A flaw under active attack, open and with high impact, is always Immediate.
- **The math, on the page** (spotlight)
  - Each problem shows why it has its priority.
  - `finding-vpn-why > breakdown` The four answers: Each question, its value, its points, and why. For example: being on KEV adds 2.
  - `finding-vpn-why > chain` Problems that make it worse: Another problem nearby can raise it. Never lower it.
- **Two public sources** (text)
  - They are downloaded every day, and every open problem is sorted again.
  - A wanted poster: KEV: the list of flaws attackers are using right now.
  - A weather forecast: EPSS: the chance a flaw is attacked within 30 days. It never adds points.
  - Watch out: If a source stops updating, the page says so. Priorities may then miss new attacks.
- **Practice: read a priority** (sim): practice `why`

Question: Which of these never adds points? → The chance of attack in 30 days (EPSS).

### 4.3 Attack paths (5 min)

A map of how problems connect, and which fix cuts the path.

- Screen: Attack paths
- Video: `media/video/paths.webm`, captions in English and Spanish
- Practice: `cut`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/attack-paths/`: Tick "Only problems in a chain", then choose a box to see its chain.
- Inventory: AP-1, AP-2, AP-3, PR-4

- **Attack paths** (intro)
  - Idea: A map of how your problems connect, and where to cut the path.
  - Like: Like a row of dominoes: take out the right one, and the rest stay standing.
  - You touch: The filters, then a box on the map to see its chain.
  - You see: Why each problem has its priority, and which fix lowers several at once.
  - Usual mistake: Fixing the easiest box first. Cut the problem at the centre of the chain.
- **How your problems connect** (spotlight)
  - Each machine, its services, their problems, and the chains between them.
  - `attack-paths > explain` What you see: How many problems, machines and chains the map shows.
  - `attack-paths > filters` Filters: Priority, machine, or only problems in a chain. Zoom with − and +.
  - `attack-paths > map` The map: Boxes take the color of their most urgent problem. Choose one.
  - Tip: Drawing the map never scans or tests anything. It only uses what Pinkward already holds.
- **Choose a box** (spotlight)
  - The side panel shows the path through it.
  - `attack-node > map` The box you chose: It lights up, with the boxes linked to it.
  - `attack-node > host` Its machine and service: Where the problem lives.
  - `attack-node > chain` Its chains: The other problems that make it worse, and how many it raised.
- **Problems that feed each other** (text)
  - Thirteen rules spot pairs of problems that are worse together.
  - Admin page plus a known flaw (red): On the same machine: Immediate.
  - Open database, public address (amber): It may answer without a password: at least Urgent.
  - Remote access near industrial control (amber): One level up.
  - Tip: A chain only raises. Fix or accept one of its problems, and it stops raising the others.
- **The full explanation** (hotspots)
  - Below the map, the same path in words.
  - `attack-details > details` Why it has this priority: Its priority, why, and each chain with its other problems.
- **Practice: cut a path** (sim): practice `cut`

Question: You fix one problem of a chain. What happens to the others? → That chain stops raising them.

### 4.4 Remediation assistant (5 min)

Plain explanations that cite their sources, checked before you read them.

- Screen: Remediation assistant
- Video: `media/video/assistant.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/assistant/`: Open a recent draft and read its sources and its checks.
- Inventory: AS-1, AS-2, AS-3, AS-4, AS-5

- **Remediation assistant** (intro)
  - Idea: The assistant explains a problem in plain words, citing where each sentence comes from.
  - Like: Like a librarian who answers only from the books on the shelf, with page numbers.
  - You touch: "Explain this finding" on a problem, then "Mark as reviewed" or "Discard".
  - You see: Three short lists: what is going on, why this priority, what to do.
  - Usual mistake: Taking a draft as a decision. It never changes the problem; a person reviews it.
- **Explain this finding** (spotlight)
  - On any problem's page, below its plan.
  - `finding-explain > explain` Ask for an explanation: "Explain this finding" writes a draft. "Write a new draft" writes another.
  - `finding-explain > assistant` The answer: Each sentence ends with its sources, like S1 and S2.
- **Checked before you read it** (spotlight)
  - Every answer passes checks. One that fails is kept as Failed, never shown as advice.
  - `assistant-draft > answer` The answer and its sources: Written only from the knowledge base and the priority's explanation.
  - `assistant-draft > checks` The checks: Every sentence cites a source. Commands and flaw numbers must appear word for word in one.
  - `assistant-draft > review` A person decides: "Mark as reviewed" or "Discard". Both go to the activity record.
- **Who writes the drafts** (compare)
  - An administrator chooses, among the options the operator set up.
  - Built-in (best): Fixed rules, no AI model. Works offline, and nothing leaves. When: You want zero risk of data leaving.
  - Local model: An AI model on this computer. Nothing leaves it. When: You want smoother wording and have the computer for it.
  - Hosted model: An AI model of another company. Names are hidden before anything leaves. When: Your organization agreed to it, twice, on the same form.
- **Settings and recent drafts** (hotspots)
  - The assistant's page, for administrators.
  - `assistant-drafts > providers` Who writes: Turn the assistant on, and choose who writes the drafts.
  - `assistant-drafts > drafts` Recent drafts: Each with its status: Draft, Reviewed, Discarded or Failed.
- **What if…?** (whatif)
  - The assistant can be wrong. These are the brakes.
  - What if It writes a command from nowhere The check fails: commands must appear in a source. It is kept as Failed.
  - What if A sentence cites nothing Same: Failed, with the reason. Never shown as advice.
  - What if The priority changed later The page says so and offers a new draft.
  - What if A hosted model is used Addresses and names become stand-ins like [ADDRESS-1]. The page shows the exact text sent.

Question: The assistant writes a command that is in none of its sources. What happens? → The draft fails its check and is never shown as advice.

### 4.5 Warnings sent (4 min)

Formal warnings to whoever can fix a problem, checked by two people.

- Screen: Warnings sent
- Video: `media/video/notices.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/notices/`: Open a warning and read its timeline, from drafted to closed.
- Inventory: NO-1, NO-2, NO-3, NO-4, NO-5

- **Warnings sent** (intro)
  - Idea: A formal warning to whoever can fix a problem, checked by two people.
  - Like: Like a registered letter: a fixed format, two signatures, and proof it arrived.
  - You touch: "Prepare a notice" on a problem, then "Submit for approval".
  - You see: A timeline: drafted, submitted, approved, sent, acknowledged, closed.
  - Usual mistake: Writing your own message. The template stays short and never gives attack details.
- **A new warning** (hotspots)
  - Choose the problems, the recipient and the label. The text comes from a template.
  - `notice-new > form` The form: Who it goes to, where that contact came from, and a TLP label.
  - Tip: The template says who writes, what was seen, why it matters and the first steps.
- **Two people, then send** (spotlight)
  - A different administrator approves. Then a person sends it.
  - `notice-approve > actions` Approve or send back: "Approve" or "Send back to draft". The writer can't approve their own.
  - `notice-approve > timeline` Timeline: Every step with its date: drafted, submitted, approved, sent, acknowledged.
  - Tip: It closes by itself when every problem is fixed, or after 90 days without reply.
- **Finding the right contact** (text)
  - "Prepare a notice" looks for who can really fix it.
  - The site's own file: A security.txt file says how to report problems.
  - The registry: The abuse contact of the address block.
  - Usual mailboxes: security@ and abuse@, marked as not verified.
  - Watch out: Daily limits cap how many warnings go out, per organization and per recipient.

Question: Who approves a warning before it is sent? → A different administrator.

### 4.6 Alarm rules (3 min)

Ready-made alarm rules for what you still expose.

- Screen: Alarm rules
- Video: `media/video/alarms.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/detection/`: Read which services have alarm rules, then download the bundle.
- Inventory: DE-1, DE-3

- **Alarm rules** (intro)
  - Idea: Ready-made alarm rules for the services you still expose, to plug into your monitoring.
  - Like: Like motion sensors for the doors you can't close yet.
  - You touch: "Download bundle", and give it to whoever runs your monitoring.
  - You see: A ZIP file with rules for network sensors and firewall logs, using your own networks.
  - Usual mistake: Treating an alarm as the fix. Closing the exposure is still the fix.
- **Rules for what is still open** (spotlight)
  - One row per kind of service, with how many of yours it covers.
  - `detection > download` Download bundle: Everything in one file, with your verified networks filled in.
  - `detection > table` Each kind of service: Its machines, its network rules, and a trap that imitates it.
- **What's in the bundle** (text)
  - Standard formats your monitoring tools already read.
  - A read-me: What each file is, and how to load it.
  - Network rules: For Suricata, a free network sensor.
  - Log rules: In Sigma format, for firewall logs.

Question: You downloaded the alarm rules. Is the problem fixed? → No. They warn you if someone uses it; closing it is the fix.

### 4.7 Traps for attackers (3 min)

Fake systems that raise an alarm on any visit, and what you can share.

- Screen: Traps for attackers
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/decoys/`: Read how a trap works, and which services are marked as traps.
- Inventory: DE-2

- **Traps for attackers** (intro)
  - Idea: A trap is a fake system nobody should touch: any visit is an alarm.
  - Like: Like a fake wallet on a desk: whoever takes it gives themselves away.
  - You touch: Mark a service as a trap, upload its logs, and download what to share.
  - You see: The public addresses that touched your traps, ready to share.
  - Usual mistake: Fearing you share your own data. The file holds only the visitors' addresses.
- **Traps for attackers** (hotspots)
  - The page explains traps and lists yours.
  - `decoys > intro` How a trap works: A fake system inside your network. Any touch is a strong signal.
  - Tip: To mark a service as a trap, use the Context form on its page.
- **Share what you learned** (text)
  - Other defenders can block the same visitors.
  - Upload the trap's logs: Pinkward reads who touched it and when.
  - Download a shared file: In STIX format, with a TLP label and a period.
  - Only their addresses: Never your systems, never your problems.

Question: What does the shared file contain? → Only the public addresses that touched your traps.

## 5. Prove it (green)

Prove each fix, show your progress, and keep a record nobody can rewrite.

### 5.1 Prove it is fixed (4 min)

A fix counts only when a new check proves it.

- Screen: Problems to fix
- Video: `media/video/proof.webm`, captions in English and Spanish
- Practice: `retest`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/findings/`: Filter by Resolved and open a problem marked Verified fixed.
- Inventory: AV-12

- **Prove it is fixed** (intro)
  - Idea: A retest checks one service again, so a fix counts only when it is proven.
  - Like: Like a mechanic test-driving the car after the repair.
  - You touch: "Retest this finding", on the problem's page.
  - You see: Verified fixed, with the date, the level and what the service answered.
  - Usual mistake: Retesting outside the window. Retests follow the same signed rules and hours.
- **Verified fixed** (spotlight)
  - The retest connected to that one service and found the problem gone.
  - `retest-fixed > banner` The proof: When, at which level and on which port it was checked.
  - `retest-fixed > head` Closed for good: The problem moves to Resolved, and its ticket closes too.
  - Watch out: If it is still there, a fix reported but not confirmed goes back to open.
- **Other ways a fix is proven** (text)
  - Not every problem needs a retest. Each kind has its own proof.
  - A complete upload: The service is missing from a complete snapshot.
  - The weekly photo: The name is gone, or the check passes again.
  - The cloud account: A later read no longer sees the problem.
  - Mail reports: 14 days without forged mail delivered.
  - Tip: In a practice organization, no retest is scheduled by itself. Press "Retest this finding".
- **Practice: retest a problem** (sim): practice `retest`

Question: You reported a fix, but nothing confirmed it before the deadline. What happens? → It goes back to open.

### 5.2 Summary report (5 min)

Your security score, top risks and progress on one page, with the evidence behind them.

- Screen: Summary report
- Video: `media/video/report.webm`, captions in English and Spanish
- Practice: `evidence`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/reports/`: Read the security score and its three parts, then download the evidence pack.
- Inventory: RP-1, RP-2, RP-3, RP-4

- **Summary report** (intro)
  - Idea: One page with your security score, your top risks and your progress, ready to print.
  - Like: Like a school report card, with the evidence behind each mark.
  - You touch: Prove it › "Summary report", then the buttons to export.
  - You see: A score from 0 to 100, how it moved, and files for auditors.
  - Usual mistake: Comparing your score with another company's. It only compares you with yourself.
- **Your security score** (spotlight)
  - At the top: the score, its parts, and how it moved.
  - `report > score` Three parts: How hidden you are (half), your settings (30%) and your alarms (20%).
  - `report > exports` Exports: Spreadsheets, a data file, and the evidence pack.
  - Tip: Print the page, or save it as a PDF.
- **How the score is counted** (text)
  - How hidden you are starts at 100. Each open problem takes points away.
  - Immediate (red): 25 points each.
  - Urgent (amber): 10 points each.
  - Planned (blue): 3 points each.
  - Monitor (gray): 1 point each.
  - More: Settings is the share of checks passed. Alarms is the share of attack tricks your drills caught in 90 days.
- **Linked to known standards** (hotspots)
  - Each risk is linked to NIST CSF 2.0 and CIS Controls v8.
  - `report-frameworks > csf` Function by function: Gaps and outcomes met, for each part of the standard.
  - Tip: Four more standards follow below. The next lesson explains them.
- **The evidence pack** (text)
  - A ZIP with the report, the data behind it, and a fingerprint of every file.
  - Change one letter of any file, and its fingerprint no longer matches.
  - Tip: The latest entry of the activity record is in the pack too.
- **Practice: check the evidence pack** (sim): practice `evidence`

Question: What does the security score compare you with? → With yourself, over time.

### 5.3 Standards and controls (4 min)

What Pinkward saw, linked to HIPAA, PCI DSS, SOC 2 and ISO 27001.

- Screen: Summary report
- Video: `media/video/compliance.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/reports/`: Scroll down to the four standards and open What counts for each control.
- Inventory: CP-1, CP-2

- **Standards and controls** (intro)
  - Idea: The report links what Pinkward saw to the controls of four security standards.
  - Like: Like your auditor's checklist, with Pinkward's notes in the margin.
  - You touch: "Summary report", the section after the first two standards.
  - You see: For each control: open problems, fixes and passed checks, or no evidence yet.
  - Usual mistake: Calling it a certification. It is guidance and never says a control is met.
- **Four standards** (text)
  - Each one is for a different kind of organization.
  - Health care: HIPAA: the United States law that protects health information.
  - Card payments: PCI DSS: rules for anyone who stores or handles card payments.
  - Service companies: SOC 2: an auditor's report on how a company protects data.
  - Any organization: ISO 27001: the international standard for managing security.
- **Control by control** (spotlight)
  - For each standard: who it is for, its official source, and a table.
  - `report-standards > warning` Guidance, not a certification: It never says a control is met. An auditor decides that.
  - `report-standards > legend` What the states mean: Open problems, supported by fixes and checks, or no evidence yet.
  - `report-standards > first` Each control: Its number, what it is about in our words, and the evidence for and against.
- **What counts as evidence** (text)
  - Every number in the tables comes from something you can open.
  - Against a control (red): Open problems and failed checks.
  - For a control (green): Proven fixes, passed checks, caught drills and signed test rules.
  - Accepted risks (amber): Never count as support. The control shows Risk accepted until it is fixed.
  - Tip: The evidence pack lists every item behind these numbers.

Question: A control shows Risk accepted. Does it count as supported? → No. An accepted risk never counts as support.

### 5.4 Activity record (3 min)

Every important action, in a record where any edit shows.

- Screen: Activity record
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/reports/audit`: Check that the record says Chain intact, and read the latest events.
- Inventory: AU-1, AU-2, AU-3, AU-4, AU-5

- **Activity record** (intro)
  - Idea: Every important action is written in a record that shows if anyone edits it.
  - Like: Like numbered pages in a ledger: a torn-out page shows.
  - You touch: Prove it › "Activity record".
  - You see: Chain intact, or the first event that breaks it.
  - Usual mistake: Expecting to delete an event quietly. Any deletion outside the cleanup shows.
- **Is the chain intact?** (hotspots)
  - The answer is at the top of the page.
  - `audit > status` Chain intact: Every event checked, in order. Or the first one that breaks the chain.
  - Tip: Administrators also see the latest events: when, what, and who.
- **How editing shows** (text)
  - Each event keeps a fingerprint of itself and of the event before it.
  - Edit, delete or reorder one event, and every fingerprint after it stops matching.
  - Cleanup: Events older than 180 days are removed, leaving an anchor that keeps the chain checkable.
  - What is written: Ownership proofs, tests, approvals, warnings, decisions, consultant access and more.
  - More: Whoever runs Pinkward can check every chain with one command.

Question: Someone edits an old event in the record. What happens? → The page shows the first event that breaks the chain.

### 5.5 Numbers over time (3 min)

How fast you fix, how often on time, and what you accepted.

- Screen: Numbers over time
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/metrics/`: Compare Fixed with Risk accepted, and read Fixed within target.
- Inventory: ME-1, ME-2

- **Numbers over time** (intro)
  - Idea: How fast you fix, how often on time, and how many risks you accepted.
  - Like: Like a fitness tracker: progress over weeks, not one day.
  - You touch: Prove it › "Numbers over time".
  - You see: Fixed, accepted, fixed within target, and open problems by priority.
  - Usual mistake: Counting an accepted risk as a fix. They are always counted apart.
- **Your numbers** (hotspots)
  - Each tile counts one thing, always the same way.
  - `metrics > tiles` The tiles: Open and overdue, fixed, accepted, and fixed within 30 or 90 days.
- **Public statistics, if you want** (text)
  - Off unless you turn it on. Only counts by country, sector and kind.
  - Never addresses, names or vendors. Small groups are hidden so nobody can be singled out.
  - Tip: "Contribute to public statistics", then "Save preference".

Question: Where does an accepted risk count? → Under Risk accepted, never under Fixed.

## 6. Work with others (neutral)

Let a consultant in, see their portfolio, and send problems to your team's tools.

### 6.1 Let a consultant in (4 min)

Dated access for an outside expert: read only, or read and work.

- Screen: Consultants
- Video: `media/video/consultants.webm`, captions in English and Spanish
- Practice: `grant`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/consultants/`: Read who can see Saltmarsh now, with what access and until when.
- Inventory: CN-1, CN-2

- **Let a consultant in** (intro)
  - Idea: Give an outside expert access to your organization, for a set time and role.
  - Like: Like lending a contractor a visitor badge that expires on Friday.
  - You touch: "Consultants" at the top of the menu: who, what they can do, until when.
  - You see: A table of who can see it now, with "Change or end".
  - Usual mistake: Choosing Read and work when reading is enough. Give the least access that does the job.
- **Consultants** (spotlight)
  - Only members see this page. A consultant never does.
  - `consultants > explain` What a consultant can do: Read only, or read and work. Never an administrator.
  - `consultants > form` Let a consultant in: Their user name or email, what they may do, for what, and until when.
  - `consultants > who` Who can see it now: Each consultant, their access, who let them in, and when they were last seen.
- **Two kinds of access** (compare)
  - Pick the smaller one whenever it is enough.
  - Read only (best): Every page, and nothing changes. Like a viewer. When: A review, an audit, or a second opinion.
  - Read and work: Also updates problems, uploads data and runs the tests you already allowed. When: They do the fixing work with you.
  - Watch out: Never an administrator: no ownership proofs, no approvals, no letting others in.
- **What if…?** (whatif)
  - Access always has an end, and every step is written down.
  - What if The work ends early "Change or end", and the access stops now.
  - What if The end date arrives Access stops at the end of that day. At most a year away.
  - What if They want to bring a colleague They can't. Only your administrators let people in.
  - What if They change something It goes to the activity record, with their name.
  - Tip: Ask them to use a second sign-in step, like a code on their phone.
- **Practice: give dated access** (sim): practice `grant`

Question: A consultant needs to review your report. Which access fits? → Read only, with an end date.

### 6.2 The consultant's portfolio (3 min)

Every organization that let a consultant in, side by side.

- Screen: Portfolio
- Video: `media/video/portfolio.webm`, captions in English and Spanish
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/`: Press "Act as Consultant": you land on the portfolio. Sort it, then switch back.
- Inventory: CN-3

- **The consultant's portfolio** (intro)
  - Idea: A consultant sees every organization that let them in, side by side.
  - Like: Like a doctor's list of patients, each with their own chart.
  - You touch: "Act as Consultant" at the top, then the sort menu.
  - You see: Open problems, late ones, fixes on time and the score of each organization.
  - Usual mistake: Expecting totals across organizations. Each row is read on its own, through its own access.
- **Portfolio** (spotlight)
  - Each organization in its own row, read only through its own access.
  - `portfolio > banner` Who you are: A consultant, with the organizations that let you in.
  - `portfolio > warning` Access ending soon: Ask the organization's administrators to extend it if the work goes on.
  - `portfolio > sort` Sort: Most to do first, lowest score, most late, or by name.
  - `portfolio > table` Each organization: Open problems by urgency, late ones, fixed on time, and the score's 90-day line.
- **Inside one organization** (text)
  - Open a row to work in that organization, with the access it gave you.
  - Your access, on Home: Home says: you are a consultant, read and work until a date.
  - No Consultants page: Only members decide who gets in.

Question: Does the portfolio add up problems across organizations? → No. Each row is read from that organization alone.

### 6.3 Tickets and chat (4 min)

Send each problem to your team's tracker or chat, kept in step by itself.

- Screen: Tickets and chat
- Video: `media/video/tickets.webm`, captions in English and Spanish
- Practice: `ticket`
- Try it in Pinkward: `/orgs/saltmarsh-logistics-training/tickets/`: Open the GitHub Issues integration and play what the tracker would send back.
- Inventory: TK-1, TK-2

- **Tickets and chat** (intro)
  - Idea: Each problem can become a ticket or a chat message, where your team already works.
  - Like: Like a shared to-do list that updates itself when the work is done.
  - You touch: "Add an integration", then "Test the connection" and "Send now".
  - You see: Tickets that follow each problem: updated, closed after a retest, reopened if it returns.
  - Usual mistake: Closing the ticket and calling it fixed. The problem still waits for a retest.
- **Where your team works** (spotlight)
  - A tracker like Jira, or a chat like Slack or Teams.
  - `tickets > explain` What it sends: Each problem above a priority you choose, with as much detail as you allow.
  - `tickets > integrations` Your integrations: Where each one sends, its state, and open, waiting or failed tickets.
  - `tickets > add` Add an integration: Only administrators connect a tracker or a chat.
- **One integration up close** (spotlight)
  - In practice, nothing leaves: answers come from recordings.
  - `ticket-detail > actions` Test and send: "Test the connection" checks it works. "Send now" sends what is waiting.
  - `ticket-detail > tiles` Its numbers: Open tickets, waiting, failed, and the limits per minute and hour.
  - `ticket-detail > issues` Its tickets: Each ticket with its problem and its state.
- **Play the tracker's answer** (hotspots)
  - A practice panel plays what the tracker would send back.
  - `ticket-pretend > pretend` Send it to the platform: Pretend someone closed the ticket, and watch what Pinkward does.
- **What if…?** (whatif)
  - The ticket follows the problem, never the other way around.
  - What if Someone closes the ticket It only reports a fix. The problem waits for a retest.
  - What if It is closed as not planned Nothing changes here. Accepting a risk takes two administrators.
  - What if The priority or deadline changes The ticket is updated.
  - What if The problem comes back The ticket reopens.
  - Tip: Messages coming back must carry the integration's signature, or they are ignored.
- **Practice: send problems to your team** (sim): practice `ticket`

Question: Someone closes the ticket in the tracker. What happens to the problem? → It waits for a retest to confirm the fix.

## The 5-minute tour (5 min)

What Pinkward does, and the routine you will repeat every week.

- Reuses `welcome/intro` from 1.1
- Reuses `welcome/why` from 1.1
- Reuses `menu/groups` from 1.3
- Reuses `home/glance` from 1.2
- Reuses `scopes/intro` from 2.1
- Reuses `surface/found` from 2.3
- Reuses `problems/list` from 4.1
- Reuses `priorities/four` from 4.2
- Reuses `proof/fixed` from 5.1
- Reuses `report/score` from 5.2
- **Now choose your path** (text)
  - Pick the course that fits your job. You can switch any time.
  - Owner or manager: What to look at and what to decide. About 30 minutes.
  - IT person: Every screen you will use, step by step.
  - Outside advisor: Working for several organizations, with dated access.
