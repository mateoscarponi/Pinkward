# Curriculum

Generated from `content/en/` by `scripts/build_docs.py`; edit the content, not this file.

Every module follows the same rhythm: **show** (a short video and screenshots with numbered
spots), **do it together** (a guided practice that checks each step), **your turn** (a
concrete task in the real app) and **check** (two questions, each answer explained). Each
slide holds one idea: a title, one or two plain sentences and at most one tip. Words in the
glossary are underlined.

## Learning paths

| Path | Minutes | Modules |
|------|---------|---------|
| Quick tour | 5 | Quick tour |
| For owners and managers | 30 | Meet Breakwater, Prove it's yours, Know what to fix first, Fix it on time, Prove it's fixed, Show your progress, Safe by design |
| Full course | 55 | Meet Breakwater, Prove it's yours, See what attackers see, Check the basics, Bring in what others see, Know what to fix first, Fix it on time, Tell the right people, Test it safely, Prove it's fixed, Show your progress, Watch for changes, Check that the alarms ring, Safe by design |

## Stages of the journey

- **Get to know it**: Meet Breakwater
- **Prove it's yours**: Prove it's yours
- **See what attackers see**: See what attackers see, Check the basics, Bring in what others see
- **Know what matters**: Know what to fix first
- **Fix it**: Fix it on time, Tell the right people
- **Prove it's fixed**: Test it safely, Prove it's fixed
- **Show your progress**: Show your progress
- **Keep it that way**: Watch for changes, Check that the alarms ring, Safe by design

## Quick tour (5 minutes)

Breakwater in five minutes: see what attackers see, fix what matters first, prove it's fixed.

- Your turn: `/orgs/saltmarsh-logistics-training/`: Open the overview of Saltmarsh Logistics and find the finding at the top of Fix first.

1. Reuses slide `welcome/what`.
2. Reuses slide `welcome/colors`.
3. Reuses slide `ownership/why`.
4. Reuses slide `surface/page`.
5. Reuses slide `priorities/why`.
6. Reuses slide `fix/plan`.
7. Reuses slide `proof/retest`.
8. Reuses slide `report/page`.
9. Reuses slide `changes/weekly`.
**Quiz**

- Before Breakwater looks at a domain, what has to happen? → You prove it's yours.
- What turns "we fixed it" into proof? → A retest that marks it Verified fixed.

## 1. Meet Breakwater (4 minutes)

What Breakwater does, what the colors mean and how to move around.

- Video: `media/video/welcome.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/`: Open the overview and read the five numbers at the top. Then press "Act as Second admin" and switch back.

### 1. See what attackers see. Fix it. Prove it. (text)

- **Says:** Most break-ins start with something left open to the internet. Breakwater finds those openings in your own systems and helps you close them.
- **See**: What anyone on the internet can find about you.
- **Fix**: A plan in plain words for each problem, most urgent first.
- **Prove**: A new check that confirms the problem is gone.

### 2. Your own copy, with practice data (text)

- **Says:** In local mode, Breakwater runs only on this computer and you don't sign in. It comes with two made-up organizations to practise on.
- **Tip:** This course uses Saltmarsh Logistics, a fictional transport company. Its addresses are reserved for examples, so nothing you do here reaches a real system.

### 3. The overview at a glance (spotlight)

- **Says:** The first page of every organization. Three places matter.
- **The menu** (overview > sidebar): Every section, in the order you work. The number next to Findings counts the open problems.
- **Five numbers** (overview > tiles): Open findings, overdue ones, the security score, exposed services and proven scopes.
- **Fix first** (overview > fixfirst): The five most urgent findings, in the order to tackle them. Start every week here.
- **Tip:** Looking after several organizations? Switch between them with the name at the top.

### 4. What the colors mean (text)

- **Says:** Breakwater uses five colors, and each one always means the same thing.
- **Act now** (red): Immediate priority, a failed check, a missed deadline.
- **Soon** (amber): Urgent priority, a warning, a deadline coming up.
- **Planned** (blue): Planned work, something running, information.
- **Keep an eye** (gray): Monitor: nothing to do yet.
- **Done** (green): A check that passed, or a fix that was proven.

### 5. Two people, one computer (spotlight)

- **Says:** Some decisions need two people, like a cheque that needs two signatures. On this computer you play both.
- **Act as Second admin** (overview > actas): Switches who you are. Approve what the other administrator asked for, then switch back.
- **Watch out:** You can't approve your own request. Breakwater refuses, even here.

### 6. Who can do what (compare)

- **Says:** Each person gets one of three roles. Give everyone the smallest role that fits.
- **Viewer**: Sees everything, changes nothing. Best when: You only need to look, like a manager or an auditor.
- **Analyst**: Does the daily work: imports data, updates plans, drafts notices. Best when: You handle the fixes day to day.
- **Administrator**: Adds scopes, signs testing rules and approves requests. Best when: You're one of two trusted people in charge.
- **Tip:** Keep administrators few. An approval only means something if few people can give it.

**Quiz**

- Where do you start a normal week? → Overview › Fix first.
- A label is red. What does it mean? → Act now.

## 2. Prove it's yours (5 minutes)

Why Breakwater only looks at what's yours, and four ways to prove it.

- Video: `media/video/ownership.webm`, captions in English and Spanish.
- Guided simulation: `verify`.
- Your turn: `/orgs/saltmarsh-logistics-training/scopes/`: Open example.com, choose "DNS TXT record" and press Create challenge. Read the record, but don't press Check now.

### 1. First, prove it's yours (text)

- **Says:** Breakwater only looks at domains and networks you have proven are yours, like showing the deed before anyone checks the locks.
- **Text:** Each one is a scope. Anything outside your scopes is thrown away before it's saved. That protects other people, and it protects you.

### 2. The Scopes page (spotlight)

- **Says:** Add your domains and networks here, then prove each one.
- **Your scopes** (scopes > table): Each one shows its status: Verified, Not verified, Renewal needed or Lapsed.
- **Add a scope** (scopes > add): Choose Domain for a name like example.com, or Network (CIDR) for a block of addresses.
- **Tip:** A new scope starts as Not verified. Nothing is collected until you prove it.

### 3. Four ways to prove it (compare)

- **Says:** Pick the one that matches who can help you.
- **DNS TXT record**: Add one line at your DNS provider. Verified in minutes. Best when: Someone can edit your DNS.
- **HTTPS file**: Put a small text file on your website. Best when: Your web team can help but your DNS team can't.
- **Reverse DNS record**: Proves a block of addresses, which network tests need. Best when: You manage the reverse DNS of your addresses.
- **Attestation**: A staff member checks it another way and a second person approves. Valid for a year. Best when: A CERT or a provider acts for an organization.
- **Watch out:** An attestation is a human judgement. Check it carefully: a mistake would point tests at someone else.

### 4. Prove a domain with DNS (spotlight)

- **Says:** Breakwater gives you a line of text. Publish it at your DNS provider, then ask Breakwater to look.
- **The record to publish** (scope-dns > record): Copy the value and publish it as a TXT record at the name shown. You have seven days.
- **Check now** (scope-dns > check): Press it once the record is live. If it matches, the scope is verified for 90 days and renewed by itself.
- **Watch out:** Publish it at the exact name shown, _exposure-ownership, not at the domain itself.

### 5. Practice: prove a domain (sim)


### 6. Names waiting for a decision (hotspots)

- **Says:** Breakwater may find names outside your scopes, like a status page at a provider. They wait as candidates: listed, never tested.
- **To verify** (surface-candidates > candidates): If a name is yours, press Verify. If it belongs to a provider, leave it.
- **Recent discoveries** (surface-candidates > runs): When each search ran and what it found. A search that didn't finish is tried again.

### 7. When a proof runs out (text)

- **Says:** Proofs renew by themselves. If one runs out, that scope's data are hidden and nothing is collected until you prove it again.
- **Tip:** An attestation warns you during its last 30 days, on the scope and on the overview.

**Quiz**

- Your web team can upload a file, but nobody can edit DNS. Which proof fits? → HTTPS file.
- Breakwater found a name at a hosting provider. What happens to it? → It waits as a candidate and is never tested.

## 3. See what attackers see (3 minutes)

The names and addresses anyone can find about you.

- Video: `media/video/surface.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/inventory/surface/`: Find which address vpn.example.com points to, and which name is waiting to be verified.

### 1. Your attack surface (spotlight)

- **Says:** Your attack surface is everything of yours the internet can reach. This list comes from public records only: nothing was scanned.
- **Confirmed** (surface > confirmed): Names and addresses inside your proven scopes: websites, mail servers and where they point.
- **Discover again now** (surface > discover): Discovery runs by itself every week. This button runs it now.
- **Tip:** Attackers start with these same public records. The point is to see them first.

### 2. Where the names come from (compare)

- **Says:** Three public sources. The "Found as" column says which one.
- **Certificate logs**: Every website certificate is published, so the logs list the names you use.
- **DNS**: The internet's phone book: your mail servers, aliases and addresses.
- **RDAP**: The public register of who holds each block of addresses.
- **Tip:** Mail companies listed in your SPF record belong to someone else. They're listed, never tested.

### 3. Exposed services (spotlight)

- **Says:** Each row is one program the internet can reach, like a website or a database.
- **Services** (services > table): The address and port, what kind of service it is and when it was last seen. Open a row to see what each source reported.
- **Tip:** Discovery finds names. Services come from imports and tests, in the next modules.

**Quiz**

- Does the Attack surface page scan your systems? → No, it reads public records only.
- Your SPF record lists a mail-sending company. What does Breakwater do with it? → Lists it and never tests it.

## 4. Check the basics (3 minutes)

Daily checks on your mail, websites and DNS, each with a first fix.

- Video: `media/video/posture.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/posture/`: Find the one failing check and read its first fix.

### 1. The Posture page (spotlight)

- **Says:** Breakwater checks the basics every day. Each row says what it found and the first thing to fix.
- **Score and counts** (posture > tiles): The share of checks passed. A warning counts half.
- **One row per check** (posture > table): The result, what it means in plain words and the first fix.
- **Run checks now** (posture > run): Use it after you change a setting.

### 2. What gets checked (text)

- **Says:** Everyday settings, in three groups. Tap an underlined word to learn more.
- **Mail**: Who may send mail as you (SPF), signatures on your mail (DKIM) and what to do with fakes (DMARC).
- **Websites**: Encryption (TLS), browser protections (HTTP security headers) and how to report a problem (security.txt).
- **DNS**: Signed answers (DNSSEC) and names that point at nothing, which someone else could claim (dangling alias).
- **Watch out:** Don't switch DMARC straight to reject. First check that your own mail passes.

### 3. What each result means (text)

- **Says:** Every check ends with one of five results. The color tells you how soon to act.
- **Fail** (red): A real gap. Fix it this week.
- **Needs attention** (amber): It works, but weaker than it should be. Plan it this month.
- **Information** (blue): Optional extras.
- **Could not check** (gray): The check couldn't run, often because a site doesn't load over HTTPS. Read the fix and run it again.
- **Pass** (green): Nothing to do.

**Quiz**

- Which record tells others what to do with fake mail sent in your name? → DMARC.
- A check shows Needs attention, in amber. What do you do? → Plan a fix this month.

## 5. Bring in what others see (4 minutes)

Reports you already receive, and what a search engine sees of you.

- Video: `media/video/data.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/inventory/imports/`: Press Query now and read how many services weren't in your inventory.

### 1. Imports (spotlight)

- **Says:** Upload a report you already receive, or your own list of systems. Breakwater keeps only what's inside your scopes.
- **Upload a file** (imports > upload): A free report from Shadowserver, or your own inventory as a CSV file.
- **Watch out:** Tick "complete snapshot" only if the file lists everything. Anything missing from it is marked as fixed.

### 2. Only your data is kept (text)

- **Says:** Breakwater works like a mail room that only opens letters addressed to you.
- **Text:** After each import, a summary shows what was kept and what was thrown away. Rows about other people's addresses are counted, never saved: that's the scope lock.

### 3. See what a search engine sees (spotlight)

- **Says:** Shodan has already scanned the internet. Asking it about your addresses sends nothing to your systems.
- **Query now** (imports > shodan): Asks about your proven addresses, one at a time, never a search. It also runs every day by itself.
- **Tip:** A service only the search engine knows about opens a "Not in your inventory" finding.

### 4. Add what only you know (spotlight)

- **Says:** Tell Breakwater how much a service matters to you. Priorities update when you save.
- **What the internet saw** (service-redis > seen): Each time a source saw this service, and what it answered.
- **Context** (service-redis > context): How critical it is, a protection already in place, or "this is a decoy".
- **Watch out:** Only record a protection that really exists. The priority drops, but the risk doesn't.

**Quiz**

- Does "Query now" send anything to your systems? → No. It asks a search engine about your proven addresses.
- An imported file includes someone else's addresses. What happens to those rows? → They're counted and thrown away.

## 6. Know what to fix first (5 minutes)

How Breakwater decides what comes first, and how to read the reason.

- Video: `media/video/priorities.webm`, captions in English and Spanish.
- Guided simulation: `why`.
- Your turn: `/orgs/saltmarsh-logistics-training/findings/`: Open "VPN or remote-access gateway" and read why it stands where it does.

### 1. Why it stands here (spotlight)

- **Says:** Every finding explains its own priority, like a triage card at a hospital.
- **Its place in the list** (finding-vpn-why > position): Number 2 of 14. The same order appears on every page.
- **Four questions, one score** (finding-vpn-why > breakdown): One row per question: is it under attack anywhere, is it open to the internet, is it easy to automate, and how badly could people be hurt? The points add up to 7.
- **Exposure chain** (finding-vpn-why > chain): An admin panel on the same address makes this worse. Problems that add up rank higher.

### 2. Four priorities (text)

- **Says:** The score sets the priority, and the priority sets the deadline.
- **Immediate** (red): 6 points or more, or under attack, open and high impact. 3 days.
- **Urgent** (amber): 4 or 5 points. 14 days.
- **Planned** (blue): 2 or 3 points. 60 days.
- **Monitor** (gray): 0 or 1 point. No deadline.
- **Tip:** Those are the default deadlines. You can change them in Response targets.

### 3. Two public lists (text)

- **Says:** Every day, Breakwater downloads two free lists that say which flaws attackers use.
- **Under attack now**: KEV, from the US cyber agency, lists flaws attackers are using today. It can add 2 points.
- **Likely soon**: EPSS gives the chance of an attack in the next 30 days. It adds no points: it only sorts findings of the same priority.
- **Tip:** A high EPSS is a forecast, not a sign you were hacked.

### 4. Where the advice comes from (text)

- **Says:** Each kind of service has a plain-language entry: what it is, why it matters and how to fix it.
- **Text:** Entries come in packs: web, email, remote access, databases, cloud, cameras, factory and building systems, and medical devices.
- **Watch out:** Factory, building and medical devices are protected equipment. They're never tested without a planned maintenance window, because a test could crash them.

### 5. Practice: read a priority (sim)


**Quiz**

- What does EPSS change? → The order of findings with the same priority.
- Why are factory, building and medical devices left alone by default? → A test could make them stop working.

## 7. Fix it on time (5 minutes)

Plans, deadlines, and what to do when you can't fix something yet.

- Video: `media/video/fix.webm`, captions in English and Spanish.
- Guided simulation: `accept`.
- Your turn: `/orgs/saltmarsh-logistics-training/findings/?status=overdue`: Open an overdue finding and mark its first step as done. Then look at Response targets.

### 1. Your to-do list (spotlight)

- **Says:** The Findings page lists every problem. Filters show what needs you now.
- **Filters** (findings > filters): Start with Overdue. Waiting for approval needs someone too.
- **Deadline** (findings > deadline): Within target, due soon or overdue, with the date.

### 2. A plan on every finding (spotlight)

- **Says:** Each finding comes with steps in plain words. The first step always closes the opening.
- **What and where** (finding-vpn > head): The priority, the address, the status and the deadline.
- **The steps** (finding-vpn > plan): Mark each step as done. Breakwater keeps a record.
- **Retest and notices** (finding-vpn > actions): Retest this finding checks the fix. Prepare a notice writes to whoever runs the system.
- **Tip:** Close the opening first, then patch. A patch can wait a day; an open door can't.

### 3. Status, deadline and exceptions (spotlight)

- **Says:** Three cards on the right of every finding.
- **Update status** (finding-vpn-aside > status): Report as fixed waits for a retest or monitoring to confirm it.
- **Deadline** (finding-vpn-aside > deadline): From the day it was first seen, plus the days for its priority.
- **Risk acceptance** (finding-vpn-aside > acceptance): Live with a risk for a while: a reason, an end date and a second administrator.
- **Watch out:** If nothing confirms a reported fix by the deadline, the finding opens again.

### 4. Fix it or accept the risk? (compare)

- **Says:** Fixing always comes first. Accepting is a signed, dated exception.
- **Fix it**: The risk is gone. A retest proves it, and it counts as fixed. Best when: Always, starting with Immediate and Urgent.
- **Accept the risk**: A reason, an end date within a year and a second administrator. It never counts as fixed, and it opens again when it ends. Best when: You truly can't fix it yet, for example until a migration ends.

### 5. Practice: accept a risk with two people (sim)


### 6. Response targets (spotlight)

- **Says:** Choose how many days each priority gets. The defaults are 3, 14 and 60.
- **Days per priority** (targets > form): A higher priority never gets more days than a lower one.
- **At the deadline** (targets > rules): It shows as overdue, a retest is scheduled and unconfirmed fixes open again.
- **Tip:** Pick targets your team can meet. If everything is overdue, overdue stops meaning anything.

**Quiz**

- What does "Report as fixed" do? → It waits for a test to confirm the fix.
- Who can approve your request to accept a risk? → Another administrator.

## 8. Tell the right people (3 minutes)

Short, approved messages to whoever can fix a system that isn't yours.

- Video: `media/video/notices.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/notices/new`: Start a notice for the RDP finding, type security@example.com as the recipient, submit it, then approve it as Second admin.

### 1. When the fix isn't yours (text)

- **Says:** Sometimes someone else runs the system: a provider, or an organization you look after. A notice tells them what you saw and what to do.
- **Tip:** Write to an official contact, such as the site's security.txt or the abuse contact in RDAP. Prepare a notice finds it for you.

### 2. Write a notice (spotlight)

- **Says:** Pick the findings and the recipient. Breakwater writes the message from a fixed template.
- **The form** (notice-new > form): The findings, the recipient, where the contact came from and a TLP label that says how far it may be shared.
- **Tip:** The template leaves out attack details on purpose.

### 3. Two people approve every notice (hotspots)

- **Says:** A notice leaves your organization, so a second administrator approves it before it's sent.
- **Approve or send back** (notice-approve > actions): The second administrator approves it, sends it back to draft or cancels it. Then press Send.
- **Timeline** (notice-approve > timeline): Who did what, and when. It closes by itself when the problem is fixed, or after 90 days without an answer.

### 4. Measure what changed (text)

- **Says:** The Metrics page counts results, not effort: how many notices led to a fix, and how fast problems go away.
- **Text:** If your organization opts in, anonymous totals join the public statistics once a month. Small groups are always hidden.
- **Tip:** Accepted risks never count as fixed.

**Quiz**

- Who approves a notice? → An administrator other than the author.
- What does the TLP label tell the recipient? → How widely they may share it.

## 9. Test it safely (5 minutes)

Four careful test levels, signed rules and a stop button.

- Video: `media/video/testing.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/testing/`: Open "Rules and tests" for 192.0.2.0/24 and read the window. Between 08:00 and 18:00 UTC, run a level 2 test and watch the probe log.

### 1. Four levels of testing (compare)

- **Says:** Like checking a door: look at it, knock, try the handle gently, or try the one key you were given. Never break it.
- **0 · Passive**: Public records and imports. Nothing extra is sent. Best when: Always: every scope starts here.
- **1 · Safe active**: Knocks on known ports and reads the greeting. Best when: You want to see which services really answer.
- **2 · Non-intrusive checks**: Read-only requests that confirm a weakness. Best when: You want to confirm findings and retest fixes.
- **3 · Controlled simulation**: One login attempt with a password you supply. Needs a second administrator. Best when: You want to rule out a default password on your own system.
- **Watch out:** Each level is a permission. Sign the lowest one you need.

### 2. The Active testing page (spotlight)

- **Says:** What each scope may do right now, and the button that stops everything.
- **Emergency stop** (testing > stop): Stop all tests now ends every test at once. Nothing is sent until you resume.
- **Level allowed now** (testing > scopes): Level 0 until the rules are signed. Level 3 counts as 2 until a second administrator approves.

### 3. Sign the rules first (spotlight)

- **Says:** The rules of engagement are your written permission to test, like a work permit on a building site.
- **Sign the rules** (rules > sign): The level, a daily time window (UTC), a speed limit and who to call. Any change means signing again.
- **In force** (rules > force): What applies right now, and who can stop the tests.
- **Print and run** (rules > run): Print the rules as your written permission. Run a test only works inside the window.
- **Tip:** Choose hours when someone can press stop.

### 4. A guard checks every connection (text)

- **Says:** Before each connection, the egress guard checks the rules. If anything is off, it refuses and writes down why.
- **Where**: Only addresses in your proven scopes, at the signed level. A provider's shared address only gets web checks.
- **When**: Testing isn't stopped and the window is open.
- **How**: Within the speed limit. Protected equipment needs a maintenance window.
- **Tip:** A refusal isn't an error. It's the guard doing its job, and it's in the probe log.

### 5. Outside the window, nothing is sent (hotspots)

- **Says:** The practice company allows tests from 08:00 to 18:00 UTC. Outside those hours, Breakwater refuses and says why.
- **Allowed now** (level3-approve > meta): The level that applies right now, who signed, and whether level 3 is waiting.
- **Approve level 3** (level3-approve > approve): The other administrator approves it with one click.

**Quiz**

- Which level needs a second administrator? → Level 3.
- Something goes wrong during a test. What do you press? → Stop all tests now, on Active testing.

## 10. Prove it's fixed (3 minutes)

Retest a finding with one click and keep the proof.

- Video: `media/video/proof.webm`, captions in English and Spanish.
- Guided simulation: `retest`.
- Your turn: `/orgs/saltmarsh-logistics-training/findings/`: Between 08:00 and 18:00 UTC, open "Remote Desktop (RDP)" and press Retest this finding.

### 1. From "we fixed it" to proof (spotlight)

- **Says:** A retest checks that one service again. If the problem is gone, the finding is marked Verified fixed.
- **Retest this finding** (retest-fixed > head): Repeats the check that found the problem, within your signed rules.
- **Verified fixed** (retest-fixed > banner): Saved with the date, the level and what the port answered.
- **Tip:** Still there? The retest says Still present, and a reported fix opens again.

### 2. Practice: retest a finding (sim)


### 3. Other ways a fix is confirmed (text)

- **Says:** You don't always have to press Retest.
- **Monitoring**: Problems it found close by themselves once the cause is gone.
- **A full import**: A complete snapshot marks services that are no longer there as fixed.
- **Deadlines**: When a deadline passes, a retest is scheduled for the next allowed time.

**Quiz**

- What does a retest touch? → Only that one service.
- A retest still finds the problem you reported as fixed. What happens? → The finding opens again.

## 11. Show your progress (4 minutes)

The score, a report for management and proof an auditor can check.

- Video: `media/video/report.webm`, captions in English and Spanish.
- Guided simulation: `evidence`.
- Your turn: `/orgs/saltmarsh-logistics-training/reports/`: Download the evidence pack. Then open the Audit log and check that the chain is intact.

### 1. The report for management (spotlight)

- **Says:** One page that shows where you stand and how it's changing. Print it or save it as a PDF.
- **Security score** (report > score): From 0 to 100. Half comes from open findings, the rest from basic checks and alarm drills.
- **Exports** (report > exports): Spreadsheets (CSV), all the data (JSON) and the evidence pack (ZIP).
- **Tip:** Compare a score with its own trend, not with other organizations.

### 2. In the words auditors use (spotlight)

- **Says:** The same evidence, sorted by two checklists auditors know: NIST CSF 2.0 and CIS Controls v8.
- **Gaps and met** (report-frameworks > csf): Each finding, check, retest and drill counts for or against an item.
- **Tip:** This shows evidence. A full assessment still needs people.

### 3. The evidence pack (text)

- **Says:** One ZIP file for your auditor: the report, the evidence for each checklist item and a list of fingerprints.
- **Text:** Every file has a SHA-256 fingerprint. Change one character and the fingerprint no longer matches.

### 4. Practice: check the evidence pack (sim)


### 5. A history nobody can rewrite (spotlight)

- **Says:** Each event in the audit log is linked to the one before it, like the numbered pages of a notebook.
- **Chain intact** (audit > status): If an event is edited, removed or moved, the chain breaks and this page names the first broken event.
- **Tip:** Old events are removed after a while, but a marker stays so the rest still checks.

**Quiz**

- How can an auditor check that no file in the evidence pack changed? → With the SHA-256 fingerprints in the pack.
- Someone deletes an event from the audit log. What shows? → A break in the chain, named on the Audit log page.

## 12. Watch for changes (3 minutes)

A weekly comparison that spots surprises and closes fixed problems by itself.

- Video: `media/video/changes.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/changes/`: Compare with 30 days ago and find which name now points somewhere else.

### 1. What changed since last week (spotlight)

- **Says:** Like before-and-after photos of your shop front: you spot the new door nobody told you about.
- **Each change** (changes > list): What changed in plain words, its first fix and the finding it opened.
- **Compare with** (changes > period): 7, 30 or 90 days ago.
- **Run monitoring now** (changes > run): It also runs every week by itself.
- **Watch out:** See "New name servers" and nobody on your team changed them? Act now.

### 2. Problems that open and close by themselves (text)

- **Says:** Some changes open a finding. When the cause goes away, the finding closes as Verified fixed.
- **Opens**: A new host name, new mail or name servers, a certificate that expires within 30 days, a check that got worse.
- **Closes**: The host is gone, the certificate was renewed, the check passes again.
- **Tip:** A name only counts as gone after two searches in a row miss it.

### 3. The same changes on the overview (spotlight)

- **Says:** Your Monday summary fits on one page.
- **What changed since** (overview-changes > changes): The first five changes, with a link to all of them.
- **Testing** (overview-changes > testing): Whether testing is allowed or stopped, and the last run.

**Quiz**

- Your certificate expires in 12 days. What does Breakwater do? → Opens a finding that closes once you renew it.
- A name is missing from one search. Is it reported as gone? → Not yet: only after two searches in a row miss it.

## 13. Check that the alarms ring (4 minutes)

Harmless drills that check your alarms work, and ready-made rules.

- Video: `media/video/drills.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/drills/`: Launch a synthetic log event for Redis, then press Alert received.

### 1. Detection drills (spotlight)

- **Says:** Like a fire drill: set off a harmless test and time how long the alarm takes.
- **Coverage** (drills > tiles): How many attack techniques your alarms caught in the last 90 days, and how fast.
- **Launch a drill** (drills > launch): Pick a service and a kind of drill. Press Alert received when your alarm rings.
- **Watch out:** Confirm within 24 hours, or the drill counts as missed.

### 2. Two kinds of drill (compare)

- **Says:** Both are harmless. Pick the one that matches how your alarms work.
- **Synthetic log event**: Sends nothing. You get one log line to feed your SIEM. Best when: Your alarms read logs.
- **Benign connection**: One real, harmless connection, checked by the egress guard. Best when: You run a network sensor such as Suricata.

### 3. Ready-made alarm rules (spotlight)

- **Says:** Download rules made for your own addresses, to watch an exposure until it's fixed.
- **Download bundle** (detection > download): Rules for a network sensor (Suricata) and for logs (Sigma).
- **Per service** (detection > table): Which services have rules, and which decoy suits each one.
- **Tip:** Rules watch a problem. Removing the exposure is still the fix.

### 4. Decoys (spotlight)

- **Says:** A decoy is a fake system inside your network. Nobody should touch it, so any visit is a strong alarm.
- **The Decoys page** (decoys > intro): Mark a service as a decoy, import its logs and share who touched it with other teams (STIX).
- **Watch out:** Decoys go inside your network, never on the internet.

**Quiz**

- Which drill sends no traffic at all? → The synthetic log event.
- A drill isn't confirmed within 24 hours. What happens? → It counts as missed.

## 14. Safe by design (3 minutes)

What Breakwater will never do, what runs by itself and your weekly routine.

- Video: `media/video/safe.webm`, captions in English and Spanish.
- Your turn: `/orgs/saltmarsh-logistics-training/testing/scopes/1/rules`: Read section 5 of the printable rules: the limits no signature can change.

### 1. What Breakwater will never do (text)

- **Says:** These limits aren't settings. No signature can change them.
- **Only your scopes**: No searching the internet, a country, a sector or a brand.
- **No harm**: No denial of service, no password guessing (brute force), no attacks and no changes to your systems.
- **Never alone**: Level 3 tests and notices always need a second person.
- **No exposure lists**: No patient data and no public lists of exposed systems.

### 2. What runs by itself (text)

- **Says:** You don't need to press anything. Breakwater keeps its own rhythm.
- **Every hour**: Deadlines are checked.
- **Every 6 hours**: Ownership proofs are checked again.
- **Every day**: Basic checks, the attack lists, the search engine and the score.
- **Every week**: Your attack surface is compared with last week.
- **Tip:** On this computer, the daily jobs run once when Breakwater starts.

### 3. Your weekly routine (text)

- **Says:** Ten minutes a week keeps you ahead.
- **Monday**: Overview: What changed and Fix first. Then Findings › Overdue.
- **After a fix**: Press Retest this finding.
- **Every month**: Print the report and download the evidence pack.
- **Twice a year**: Run drills and review your response targets.
- **Tip:** The Cheat sheet in the top menu puts all of this on one printable page.

**Quiz**

- Can an administrator sign rules that allow password guessing? → No. No signature can change that limit.
- How often does surface monitoring run by itself? → Every week.
