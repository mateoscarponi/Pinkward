# Curriculum

Generated from `content/en/` by `scripts/build_docs.py`; edit the content, not this file.

Every module follows the same rhythm: **show** (a short video and screenshots with numbered
spotlights), **do it together** (a guided simulation that checks each step), **do it alone**
("Try it in Breakwater", a concrete task in the real app) and **check** (two or three
questions, each answer explained). Terms in the glossary are underlined the first time.

## Learning paths

| Path | Minutes | Modules |
|------|---------|---------|
| Quick tour | 5 | Quick tour |
| Full course | 60 | Meet Breakwater, Prove it's yours, See what attackers see, Check the basics, Bring in what others already see, Understand what matters, Fix it, on time, Tell the right people, Test it safely, Prove it's fixed, Show management and auditors, Watch it change, Check that the alarms ring, Safe by design, every week |
| For owners and managers | 30 | Meet Breakwater, Prove it's yours, Understand what matters, Fix it, on time, Prove it's fixed, Show management and auditors, Safe by design, every week |
| For IT people | 50 | Meet Breakwater, Prove it's yours, See what attackers see, Check the basics, Bring in what others already see, Understand what matters, Fix it, on time, Test it safely, Prove it's fixed, Watch it change, Check that the alarms ring |
| For CERTs and providers | 35 | Meet Breakwater, Prove it's yours, Bring in what others already see, Understand what matters, Tell the right people, Show management and auditors, Safe by design, every week |

## Stages of the journey

- **Get to know it**: Meet Breakwater
- **Prove it's yours**: Prove it's yours
- **See what attackers see**: See what attackers see, Check the basics, Bring in what others already see
- **Understand what matters**: Understand what matters
- **Fix it**: Fix it, on time, Tell the right people
- **Prove it's fixed**: Test it safely, Prove it's fixed
- **Show management and auditors**: Show management and auditors
- **Keep it that way**: Watch it change, Check that the alarms ring, Safe by design, every week

## Quick tour (5 minutes)

Breakwater in five minutes: see what attackers see, fix what matters first, prove it's fixed.

- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/`: Open the overview of Saltmarsh Logistics and find the finding at the top of Fix first.

1. Reuses slide `welcome/what`.
2. Reuses slide `ownership/why`.
3. Reuses slide `surface/page`.
4. Reuses slide `priorities/why`.
5. Reuses slide `fix/plan`.
6. Reuses slide `proof/retest`.
7. Reuses slide `report/evidence`.
8. Reuses slide `changes/weekly`.
**Quiz**

- Before Breakwater shows or tests anything about a domain, what must happen? → You prove that you control it.
- What turns "we fixed it" into evidence? → A retest that marks the finding Verified fixed.

## 1. Meet Breakwater (4 minutes)

What it is, the problem it solves, and how to move around the app.

- Video: `media/video/welcome.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/`: Open the overview, read the five tiles, then press "Act as Second admin" and back.

### 1. See what attackers see. Test it safely. Prove it's fixed. (text)

- **Learning goal:** Say in one sentence what Breakwater is for.
- **Analogy:** Think of a building inspector who walks around your building with you, notes every door left open, tells you which ones matter most, and comes back to check that you closed them.
- **The learner:** Read, then press Next.
- **Result:** You know the loop you will repeat: see, fix what matters first, prove it.
- **Typical mistake:** Thinking it is a tool for attacking. It only looks at what you prove is yours, and it cannot break anything.
- **Text:** Most break-ins start with something the internet could reach and should not have: a remote-access gateway with a known flaw, a database without a password, a forgotten administration page.
- **Text:** Breakwater finds that exposure for your own systems, explains each problem in plain words with a plan, and proves when it is gone.

### 2. Your own copy, on this computer (text)

- **Learning goal:** Know what local mode is and why nothing here is real.
- **Analogy:** A flight simulator: the controls are real, the sky is not.
- **The learner:** Keep Breakwater open in another tab while you learn.
- **Result:** Every "Try it in Breakwater" button opens the same screen in your copy.
- **Typical mistake:** Testing your real company in local mode before reading the module on proving ownership.
- **Text:** In local mode, Breakwater runs on this computer only, with no sign-in. The first start creates two practice companies with invented data.
- **Text:** This course uses Saltmarsh Logistics, a fictional transport company. Its addresses are documentation addresses: they exist only in examples, so no real system is ever touched.

### 3. The overview, region by region (spotlight)

- **Learning goal:** Read the overview in thirty seconds.
- **The learner:** Use Next to walk through the five regions.
- **Result:** You can find what is late and what to do first.
- **Typical mistake:** Reading the score before Fix first. The score summarizes; Fix first tells you what to do.
- **The sidebar is the map** (overview > sidebar): Five groups, in the order you work: Exposure (what is out there), Testing, Response (what to do), Reporting. The number next to Findings is how many are open.
- **Five numbers** (overview > tiles): Open findings by priority, how many are past their deadline, the security score, the exposed services and how many scopes are verified.
- **Fix first** (overview > fixfirst): The five most urgent problems, in the order Breakwater recommends. Start every week here.
- **Two shortcuts** (overview > actions): Report opens the printable summary for management; Review findings opens your to-do list.
- **Several organizations** (overview > switcher): A CERT or a provider can look after many organizations. Switch between them here.

### 4. Two people, one computer (hotspots)

- **Learning goal:** Use "Act as" to play the second person in approvals.
- **Analogy:** Like a bank that needs two signatures on a large cheque.
- **The learner:** Tap each pulsing dot.
- **Result:** You know where the switch is and what it does.
- **Typical mistake:** Approving your own request: Breakwater refuses it, even locally.
- **Text:** Some decisions are safer with two people: approving a notice, allowing level 3 tests, accepting a risk. Locally there are two administrators, "Local admin" and "Second admin".
- **Act as Second admin** (overview > actas): Switches who you are. The page reloads with "You are now Second admin."
- **Security score** (overview > score): A number from 0 to 100 that mixes exposure, basic checks and detection.

### 5. Who can do what (compare)

- **Learning goal:** Choose the right role for each person.
- **The learner:** Compare the three roles.
- **Result:** You can tell the operator which role each colleague needs.
- **Typical mistake:** Making everyone an administrator. Approvals only mean something if few people can give them.
- **Viewer**: Reads everything of the organization. Risk: Cannot act, even on urgent findings. When: Managers and auditors who only need to see.
- **Analyst**: Imports data, runs checks, edits plans, drafts notices, asks to accept risks. Risk: Cannot approve or start active tests. When: The person doing the day-to-day work.
- **Administrator**: Manages scopes, signs testing rules, approves, starts tests. Risk: Two-person rules still apply to their own requests. When: At least two trusted people per organization.

**Quiz**

- Why does Breakwater have two local administrators? → So one person can play the second approver for notices, level 3 and risk acceptance.
- Where do you start a normal week? → Overview › Fix first.

## 2. Prove it's yours (5 minutes)

Scopes, the four ways to prove control, candidates and the scope lock.

- Video: `media/video/ownership.webm`, captions in English and Spanish.
- Guided simulation: `verify`.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/scopes/`: Open example.com, choose "DNS TXT record" and press Create challenge. Read the record, but do not press Check now.

### 1. First, prove it's yours (text)

- **Learning goal:** Explain why ownership comes before anything else.
- **Analogy:** Verifying a scope is like showing the deed of your house before anyone checks the locks.
- **The learner:** Read, then press Next.
- **Result:** You understand why the Scopes page comes first.
- **Typical mistake:** Adding a range "just in case". Only claim what you can prove.
- **Text:** A scope is a network or a domain your organization controls. Breakwater collects, shows and tests data only for scopes with a valid proof.
- **Text:** Anything else is discarded before it is stored. That protects other people, and it protects you from testing something that is not yours.

### 2. The Scopes page (spotlight)

- **Learning goal:** Add a scope and read its status.
- **The learner:** Walk through the two regions.
- **Result:** You can add a scope; it starts as Not verified.
- **Typical mistake:** Expecting data right after adding a scope. Nothing appears until it is verified.
- **Your scopes** (scopes > table): Each network or domain with its status: Verified, Not verified, Renewal needed or Lapsed, and until when the proof is valid.
- **Add a scope** (scopes > add): Choose Network (CIDR) for an address block or Domain for a name such as plant.example.org. Administrators only.

### 3. Four ways to prove control (compare)

- **Learning goal:** Pick the proof method that fits who you can ask.
- **The learner:** Compare the four cards.
- **Result:** You know which method to ask for.
- **Typical mistake:** Approving an attestation without checking. A wrong attestation would send tests to someone else's systems.
- **DNS TXT record**: One record at your DNS provider; verified in minutes; discovery then starts by itself. Risk: You need someone who can edit DNS. When: Every domain you control. The usual choice.
- **HTTPS file**: A small text file on your web site. Risk: Only proves the web site's domain; the site must serve HTTPS. When: Your web team is reachable and your DNS team is not.
- **Reverse DNS record**: Proves an address block, which port tests need. Risk: Your internet provider must have delegated reverse DNS to you. When: Networks you own, from a /20 to a single address.
- **Attestation**: A staff member checks outside the platform (an ISP ticket, a CERT mandate) and approves. Valid a year. Risk: Needs a second person, and it is a human judgement: it must be checked carefully. When: CERTs and providers acting for an organization, or when no record can be published.

### 4. A DNS challenge (spotlight)

- **Learning goal:** Publish a DNS TXT record correctly.
- **The learner:** Read the three regions.
- **Result:** You know what to send your DNS provider.
- **Typical mistake:** Publishing the value at the domain itself instead of at _exposure-ownership.
- **The record to publish** (scope-dns > record): Copy the value exposure-ownership=… and publish it as a TXT record at the name shown, _exposure-ownership.example.com. The challenge expires after seven days.
- **Check now** (scope-dns > check): After publishing, press Check now. Breakwater looks the record up; when it matches, the scope is verified for 90 days and is re-checked by itself before it expires.
- **Start another proof** (scope-dns > start): You can add a second proof at any time, for example an attestation as a backup.

### 5. Practice: verify a domain (sim)

- **Learning goal:** Complete a DNS proof from start to finish.
- **The learner:** Follow the steps; each one is checked before you move on.
- **Result:** example.com shows as Verified, and discovery starts.
- **Typical mistake:** Pressing Check now before the record is published: it just fails and tells you why.

### 6. Candidates and the scope lock (hotspots)

- **Learning goal:** Decide what to do with names that are found but not verified.
- **The learner:** Tap each pulsing dot.
- **Result:** You can tell your systems from your providers'.
- **Typical mistake:** Verifying a provider's network to "see more". You would be claiming someone else's systems.
- **Text:** Discovery can find names outside your verified scopes, such as a status page at a provider. They wait as candidates: listed, never checked or tested.
- **To verify** (surface-candidates > candidates): Each candidate comes with the scope that would promote it, and a Verify button.
- **Recent discoveries** (surface-candidates > runs): When each discovery ran and what it found.

### 7. When a proof runs out (text)

- **Learning goal:** Know what happens when ownership is no longer proven.
- **Analogy:** A parking permit: when it expires, you lose the space until you renew it.
- **The learner:** Read, then take the quiz.
- **Result:** A "Renewal needed" badge no longer surprises you.
- **Typical mistake:** Ignoring the warning: the data disappear the day after.
- **Text:** Automatic proofs are re-checked before they expire. An attestation warns during its last 30 days, on the scope and on the overview.
- **Text:** If a proof lapses, the scope's data are hidden and nothing new is collected or tested until it is verified again. Every lapse is written to the audit log.

**Quiz**

- Your web team can upload a file but nobody can edit DNS. Which proof fits? → HTTPS file.
- Discovery found a name at a hosting provider. What happens to it? → It waits as a candidate and is never tested until you prove it is yours.
- What does the scope lock do with a row about someone else's address in an imported file? → Discards it before storing anything and only counts it.

## 3. See what attackers see (4 minutes)

Discovery from public records: certificate logs, DNS with SPF, and RDAP.

- Video: `media/video/surface.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/inventory/surface/`: Find which address vpn.example.com points to, and which name is waiting to be verified.

### 1. Your attack surface (spotlight)

- **Learning goal:** Read the list of names and addresses found from your domain.
- **Analogy:** Like looking up your own business in the phone book, the land registry and the post office, and writing down every listing.
- **The learner:** Walk through the two regions.
- **Result:** You see the names an attacker can find in a few minutes.
- **Typical mistake:** Thinking "nothing was scanned" means nothing is exposed. Public records are the attacker's first step.
- **Text:** Your attack surface is everything of yours the internet can reach. Breakwater builds the list from public records only: nothing on this page was scanned.
- **Confirmed** (surface > confirmed): Names and addresses inside a verified scope: the domain, mail servers, host names from certificates and the addresses they point to.
- **Discover again now** (surface > discover): Discovery runs by itself when a domain is first verified and every week. This button runs it now.

### 2. Where the names come from (compare)

- **Learning goal:** Explain each public source in one sentence.
- **The learner:** Compare the three sources.
- **Result:** You can answer "how did Breakwater find this?"
- **Typical mistake:** Deleting DNS records of a provider you still use because they "look unknown". Check first.
- **Certificate logs**: Every HTTPS certificate is published in public logs, so they list the names you use. Risk: They show names, not whether a server is still running. When: Shown as "Found as: Certificate".
- **DNS and SPF**: Mail and name servers, aliases, addresses, and who may send mail as you (your SPF policy). Risk: Mail providers in SPF are third parties: listed, never tested. When: "Mail server", "Address", "Alias target".
- **RDAP**: The public registry of who holds each address block. Risk: It only suggests which block to verify; it proves nothing. When: The Address blocks section.

### 3. Exposed services (spotlight)

- **Learning goal:** Find the list of services the internet can reach.
- **The learner:** Read the table.
- **Result:** You know where services come from: imports, the search engine and tests.
- **Typical mistake:** Expecting discovery to fill this list. Discovery finds names; services come from data and tests (next modules).
- **Services** (services > table): Each endpoint (address, port and protocol), what kind of service it is according to the knowledge base, the device and when it was last seen. Open one to see what each source reported.

**Quiz**

- Does the Attack surface page scan your systems? → No, it reads public records only.
- Your SPF lists a mail-sending company. What does Breakwater do with it? → Lists it under Mail providers and never tests it.

## 4. Check the basics (4 minutes)

Mail authentication, encryption, web headers, security.txt, DNSSEC and dangling aliases.

- Video: `media/video/posture.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/posture/`: Find the only failing check and read its first fix.

### 1. The posture page (spotlight)

- **Learning goal:** Read a check and its first fix.
- **The learner:** Walk through the three regions.
- **Result:** You can hand the first fixes to IT or to your web provider.
- **Typical mistake:** Treating "Needs attention" as fine. It is the most common weak spot.
- **Score and counts** (posture > tiles): The posture score is the share of checks passed; a warning counts half. Then how many fail, need attention and pass.
- **One row per check** (posture > table): What was checked, the result, what it means in plain words, the first fix and the framework it belongs to.
- **Run checks now** (posture > run): Checks run every day by themselves. Run them now after you change a setting.

### 2. The checks, in plain words (text)

- **Learning goal:** Know what each check protects.
- **Analogy:** Like the checklist of a car inspection: lights, brakes, tyres. Boring, and the cause of most accidents.
- **The learner:** Hover or tap the underlined words.
- **Result:** You can explain each check to a colleague.
- **Typical mistake:** Moving DMARC straight to reject before checking that your own mail passes.
- **Text:** Mail: SPF says who may send mail for you, DKIM signs it, DMARC tells receivers what to do with forgeries, and MTA-STS keeps mail to you encrypted.
- **Text:** Web: TLS versions and certificates, HTTP security headers, and security.txt, the file that tells people how to report a problem.
- **Text:** DNS: DNSSEC signs your answers, and the dangling-alias check finds names that point to something that no longer exists, which someone else could claim (subdomain takeover).

### 3. Five possible results (compare)

- **Learning goal:** Know what to do with each result.
- **The learner:** Compare the results.
- **Result:** You can order the posture work.
- **Typical mistake:** Ignoring "Could not check": it usually hides a real problem.
- **Pass**: Nothing to do. Risk: It can get worse later; monitoring tells you. When: Green.
- **Needs attention**: Works, but weaker than recommended. Risk: Counts half in the score. When: Plan it this month.
- **Fail**: Comes with a first fix. Risk: A real gap, such as a certificate about to expire. When: Fix this week.
- **Information / Could not check**: Optional items, or a check that could not run. Risk: "Could not check" still gives a fix: often the site does not load over HTTPS. When: Read, then run again.

**Quiz**

- Which record tells receivers what to do with forged mail in your name? → DMARC.
- How is the posture score calculated? → Share of checks passed, warnings counting half.

## 5. Bring in what others already see (5 minutes)

Imports from reports and your inventory, and the search-engine connector.

- Video: `media/video/data.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/inventory/imports/`: Press Query now and read how many services were not in your inventory.

### 1. Imports (spotlight)

- **Learning goal:** Import a report without storing anyone else's data.
- **The learner:** Walk through the two regions.
- **Result:** You know where reports go.
- **Typical mistake:** Ticking "complete snapshot" on a partial file: services missing from it would be marked as fixed.
- **Upload a file** (imports > upload): A report from Shadowserver, a non-profit that scans the internet and tells network owners what it sees, or your own inventory as a CSV. Tick "complete snapshot" if the file lists everything: missing services are then marked resolved.
- **What the internet sees** (imports > shodan): The search-engine connector. Next slide.

### 2. The scope lock at work (text)

- **Learning goal:** Read an import summary.
- **Analogy:** A mail room that opens only the letters addressed to you and shreds the rest unread.
- **The learner:** Read, then press Next.
- **Result:** You trust that only your data are stored.
- **Typical mistake:** Worrying about a high "Outside scope" count. It means the lock did its job.
- **Text:** After each import, a summary shows rows read, kept, discarded because they were outside your verified scopes, invalid, and the findings opened, reopened and resolved.
- **Text:** Discarded rows are never stored, only counted. A mixed or malicious file cannot be used to keep other people's data.

### 3. What the internet sees, without sending a packet (hotspots)

- **Learning goal:** Use the search-engine connector safely.
- **Analogy:** Asking the neighbours what they can see of your house from the street, instead of walking around it yourself.
- **The learner:** Tap the pulsing dot.
- **Result:** You know the connector cannot be used to look at anyone else.
- **Typical mistake:** Putting the API key in the database or a shared file. It lives only in the environment (the .env file on this computer).
- **Text:** Shodan is a search engine that has already scanned the internet. Asking it about your addresses sends nothing to your systems: you see yourself the way an attacker does.
- **Query now** (imports > shodan): Breakwater asks about one address at a time, only addresses of your verified scopes, never a search. It runs every day by itself.

### 4. Tell Breakwater what only you know (spotlight)

- **Learning goal:** Change a priority with facts.
- **The learner:** Walk through the two regions.
- **Result:** Priorities reflect what the service is worth to you.
- **Typical mistake:** Marking something "controlled" without a real control: the priority drops and the risk stays.
- **What the internet saw** (service-redis > seen): Every observation of this service: when, which source, and a short excerpt of what it answered.
- **Context** (service-redis > context): Criticality (this Redis holds customer sessions: High), a compensating control such as an address allowlist, or "this is a decoy". Saving re-prioritises the findings.

**Quiz**

- Does "Query now" send anything to your systems? → No. It asks a search engine about one verified address at a time.
- A service appears only in the search engine. What does Breakwater open? → A "Not in your inventory" finding.

## 6. Understand what matters (6 minutes)

Knowledge packs, CISA KEV, FIRST EPSS, points per input and exposure chains.

- Video: `media/video/priorities.webm`, captions in English and Spanish.
- Guided simulation: `why`.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/findings/`: Open "VPN or remote-access gateway" and read why it stands where it does.

### 1. Why it stands here (spotlight)

- **Learning goal:** Explain a finding's priority with its own numbers.
- **Analogy:** A hospital triage card: each sign adds points, and the card says which ones.
- **The learner:** Walk through the three regions.
- **Result:** You can defend the order of your to-do list.
- **Typical mistake:** Arguing with the priority without changing the facts. Change the context (module 5) if the facts are wrong.
- **Its place in the list** (finding-vpn-why > position): Number 2 of 14: by priority, then by the chance of exploitation, then by score, then the oldest first. The same order everywhere.
- **Points per input** (finding-vpn-why > breakdown): Four inputs add up to a score from 0 to 7: is it exploited (0–2), is it open to the internet (0–1), can abuse be automated (0–1), and the human impact (0–3). Here the flaw is in KEV, so exploitation is worth 2.
- **Exposure chain** (finding-vpn-why > chain): The same address also exposes an administration panel. Together they are worse than each alone, so a rule would raise it; it is already Immediate.

### 2. Four priorities (compare)

- **Learning goal:** Know what each priority asks of you.
- **The learner:** Compare the four priorities.
- **Result:** You can tell a manager what "Urgent" means.
- **Typical mistake:** Fixing Planned items first because they are easy, while an Immediate waits.
- **Immediate**: 6 points or more, or actively exploited, open and high impact. Risk: Being attacked now, somewhere. When: 3 days by default.
- **Urgent**: 4 or 5 points. Risk: Easy to abuse. When: 14 days.
- **Planned**: 2 or 3 points, or exploited elsewhere but low here. Risk: Real, not pressing. When: 60 days.
- **Monitor**: 0 or 1 point. Risk: Keep an eye on it. When: No deadline unless you set one.

### 3. Two public lists behind the priorities (text)

- **Learning goal:** Explain KEV and EPSS without jargon.
- **Analogy:** KEV is the police list of burglars active in your area; EPSS is the weather forecast for burglaries.
- **The learner:** Hover the underlined terms.
- **Result:** You know where the word "exploited" comes from.
- **Typical mistake:** Reading a high EPSS as "we were hacked". It is a probability, not an event.
- **Text:** KEV is the catalog of the US cyber agency (CISA) of flaws that attackers are using right now. A flaw in KEV makes exploitation "active": up to two more points.
- **Text:** EPSS, published by FIRST, is the chance that a flaw will be exploited in the next 30 days. It never adds points: it only orders findings that share a priority.
- **Text:** Both are downloaded every day. The Findings page warns if one is more than three days old.

### 4. Knowledge packs (text)

- **Learning goal:** Know where the plain-language explanations come from.
- **Analogy:** A field guide written by the people who operate each kind of machine.
- **The learner:** Read, then press Next.
- **Result:** You trust the plan on each finding.
- **Typical mistake:** Assuming a camera or a thermostat "is not IT". Attackers do not care.
- **Text:** Every kind of service has an entry in the knowledge base: what it is, why its exposure matters, how to fix it (removing the exposure always comes first), what an attacker could do and public references.
- **Text:** Entries are grouped in packs: web, email, remote access, data stores, cloud, cameras, industrial and building systems, and medical equipment.
- **Text:** Industrial, building and medical equipment is protected equipment: it stays passive unless you plan a maintenance window, because a scan can crash a controller or a medical device.

### 5. Practice: read why a finding is critical (sim)

- **Learning goal:** Find each input of a priority on the page.
- **The learner:** Answer each question by clicking the right place.
- **Result:** You read a breakdown without help.
- **Typical mistake:** Confusing the score (out of 7) with the security score (out of 100).

**Quiz**

- What does EPSS change? → The order among findings with the same priority.
- Remote access next to a building controller on the same address. What happens? → An exposure chain raises the priority one level.
- Why do factory, building and medical devices stay passive by default? → A test could crash them.

## 7. Fix it, on time (6 minutes)

Plans, response targets, deadlines, accepting a risk with two people, reopening.

- Video: `media/video/fix.webm`, captions in English and Spanish.
- Guided simulation: `accept`.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/findings/?status=overdue`: Open an overdue finding, mark its first step as done, then look at Response targets.

### 1. Your to-do list (spotlight)

- **Learning goal:** Filter findings by what needs action.
- **The learner:** Walk through the regions.
- **Result:** You know what is late.
- **Typical mistake:** Only looking at Open. Waiting for approval needs someone too.
- **Filters** (findings > filters): Open, Overdue, Due soon, Waiting for approval, Accepted and Resolved. Overdue is the place to start.
- **Deadline** (findings > deadline): Within target, due soon (the last quarter of the time) or overdue, with the date.

### 2. The plan on each finding (spotlight)

- **Learning goal:** Work through a plan.
- **The learner:** Walk through the regions.
- **Result:** You can follow a plan step by step.
- **Typical mistake:** Jumping to "patch it" while the service stays open to the internet. Close it first.
- **What, where, how late** (finding-vpn > head): Priority, the address, the status and the deadline.
- **Steps in plain language** (finding-vpn > plan): Ordered: removing the exposure always comes first. Mark each step as done; it is recorded.
- **Retest and notices** (finding-vpn > actions): Retest this finding proves the fix (module 10). Prepare a notice writes to whoever is responsible (module 8).

### 3. Status, deadline and acceptance (spotlight)

- **Learning goal:** Use the three cards on the side.
- **The learner:** Walk through the regions.
- **Result:** You know what each card does.
- **Typical mistake:** Reporting as fixed and forgetting it: if nothing confirms it by the deadline, it reopens.
- **Update status** (finding-vpn-aside > status): Report as fixed moves it to "awaiting confirmation": a retest, a snapshot or monitoring must confirm it. Administrators can reopen.
- **Deadline** (finding-vpn-aside > deadline): Counted from when it was first seen, or last reopened, plus the target for its priority.
- **Risk acceptance** (finding-vpn-aside > acceptance): Live with a risk for a while: a reason, an end date and a second administrator.

### 4. Fix it or accept the risk? (compare)

- **Learning goal:** Choose deliberately between fixing and accepting.
- **Analogy:** Accepting a risk is like signing a waiver: allowed, written down, dated and countersigned.
- **The learner:** Compare the two choices.
- **Result:** You can justify the choice to an auditor.
- **Typical mistake:** Accepting without an end date in mind. Breakwater requires one.
- **Fix it**: The risk is gone; a retest proves it and counts in the metrics as fixed. Risk: Takes work, sometimes a vendor or a budget. When: Always the first choice, especially for Immediate and Urgent.
- **Accept the risk**: A written, dated decision: a reason (at least 20 characters), an end date (at most a year), approved by a second administrator. No deadline runs meanwhile. Risk: The exposure stays. It never counts as fixed, and it reopens by itself the day after the end date, with a retest. When: You truly cannot fix it yet, for example until a migration ends.

### 5. Practice: accept a risk with two people (sim)

- **Learning goal:** Ask for an acceptance and approve it as the second administrator.
- **The learner:** Follow the steps; each one is checked.
- **Result:** The finding shows "Accepted until …".
- **Typical mistake:** Trying to approve your own request.

### 6. Response targets (spotlight)

- **Learning goal:** Set how many days each priority gets.
- **The learner:** Walk through the regions.
- **Result:** Deadlines match what your organization can do.
- **Typical mistake:** Setting targets you never meet. Overdue everywhere stops meaning anything.
- **Days per priority** (targets > form): 3, 14 and 60 days by default, the timelines CISA asks of US agencies. A higher priority never gets more time than a lower one.
- **What happens at a deadline** (targets > rules): It shows as overdue, a retest is scheduled, an unconfirmed fix goes back to open, and an ended acceptance reopens.

**Quiz**

- What does "Report as fixed" do? → Moves it to awaiting confirmation until a retest, snapshot or monitoring confirms it.
- Who can approve your request to accept a risk? → Another administrator.
- What happens the day after an acceptance ends? → The finding reopens with a new deadline and a retest.

## 8. Tell the right people (4 minutes)

Authoritative contacts, a fixed template, two-person approval and outcomes.

- Video: `media/video/notices.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/notices/new`: Create a draft for the RDP finding to security@example.com (entered manually), submit it, and approve it as Second admin.

### 1. Why notices exist (text)

- **Learning goal:** Know when to send a notice.
- **Analogy:** Like telling a neighbour their window is open: you say what you saw, why it matters and what to do, and nothing else.
- **The learner:** Read, then press Next.
- **Result:** You know who notices are for.
- **Typical mistake:** Writing to a generic address you guessed. Prefer an authoritative contact.
- **Text:** Sometimes the system is not yours to fix: a provider runs it, or, for a CERT, it belongs to an organization you look after.
- **Text:** A notice is a short, specific message to the person responsible, from an authoritative contact: the security.txt of the site, or the abuse contact of the address block in RDAP.

### 2. A new notice (spotlight)

- **Learning goal:** Fill in a notice.
- **The learner:** Read the region.
- **Result:** You can draft a notice.
- **Typical mistake:** Pasting technical details that would help an attacker. The template leaves them out on purpose.
- **The form** (notice-new > form): Choose the findings, the recipient and where the contact came from, and the TLP label that says how far it may be shared. The message comes from a fixed template: who writes and why, what was seen, why it matters, the first steps, how to confirm the fix. Never attack details.

### 3. Two people approve every notice (hotspots)

- **Learning goal:** Move a notice from draft to sent.
- **The learner:** Tap each pulsing dot.
- **Result:** You know every state of a notice.
- **Typical mistake:** Sending without a second look. Approval exists because a notice leaves your organization.
- **Text:** Draft → Waiting for approval → Approved → Sent → Acknowledged → Closed. A different administrator approves; you can send it back to draft or cancel before sending.
- **Approve or send back** (notice-approve > actions): Seen as the second administrator: approve, send back to draft, or cancel.
- **Timeline** (notice-approve > timeline): Who did each step and when.

### 4. Measuring the outcome (text)

- **Learning goal:** Read what happened to notices and fixes.
- **Analogy:** A clinic counting how many patients got better, not how many letters it sent.
- **The learner:** Read, then take the quiz.
- **Result:** You can report outcomes, not activity.
- **Typical mistake:** Counting accepted risks as progress.
- **Text:** The Metrics page counts notices by channel (sent, acknowledged, remediated), and how fast exposure goes away: fixed, accepted (never counted as fixed), fixed within target, within 30 and 90 days.
- **Text:** If your organization opts in, anonymous totals by country, sector and category join the public statistics, monthly. Any group smaller than ten findings or three organizations is hidden.

**Quiz**

- Who approves a notice? → An administrator other than the author.
- What does the TLP label tell the recipient? → How widely they may share the message.

## 9. Test it safely (7 minutes)

Levels 0–3, signed rules of engagement, the egress guard, protected equipment and the emergency stop.

- Video: `media/video/testing.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/testing/`: Open "Rules and tests" for 192.0.2.0/24 and read the window. Between 08:00 and 18:00 UTC, run a test at level 2 and watch the probe log.

### 1. Four levels of testing (compare)

- **Learning goal:** Choose the level a scope needs.
- **Analogy:** Checking a door: look at it (0), knock (1), turn the handle gently (2), try the one key you were given (3). Never break it.
- **The learner:** Compare the four levels.
- **Result:** You can sign the level you need and no more.
- **Typical mistake:** Signing level 3 "just in case". Each level is a permission.
- **0 · Passive**: Imports, public records and posture checks. Nothing extra is sent. Risk: Cannot confirm a weakness or prove a fix with a test. When: Every scope starts here.
- **1 · Safe active**: A connection to known service ports, a banner read, a TLS handshake, one web request. Risk: Visible in your logs; harmless. When: To see which services really answer.
- **2 · Non-intrusive checks**: Read-only requests that confirm a weakness without changing anything. Risk: Still read-only; can trigger alerts. When: To confirm findings and retest fixes.
- **3 · Controlled simulation**: One login attempt with a credential you supply, and one request to the usual administration-panel locations. Risk: Needs a second administrator; never a list of passwords. When: To rule out a known default password on your own system.

### 2. Active testing (spotlight)

- **Learning goal:** Read what each scope is allowed to do now.
- **The learner:** Walk through the regions.
- **Result:** You know where the stop button is.
- **Typical mistake:** Looking for a stop button inside a test. It is here, for the whole organization.
- **Emergency stop** (testing > stop): Stop all tests now ends every running test at once; nothing is sent until you resume.
- **Signed level and level allowed now** (testing > scopes): A scope is at level 0 until its rules are signed; level 3 counts as 2 until a second administrator approves.
- **What each level does** (testing > levels): The same table as the previous slide, always one click away.

### 3. Rules of engagement (spotlight)

- **Learning goal:** Sign rules that protect you.
- **Analogy:** A work permit on a construction site: what, where, when, who is in charge, and the limits.
- **The learner:** Walk through the regions.
- **Result:** You can sign rules a lawyer would recognise.
- **Typical mistake:** Leaving the window empty. Pick hours when someone can press stop.
- **Sign the rules** (rules > sign): The level, what may be tested and who to call, a daily window in UTC, a maximum rate, and any exception for protected equipment with a maintenance window. Changing anything signs again.
- **In force** (rules > force): What applies now: level, window, rate and the contact who can stop the tests.
- **Printable document and Run a test** (rules > run): Print the rules as your written authorization. Run a test uses the level allowed now, only inside the window.

### 4. The egress guard (text)

- **Learning goal:** Explain why a test cannot leave your scope.
- **Analogy:** A security guard at the only door out, who checks every parcel against the signed list before it leaves.
- **The learner:** Read, then press Next.
- **Result:** You can explain to IT why tests are safe.
- **Typical mistake:** Thinking a refused probe is an error. It is the guard doing its job, and it is logged.
- **Text:** Before every single connection, the egress guard checks: testing is not stopped; the address is public; a host name still points to that address; the address is inside a verified scope allowed at this level; the window is open; protected equipment has a maintenance window; the rate is respected.
- **Text:** Every decision, including refusals, is written to the probe log first. A provider's shared address only gets web checks on your verified names; port tests need the address block itself verified.

### 5. Outside the window, nothing is sent (hotspots)

- **Learning goal:** Recognise the window and level 3 messages.
- **The learner:** Tap each pulsing dot.
- **Result:** A refusal no longer looks like a bug.
- **Typical mistake:** Changing the window to test at night without telling whoever must be on call.
- **Text:** The training company's rules allow tests from 08:00 to 18:00 UTC. Outside that window, Breakwater refuses to start and says why.
- **Allowed now** (level3-approve > meta): The level that applies right now, who signed, and whether level 3 is waiting.
- **Approve level 3** (level3-approve > approve): Seen by the other administrator: one click to approve level 3.

**Quiz**

- Which level needs a second administrator? → Level 3.
- A building controller sits in a scope signed at level 2, with no maintenance window. What does a test do to it? → Nothing: the guard refuses, and the refusal is logged.
- Something goes wrong during a test. What do you press? → Stop all tests now, on Active testing.

## 10. Prove it's fixed (3 minutes)

One-click retests, Verified fixed, and how monitoring confirms changes.

- Video: `media/video/proof.webm`, captions in English and Spanish.
- Guided simulation: `retest`.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/findings/`: Between 08:00 and 18:00 UTC, open "Remote Desktop (RDP)" and press Retest this finding.

### 1. Retest: from promise to evidence (spotlight)

- **Learning goal:** Use a retest to close a finding with evidence.
- **Analogy:** Like the inspector coming back to try the door you said you locked.
- **The learner:** Walk through the regions.
- **Result:** "Fixed" means a test said so.
- **Typical mistake:** Retesting before the change is live: it says Still present, honestly.
- **Retest this finding** (retest-fixed > head): Connects to that one service, at the level your rules allow, and repeats the check that confirmed the issue.
- **Verified fixed** (retest-fixed > banner): If the issue is gone, the finding is resolved with the date, the level and what the port answered. If not: Still present, and a reported fix goes back to open.

### 2. Practice: retest a finding (sim)

- **Learning goal:** Run a retest and read the result.
- **The learner:** Follow the steps.
- **Result:** The finding shows Verified fixed.
- **Typical mistake:** Expecting a retest outside the testing window: it is refused and says why.

### 3. Other ways a fix is confirmed (text)

- **Learning goal:** Know every source of confirmation.
- **Analogy:** Several witnesses can confirm the door is locked; Breakwater writes down which one did.
- **The learner:** Read, then take the quiz.
- **Result:** You know when to retest and when to wait.
- **Typical mistake:** Waiting for a retest on a scope without signed rules: it says no retest can be scheduled.
- **Text:** A finding opened by monitoring (a certificate, a check that got worse) is confirmed by the next monitoring run: it closes as verified fixed when the cause is gone.
- **Text:** A complete snapshot import marks missing services as resolved. When a deadline passes, Breakwater schedules a retest at the next moment your rules allow, or tells you why it cannot.

**Quiz**

- What does a retest touch? → Only that one service, through the egress guard.
- A retest still finds the problem on a finding you reported fixed. What happens? → It goes back to open.

## 11. Show management and auditors (6 minutes)

Score and trend, the executive report, NIST CSF 2.0 and CIS v8, exports, evidence pack and the audit chain.

- Video: `media/video/report.webm`, captions in English and Spanish.
- Guided simulation: `evidence`.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/reports/`: Download the evidence pack, then open the Audit log and read whether the chain is intact.

### 1. The executive report (spotlight)

- **Learning goal:** Print a report for management.
- **The learner:** Walk through the regions.
- **Result:** You can hand a one-page summary to a manager.
- **Typical mistake:** Comparing scores of different organizations. Compare a score with its own trend.
- **Score and its parts** (report > score): 0 to 100: exposure (weight 50), basic checks (30) and detection (20). Exposure starts at 100 and loses 25 points per open Immediate finding, 10 per Urgent, 3 per Planned, 1 per Monitor.
- **Exports and the evidence pack** (report > exports): Findings and checks as spreadsheets (CSV), the full report as JSON, and the evidence pack as a ZIP. Print the page to save it as PDF.

### 2. Frameworks auditors know (spotlight)

- **Learning goal:** Read the NIST CSF 2.0 and CIS Controls v8 view.
- **The learner:** Read the region.
- **Result:** You can talk to an auditor in their terms.
- **Typical mistake:** Calling it a full assessment. It shows evidence; an assessment needs people.
- **Gaps and met, per outcome** (report-frameworks > csf): Each finding, check, retest, drill and signed rule is evidence for or against an outcome of NIST CSF 2.0 and a control of CIS Controls v8. Recover has no automated evidence, and the report says so.

### 3. The evidence pack (text)

- **Learning goal:** Know what is inside the ZIP and why it can be trusted.
- **Analogy:** A sealed envelope with a list of its contents, each item stamped.
- **The learner:** Read, then try the practice.
- **Result:** You can hand an auditor one file.
- **Typical mistake:** Editing the report after downloading it. The fingerprints will show.
- **Text:** One ZIP with the report (HTML and JSON), the two CSV files, one file per framework outcome with the evidence for and against it, the audit chain's verification, a manifest with the SHA-256 fingerprint of every file, and a SHA256SUMS file anyone can check.
- **Text:** If a single character of a file changes, its fingerprint no longer matches.

### 4. Practice: download and check the evidence pack (sim)

- **Learning goal:** Download the pack and check one fingerprint.
- **The learner:** Follow the steps.
- **Result:** You see why a changed file is detected.
- **Typical mistake:** Checking only that the ZIP opens. Check the fingerprints.

### 5. A log nobody can quietly rewrite (spotlight)

- **Learning goal:** Read the audit log's verdict.
- **Analogy:** A notebook with numbered pages where each page repeats a code from the previous one: tearing out a page shows.
- **The learner:** Read the region.
- **Result:** You can show an auditor that the history was not changed.
- **Typical mistake:** Expecting old events forever. The retention purge removes old ones and leaves an anchor, so the rest still checks.
- **Chain intact** (audit > status): Every event carries the fingerprint of the one before it, per organization. An edited, deleted or reordered event breaks the chain, and this page names the first broken event. The head fingerprint also travels in every evidence pack.

**Quiz**

- What lets an auditor check that no file of the evidence pack changed? → The SHA-256 fingerprints in the manifest and SHA256SUMS.
- Someone deletes an event from the audit log. What shows? → A gap in the chain, named on the Audit log page.

## 12. Watch it change (4 minutes)

Dated photos, the weekly comparison and findings that open and close by themselves.

- Video: `media/video/changes.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/changes/`: Compare with 30 days and find which name changed where it points.

### 1. What changed since last week (spotlight)

- **Learning goal:** Review the week's changes in two minutes.
- **Analogy:** Before-and-after photos of your shop front: you notice the new door nobody told you about.
- **The learner:** Walk through the regions.
- **Result:** You catch surprises early.
- **Typical mistake:** Ignoring "New name servers". If you did not make that change, act now.
- **Each change** (changes > list): A label (new host, DNS change, certificate, got worse, fixed, candidate), what changed in plain words, its first fix, and the finding it opened.
- **Compare with** (changes > period): 7, 30 or 90 days ago.
- **Run monitoring now** (changes > run): Monitoring runs every week by itself: discovery, then the checks, then the comparison.

### 2. Findings that open and close by themselves (text)

- **Learning goal:** Know which changes become findings.
- **Analogy:** A smoke alarm that also tells you when the smoke has cleared.
- **The learner:** Read, then press Next.
- **Result:** You trust the changes list.
- **Typical mistake:** Closing monitoring findings by hand. Fix the cause; they close themselves.
- **Text:** A new host name, new name or mail servers, a certificate that expires within 30 days, and a check that got worse open a finding, with the usual priorities. Names outside your verified scopes stay candidates.
- **Text:** When the cause is gone (the host disappeared, the certificate was renewed, the check passes again) the finding closes as verified fixed. If it comes back, the finding reopens.
- **Text:** So that one failed lookup never reports half your surface as gone, a name counts as gone only after two discoveries in a row miss it.

### 3. The same changes on the overview (spotlight)

- **Learning goal:** Use the overview as the weekly summary.
- **The learner:** Walk through the regions.
- **Result:** One page covers your Monday review.
- **Typical mistake:** Only reading the score. Changes explain why it moved.
- **What changed since** (overview-changes > changes): The first five changes, with a link to all of them.
- **Testing** (overview-changes > testing): Whether testing is allowed or stopped, and the last run.

**Quiz**

- Your certificate expires in 12 days. What does Breakwater do? → Opens a Planned finding that closes by itself once it is renewed.
- A name is missing from one discovery. Is it reported as gone? → Not yet: only after two discoveries in a row miss it.

## 13. Check that the alarms ring (5 minutes)

Detection drills, coverage by technique, Suricata and Sigma rules, decoys and STIX.

- Video: `media/video/drills.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/drills/`: Launch a synthetic log event for Redis, then press Alert received.

### 1. Detection drills (spotlight)

- **Learning goal:** Run a drill and read coverage.
- **Analogy:** A fire drill: you set off a harmless test and time how long it takes for the alarm to ring.
- **The learner:** Walk through the regions.
- **Result:** You can prove your alarms work.
- **Typical mistake:** Never confirming a drill. After 24 hours it counts as missed.
- **Coverage** (drills > tiles): The share of attacker techniques with a detected drill in the last 90 days, how many are covered, and the median time to detect.
- **Launch a drill** (drills > launch): For each exposed service with a rule: a synthetic log event (no traffic: one log line to feed your system) or a benign connection (one marker line through the egress guard).

### 2. Synthetic log line or benign connection? (compare)

- **Learning goal:** Pick the drill mode.
- **The learner:** Compare the two modes.
- **Result:** You know which drill to run.
- **Typical mistake:** Running drills on a scope without signed rules: both modes need level 1.
- **Synthetic log event**: Sends nothing. You get one firewall log line with a token to inject into your SIEM. Risk: Tests your rules, not your sensors. When: Analysts; no network sensor.
- **Benign connection**: One real connection with a marker line, through the egress guard. Risk: Administrators only; protected equipment only gets an empty connection. When: You run a network sensor such as Suricata.

### 3. Rules while the exposure is still there (spotlight)

- **Learning goal:** Download detection rules for your own ranges.
- **The learner:** Walk through the regions.
- **Result:** Your security team gets rules made for your addresses.
- **Typical mistake:** Treating rules as the fix.
- **Download bundle** (detection > download): Suricata rules for a network sensor, Sigma rules for firewall logs, and the address groups of your verified scopes.
- **Per service** (detection > table): Which services have rules and which decoy template suits them. Rules watch an exposure; removing it is still the fix.

### 4. Decoys and shared indicators (hotspots)

- **Learning goal:** Know what a decoy is for.
- **The learner:** Tap the pulsing dot.
- **Result:** You know how decoys feed your defence.
- **Typical mistake:** Putting a decoy on the internet. Decoys go inside.
- **Text:** A decoy is a fake system placed inside your network. Nobody has a reason to touch it, so any interaction is a strong alert.
- **Decoys page** (decoys > intro): Mark a service as a decoy on its page, import the decoy's logs, and share the addresses that touched it as a STIX bundle with a TLP label.

**Quiz**

- Which drill sends no traffic at all? → The synthetic log event.
- A drill is not confirmed in 24 hours. What happens? → It counts as missed, and a late alert never turns it into a detection.

## 14. Safe by design, every week (4 minutes)

What Breakwater will never do, the jobs that run by themselves, and your weekly routine.

- Video: `media/video/safe.webm`, captions in English and Spanish.
- Try it in Breakwater: `/orgs/saltmarsh-logistics-training/testing/scopes/1/rules`: Read section 5 of the printable rules: the limits that no signature can change.

### 1. What Breakwater will never do (text)

- **Learning goal:** List the hard limits.
- **Analogy:** A locksmith's code: open only your own doors, never force one, and always with a witness for the delicate ones.
- **The learner:** Read, then press Next.
- **Result:** You can reassure a manager, a lawyer or a provider.
- **Typical mistake:** Asking for a "stronger" test. Breakwater confirms risk without causing harm; that is the point.
- **Text:** Nothing outside a verified scope, ever. No searching the whole internet, a country, a sector or a vendor. No denial of service, no brute force, no exploits, no changes to the tested system. No patient data, no public lists of exposed systems.
- **Text:** Level 3 tests and notices to others always need a second person. These limits are not settings: no signature can change them.

### 2. What runs by itself (text)

- **Learning goal:** Know the automatic rhythm.
- **Analogy:** The building's night watch: rounds happen whether or not you remember.
- **The learner:** Read, then press Next.
- **Result:** You know what you do not have to do.
- **Typical mistake:** Running every job by hand. Use the buttons only after a change.
- **Text:** Every hour: deadlines are enforced and unconfirmed drills expire. Every six hours: ownership proofs are re-checked. Every day: posture checks, KEV and EPSS, notice outcomes, the search engine, the score history and the retention purges. Every week: surface monitoring.
- **Text:** Locally, the daily jobs run once when Breakwater starts.

### 3. Your weekly routine (text)

- **Learning goal:** Leave with a habit.
- **Analogy:** Like brushing your teeth: short, regular, and much cheaper than the dentist.
- **The learner:** Print the cheat sheet from the menu.
- **Result:** You have a routine that keeps you safe.
- **Typical mistake:** Doing a big clean-up once a year. Exposure changes every week.
- **Text:** Monday: Overview › What changed and Fix first. Then Findings › Overdue: move each one forward, or accept it with a reason and a date.
- **Text:** When you fix something: retest it. Once a month: print the report and download the evidence pack. Twice a year: run drills and review your response targets.

**Quiz**

- Can an administrator sign rules that allow brute force? → No. It is a hard limit no signature changes.
- How often does surface monitoring run by itself? → Every week.
