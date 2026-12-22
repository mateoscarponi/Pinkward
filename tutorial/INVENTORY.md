# Inventory of Pinkward

Every screen, action and concept of the platform, taken from the code (all `urls.py`, views,
templates, the sidebar in `core/navigation.py`, management commands, the beat schedule in
`config/settings.py`, `knowledge/*.yaml`, `docs/` including the ADRs, `README.md`, `ETHICS.md` and
`examples/`) and then confirmed by walking a throwaway copy of the app, page by page and button by
button, with the Saltmarsh Logistics training organization.

This is the checklist the tutorial is measured against: `COVERAGE.md` maps every ID below to the
module, slide or video that teaches it.

## How to read an entry

Each entry has a stable ID (for example `SC-3`) and answers six questions:

| Field | Meaning |
|-------|---------|
| **Where** | URL (`<org>` is the organization's slug, for example `saltmarsh-logistics-training`) and place in the menu or header |
| **What it does** | The behaviour, in plain words |
| **Why it matters** | One sentence for someone who is not technical |
| **When to use it** | The moment in a normal week when it is useful |
| **Decision it enables** | What the person can decide after using it |
| **Depends on** | What must exist first |

`States and messages` lists empty states, badges, warnings and errors seen in the app.

The menu of an organization (`core/navigation.py`) has a top part and five groups. Each group has
its own colour (`docs/colors.md`), always next to its name, and the tutorial gives each module the
colour of its group:

| Group | Colour | Items |
|-------|--------|-------|
| (top) | none | Home, Consultants and Help programs (members only), Signing in, Passes for programs |
| What is exposed | blue | My domains and networks, Find my networks, What the internet sees, What changed, Cloud accounts, Vendor access, Open services, Upload data |
| Your name and keys | gray | Look-alike domains, What AI assistants say, Your web pages, Mail in your name, Package names, Keys left in code, Leaked passwords |
| Safety checks | amber | Security settings, Certificates, Safe tests, Ask before touching, Alarm drills, Call back to check |
| Fix it | red | Problems to fix (with the number of open problems), Attack paths, Ransomware doors, Remediation assistant, Tickets and chat, Reports from outside, Warnings sent, Alarm rules, Traps for attackers |
| Prove it | green | Summary report, Receipts of fixes, Insurance and questionnaires, Activity record, Numbers over time |

Screens were renamed in plain words; their addresses did not change. Old names, for readers of
older documents: Overview → Home, Scopes → My domains and networks, Attack surface → What the
internet sees, Changes → What changed, Services → Open services, Imports → Upload data, Posture →
Security settings, Active testing → Safe tests, Detection drills → Alarm drills, Findings →
Problems to fix, Notices → Warnings sent, Detection rules → Alarm rules, Decoys → Traps for
attackers, Report → Summary report, Audit log → Activity record, Metrics → Numbers over time,
posture score → Security score.

---

## 1. Getting started (GS)

### GS-1 What Pinkward is
- **Where:** the whole platform; motto on the landing page: "See what attackers see, test it
  safely, fix it and prove it's fixed".
- **What it does:** attack-surface management and owner-authorized security testing for any
  organization: it finds what the internet can reach of the organization's own systems, checks
  and tests it safely, explains each problem in plain language with a plan, tracks deadlines, and
  proves the fix with a retest and an evidence pack.
- **Why it matters:** most breaches start with something reachable from the internet that should
  not have been, such as a remote-access gateway with a known flaw or a database without a password.
- **When to use it:** continuously; the weekly rhythm is "look at what changed, fix what matters
  first, prove it".
- **Decision it enables:** where to spend the next hour of security work.
- **Depends on:** nothing.

### GS-2 The problem it solves
- **Where:** `README.md` (recent incidents), `docs/impact.md`, the landing page.
- **What it does:** frames the threat: forgotten services, exposed controllers and administration
  pages are found by attackers in search engines; small organizations rarely have the staff to watch
  them.
- **Why it matters:** the tutorial must make the reader care before showing buttons.
- **When to use it:** first minute of the tour.
- **Decision it enables:** whether the organization needs this at all.
- **Depends on:** nothing.

### GS-3 Local mode
- **Where:** `python manage.py runlocal` → `http://localhost:8765/`; `LOCAL_MODE=true` in a
  development `.env`; `core/local_mode.py`.
- **What it does:** serves the whole platform to this computer only, without signing in, as a local
  administrator. The first run creates the database, two local administrators, a local consultant and
  both training scenarios; background jobs (tests, discovery, monitoring) and the periodic jobs run inside the
  server. Refused outside development, for any host name but this computer's, and for requests
  that do not come from this computer.
- **Why it matters:** anyone can try every feature in a browser in one step, with no account and no
  risk to real systems.
- **When to use it:** to learn, to demo, or as a single-person installation on one computer.
- **Decision it enables:** try before deploying for a team.
- **Depends on:** Python and the project's virtual environment.
- **States and messages:** "Set LOCAL_MODE=true in .env first (DJANGO_ENV=development only)."; "Local
  mode listens on this computer only, for example 127.0.0.1."; "Local mode answers requests from this
  computer only."; interrupted jobs are marked "Interrupted: the local server stopped before it
  ended."

### GS-4 The three local people and "Act as…"
- **Where:** header, right side: a green pill with the current name ("Local admin", "Second admin"
  or "Consultant") and one button for each of the other two, for example **Act as Second admin**
  and **Act as Consultant**; `POST /local/switch`.
- **What it does:** switches the session between `local-admin`, `local-admin-2` and
  `local-consultant`. None has a password. The page reloads with "You are now Second admin." Pages
  that need a second person say so: "In local mode, use "Act as Second admin" at the top to approve
  it." Acting as the consultant opens the Portfolio (CN-3) and shows only what the organizations
  granted.
- **Why it matters:** some decisions are safer with two people (approving a warning or a takedown
  request, level 3 tests, accepting a risk, attestations); on one computer the switch plays the
  second person, and the consultant shows what an outside helper sees.
- **When to use it:** right after asking for an approval, to approve it as the other
  administrator; to see the platform as a consultant does.
- **Decision it enables:** completing two-person workflows alone while learning.
- **Depends on:** local mode (GS-3).

### GS-5 The header
- **Where:** every page.
- **What it does:** the logo goes back to the organization list; the organization switcher (a menu
  with the person's organizations, those a consultant was let into, and "All organizations");
  **Tutorial** (opens this tutorial at the lesson of the current screen); **Portfolio**
  (consultants); **Public statistics**; **Attestations** (staff only); **Admin** (superusers only);
  the local-mode pill and "Act as…" (GS-4), or **Sign out** outside local mode; a "Skip to content"
  link for keyboard users.
- **Why it matters:** it is how you move between organizations and reach the instance-wide pages.
- **When to use it:** when you manage more than one organization, or as an operator.
- **Decision it enables:** which organization to work on.
- **Depends on:** being a member of an organization.

### GS-6 The menu
- **Where:** left side of every organization page (table above); on small screens it stacks above
  the content.
- **What it does:** groups the screens by what people do: see what is exposed (blue), look after
  their name and keys (gray), run safety checks (amber), fix it (red), prove it (green). Each group heading and the marker of the current
  screen take the group's colour, always next to its name; Problems to fix shows the number of open
  problems. A consultant does not see Consultants or Help programs.
- **Why it matters:** it is the map of the product; the tutorial follows the same order and
  colours.
- **When to use it:** always.
- **Decision it enables:** where to go next.
- **Depends on:** an organization.

### GS-7 Organizations list
- **Where:** `/orgs/` (logo, or "All organizations").
- **What it does:** one tile per organization with kind and sector, open findings, verified scopes
  and your role; a card "New here? Take the 5-minute tour" opens the tutorial.
- **Why it matters:** a CERT or a provider can look after several organizations from one place.
- **When to use it:** at the start of a session.
- **Decision it enables:** which organization needs attention.
- **Depends on:** memberships.
- **States and messages:** "You are not a member of any organization yet. Ask an administrator of
  this instance to add you."

### GS-8 Home
- **Where:** `/orgs/<org>/` · menu › Home.
- **What it does:** the one-page summary: buttons **Summary report** and **See problems to fix**;
  tiles Problems to fix (by how urgent), Late ("Not fixed in time"), Security score (How hidden ·
  Settings · Alarms), Doors open to the internet (addresses found, how many to confirm) and
  Confirmed as yours (verified scopes, proofs waiting); **Fix these first** (the five most urgent
  problems); **What changed since** (last week's changes, up to five, each with its first fix);
  **Safe tests** (whether tests are allowed, and the last one); **Your data** (last upload, last
  look). On a training organization, a card "New here? Take the 5-minute tour" opens the tutorial.
- **Why it matters:** in thirty seconds it says how exposed you are, what is late and what to do
  first.
- **When to use it:** every morning or every Monday.
- **Decision it enables:** what to fix first and whether anything changed that you did not expect.
- **Depends on:** verified scopes and data.
- **States and messages:** "Proof of ownership needs attention" (scope lapsing or lapsed); the
  checklist "Get started in three steps" (add your website address, prove it is yours, see what the
  internet can see) until done; "No photo of your surface yet…" with **Take the first photo now**;
  "No test has run yet."; for a consultant, "You are: a consultant · Read and work until …".

### GS-9 Roles
- **Where:** organization tile and Home ("You are: Administrator"); `orgs/models.py`.
- **What it does:** viewer (read), analyst (import, edit plans, draft notices, run checks and
  synthetic drills), administrator (manage scopes, sign rules, approve, start tests). A consultant
  from outside gets a grant instead of a role: Read only (like a viewer) or Read and work (like an
  analyst), never administrator (CN). Accounts are created by the operator; there is no
  self-service sign-up.
- **Why it matters:** the right people can act, and approvals mean something.
- **When to use it:** when setting up a team.
- **Decision it enables:** who may do what.
- **Depends on:** an operator (OP-5).

### GS-10 Error and limit pages
- **Where:** `templates/403.html`, `404.html`, `429.html`; sign-in page `/accounts/login/` outside
  local mode.
- **What it does:** 404 for pages of organizations you do not belong to (they look as if they do
  not exist); 403 for actions above your role; 429 after too many sign-in attempts.
- **Why it matters:** a non-member cannot even learn that an organization exists.
- **When to use it:** never on purpose.
- **Decision it enables:** none.
- **Depends on:** nothing.

## 2. Organizations and training scenarios (OR)

### OR-1 Organization, kind and sector
- **Where:** organization tile, Home meta line; created by the operator (Admin).
- **What it does:** an organization is a tenant. Kind: asset owner or operator, CERT / CSIRT,
  research or education. Sector (water, energy, health care, chemical, fuel, transportation, food,
  manufacturing, buildings, government, education, other) feeds the human-impact estimate:
  life-safety sectors raise it one level.
- **Why it matters:** the same exposure is more urgent at a water utility than at a bakery.
- **When to use it:** once, at setup.
- **Decision it enables:** how priorities weigh human impact.
- **Depends on:** nothing.

### OR-2 Training organizations (`Organization.is_training`)
- **Where:** organizations whose name ends in "(training)".
- **What it does:** discovery, posture checks, look-alike checks, network searches, the check of
  the whole network, cloud reads, contact lookups, DMARC reports and ticket deliveries answer from
  recordings (each app's `training.py`), never from the internet; deadlines run but no
  retest is scheduled automatically ("Training data: no retest is scheduled. Use Retest to try
  one.").
- **Why it matters:** you can press every button and nothing real is touched.
- **When to use it:** learning, demos, this tutorial.
- **Decision it enables:** none; it is a safe sandbox.
- **Depends on:** `load_training_data` (OR-3) or local mode.

### OR-3 `manage.py load_training_data`
- **Where:** command line: `python manage.py load_training_data --username <user> [--scenario
  logistics|water] [--name …] [--history]`.
- **What it does:** creates a training organization on documentation addresses (RFC 5737) and
  `example.com`; refuses to run where documentation ranges are not allowed (never in production).
- **Why it matters:** the same data the landing page shows, on your own computer.
- **When to use it:** on a development instance without local mode.
- **Decision it enables:** none.
- **Depends on:** an existing user.

### OR-4 Saltmarsh Logistics (training)
- **Where:** `/orgs/saltmarsh-logistics-training/`.
- **What it does:** a fictional transport company: verified scopes `192.0.2.0/24`,
  `198.51.100.0/24` and `example.com`; discovered names (`www`, `vpn`, `mx`, `shop`, `files`,
  `status`); exposed services from its inventory and reports (an SSL VPN with CVE-2024-21762 in CISA KEV,
  Redis, Remote Desktop, POP3, Telnet that is already fixed, two directory listings), plus two that
  only the check of the whole network found (remote screen access and a code server: "Not in your
  inventory"); rules of engagement
  signed at level 2 for the office network, every day 08:00–18:00 UTC; a week of surface monitoring
  (`--history`) with look-alike domains on `.test` names, one recorded AWS account, four vendors,
  DMARC reports, two ticket integrations (GitHub Issues and Slack; nothing leaves), assistant drafts
  and a training consultant (Tidewater Advisory) with a Read and work grant.
- **Why it matters:** every module of the tutorial uses it.
- **When to use it:** throughout the tutorial.
- **Decision it enables:** none.
- **Depends on:** OR-3 or local mode.
- **States and messages:** outside 08:00–18:00 UTC, "The testing window is closed now. The rules
  allow tests from 08:00 to 18:00 UTC." and runs end "Refused" with "outside the testing window".

### OR-5 Riverside Water Utility (training) (`--scenario water`)
- **Where:** `/orgs/riverside-water-utility-training/`.
- **What it does:** a water utility with industrial devices from two Shadowserver-style snapshots
  (tank gauge, Telnet, Siemens S7 PLC, IP camera, BACnet controller); the first snapshot includes a
  row outside the scopes and an invalid row to show the scope lock; no domain scope, so its Home
  shows the three-step onboarding checklist and the empty states.
- **Why it matters:** shows industrial and building equipment, protected packs and empty states.
- **When to use it:** modules on knowledge packs and protected equipment.
- **Decision it enables:** none.
- **Depends on:** OR-3 or local mode.

## 3. My domains and networks: proving they are yours (SC)

### SC-1 My domains and networks, and "Add scope"
- **Where:** `/orgs/<org>/scopes/` · What is exposed › My domains and networks; form
  `POST /scopes/new` (**Add scope**).
- **What it does:** lists networks (CIDR) and domains with status (Verified, Not verified, Renewal
  needed, Lapsed) and "Valid until". Administrators add a scope: type (Network (CIDR) or Domain),
  value ("For example 203.0.113.0/24 or plant.example.org.") and an optional description.
- **Why it matters:** Pinkward only collects, shows and tests what you have proven you control.
- **When to use it:** first thing, and whenever the organization gets a new domain or address block.
- **Decision it enables:** what Pinkward may look at and test.
- **Depends on:** administrator role.
- **States and messages:** "No scopes yet."; "Scope … added. Now prove that you control it."

### SC-2 Scope detail and proofs of control
- **Where:** `/orgs/<org>/scopes/<id>/`.
- **What it does:** shows the scope, its badge ("Verified until …" or "Not verified") and every
  proof with its status (Pending, Verified, Expired, Revoked…). **Start a proof**: choose a method,
  optional note for the reviewer, **Create challenge**. Pending proofs show the exact instructions
  and "Challenge expires … UTC" (7 days). **Check now** runs the automated check; **Revoke** ends a
  proof. For a verified domain: **See the attack surface of …**.
- **Why it matters:** it is the deed check before anyone looks at the locks.
- **When to use it:** after adding a scope, and when a renewal warning appears.
- **Decision it enables:** which proof method fits who you can ask.
- **Depends on:** SC-1.
- **States and messages:** "Challenge created. Follow the instructions below."; "Proof revoked.";
  "Last check: …" errors; "No proofs yet."

### SC-3 DNS TXT record (domains)
- **What it does:** publish `exposure-ownership=<token>` at `_exposure-ownership.<domain>`. Only the
  domain's DNS operator can do it.
- **Why it matters:** the easiest proof for most organizations: one record at the DNS provider.
- **When to use it:** for every domain you control.
- **Decision it enables:** domain verified in minutes; discovery starts by itself (DI-6).
- **Depends on:** access to the DNS provider (or someone who has it).

### SC-4 HTTPS file (domains)
- **What it does:** serve a plain-text file at
  `https://<domain>/.well-known/exposure-ownership/<challenge-id>` containing the token.
- **Why it matters:** an alternative when DNS is managed by someone else but you run the web site.
- **When to use it:** web team available, DNS team not.
- **Decision it enables:** same as SC-3.
- **Depends on:** control of the HTTPS site.

### SC-5 Reverse DNS TXT record (networks)
- **What it does:** publish the TXT record at the reverse-DNS name of each /24 in the network
  (IPv4 /20 to /32, IPv6 /48 to /128). Reverse zones are delegated to the address holder.
- **Why it matters:** proves an address block is yours, which port tests need (AV-8).
- **When to use it:** when your provider delegates reverse DNS to you.
- **Decision it enables:** port tests on that block.
- **Depends on:** reverse-DNS delegation.

### SC-6 Attestation by a staff member
- **Where:** request on the scope page; decision at `/staff/attestations/` (header › Attestations).
- **What it does:** a staff member other than the requester confirms, outside the platform, that the
  organization controls the scope (for example a CERT mandate or an ISP ticket), writes a
  justification and approves or rejects. Valid 365 days (automated proofs 90). Size limits: IPv4
  /16 or smaller, IPv6 /32 or smaller.
- **Why it matters:** covers what records cannot prove, with an accountable human decision.
- **When to use it:** CERTs and providers acting for an organization, or when no record can be
  published.
- **Decision it enables:** verification without technical access.
- **Depends on:** a second person with staff rights (in local mode, "Act as Second admin").
- **States and messages:** "Waiting for a staff member of this instance to review the request.";
  "Approve a request only after confirming, outside this platform, that the organization controls
  the scope. You cannot decide on requests you made yourself."; "No pending requests."; "Attested
  …"; "Rejected the request for …"; "Choose a decision and explain it."

### SC-7 Renewal and lapse
- **Where:** scope list badges, scope page message, Home "Proof of ownership needs attention".
- **What it does:** automated proofs are re-checked automatically before they expire (every six
  hours, job `scopes.refresh_ownership_proofs`); an attestation warns in its last 30 days. When a
  proof lapses, the scope's data are hidden and nothing new is collected or tested until a new proof
  is verified; every lapse is audited.
- **Why it matters:** ownership can change; Pinkward stops when it is no longer sure.
- **When to use it:** when the warning appears.
- **Decision it enables:** renew now or let the scope go.
- **Depends on:** SC-2.

### SC-8 Scope lock
- **Where:** every import, test and report upload (`inventory/scope_lock.py`); visible as "Outside
  scope (discarded)" on Upload data and "Not your domains" on Mail in your name.
- **What it does:** keeps a row only if its address is inside an active network scope or its host
  name inside an active domain scope; everything else is discarded before storage and only counted.
- **Why it matters:** a mixed or malicious file can never be used to store other people's data.
- **When to use it:** automatic.
- **Decision it enables:** trust that only your data are stored.
- **Depends on:** verified scopes.

### SC-9 Candidates waiting for verification
- **Where:** What the internet sees › "To verify"; Home tile "… to confirm".
- **What it does:** names and addresses found from your domain but outside your verified scopes
  (for example a hosting provider or a status page) wait as candidates, with a one-click
  **Verify <scope>** that adds the scope that would promote them. They are never checked or tested.
- **Why it matters:** you see the whole picture without Pinkward touching anything that might be
  someone else's.
- **When to use it:** after each discovery.
- **Decision it enables:** "is this mine?" — verify it, or leave it as a third party.
- **Depends on:** discovery (DI).

### SC-10 Registry record and reverse DNS (networks)
- **Where:** Find my networks › **Check and add** (NW-3).
- **What it does:** proves a block without publishing anything: the registry names the
  organization, and reverse DNS of its addresses leads back to its verified domains (at least 2 of
  up to 16, none elsewhere). Renewed at expiry like the other automated proofs.
- **Why it matters:** many organizations cannot publish a TXT record in their reverse zone, but
  their addresses already carry their names.
- **Depends on:** a verified domain; a block that is not a shared provider's.

## 4. What the internet sees: discovery (DI)

### DI-1 What the internet sees page
- **Where:** `/orgs/<org>/inventory/surface/` · What is exposed › What the internet sees.
- **What it does:** "Every website name, mail server and internet address we found that belongs to
  you. We only looked at public records; nothing was scanned." Sections: Confirmed (type, name, found as, points to, last
  seen), To verify (SC-9), Address blocks, Mail providers, Latest searches; **Discover again
  now** with a domain picker; "How discovery works".
- **Why it matters:** this is what an attacker can learn about you from public records.
- **When to use it:** after verifying a domain, and to check last week's discovery.
- **Decision it enables:** which names should not exist, which belong to providers.
- **Depends on:** a verified domain.
- **States and messages:** "Discovering … This page updates by itself."; "Discovery of … started.
  Results appear here when it ends."; "Discovery of … is already running."; "Add your domain and
  prove you control it with one DNS TXT record. Discovery then starts by itself."; "Nothing
  confirmed yet."; "Nothing to verify."; "No address blocks yet."; run status Done / Running / Did
  not finish.

### DI-2 Certificate transparency
- **What it does:** reads public certificate logs (crt.sh) for host names under the domain that
  appeared in unexpired certificates (up to 500 names; wildcards and names outside the domain
  dropped). "Found as: Certificate".
- **Why it matters:** every HTTPS certificate is published; attackers read these logs too.
- **Depends on:** DI-1.

### DI-3 DNS, including the SPF policy
- **What it does:** mail (MX) and name (NS) servers, aliases (CNAME) and addresses (A, AAAA) of
  each name (200 names resolved per run); the SPF record's hosts and ranges allowed to send mail;
  hosts outside the domain become "Mail providers" ("They are third parties: listed, never tested").
- **Why it matters:** shows where each name really points, and who may send mail as you.
- **Depends on:** DI-1.

### DI-4 RDAP
- **What it does:** asks the public registry who holds each address block (network, holder name
  and handle; 25 lookups per run). "Address blocks" groups your addresses by block and offers to
  verify a block when a proof can cover it; otherwise "Too large to verify as one block: verify your
  own addresses instead."
- **Why it matters:** port tests need the address block itself verified.
- **Depends on:** DI-1.

### DI-5 Kinds of names: confirmed, candidate, mail provider
- **What it does:** Domain, Mail domain, Host name, IP address; "Found as" Your domain, Mail server,
  Certificate, Address, Alias target.
- **Why it matters:** the tutorial's glossary explains each.

### DI-6 Discovery starts by itself, and weekly
- **What it does:** the first time a domain becomes verified, discovery is queued automatically;
  monitoring repeats it every week (MO-4).
- **Why it matters:** "from domain to surface in minutes", no extra click.

## 5. What changed: monitoring (MO)

### MO-1 Dated photos
- **Where:** What changed › Photos table (taken, after, names, checks, changes).
- **What it does:** after every discovery and posture run, Pinkward keeps a photo of what it saw:
  names and where they point, mail and name servers, certificate expiry dates, every check result.
  Photos are kept 180 days (`SURFACE_SNAPSHOT_RETENTION_DAYS`), the latest always.
- **Why it matters:** two photos compared show what changed, like before-and-after pictures.
- **Depends on:** discovery or posture checks.

### MO-2 What changed page and "What changed since"
- **Where:** `/orgs/<org>/changes/` · What is exposed › What changed; compare with **7 / 30 / 90
  days**; Home shows the first five.
- **What it does:** lists each change with a label (New host, DNS change, Certificate, Got worse,
  Fixed, Candidate, New name servers, Mail servers…), the subject, a plain-language text and a
  **First fix**; links to the finding it opened. "How monitoring works" explains the rules.
- **Why it matters:** surprises are the earliest sign of a mistake or an attack.
- **When to use it:** weekly, and after any infrastructure change.
- **Decision it enables:** "did we do this?" — if not, act now.
- **States and messages:** "This is the first photo of your surface… Changes appear from the next
  one."; "Nothing changed since …"; "No monitoring run yet. The first weekly run starts by itself."

### MO-3 Findings that open and close by themselves
- **What it does:** a new host name (Monitor), new name servers or replaced mail servers (Urgent),
  a certificate expiring within 30 days (Planned), a check that got worse (priority per check; a
  dangling alias is Urgent) open findings with the usual model; they close as "verified fixed" when
  the cause is gone (host gone, certificate renewed, check passes again); a cause that returns
  reopens them. Names outside verified scopes stay candidates. A name counts as gone only after two
  discoveries in a row miss it. The first photo is a baseline: verifying a domain never reports it
  as new.
- **Why it matters:** the important changes enter the same to-do list as everything else.

### MO-4 Monitoring runs and "Run monitoring now"
- **Where:** What changed › Monitoring runs; button **Run monitoring now** (analysts).
- **What it does:** discovery of every verified domain, then the posture checks, look-alike
  domains (LA) and Find my networks (NW), then the comparison; weekly job `monitoring.run_scheduled_monitoring`; statuses Done, Done with errors,
  Running, Did not finish; "By: Weekly schedule" or the person.
- **States and messages:** "Monitoring started: … Changes appear here when it ends."; "Monitoring
  is already running."; "Verify a domain first: monitoring starts from your verified domains."

### MO-5 Certificates about to expire
- **What it does:** "The certificate expires on …, in N days." with "Renew it before …, and automate
  renewal (for example with ACME)."; a TLS check that fails only for its date is reported once, as
  the certificate.

## 6. Security settings (PO)

### PO-1 Security settings page
- **Where:** `/orgs/<org>/posture/` · Safety checks › Security settings; **Run checks now**
  (analysts).
- **What it does:** tiles Settings score, Wrong (Fail), Could be better (Warning) and All good
  (Pass); one table per domain and host name: What we checked, Result, What it means (with Source
  link), What to do, Standard (NIST CSF 2.0 and CIS v8). Runs every day (`posture.run_scheduled_checks`) and on demand. Reads only what the
  domain already publishes.
- **Why it matters:** the basics every company needs, each with its first fix.
- **When to use it:** weekly; after changing mail or web settings.
- **Decision it enables:** which quick wins to give to IT or the web provider.
- **Depends on:** confirmed domains and host names (discovery).
- **States and messages:** results Pass, Needs attention (warning, counts half), Fail, Information,
  Could not check (error; still gets a first fix); "Checks finished: N failing, N need attention, N
  passing."; "No checks yet. Discover your attack surface first…"

### PO-2 The checks
| Check | Plain meaning | Applies to |
|-------|---------------|------------|
| SPF | who may send mail for the domain | domain |
| DKIM | outgoing mail is signed (informational: keys can only be guessed by selector) | domain |
| DMARC | what receivers do with forged mail (`p=none` only monitors) | domain |
| MTA-STS | mail delivered to you cannot be downgraded to unencrypted | domain |
| BIMI | brand logo in inboxes (informational, needs DMARC enforcement) | domain |
| DNSSEC | DNS answers are signed | domain |
| TLS | versions, cipher suites and certificate (TLS 1.0/1.1, broken or weak suites, expiry) | host name |
| HTTP security headers | HSTS, CSP, nosniff, Referrer-Policy, frame protection | host name |
| security.txt | how to report a problem (Contact, Expires) | host name |
| Dangling DNS alias | an alias pointing to something that no longer exists (subdomain takeover) | host name |

### PO-3 Settings score
- **What it does:** share of checks passed (a warning counts half; information and errors are not
  counted); only confirmed assets in a scope that is still verified count.

### PO-4 Certificates
- **Where:** `/orgs/<org>/posture/certificates` · Safety checks › Certificates.
- **What it does:** every current certificate for the verified names, from public logs and from what
  the servers show: who issued it, when it ends, a guess of how it is renewed and what to do; and
  how the longest life of a new certificate shrinks until 2029.
- **Why it matters:** an ended certificate turns visitors away.
- **Decision it enables:** which renewal to automate first.
- **Depends on:** a verified domain.

## 7. Mail in your name (ML)

### ML-1 Mail in your name page
- **Where:** `/orgs/<org>/mail/` · Safety checks › Mail in your name.
- **What it does:** explains in plain words that anyone can write your domain in the "From" line,
  and how SPF, DKIM and DMARC let mail providers check it. Per verified domain: Policy now, Where
  you are ("Step 3 of 6: Fix your own senders"), Last 14 days (messages and how many pass), Needs
  attention ("Forged mail delivered", "1 of yours failing", "2 to decide") and Last report;
  **Upload** report files; Reports mailbox; Recent report imports.
- **Why it matters:** the daily DMARC reports are the only place that shows who sends mail in your
  name, including forgers.
- **When to use it:** weekly, while moving the domain to a policy that stops forged mail.
- **Decision it enables:** when it is safe to publish the next, stricter DMARC record.
- **Depends on:** a verified domain whose DMARC record asks for reports (its `rua` tag).
- **States and messages:** "We never change your DNS: you publish the record."; Reports mailbox
  "Off" until the operator connects it.

### ML-2 Reports in: upload or mailbox
- **What it does:** XML, `.gz` or `.zip` files, up to 20 at a time and 5 MB each, read safely (no
  outside references, a fixed limit on how far a compressed file may grow). Only reports about
  verified domains are kept; the rest are counted as "Not your domains" and dropped. An hourly job
  reads a mailbox over IMAP when the operator sets `DMARC_IMAP_HOST`, `DMARC_IMAP_USER` and
  `DMARC_IMAP_PASSWORD`. Reports hold sending addresses, so they are kept 180 days and shown only
  to members. Nothing a report lists is ever contacted or looked up.

### ML-3 Senders: yours, forwarded, not recognized, not yours
- **Where:** domain page (`/orgs/<org>/mail/domains/<id>/`).
- **What it does:** every report row is grouped into a sender (one of your servers, a service that
  signs with your domain or with its own, or an address nobody knows). A known mail service is
  named, but it counts as yours only when you say so. States over the last 14 days: passing (98 %
  or more of its mail passes DMARC), forwarded, yours and failing, not recognized, not yours. A
  person marks a sender as yours or not yours.

### ML-4 The guided path in six steps
- **What it does:** 1 Publish a DMARC record, 2 Ask for reports, 3 Fix your own senders, 4 Move to
  quarantine, 5 Move to reject, 6 Done. The next record is proposed, ready to copy, only with enough
  evidence: 14 days of reports from at least 2 receivers, every sender of yours passing, and a
  decision on every unknown sender with 1 % or more of the mail.
- **Why it matters:** moving to "reject" too early blocks your own invoices or newsletters; this
  path moves only when the reports prove it is safe.

### ML-5 Findings: forged mail delivered, your own mail failing
- **What it does:** "forged mail in your name was delivered" (Urgent while the policy is not
  enforced) and "your own mail fails DMARC" (Urgent once the policy is enforced). Each closes by
  itself: no forged mail delivered for 14 days, or every sender of yours passing.

## 8. Open services and uploads (IM)

### IM-1 Upload data page
- **Where:** `/orgs/<org>/inventory/imports/` · What is exposed › Upload data.
- **What it does:** upload a CSV (up to 10 MB): **Shadowserver report (CSV)** or **Own inventory
  (CSV)** with columns `ip, port, transport, protocol, vendor, product, version, hostname,
  observed_at, country, banner, cves`; tick "This file is a complete snapshot" to mark services
  missing from it as resolved. "Recent imports" shows kept, outside scope (discarded) and invalid
  rows. A card "What the internet sees" explains that Pinkward also looks for itself, with the
  check of the whole network (NW-4).
- **Why it matters:** reuse reports that ethical scanning projects already send you, or your own
  list, without anyone scanning anything.
- **When to use it:** each time a new report arrives.
- **Decision it enables:** what is exposed according to sources you trust.
- **Depends on:** at least one verified scope ("Verify at least one scope before importing.").
- **States and messages:** "Imported N rows."; "Choose a file to upload."; "The file is larger
  than 10 MB."; "No imports yet."

### IM-2 Import detail
- **Where:** `/orgs/<org>/inventory/imports/<id>/`.
- **What it does:** rows read, kept, discarded (outside verified scopes, never stored), invalid,
  not matched to a known service, new services, findings opened, reopened and resolved; first row
  errors with line numbers; **Review findings**.
- **Why it matters:** proves the scope lock worked and shows what the file changed.

### IM-3 Open services
- **Where:** `/orgs/<org>/inventory/assets/` · What is exposed › Open services.
- **What it does:** "Programs on your machines that anyone on the internet can reach, most urgent
  first." Every service the internet could see inside verified scopes (endpoint, service
  from the knowledge base or "Unclassified", device, last seen); **Import data**.
- **States and messages:** "No exposed services in verified scopes."; "Decoy" badge.

### IM-4 Service detail and context
- **Where:** `/orgs/<org>/inventory/assets/<id>/`.
- **What it does:** findings on the service; "What the internet saw" (when, source, what was
  reported, a banner excerpt of at most 256 characters); form **More about it** (maker, product, version, support date): Criticality (Not set,
  Low, Medium, High, Safety-critical), Compensating control (recorded by an administrator, makes
  exposure "controlled"), "This is a decoy (honeypot) I operate".
- **Why it matters:** only the owner knows that this Redis holds customer sessions; telling
  Pinkward changes the priority.
- **Decision it enables:** raise or lower the priority with facts.
- **States and messages:** "Asset context updated and findings re-prioritised."; "Could not update
  the asset."

### IM-5 Files of free scanners
- **Where:** Upload data › How to make the file of a scanner.
- **What it does:** reads the files of nmap, nuclei, Prowler, ScubaGear and ScubaGoggles, which the
  person runs on their own computer. What they report is kept as reported by a tool; only a newer
  file of the same tool closes it.
- **Why it matters:** the work of free tools ends up in one ordered list.
- **Depends on:** a verified scope or a connected cloud account.

## 9. Find my networks and the check of the whole network (NW)

Pinkward no longer asks any outside search engine (ADR 0020). It finds forgotten services
itself: Find my networks suggests the address blocks that may be yours, and the check of the whole
network looks inside the ones you proved for services nobody listed.

### NW-1 Find my networks page
- **Where:** `/orgs/<org>/networks/` · What is exposed › Find my networks; button **Find my
  networks** (search now); the weekly monitoring run searches again.
- **What it does:** lists address blocks that may be the organization's, found from the addresses
  it already has (inside verified networks, or pointed to by verified domains; up to 50 per search;
  nothing a person types is looked up). The registry record (RDAP) gives each block and who
  registered it; the routing record (BGP, read from Team Cymru's free mapping) gives the network
  that carries it, its AS; when that AS carries the organization's name, RIPEstat lists its other
  blocks (up to 3 AS numbers and 50 blocks). Table: Network, Registered to, Carried by, Your
  addresses in it, Status (May be yours, Verified, Shared provider); summary "1 may be yours · 2
  verified · 1 shared".
- **Why it matters:** organizations forget blocks of addresses, and what nobody lists, nobody
  patches.
- **When to use it:** after verifying the first domain, and when the weekly search finds a block.
- **Decision it enables:** which blocks to prove and then check.
- **Depends on:** verified scopes (SC).
- **States and messages:** "Nothing here is tested: a block is only checked after an administrator
  proves it is yours and signs rules for it."; "From public registry and routing records. Nothing
  was sent to this network."

### NW-2 Shared providers are never added
- **What it does:** blocks of cloud, content-delivery and hosting providers (listed in
  `knowledge/networks.yaml`) are marked **Shared provider** and cannot be added ("blocks shared by
  many customers are never added"). The organization's own addresses there keep the usual rule:
  web checks of verified names only (AV-8).
- **Why it matters:** thousands of customers share those blocks; testing one would touch others.

### NW-3 Check and add
- **Where:** a network's page (`/orgs/<org>/networks/<id>/`) › "Is it yours?" › **Check and add**
  (administrators).
- **What it does:** four conditions must all hold at that moment: small enough (IPv4 /20 to /32,
  IPv6 /48 to /128); not a shared provider's; the registry names the organization; reverse DNS of up
  to 16 of its addresses leads to verified domains (at least 2, none elsewhere). A proven block
  becomes a verified network (SC-10); a refusal says which condition failed.
- **Why it matters:** only whoever runs a block can make its addresses point back to your domain,
  so this proves ownership without publishing anything.
- **Decision it enables:** add the block to My domains and networks.
- **Depends on:** NW-1 and a verified domain.

### NW-4 Check of the whole network
- **Where:** Safe tests › Rules and tests of a verified IPv4 network › card "Check of the whole
  network", button **Check the whole network**; an hourly job continues it while the window is
  open.
- **What it does:** a test run, always at level 1, that connects to the knowledge base's ports (44)
  on the addresses that are not in your records (known ones are skipped), reads the banner and
  identifies web services with one request; a slice of addresses per run ("6 addresses at a time" in practice),
  each run continuing where the last one stopped ("Next address 7 of 254"); after the last address
  it starts again a week later. Every probe passes the egress guard (AV-7). In a training
  organization it runs only when you press the button, and it answers from recordings.
- **Why it matters:** Pinkward looks for itself, the way an attacker would, but only inside
  networks you proved and only at the level you signed.
- **When to use it:** after signing rules of engagement at level 1 or higher for a network.
- **Decision it enables:** which forgotten services to remove, or to add to the inventory.
- **Depends on:** a verified network with rules signed at level 1 or higher (AV-3); the testing
  window.
- **States and messages:** "Checked 6 addresses, 192.0.2.1 to 192.0.2.6: 2 open services, 2 that
  nobody listed."; "The testing window is closed now. The rules allow tests from 08:00 to 18:00
  UTC."

### NW-5 "Not in your inventory"
- **Where:** Problems to fix, title "Not in your inventory"; Upload data › card "What the internet
  sees".
- **What it does:** a service only the check of the whole network has seen (no inventory, report or
  other test) opens a finding with a plan: find out whose service it is, remove it or add it to the
  inventory, check it like the rest. It closes when the inventory, a report or another test sees it.
  Rule `unlisted-service-with-known-risk` raises it when the same address carries a known risk.
- **Why it matters:** a forgotten service is never patched or watched: nobody is in charge of it.

### NW-6 Who may announce your networks
- **Where:** Find my networks › Who may announce your networks.
- **What it does:** for each verified network, which network announces it on the internet and
  whether a route authorization (ROA) allows it. Checked once a day in public records.
- **Why it matters:** without an authorization, a false announcement is harder to stop.
- **Decision it enables:** ask the holder of the block to publish one.
- **Depends on:** a verified network.

## 10. Look-alike domains (LA)

### LA-1 Look-alike domains page
- **Where:** `/orgs/<org>/lookalikes/` · What is exposed › Look-alike domains; **Check now**
  (analysts); the weekly monitoring run checks again.
- **What it does:** lists domains someone registered to look like yours (a letter swapped, a "1"
  for an "l", letters from another alphabet, your name with "login", another ending) in tabs Needs
  attention, Watching, Yours or harmless and Gone. Columns: Domain, How it imitates you, What it has
  (Mail, Web address, Certificate date), Status (priority) and Last seen; "Recent look-alike
  checks".
- **Why it matters:** look-alikes carry phishing mail and fake sign-in pages in your name.
- **When to use it:** weekly, and at once when one with mail appears.
- **Decision it enables:** ask for a takedown, mark it ours or harmless, or keep watching.
- **Depends on:** a verified domain.
- **States and messages:** "We find them in public records and never contact them."; "From public
  certificate logs and public DNS records. We never visited this domain or sent it anything."

### LA-2 How they are found
- **What it does:** starts from verified domains only. Asks the public certificate logs for names
  that contain yours and for the variants an attacker would pick (up to 30 questions per check; the
  variants take turns from week to week; other alphabets are stored as punycode, the form that
  starts with "xn--"). Reads each one's public DNS records (web address, mail servers, mail policy)
  and the date of its newest certificate. Nothing is ever sent to the look-alike.

### LA-3 How urgent a look-alike is
- **What it does:** one with a web address or mail servers becomes a finding with the usual model
  (Planned alone). Mail servers, or a certificate younger than 30 days, make it Urgent; both make it
  Immediate (rules `lookalike-domain-with-mail`, `lookalike-domain-with-fresh-site`,
  `lookalike-domain-ready-for-phishing`). Without them it is watched. Two checks in a row without
  any DNS record mark it Gone, and its finding closes.

### LA-4 It's ours, Harmless, Watch it again
- **Where:** a look-alike's page (`/orgs/<org>/lookalikes/<id>/`).
- **What it does:** **It's ours** closes the finding and stops watching it. **Mark harmless** needs
  a reason (for example, a company with the same name in another country) and comes back by itself
  if the domain gets a new certificate, a web address or mail servers. **Watch it again** undoes
  either. Every decision goes to the activity record.

### LA-5 Takedown request with two people
- **Where:** **Prepare a takedown request** on a look-alike's page; then the warning's page (NO-4).
- **What it does:** finds the abuse contacts of the registrar and of the hosting provider (RDAP;
  the look-alike itself is never asked) and drafts a warning of the kind *takedown request*: a fixed
  template with the evidence (technique, newest certificate with its log entry, DNS records),
  TLP:CLEAR by default. A second administrator approves it and a person sends it: it never goes out
  by itself. When the look-alike is gone, its finding closes and the request is marked remediated.
- **Why it matters:** the registrar or the host can take the domain or the site down, and two
  people stop a false accusation.
- **Depends on:** a look-alike finding; a second administrator ("Act as Second admin" in local
  mode).

## 11. Cloud accounts (CL)

### CL-1 Cloud accounts page
- **Where:** `/orgs/<org>/cloud/` · What is exposed › Cloud accounts; an account's page
  `/orgs/<org>/cloud/<id>/` with **Check now**.
- **What it does:** shows what the organization's Amazon Web Services (AWS) accounts put on the
  internet, read from the accounts themselves: storage open to anyone, firewall rules that open
  sensitive ports to everyone, public addresses, load balancers and databases. One row per account
  (How we read it, Regions, Last check, Public buckets, Open addresses, Public databases) and "What
  the platform may read": the 13 read-only permissions, each in one sentence.
- **Why it matters:** a storage bucket open to the internet leaks files without anyone scanning
  anything; it is the most common cloud mistake.
- **When to use it:** after connecting an account; then it checks every day by itself.
- **Decision it enables:** which bucket, firewall rule or database to close first.
- **Depends on:** an administrator connecting the account; the operator's own identity in the
  environment (`CLOUD_AWS_ACCESS_KEY_ID` and the rest).
- **States and messages:** "We only read. Nothing in the account is changed, and nothing found in
  it is tested or looked up."; "This training organization reads one recorded account".

### CL-2 Connecting safely: role, external ID, read-only session
- **What it does:** the owner creates a role whose policy allows only the 13 reads, and that trusts
  the platform only with the external ID it makes for each account. **Test the connection** proves
  that AWS refuses the platform without that code. Each session lasts 15 minutes and carries its own
  read-only policy, so even a role with more rights reads only this. No key of the owner is ever
  stored, and the account number is compared on every check.

### CL-3 Findings and "verified fixed"
- **What it does:** what an account exposes joins the inventory and opens findings with the usual
  model; rules `public-bucket-anyone-can-write`, `cloud-firewall-opens-critical-port` and
  `public-database-open-to-everyone` raise them. A finding closes by itself, as verified fixed, when
  a later check reads the same place completely and no longer sees the problem. The contents of a
  bucket, a database or a machine are never read.

### CL-4 Azure and Google Cloud from lists
- **Where:** Cloud accounts › Azure or Google Cloud.
- **What it does:** the person runs a few commands that only read and uploads what they print.
  Pinkward connects to nothing and asks for no key.
- **Why it matters:** the public addresses nobody told anyone about, and the doors open to everyone.
- **Depends on:** administrator role.

## 12. Vendor access (VA)

### VA-1 Vendor access page
- **Where:** `/orgs/<org>/vendors/` · What is exposed › Vendor access; **Add a vendor**, **Record
  an access**.
- **What it does:** a register of the companies outside yours that can get in: how (VPN account,
  remote support tool, shared account, API key), to which verified systems, who in your
  organization answers for each access, until when it is needed and when it was last reviewed.
  Tiles Vendors, Active accesses, Past their end date, Reviews late; a "Needs attention" table
  (Past its end date, Review late, Ends soon); the vendors with their security report.
- **Why it matters:** an old vendor account that nobody watches is a common way in.
- **When to use it:** when a vendor starts or stops working for you, and when a reminder arrives.
- **Decision it enables:** end an access, keep it with a review, or ask the vendor for a security
  report.
- **Depends on:** verified systems to attach each access to.

### VA-2 Reviews, end dates and reminders
- **Where:** an access's page (`/orgs/<org>/vendors/access/<id>/`): **Review now**, **Mark as
  ended**, **Edit**.
- **What it does:** 14 days before a review or an end date, and again when either passes, the person
  in charge gets an e-mail (the administrators when nobody answers for it). An access past its end
  date or its review opens a problem on the system it reaches ("Vendor access past its end date:
  …"), higher on a remote-access or industrial host (rule
  `lapsed-vendor-access-on-remote-or-industrial-host`). It closes when someone records a review or
  ends the access.

### VA-3 Vendors' security reports
- **What it does:** keeps what vendors send, such as a SOC 2 report, as it came; the file is never
  opened. A vendor's systems, addresses and domains are never scanned, tested or looked up.

## 13. Knowledge packs (KP)

### KP-1 Packs and what an entry holds
- **Where:** `knowledge/fingerprints/<pack>/*.yaml`; seen on every finding (summary, plan, ATT&CK,
  frameworks, references) and in Alarm rules.
- **What it does:** one entry per kind of service: what it is and why exposure matters, how to fix
  it (removing exposure first), ATT&CK techniques and mitigations, detection templates, decoy
  suggestions, vendor-scoped CVEs, public references. No search queries, exploit steps or
  credential lists.
- **Packs and entries:**
  - Web: open directory listing, web administration panel.
  - Email: mail access without encryption (POP3 or IMAP).
  - Remote access: Remote Desktop (RDP), VPN or remote-access gateway, Telnet, VNC.
  - Data stores: Elasticsearch/OpenSearch, MongoDB, Redis/Valkey, Windows file sharing (SMB).
  - Cloud: Docker Engine API.
  - Cameras: IP camera or video recorder.
  - Industrial and building: tank gauge (ATG), BACnet, CODESYS, DNP3, EtherNet/IP, IEC 104, Modbus,
    MQTT, Niagara Fox, OPC UA, Siemens S7, Unitronics.
  - Medical: imaging server (DICOM/PACS).
- **Why it matters:** the plan you get is written by people who know the system, in plain language.

### KP-2 Protected packs
- **What it does:** industrial-and-building and medical assets (and anything marked
  Safety-critical) stay at level 0 unless an administrator records an exception with a maintenance
  window; the probe log shows "protected equipment without a maintenance exception".
- **Why it matters:** a scan can crash a controller or a medical device.

### KP-3 Classification confidence
- **What it does:** high (protocol or product named), medium (port and transport), low (port
  only); "Unclassified" when nothing matches.

### KP-4 Does its maker still fix it?
- **Where:** a service's page; its maker, product, version and support date are in "More about it".
- **What it does:** says until when the maker fixes that version, from public support dates or from
  the date the person writes. "Not known" is said as such.
- **Why it matters:** a program without fixes gets more dangerous every month.
- **Depends on:** the product and its version.

## 14. Vulnerabilities and explainable priorities (PR)

### PR-1 CISA KEV and FIRST EPSS
- **Where:** Problems to fix note and footer ("Data sources: CISA KEV updated … · FIRST EPSS updated
  …"); job `vulns.sync_vulnerability_context` daily and `manage.py sync_vulnerability_context`.
- **What it does:** KEV is the US catalog of flaws attackers are exploiting now; EPSS is the
  probability that a flaw will be exploited in the next 30 days. Both are downloaded in bulk; every
  open finding is re-prioritised after a sync.
- **States and messages:** "<source> has not updated since …" or "has never been loaded … Priorities
  may miss flaws that are now exploited."

### PR-2 The priority model (score 0–7)
- **What it does:** four inputs add up: exploitation evidence (none 0, public 1, active 2),
  exposure (controlled 0, open 1), automatable (no 0, yes 1), human impact (low 0 to very high 3).
  Immediate: 6 or more, or active exploitation with open exposure and high impact; Urgent 4–5;
  Planned 2–3 (and any actively exploited finding that scores lower); Monitor 0–1.
- **Why it matters:** the order is explained, not magic.

### PR-3 "Why it stands here" (breakdown)
- **Where:** finding page.
- **What it does:** "Number N of M open findings: by priority, then by the probability of
  exploitation (EPSS), then by score, then the oldest first."; a table with each input, its value,
  points and why ("KEV adds 2: CVE-…"); the score and the rule that fired; "EPSS is … It orders
  findings of the same priority and never adds points."
- **Decision it enables:** challenge or accept the priority with facts (change the asset's context).

### PR-4 Exposure chains
- **Where:** finding page › "Exposure chain"; the Attack paths map (AP); rules in
  `knowledge/combinations.yaml`.
- **What it does:** eighteen rules raise priorities when findings or facts combine: an
  administration panel and an exploited flaw on the same host (to Immediate); a data store that may
  answer without a password on a public address (to at least Urgent); remote access beside an
  industrial or building protocol (one level up); a service nobody listed on an address with a known
  risk; a look-alike domain with mail, with a fresh certificate, or both; forged mail delivered
  without enforcement, and your own mail failing under enforcement; a bucket anyone can write, a
  cloud firewall that opens a critical port, a public database open to everyone; a lapsed vendor
  access on a remote-access or industrial host. Badges "Planned → Urgent" or "Already Immediate";
  "Together with: …". A rule only raises; when several match, the highest wins; a broken chain (one
  of its findings fixed or accepted) stops raising the others.
- **Why it matters:** two medium problems on the same machine can be one serious problem.

### PR-5 Possibly related vulnerabilities
- **What it does:** CVE, "Listed, due …" in KEV or "Not listed", EPSS probability; "A passive view
  cannot see firmware versions. Confirm with the vendor whether your version is affected."

### PR-6 One stable order
- **What it does:** everywhere: priority, then EPSS, then score, then oldest, then id.

## 15. Attack paths (AP)

### AP-1 Attack paths map
- **Where:** `/orgs/<org>/attack-paths/` · Fix it › Attack paths.
- **What it does:** draws how the problems connect: each host, its services, their problems, and
  the chains that make problems worse than they look alone. Filters Priority, Host and "Only
  problems in a chain"; zoom (−, +, Actual size); a line such as "Showing 29 of 29 open problems, on
  18 of 18 hosts, with 16 chains between them."
- **Why it matters:** problems feed each other; fixing one link can cut a whole path.
- **When to use it:** when choosing what to fix first, and to explain it to someone else.
- **Decision it enables:** which problem to fix to break a chain.
- **Depends on:** open problems.

### AP-2 Nodes and why they have their priority
- **What it does:** choosing a node shows its priority, why it has it, and the path through it: its
  host and service, its chains and the other problems of those chains. A host, service or chain
  takes the priority of its most urgent problem; a chain says how many of its problems it raised.
  The map only draws what the platform already holds about systems you proved are yours: drawing it
  never scans, tests or looks anything up.

### AP-3 Cutting a path
- **What it does:** a chain that is broken (one of its problems fixed or accepted) stops raising the
  others, so fixing the problem at the centre of a chain lowers several at once. The rules are those
  of PR-4.

### AP-4 Ransomware doors
- **Where:** `/orgs/<org>/attack-paths/doors` · Fix it › Ransomware doors.
- **What it does:** open problems sorted by the ways in that ransomware groups use from the
  internet, which of them have a flaw those groups use, and what the page cannot see.
- **Decision it enables:** which door to close first.
- **Depends on:** open problems.

## 16. Problems to fix and deadlines (RE)

### RE-1 Problems to fix: list and filters
- **Where:** `/orgs/<org>/findings/` · Fix it › Problems to fix.
- **What it does:** "What to fix, most urgent first." Columns How urgent, Problem, Where, Status,
  Deadline (badge and text such as
  "Due 2026-12-11 (10 days left)" or "Overdue since …"), Found on; filters **Open**, **Overdue**,
  **Due soon**, **Waiting for approval**, **Accepted**, **Resolved**.
- **When to use it:** daily work list.
- **States and messages:** "No findings here."

### RE-2 The plan, step by step
- **Where:** finding page › Plan; **Mark as done** / **Undo** per step.
- **What it does:** ordered steps in plain language, removing exposure first.

### RE-3 Update status: report as fixed, reopen
- **Where:** finding page › "Update status" (Action: Report as fixed; Reopen for administrators;
  Note).
- **What it does:** "Report as fixed" moves the finding to "Fix reported, awaiting confirmation"
  until a retest, snapshot or monitoring run confirms it; if the deadline passes unconfirmed it goes
  back to open. "Reopen" starts a new deadline.
- **States and messages:** "Marked as fixed. It will be confirmed by the next complete snapshot.";
  "Finding reopened, with a new deadline."

### RE-4 Response targets
- **Where:** `/orgs/<org>/findings/targets` (link "time to fix" on Problems to fix and every
  deadline card).
- **What it does:** days per priority: Immediate 3, Urgent 14, Planned 60 by default (CISA BOD
  26-04 buckets), Monitor none unless set; a higher priority never gets more time; administrators
  edit them; tiles Overdue and Due soon; "What happens at a deadline".
- **States and messages:** "Response targets saved; open deadlines moved."; "Administrators can
  change them."

### RE-5 Deadline states
- **What it does:** Within target, Due soon (last quarter of the time, at least a day), Overdue,
  Risk accepted (paused), Closed, No deadline. The deadline counts from first seen or the last
  reopening.

### RE-6 Risk acceptance with two people
- **Where:** finding page › "Risk acceptance".
- **What it does:** an analyst or administrator asks with a reason (at least 20 characters) and an
  end date (at most 365 days); a different administrator approves or rejects (optional note); the
  requester can only withdraw; history of every request. While accepted, no deadline runs.
- **Why it matters:** sometimes you cannot fix something yet; this makes the choice deliberate,
  dated and reviewed.
- **States and messages:** "Request sent. A second administrator must approve it."; "Waiting for a
  second administrator"; "Nobody approves their own request: another administrator must decide.";
  "Risk accepted until …"; "Asked by …, approved by …. It reopens the day after it ends, with a
  retest."; "Request rejected. The finding stays open."; "Request withdrawn."; "You cannot decide on
  a request you made yourself."

### RE-7 Automatic reopening and scheduled retests
- **What it does:** hourly job `remediation.enforce_deadlines`: reopens findings whose acceptance
  ended, sends unconfirmed fixes back to open at the deadline, schedules a retest at the next moment
  the rules allow ("Retest scheduled for …"), or explains why not ("No retest scheduled: retests need
  signed rules of engagement at level 1 or higher."; "Training data: no retest is scheduled.").

### RE-8 Lifecycle of a finding
- Open → Fix reported, awaiting confirmation → Resolved; Open → Risk accepted → Open; Resolved →
  Open when seen again.

### RE-9 Finding side cards
- "What an attacker could do (MITRE ATT&CK)" with technique and mitigation links; "Frameworks"
  (NIST CSF 2.0 subcategories and CIS Controls v8 this finding is evidence against); "References";
  "What changed" for monitoring and outside-view findings; "Explain this finding" (AS-2); banners "Verified fixed" or "Still
  present".

## 17. Remediation assistant (AS)

### AS-1 Assistant page and settings
- **Where:** `/orgs/<org>/assistant/` · Fix it › Remediation assistant.
- **What it does:** turns the assistant on for the organization and chooses who writes the drafts:
  Built-in (offline: fixed rules, no AI model, nothing leaves) or, when the operator set it up, a
  free Local model (Ollama, on this computer). "Recent drafts" lists each draft with its status (Draft,
  Reviewed, Discarded, Failed).
- **Why it matters:** a plain explanation and the steps for the exact product that was found,
  without inventing anything.
- **When to use it:** when a problem's plan is not enough for the person who will fix it.
- **Decision it enables:** hand the fixer a reviewed, sourced explanation.
- **Depends on:** an administrator turning it on (training organizations come with the built-in
  provider on).

### AS-2 "Explain this finding"
- **Where:** a problem's page › **Explain this finding** (or **Write a new draft**); the answer
  appears below its plan; the draft's page `/orgs/<org>/assistant/drafts/<id>/`.
- **What it does:** three lists (What is going on, Why it has this priority, What to do); every
  sentence ends with the sources it rests on (S1, S2…), and the sources are shown next to it.

### AS-3 Cites its sources, never invents commands
- **What it does:** writes only from two sources, the knowledge base and the explanation of the
  priority. Every answer is checked before anyone sees it: each sentence cites a source, the steps
  include the knowledge base's main fix, and commands, known weaknesses (CVE) and links must appear
  word for word in a source. An answer that fails is kept as Failed, with the reasons, and never
  shown as advice.

### AS-4 A draft until a person reviews it
- **What it does:** **Mark as reviewed** or **Discard** (both in the activity record). A draft never
  changes the finding, its plan or its priority; when the priority changed after a draft was
  written, the page says so and offers a new one.

### AS-5 What leaves, and what is hidden
- **What it does:** the built-in provider sends nothing. Before anything goes to a model, IP
  addresses, domains and host names, e-mail addresses and the organization's name become
  placeholders such as `[ADDRESS-1]`; the answer gets the real values back on the platform, and the
  draft's page shows the exact text that was sent.

## 18. Tickets and chat (TK)

### TK-1 Tickets and chat page
- **Where:** `/orgs/<org>/tickets/` · Fix it › Tickets and chat; **Add an integration**; an
  integration's page `/orgs/<org>/tickets/<id>/` with **Test the connection** and **Send now**.
- **What it does:** sends each problem to where the team already works: an issue in GitHub Issues
  or Jira Cloud, a message in a Slack or Microsoft Teams channel, or a signed webhook to your own
  system. Table: Name, Where, Sends (minimum priority and how much detail), State, Open tickets,
  Waiting, Failed.
- **Why it matters:** problems get fixed where people already look every day.
- **When to use it:** once, at setup; then it runs by itself.
- **Decision it enables:** which problems go to which team, and with how much detail.
- **Depends on:** an administrator; tokens and secrets in the server's environment, never in the
  database or on the pages.
- **States and messages:** "Training: nothing leaves the platform." The training integrations
  answer from recordings, and a panel plays what the service would send back when someone changes a
  ticket (**Send it to the platform**).

### TK-2 Kept in step with each problem
- **What it does:** a ticket is updated when the priority or the deadline changes, closed when a
  retest verifies the fix, and reopened if the problem comes back. Closing a ticket in the tracker
  only reports a fix: the problem waits for a retest ("Waits for a retest"). Closing it as "not
  planned" changes nothing here: accepting a risk takes two administrators. Limits: 25 new problems
  a minute; 20 messages a minute and 200 an hour per integration; retries after 1, 2, 4… minutes;
  messages coming back must carry the integration's signature.

## 19. Safe tests (AV)

### AV-1 Safe tests page
- **Where:** `/orgs/<org>/testing/` · Safety checks › Safe tests.
- **What it does:** emergency-stop status; "Your domains and networks" with signed level and level allowed now;
  "What each level does"; "Recent runs" (started, type, scope, level, status, probes sent and
  refused, result).
- **States and messages:** "Verify a scope first."

### AV-2 Testing levels 0–3
| Level | What it sends | Needs |
|-------|---------------|-------|
| 0 · Passive | nothing beyond imports, public records and posture checks | a verified scope |
| 1 · Safe active | a TCP connection to known service ports, a banner read, a TLS handshake, one HTTP request | signed rules |
| 2 · Non-intrusive checks | level 1 plus read-only checks that confirm a weakness without changing anything | signed rules |
| 3 · Controlled simulation | one login attempt with a credential you supply, and one request to each usual administration-panel location | signed rules and a second administrator |

### AV-3 Rules of engagement (sign the rules)
- **Where:** `/orgs/<org>/testing/scopes/<id>/` ("Rules and tests").
- **What it does:** form: Level, Rules of engagement text, Contact who can stop the tests, daily
  Window start and end (UTC), Max probes per minute, Protected exception and Maintenance start/end,
  "I am authorized to have these systems tested and accept these rules of engagement."; **Sign**.
  "In force" card. Changing anything signs again and clears a level 3 approval.
- **States and messages:** "Rules of engagement signed."; "Allowed now: level N"; "Not signed yet".

### AV-4 Printable rules document
- **Where:** `/orgs/<org>/testing/scopes/<id>/rules` (**Printable document**).
- **What it does:** six sections (scope, level, conditions, rules agreed, limits that no signature
  can change, signatures) to print or save as PDF.

### AV-5 Run a test and the testing window
- **Where:** **Run a test at level N** on the rules page.
- **What it does:** tests the addresses already known inside the scope (at most 32), paced to the
  signed rate. The same page holds the card "Check of the whole network" (NW-4).
- **States and messages:** "Test started at level N."; "A test is already running on this
  scope."; "The testing window is closed now. The rules allow tests from 08:00 to 18:00 UTC.";
  "Testing is stopped. Resume it first."

### AV-6 Test run page and probe log
- **Where:** `/orgs/<org>/testing/runs/<id>/`.
- **What it does:** status (Running, Completed, Stopped, Refused), tiles Probes sent, Refused by the
  egress guard, Open services, Issues confirmed; probe log: time, destination, action, level,
  outcome (Open, Closed, No answer, Denied by the egress guard, Issue confirmed, No issue, Error) and
  detail; updates by itself.
- **States and messages:** "Waiting for the first probe…"; results "N observations, N new
  findings.", "No open services found on the tested ports.", "Nothing was sent: the guard refused
  every connection.", "The testing window closed; nothing more was sent."

### AV-7 Egress guard
- **What it does:** before every connection: testing allowed (no emergency stop), public address,
  host name still resolves to it, inside a verified scope allowed at this level, window open,
  protected-equipment exception, rate limit; every decision logged, refusals included.

### AV-8 Shared infrastructure rule
- **What it does:** a verified host name on a hosting or CDN address gets HTTP checks on ports 80
  and 443 only; port tests need the address block itself verified.

### AV-9 Protected packs and maintenance windows
- See KP-2; exception recorded on the rules form with a maintenance window.

### AV-10 Emergency stop
- **Where:** **Stop all tests now** / **Resume testing** (administrators) on Active testing.
- **What it does:** ends every running test at once; no test can send anything until resumed; a
  stopped run stays stopped.
- **States and messages:** "All tests stopped."; "Stopped No test can send anything (since …)".

### AV-11 Level 3: second administrator and controlled simulation
- **What it does:** signing level 3 shows "Level 3 is waiting for a second administrator"; another
  administrator presses **Approve level 3 as the second administrator**; then the "Controlled
  simulation" card: Target (inside the scope), Port, Path, Username, Password, **Try once** — one
  HTTP Basic login attempt, used once, never stored; no list, so no account can be locked.
- **States and messages:** "Level 3 approved."; "A second administrator must approve level 3.";
  "There is no signed level 3 request to approve."; "Check the simulation fields."

### AV-12 Retest and "Verified fixed"
- **Where:** **Retest this finding** on a finding about a network service.
- **What it does:** connects to that one service at the allowed level and repeats the check that
  confirmed the issue; if it is gone: "Verified fixed: the retest no longer finds the issue." and the
  banner "Verified fixed by a retest on … (level N, port …)"; if not: "Still present", and a fix
  reported but not confirmed goes back to open. With practice data no connection is opened, and
  both say "Verified fixed (practice)" and that the answer is the scenario's recorded one. For a
  flaw attackers use, a closed door gives "Closed from outside, not verified yet" until a person
  writes that they looked for an intrusion.
- **Why it matters:** "fixed" stops being a promise and becomes evidence.

## 20. Alarm drills (DR)

### DR-1 Alarm drills page
- **Where:** `/orgs/<org>/drills/` · Safety checks › Alarm drills.
- **What it does:** tiles (Attack tricks your alarms caught, last 90 days; Attack tricks with an
  alarm; Usual time until the alarm); "Start a drill" table per service with its rule; "Recent drills";
  "Coverage by technique"; "Confirm alerts automatically".

### DR-2 Launch: synthetic log event or benign connection
- **What it does:** a synthetic log event sends no traffic: it shows one firewall log line with a
  token for you to feed to your log pipeline (analysts); a benign connection sends one marker line
  `PINKWARD-DRILL <token>` through the egress guard (administrators). Both need rules signed at
  level 1 or higher.
- **States and messages:** "Drill … launched. Did the alert arrive?"; "Only administrators can
  launch drills that send traffic."; "The drill could not run: …"

### DR-3 Confirming the alert
- **What it does:** **Alert received** / **No alert**; statuses Waiting for the alert, Detected,
  Missed, Could not launch; time to detect in seconds; drills not confirmed in 24 hours count as
  missed (hourly job), and a late alert never turns a miss into a detection.
- **States and messages:** "Recorded as detected."

### DR-4 Coverage by ATT&CK technique
- **What it does:** per technique: the services, Covered / Missed / Untested (90 days), median time
  to detect.

### DR-5 Automatic confirmation
- **What it does:** a SIEM or log forwarder posts the token to `/hooks/drills/<org>` signed with
  HMAC-SHA256 (`X-Signature-256`), or sends syslog to `manage.py drill_syslog` (port 5514, sources in
  `DRILL_SYSLOG_SOURCES`); **Rotate the secret**.
- **States and messages:** "Webhook secret rotated. Update your SIEM or log forwarder."

## 21. Alarm rules and traps for attackers (DE)

### DE-1 Alarm rules and the bundle
- **Where:** `/orgs/<org>/detection/` · Fix it › Alarm rules; **Download bundle**.
- **What it does:** per service type: assets, Suricata rules, suggested decoy template; a ZIP with
  `README.txt`, `suricata/exposure.rules`, `suricata/address-groups.yaml` (your verified ranges)
  and `sigma/*.yml` for firewall logs. "Rules detect the use of exposures that still exist; removing
  the exposure is still the fix."

### DE-2 Traps for attackers and shared indicators
- **Where:** `/orgs/<org>/decoys/` · Fix it › Traps for attackers.
- **What it does:** explains decoys ("a fake system placed inside your network… any interaction is
  a strong alert"); lists services marked as decoys (IM-4); imports decoy logs (Conpot JSON or the
  generic JSON-lines schema); **Download STIX bundle** with a TLP label and a period: only public
  source addresses that touched your decoys, never your exposure data; suggested decoy templates.
- **States and messages:** "No service is marked as a decoy…"; "Imported N events; N lines
  rejected."; "Choose a TLP label and a period."

### DE-3 Guide
- `docs/guides/detection-and-deception.md`: using the bundle, placing decoys, sharing indicators,
  drills.

### DE-4 Tripwires
- **Where:** `/orgs/<org>/decoys/tripwires/` · Traps for attackers › Tripwires.
- **What it does:** makes a fake page, a fake list of tools for AI assistants or a fake AI key, which
  the person puts in a place of their own. Whoever uses it opens a problem; on a public place, robots
  are shown as background.
- **Why it matters:** the simplest trap there is: no fake system to run.
- **Depends on:** a verified domain.

## 22. Warnings sent (NO)

### NO-1 Warnings sent list
- **Where:** `/orgs/<org>/notices/` · Fix it › Warnings sent; **New notice**.
- **States and messages:** "No notices yet. Open a finding and choose "Prepare a notice", or start a
  new one."

### NO-2 Finding the right contact ("Prepare a notice")
- **Where:** **Prepare a notice** on a finding (`/orgs/<org>/notices/contacts/<finding>/`).
- **What it does:** looks for the authoritative contact: the `security.txt` of the host and its
  domain, the RDAP `abuse` contact of the address block, the role mailboxes `security@` and
  `abuse@` (unverified); rate-limited ("Too many contact lookups; try again later.").

### NO-3 New notice (draft)
- **Where:** `/orgs/<org>/notices/new`.
- **What it does:** choose findings, recipient, where the contact comes from (security.txt, RDAP
  abuse contact, role mailbox, entered manually), source detail, Traffic Light Protocol label
  (default TLP:AMBER+STRICT) and an optional short note; the message comes from a fixed template:
  who is writing and why, what was observed, why it matters, the first steps, how to confirm the
  fix, the TLP label, how to reply or opt out; never exploit details. A takedown request (LA-5) is
  a warning of its own kind, to a registrar or a host, TLP:CLEAR by default.
- **States and messages:** "Draft created. Review it, then submit it for approval."

### NO-4 Two-person approval and sending
- **Where:** notice page (`/orgs/<org>/notices/<id>/`), with a Timeline (Drafted, Submitted,
  Approved, Sent, Acknowledged, Closed).
- **What it does:** Draft → **Submit for approval** → (a different administrator) **Approve** or
  **Send back to draft** → **Send** → **Record acknowledgement** → Closed; **Cancel notice** before
  sending. Daily limits per organization and recipient.
- **States and messages:** "Waiting for another administrator to approve. In local mode, use "Act
  as Second admin" at the top to approve it."; "Notice EXP-…: Approved."; "A different administrator
  must approve this notice."

### NO-5 Outcome tracking
- **What it does:** a daily job closes a notice as Remediated when all its findings are resolved, or
  as "No response" after 90 days; Metrics shows outcomes by channel.

### NO-6 Reports from outside
- **Where:** `/orgs/<org>/reports-from-outside/` · Fix it › Reports from outside.
- **What it does:** keeps what strangers reported, the day an answer was promised and where each
  report stands; writes the `security.txt` file and a policy to publish. It sends nothing.
- **Why it matters:** silence is why some people publish what they found.
- **Decision it enables:** what to answer, and which problem a report belongs to.
- **Depends on:** a verified domain for the file.

## 23. Numbers over time (ME)

### ME-1 Remediation metrics
- **Where:** `/orgs/<org>/metrics/` · Prove it › Numbers over time.
- **What it does:** Open findings (overdue), Fixed, Risk accepted, Fixed within target, Fixed within
  30 / 90 days, open findings by priority, notice outcomes by channel. "A fix and an accepted risk
  are counted apart: accepting a risk is never a remediation."

### ME-2 Opt-in public statistics
- **Where:** Numbers over time › "Public statistics" (**Contribute to public statistics**, **Save
  preference**); public page `/stats/` (header › Public statistics) and `/stats.json`.
- **What it does:** off by default; only counts by country, sector and category, monthly and frozen
  until the next month; cells with fewer than 10 findings or 3 organizations suppressed; never
  addresses, names or vendors.
- **States and messages:** "Preference saved."; "Not enough contributed data to publish any figures
  yet."

### ME-3 Do the fixes last?
- **Where:** Numbers over time › Do the fixes last?
- **What it does:** the share fixed in 7, 30 and 90 days, how many came back within 90 days, and the
  repeated test a month after a proven fix.
- **Why it matters:** a fix that does not hold is not a fix.
- **Depends on:** proven fixes.

## 24. Summary report (RP)

### RP-1 Summary report
- **Where:** `/orgs/<org>/reports/` · Prove it › Summary report (and Home › Summary report).
- **What it does:** Security score (0–100) with its three parts and weights (How hidden you are 50,
  Security settings 30, Alarms that work 20); "How the score moved" (daily snapshots); key numbers (open,
  resolved, median time to fix, median time to detect); top risks with NIST CSF 2.0 and CIS v8
  codes; NIST CSF 2.0 table (gaps and met per outcome, Recover has no automated evidence); CIS
  Controls v8 table; then HIPAA, PCI DSS, SOC 2 and ISO/IEC 27001 (CP). Prints to PDF.

### RP-2 Score formula
- **What it does:** exposure starts at 100 and loses 25 per open Immediate, 10 per Urgent, 3 per
  Planned, 1 per Monitor (never below 0); posture is the share of checks passed; detection is the
  share of ATT&CK techniques with a detected drill in the last 90 days; parts without data are left
  out; a daily job stores the history (`reports.record_scores`).

### RP-3 Exports
- **Where:** report buttons **Findings (CSV)**, **Posture checks (CSV)**, **Full report (JSON)**.
- **What it does:** spreadsheet-safe CSV (cells that look like formulas are neutralised) and JSON
  with framework codes.

### RP-4 Evidence pack (ZIP)
- **Where:** **Evidence pack (ZIP)** on the Summary report and on the Activity record.
- **What it does:** `report.html`, `report.json`, the two CSVs, one JSON per CSF 2.0 subcategory and
  per CIS control with the evidence for and against it, `audit/chain.json`, `manifest.json` (SHA-256
  and size of every file and the chain head) and `SHA256SUMS` (checkable with `sha256sum -c`).
- **Why it matters:** one file to hand to an auditor that proves what was found and fixed, and that
  nothing was edited afterwards.

### RP-5 Receipts of fixes
- **Where:** `/orgs/<org>/receipts/` · Prove it › Receipts of fixes; **Check a receipt** needs no
  account.
- **What it does:** a small signed file that says one problem was tested and was gone on that day,
  and whether it is still fixed today.
- **Why it matters:** the person who receives it can check that nobody changed it.
- **Depends on:** a problem verified fixed by a test.

### RP-6 Insurance and questionnaires
- **Where:** `/orgs/<org>/insurance/` · Prove it › Insurance and questionnaires.
- **What it does:** the questions insurers and customers usually ask, each Verified (the platform
  looked), Declared (a person said so, and it expires) or Not checked. No score, no certificate.
- **Decision it enables:** what to answer truthfully, and what to find out.
- **Depends on:** nothing; empty rows say "Not known".

## 25. Standards in the Summary report (CP)

### CP-1 HIPAA, PCI DSS, SOC 2 and ISO/IEC 27001
- **Where:** Summary report › section "HIPAA, PCI DSS, SOC 2 and ISO/IEC 27001".
- **What it does:** links what the platform saw to the control numbers of four more frameworks:
  the HIPAA Security Rule, PCI DSS, SOC 2 (Trust Services Criteria, security category) and ISO/IEC
  27001:2022 Annex A. For each: who it is for, its official source, a summary line ("6 controls with
  open problems · 2 supported by fixes and passed checks · 2 with no evidence yet") and a table
  (Control, What it is about in our words, State, Open problems, Fixed or passed); "What counts for
  each control" says which evidence feeds each one.
- **Why it matters:** customers and auditors ask about these standards; this shows where your
  evidence is, and what still weighs against a control.
- **When to use it:** before an audit or a customer's security questionnaire.
- **Decision it enables:** which open problems to fix before you are asked about a control.
- **Depends on:** findings, checks, retests, drills and signed rules.
- **States and messages:** "Guidance, not a certification."; "It is not an audit or an assessment,
  and it never says a control is met."; a risk that two people accepted is never counted as
  support: the control shows "Risk accepted" until it is fixed.

### CP-2 The evidence behind each number
- **What it does:** "Open problems" are open findings and failed checks; "Fixed or passed" are fixes
  confirmed by a retest, passed checks, detected drills and the signed rules for tests. The evidence
  pack (RP-4) lists every item behind these numbers.

## 26. Activity record: tamper-evident (AU)

### AU-1 Activity record page
- **Where:** `/orgs/<org>/reports/audit` · Prove it › Activity record.
- **What it does:** "Chain intact" (or the first event that breaks it), events checked, positions,
  head hash, last purge; "How to check it yourself"; latest events (#, when, action, by, hash) for
  administrators; addresses never shown.

### AU-2 The SHA-256 chain per organization
- **What it does:** each event stores the hash of its content and of the event before it; an edited
  event, a deleted one, reordered or inserted events, deleted newest events or old events deleted
  outside the purge all show.

### AU-3 `manage.py verify_audit_chain`
- **What it does:** walks every chain (one per organization, one for the platform) and names the
  first event that breaks.

### AU-4 Retention purge and anchor
- **What it does:** daily job (`core.purge_audit_events`, `AUDIT_RETENTION_DAYS`, 180 by default)
  removes the oldest events and appends an `audit.anchor` event with the last removed position and
  hash; `manage.py purge_audit_events` does the same by hand.

### AU-5 What is audited
- Sign-ins, proofs, imports, tests and every probe, retests, notice transitions, risk acceptances,
  report and finding views, look-alike decisions and takedown requests, network proofs and checks
  of the whole network, cloud checks, assistant drafts and settings, integrations, vendor reviews,
  consultant grants and everything a consultant changes, deadline events (the actions seen in the walkthrough
  include `scope.proof_started`, `testing.run_started`, `notice.approved`, `finding.overdue`).

## 27. Safe by design (SD)

### SD-1 What Pinkward will never do
- **Where:** `ETHICS.md` hard limits; printable rules document section 5; ADR 0006.
- **What it does:** nothing outside a verified scope; nothing ever sent to a look-alike domain or
  to a vendor's systems; cloud accounts only read; no outside search engine; no Internet-wide,
  country-wide, sector-wide or vendor-wide search; no denial of service, brute force, fuzzing,
  state changes, data writes, persistence, exploit code or credential lists; no patient data or medical images; no public lists
  of exposed systems; level 3 and third-party notices always need a second person.
- **Why it matters:** the tool cannot be turned into a weapon against others, and it cannot break
  your own systems.

### SD-2 Every control together
- Verified scopes (SC), scope lock (SC-8), egress guard (AV-7), signed levels (AV-3), protected
  packs (KP-2), rate limits, testing window, emergency stop (AV-10), two-person rules, tamper-evident
  audit (AU), data minimisation (banners cut to 256 characters, no screenshots, IP addresses treated
  as personal data with retention jobs).

## 28. Consultants and the Portfolio (CN)

### CN-1 Consultants page
- **Where:** `/orgs/<org>/consultants/` · menu (top) › Consultants; members only, a consultant never
  sees it.
- **What it does:** "Let a consultant in": the consultant's username or e-mail address, What they
  can do (Read only, Read and work), What they do for you, Until (at most 365 days; the access stops
  at the end of that day). Table "Who can see it now": Consultant, Can, For, Until, Let in by, Last
  seen, **Change or end**.
- **Why it matters:** an outside helper, such as a managed security provider, sees only what you
  allow, until a date you choose, and everything is recorded.
- **When to use it:** when you hire outside help, and when the work ends.
- **Decision it enables:** who outside may see or work on the organization, what they may do and
  until when.
- **Depends on:** an administrator; the consultant's account, created by the operator.

### CN-2 Read only, Read and work, never an administrator
- **What it does:** Read only: every page, and nothing changes (like a viewer). Read and work: they
  can also update problems, upload data, record reviews and run the safe tests your administrators
  already allowed (like an analyst). Never an administrator: a consultant cannot let anyone else in,
  prove a domain or network, connect a cloud account, a tracker or a chat, or approve what needs a
  second administrator. Each grant, change and end, and everything they change, goes to the activity
  record. A second sign-in factor (MFA) is advised.

### CN-3 Portfolio
- **Where:** `/portfolio/` (header › Portfolio for consultants; in local mode, "Act as
  Consultant").
- **What it does:** the organizations that let the consultant in, side by side: Open problems by
  how urgent, Late, Fixed on time (last 90 days), Security score with its 90-day line and the change
  against 30 days ago; sort by Most to do first, Lowest score first, Most late first or By name; an
  "Access ending soon" warning. Nothing is added up across organizations: each row is read from that
  organization alone, through its own grant.
- **Why it matters:** one person can look after several clients without mixing their data.
- **When to use it:** at the start of a consultant's day.
- **Decision it enables:** which client needs attention first.
- **Depends on:** grants (CN-1).
- **States and messages:** "Riverside Water Utility (training) ends in 9 days. If the work goes on,
  ask its administrators to extend your grant."; on an organization's Home, "You are: a consultant ·
  Read and work until …".

### CN-4 Help programs
- **Where:** `/orgs/<org>/programs/` · Help programs (members only).
- **What it does:** joins a program (a chamber of commerce, a clinic, a response team) with an
  invitation code. It receives counts once a month, with or without the organization's name; never
  problems, addresses or people.
- **Decision it enables:** whether to take part, and to leave at any moment.
- **Depends on:** administrator role and a code.

## 29. Operators and periodic jobs (OP)

### OP-1 Management commands
| Command | Purpose |
|---------|---------|
| `runlocal` | local mode (GS-3) |
| `load_training_data` | training scenarios (OR-3) |
| `sync_vulnerability_context` | download KEV and EPSS and re-prioritise (PR-1) |
| `verify_audit_chain` | check every audit chain (AU-3) |
| `purge_audit_events` | retention purge (AU-4) |
| `drill_syslog` | syslog receiver for drills (DR-5) |

### OP-2 Periodic jobs
| Job | Every |
|-----|-------|
| Purge expired audit events | day |
| Posture checks | day |
| Expire overdue drills | hour |
| Enforce remediation deadlines | hour |
| Re-check ownership proofs | 6 hours |
| Sync KEV and EPSS | day |
| Refresh notice outcomes | day |
| Purge old decoy events | day |
| Record security scores | day |
| Check of the whole network (next slice, while the window is open) | hour |
| Read the DMARC reports mailbox (when configured) | hour |
| Refresh DMARC senders and findings | day |
| Send and update tickets and chat messages | minute |
| Purge old integration events | day |
| Vendor access reminders and findings | day |
| Close lapsed consultant grants | day |
| Check cloud accounts | day |
| Surface monitoring (discovery, posture, look-alike domains, Find my networks) | week |

In local mode the daily and more frequent jobs run once when the server starts; the weekly one waits
a week.

### OP-3 Settings an owner may touch
- `AUDIT_RETENTION_DAYS`, `DECOY_EVENT_RETENTION_DAYS`, `SURFACE_SNAPSHOT_RETENTION_DAYS`,
  `ACTIVE_TESTING_ENABLED` (instance-wide switch), `ACTIVE_TESTING_MAX_PROBES_PER_MINUTE`,
  `ACTIVE_TESTING_MAX_TARGETS`, `ACTIVE_TESTING_SWEEP_ADDRESSES`, `DRILL_SYSLOG_SOURCES`,
  `LOOKALIKE_MAX_CT_QUERIES`, `LOOKALIKE_MAX_DNS_CHECKS`, `DMARC_IMAP_HOST`, `DMARC_IMAP_USER`,
  `DMARC_IMAP_PASSWORD`, `CLOUD_AWS_ACCESS_KEY_ID`, `CLOUD_AWS_SECRET_ACCESS_KEY`,
  `CLOUD_AWS_SESSION_TOKEN`, `CLOUD_AWS_KEYS_ORGANIZATION`, `ASSISTANT_OLLAMA_MODEL`, each
  integration's secrets, `TUTORIAL_URL`. Keys and passwords live only in the environment, never in
  the database.

### OP-4 Admin and health check
- **Where:** header › Admin (`/admin/`, superusers); `/healthz` answers `{"status": "ok"}`.

### OP-5 Accounts and deployment
- Docker Compose (`web`, `worker`, `beat`, PostgreSQL, Valkey) behind a TLS proxy; accounts created
  by the operator; MFA recommended at the proxy or identity provider (`ETHICS.md`, "For instance
  operators").

## Signing in (SI)

### SI-1 Signing in
- **Where:** `/orgs/<org>/sign-in/` · Signing in.
- **What it does:** shows who has a second step and lets an administrator ask everyone for it after
  7, 14 or 30 days. In local mode nobody signs in, so it changes nothing.
- **Depends on:** administrator role, with a second step of their own.

### SI-2 My sign-in
- **Where:** header › My sign-in (`/accounts/second-step/`; not in local mode).
- **What it does:** each person sets up an authenticator app, passkeys and recovery codes.
- **Depends on:** an account.

### SI-3 Passes for programs
- **Where:** `/orgs/<org>/passes/` · Passes for programs.
- **What it does:** an administrator makes a pass that lets one program read one organization, only
  the parts ticked, for at most 90 days. It never changes anything. Training organizations cannot be
  read by programs.
- **Depends on:** administrator role.

## Rules for programs and for people (GA, CB)

### GA-1 Ask before touching
- **Where:** `/orgs/<org>/gate/` · Safety checks › Ask before touching.
- **What it does:** an AI agent or a testing tool asks whether it may touch a system. The answer
  follows the signed rules and a list of what other programs must never touch. It stops only the
  programs that ask, and the page says so.
- **Depends on:** signed rules; a pass.

### CB-1 Call back to check
- **Where:** `/orgs/<org>/call-back/` · Safety checks › Call back to check.
- **What it does:** a written rule for payments, password resets and remote help, and a drill by hand
  to practise it. Nothing is sent to anybody and no names are kept.
- **Depends on:** nothing.

## More places to look (EX)

### EX-1 What AI assistants say
- **Where:** `/orgs/<org>/ai-answers/`.
- **What it does:** takes the web addresses and phone numbers out of an answer the person pastes, and
  says which are not theirs. The text is not kept, and no assistant is contacted.

### EX-2 Your web pages
- **Where:** `/orgs/<org>/web-pages/`.
- **What it does:** reads up to 10 chosen pages once a day, inside the signed hours, and reports new
  scripts, hidden links and spam.

### EX-6 Your chatbots
- **Where:** `/orgs/<org>/web-pages/chatbots/`, from Your web pages.
- **What it does:** lists the chat products seen in the watched pages, who answers for each one and
  what a person checked. Pinkward never talks to a chatbot.

### EX-3 Package names
- **Where:** `/orgs/<org>/package-names/`.
- **What it does:** from an uploaded list of packages, finds private, made-up or mistyped names that
  a stranger could publish.

### EX-4 Keys left in code
- **Where:** `/orgs/<org>/keys-in-code/`.
- **What it does:** follows each key found by a free program on the person's own computer until it is
  changed. The keys themselves are never kept.

### EX-5 Leaked passwords
- **Where:** `/orgs/<org>/leaked-passwords/`.
- **What it does:** counts of the organization's addresses in public breaches, and what to do about
  each one. No address and no password is kept.

## 30. Glossary terms (GL)

Terms that appear in the app and need a plain definition the first time: attack surface, scope,
CIDR / address block, domain, host name, DNS, TXT record, reverse DNS, HTTPS, TLS, certificate,
certificate transparency, MX, NS, CNAME / alias, SPF, DKIM, DMARC, MTA-STS, BIMI, DNSSEC,
security.txt, HTTP security headers (HSTS, CSP), RDAP, CERT / CSIRT, attestation, candidate, scope
lock, Shadowserver, banner, port, service, endpoint, fingerprint, knowledge pack, CVE, KEV,
EPSS, exploit, exposure, automatable, human impact, priority (Immediate, Urgent, Planned, Monitor),
exposure chain, finding, remediation, response target / SLA, risk acceptance, retest, verified
fixed, rules of engagement, egress guard, testing window, maintenance window, protected equipment,
emergency stop, probe, level 0–3, controlled simulation, detection drill, SIEM, syslog, webhook,
HMAC, ATT&CK technique, Suricata, Sigma, decoy / honeypot, STIX, TLP, notice, k-anonymity, NIST CSF
2.0, CIS Controls v8, posture score, evidence pack, SHA-256, hash chain, manifest, audit log, anchor,
documentation addresses, local mode, two-person rule, subdomain takeover, ACME, look-alike
domain, punycode, takedown request, registrar, abuse contact, AS (autonomous system), BGP, shared
provider, check of the whole network, "Not in your inventory", DMARC report (rua), sender,
quarantine, reject, AI model / LLM, placeholder, draft, AWS, IAM, role, external ID, bucket,
security group, load balancer, vendor access, VPN, remote support tool (RMM), shared account, API
key, SOC 2 report, attack path, chain, HIPAA, PCI DSS, SOC 2, ISO/IEC 27001, control, issue
tracker, integration, consultant, grant, MFA, portfolio, security score.
