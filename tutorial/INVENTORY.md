# Inventory of Breakwater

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
| **Where** | URL (`<org>` is the organization's slug, for example `saltmarsh-logistics-training`) and place in the sidebar or header |
| **What it does** | The behaviour, in plain words |
| **Why it matters** | One sentence for someone who is not technical |
| **When to use it** | The moment in a normal week when it is useful |
| **Decision it enables** | What the person can decide after using it |
| **Depends on** | What must exist first |

`States and messages` lists empty states, badges, warnings and errors seen in the app.

The sidebar of an organization has five groups:

| Group | Items |
|-------|-------|
| (top) | Overview |
| Exposure | Scopes, Attack surface, Changes, Services, Imports |
| Testing | Posture, Active testing, Detection drills |
| Response | Findings (with a count of open findings), Notices, Detection rules, Decoys |
| Reporting | Report, Audit log, Metrics |

---

## 1. Getting started (GS)

### GS-1 What Breakwater is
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
  administrator. The first run creates the database, two local administrators and both training
  scenarios; background jobs (tests, discovery, monitoring) and the periodic jobs run inside the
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

### GS-4 The two local administrators and "Act as…"
- **Where:** header, right side: a green pill with the current name ("Local admin" or "Second
  admin") and the button **Act as Second admin** / **Act as Local admin**; `POST /local/switch`.
- **What it does:** switches the session between `local-admin` and `local-admin-2`. Neither has a
  password. The page reloads with "You are now Second admin." Pages that need a second person say
  so: "In local mode, use "Act as Second admin" at the top to approve it."
- **Why it matters:** some decisions are safer with two people (approving a notice, level 3 tests,
  accepting a risk, attestations); on one computer the switch plays the second person.
- **When to use it:** right after asking for an approval, to approve it as the other administrator.
- **Decision it enables:** completing two-person workflows alone while learning.
- **Depends on:** local mode (GS-3).

### GS-5 The header
- **Where:** every page.
- **What it does:** the logo goes back to the organization list; the organization switcher (a menu
  with the person's organizations and "All organizations"); **Public statistics**; **Attestations**
  (staff only); **Admin** (superusers only); the local-mode pill and "Act as…" (GS-4), or **Sign
  out** outside local mode; a "Skip to content" link for keyboard users.
- **Why it matters:** it is how you move between organizations and reach the instance-wide pages.
- **When to use it:** when you manage more than one organization, or as an operator.
- **Decision it enables:** which organization to work on.
- **Depends on:** being a member of an organization.

### GS-6 The sidebar
- **Where:** left side of every organization page (table above); on small screens it stacks above
  the content.
- **What it does:** groups the sections by what people do: see the exposure, test it, respond to
  it, report on it. The current page is highlighted; Findings shows the number of open findings.
- **Why it matters:** it is the map of the product; the tutorial follows the same order.
- **When to use it:** always.
- **Decision it enables:** where to go next.
- **Depends on:** an organization.

### GS-7 Organizations list
- **Where:** `/orgs/` (logo, or "All organizations").
- **What it does:** one tile per organization with kind and sector, open findings, verified scopes
  and your role.
- **Why it matters:** a CERT or a provider can look after several organizations from one place.
- **When to use it:** at the start of a session.
- **Decision it enables:** which organization needs attention.
- **Depends on:** memberships.
- **States and messages:** "You are not a member of any organization yet. Ask an administrator of
  this instance to add you."

### GS-8 Overview (dashboard)
- **Where:** `/orgs/<org>/` · Sidebar › Overview.
- **What it does:** the one-page summary: buttons **Report** and **Review findings**; tiles for
  Open findings (by priority), Overdue (and due soon), Security score (exposure, checks, detection),
  Exposed services (names and addresses found, candidates to verify) and Verified scopes (proofs
  pending); **Fix first** (top five open findings); **What changed since** (last week's changes, up
  to five); **Testing** (emergency-stop state and last run); **Data** (last import, last discovery).
- **Why it matters:** in thirty seconds it says how exposed you are, what is late and what to do
  first.
- **When to use it:** every morning or every Monday.
- **Decision it enables:** what to fix first and whether anything changed that you did not expect.
- **Depends on:** verified scopes and data.
- **States and messages:** "Proof of ownership needs attention" (scope lapsing or lapsed); the
  onboarding checklist "See your attack surface in three steps" (add your domain, publish one DNS TXT
  record, see your surface) until done; "No open findings in your verified scopes."; "No photo of
  your surface yet…" with **Take the first photo now**; "Monitoring is taking a new photo of your
  surface."; "No test has run yet."; "Start by adding the networks and domains your organization
  controls…" when no scope is verified.

### GS-9 Roles
- **Where:** organization tile and Overview ("Your role: Administrator"); `orgs/models.py`.
- **What it does:** viewer (read), analyst (import, edit plans, draft notices, run checks and
  synthetic drills), administrator (manage scopes, sign rules, approve, start tests). Accounts are
  created by the operator; there is no self-service sign-up.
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
- **Where:** organization tile, Overview meta line; created by the operator (Admin).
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
- **What it does:** discovery, posture checks and search-engine lookups answer from recordings
  (`inventory/training.py`, `intel/recordings/`), never from the internet; deadlines run but no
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
  `status`); six exposed services from its inventory (SSL VPN with CVE-2024-21762 in CISA KEV, Redis
  holding customer sessions, Remote Desktop, a published `.git` folder, POP3, a directory listing),
  plus what the recorded search engine adds (a Jenkins panel and Elasticsearch, "Not in your
  inventory"); rules of engagement signed at level 2 for the office network, every day 08:00–18:00
  UTC; a week of surface monitoring (`--history`).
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
  row outside the scopes and an invalid row to show the scope lock; no domain scope, so its Overview
  shows the three-step onboarding checklist and the empty states.
- **Why it matters:** shows industrial and building equipment, protected packs and empty states.
- **When to use it:** modules on knowledge packs and protected equipment.
- **Decision it enables:** none.
- **Depends on:** OR-3 or local mode.

## 3. Proving that something is yours: scopes (SC)

### SC-1 Scopes list and "Add a scope"
- **Where:** `/orgs/<org>/scopes/` · Sidebar › Exposure › Scopes; form `POST /scopes/new`.
- **What it does:** lists networks (CIDR) and domains with status (Verified, Not verified, Renewal
  needed, Lapsed) and "Valid until". Administrators add a scope: type (Network (CIDR) or Domain),
  value ("For example 203.0.113.0/24 or plant.example.org.") and an optional description.
- **Why it matters:** Breakwater only collects, shows and tests what you have proven you control.
- **When to use it:** first thing, and whenever the organization gets a new domain or address block.
- **Decision it enables:** what Breakwater may look at and test.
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
- **Where:** scope list badges, scope page message, Overview "Proof of ownership needs attention".
- **What it does:** automated proofs are re-checked automatically before they expire (every six
  hours, job `scopes.refresh_ownership_proofs`); an attestation warns in its last 30 days. When a
  proof lapses, the scope's data are hidden and nothing new is collected or tested until a new proof
  is verified; every lapse is audited.
- **Why it matters:** ownership can change; Breakwater stops when it is no longer sure.
- **When to use it:** when the warning appears.
- **Decision it enables:** renew now or let the scope go.
- **Depends on:** SC-2.

### SC-8 Scope lock
- **Where:** every import, test and search-engine answer (`inventory/scope_lock.py`); visible as
  "Outside scope (discarded)" on Imports.
- **What it does:** keeps a row only if its address is inside an active network scope or its host
  name inside an active domain scope; everything else is discarded before storage and only counted.
- **Why it matters:** a mixed or malicious file can never be used to store other people's data.
- **When to use it:** automatic.
- **Decision it enables:** trust that only your data are stored.
- **Depends on:** verified scopes.

### SC-9 Candidates waiting for verification
- **Where:** Attack surface › "To verify"; Overview tile "… to verify".
- **What it does:** names and addresses found from your domain but outside your verified scopes
  (for example a hosting provider or a status page) wait as candidates, with a one-click
  **Verify <scope>** that adds the scope that would promote them. They are never checked or tested.
- **Why it matters:** you see the whole picture without Breakwater touching anything that might be
  someone else's.
- **When to use it:** after each discovery.
- **Decision it enables:** "is this mine?" — verify it, or leave it as a third party.
- **Depends on:** discovery (DI).

## 4. Discovering the surface (DI)

### DI-1 Attack surface page
- **Where:** `/orgs/<org>/inventory/surface/` · Sidebar › Exposure › Attack surface.
- **What it does:** "Domains, host names, mail servers and addresses found from your verified
  domains. Nothing here was scanned." Sections: Confirmed (type, name, found as, points to, last
  seen), To verify (SC-9), Address blocks, Mail providers, Recent discoveries; **Discover again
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

## 5. Monitoring the surface (MO)

### MO-1 Dated photos
- **Where:** Changes › Photos table (taken, after, names, checks, changes).
- **What it does:** after every discovery and posture run, Breakwater keeps a photo of what it saw:
  names and where they point, mail and name servers, certificate expiry dates, every check result.
  Photos are kept 180 days (`SURFACE_SNAPSHOT_RETENTION_DAYS`), the latest always.
- **Why it matters:** two photos compared show what changed, like before-and-after pictures.
- **Depends on:** discovery or posture checks.

### MO-2 Changes page and "What changed since"
- **Where:** `/orgs/<org>/changes/` · Sidebar › Exposure › Changes; compare with **7 / 30 / 90
  days**; the Overview shows the first five.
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
- **Where:** Changes › Monitoring runs; button **Run monitoring now** (analysts).
- **What it does:** discovery of every verified domain, then the posture checks, then the
  comparison; weekly job `monitoring.run_scheduled_monitoring`; statuses Done, Done with errors,
  Running, Did not finish; "By: Weekly schedule" or the person.
- **States and messages:** "Monitoring started: … Changes appear here when it ends."; "Monitoring
  is already running."; "Verify a domain first: monitoring starts from your verified domains."

### MO-5 Certificates about to expire
- **What it does:** "The certificate expires on …, in N days." with "Renew it before …, and automate
  renewal (for example with ACME)."; a TLS check that fails only for its date is reported once, as
  the certificate.

## 6. Basic posture (PO)

### PO-1 Posture page
- **Where:** `/orgs/<org>/posture/` · Sidebar › Testing › Posture; **Run checks now** (analysts).
- **What it does:** tiles for Posture score, Failing, Need attention, Passing; one table per domain
  and host name: Check, Result, What it means (with Source link), First fix, Framework (NIST CSF
  2.0 and CIS v8). Runs every day (`posture.run_scheduled_checks`) and on demand. Reads only what the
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

### PO-3 Posture score
- **What it does:** share of checks passed (a warning counts half; information and errors are not
  counted); only confirmed assets in a scope that is still verified count.

## 7. Inventory and imports (IM)

### IM-1 Imports page and upload
- **Where:** `/orgs/<org>/inventory/imports/` · Sidebar › Exposure › Imports.
- **What it does:** upload a CSV (up to 10 MB): **Shadowserver report (CSV)** or **Own inventory
  (CSV)** with columns `ip, port, transport, protocol, vendor, product, version, hostname,
  observed_at, country, banner, cves`; tick "This file is a complete snapshot" to mark services
  missing from it as resolved. "Recent imports" shows kept, outside scope (discarded) and invalid
  rows.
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

### IM-3 Exposed services
- **Where:** `/orgs/<org>/inventory/assets/` · Sidebar › Exposure › Services.
- **What it does:** every service the internet could see inside verified scopes (endpoint, service
  from the knowledge base or "Unclassified", device, last seen); **Import data**.
- **States and messages:** "No exposed services in verified scopes."; "Decoy" badge.

### IM-4 Service detail and context
- **Where:** `/orgs/<org>/inventory/assets/<id>/`.
- **What it does:** findings on the service; "What the internet saw" (when, source, what was
  reported, a banner excerpt of at most 256 characters); **Context** form: Criticality (Not set,
  Low, Medium, High, Safety-critical), Compensating control (recorded by an administrator, makes
  exposure "controlled"), "This is a decoy (honeypot) I operate".
- **Why it matters:** only the owner knows that this Redis holds customer sessions; telling
  Breakwater changes the priority.
- **Decision it enables:** raise or lower the priority with facts.
- **States and messages:** "Asset context updated and findings re-prioritised."; "Could not update
  the asset."

### IM-5 "Query now" (search-engine connector)
- See SE-2.

## 8. Search-engine connector (SE)

### SE-1 What the internet sees, without sending a packet
- **Where:** Imports › "What the internet sees (Shodan)"; ADR 0009; `intel/search.py`.
- **What it does:** asks a search engine that already scanned the internet about one address at a
  time, only addresses inside verified scopes or that verified domains point to (each authorized
  again right before the call; never a search query); at most 100 per run, one per second, answers
  reused for 7 days; services older than 90 days left out; answers pass the scope lock.
- **Why it matters:** you see yourself the way an attacker sees you, and nothing reaches your
  systems.
- **When to use it:** daily (automatic) or **Query now**.
- **Decision it enables:** which services exist that nobody knew about.
- **Depends on:** verified scopes; an API key (except training).
- **States and messages:** "Last query … addresses asked, … reused, … services kept, … not in your
  inventory"; "Training data: the answers are recorded; no key is used and nothing is sent."; "The
  Shodan connector is off: no API key is set. Add SHODAN_API_KEY to the environment (or to .env in
  development) and restart."; "Asking … about your verified scopes. New services appear in the
  imports when it ends."; "A search-engine pass is already running."

### SE-2 "Query now"
- **Where:** button on the Imports card (`POST /orgs/<org>/decoys/search-engine`).

### SE-3 "Not in your inventory" finding
- **Where:** Findings, title "Not in your inventory".
- **What it does:** a service only the engine has seen (no inventory, report or test) opens a
  finding with a plan: find out whose service it is, remove it or add it to the inventory, check it
  like the rest; it closes when another source sees the service; absence from an answer never
  resolves a finding.
- **Why it matters:** forgotten services are not patched or watched.

### SE-4 The API key lives only in the environment
- **What it does:** `SHODAN_API_KEY` is read from the environment (or `.env` in development), never
  stored in the database or logged; errors keep only their type.
- **Why it matters:** a leaked database does not leak a paid key.

## 9. Knowledge packs (KP)

### KP-1 Packs and what an entry holds
- **Where:** `knowledge/fingerprints/<pack>/*.yaml`; seen on every finding (summary, plan, ATT&CK,
  frameworks, references) and in Detection rules.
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

## 10. Vulnerabilities and explainable priorities (PR)

### PR-1 CISA KEV and FIRST EPSS
- **Where:** Findings page note and footer ("Data sources: CISA KEV updated … · FIRST EPSS updated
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
- **Where:** finding page › "Exposure chain"; rules in `knowledge/combinations.yaml`.
- **What it does:** three rules raise priorities when findings combine: an administration panel
  and an exploited flaw on the same host (to Immediate); a data store that may answer without a
  password on a public address (to at least Urgent); remote access beside an industrial or building
  protocol (one level up). Badges "Planned → Urgent" or "Already Immediate"; "Together with: …".
  A rule only raises; when several match, the highest wins; a broken chain stops raising.
- **Why it matters:** two medium problems on the same machine can be one serious problem.

### PR-5 Possibly related vulnerabilities
- **What it does:** CVE, "Listed, due …" in KEV or "Not listed", EPSS probability; "A passive view
  cannot see firmware versions. Confirm with the vendor whether your version is affected."

### PR-6 One stable order
- **What it does:** everywhere: priority, then EPSS, then score, then oldest, then id.

## 11. Remediation and deadlines (RE)

### RE-1 Findings list and filters
- **Where:** `/orgs/<org>/findings/` · Sidebar › Response › Findings.
- **What it does:** columns Priority, Finding, Endpoint, Status, Deadline (badge and text such as
  "Due 2026-12-11 (10 days left)" or "Overdue since …"), First seen; filters **Open**, **Overdue**,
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
- **Where:** `/orgs/<org>/findings/targets` (link from Findings and every deadline card).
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
  "What changed" for monitoring and search-engine findings; banners "Verified fixed" or "Still
  present".

## 12. Safe active validation (AV)

### AV-1 Active testing page
- **Where:** `/orgs/<org>/testing/` · Sidebar › Testing › Active testing.
- **What it does:** emergency-stop status; "Your scopes" with signed level and level allowed now;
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
  signed rate.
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
  reported but not confirmed goes back to open.
- **Why it matters:** "fixed" stops being a promise and becomes evidence.

## 13. Detection drills (DR)

### DR-1 Drills page
- **Where:** `/orgs/<org>/drills/` · Sidebar › Testing › Detection drills.
- **What it does:** tiles (Techniques with a detected drill, last 90 days; Techniques covered;
  Median time to detect); "Launch a drill" table per service with its rule; "Recent drills";
  "Coverage by technique"; "Confirm alerts automatically".

### DR-2 Launch: synthetic log event or benign connection
- **What it does:** a synthetic log event sends no traffic: it shows one firewall log line with a
  token for you to feed to your log pipeline (analysts); a benign connection sends one marker line
  `BREAKWATER-DRILL <token>` through the egress guard (administrators). Both need rules signed at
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

## 14. Detection rules and decoys (DE)

### DE-1 Detection rules and the bundle
- **Where:** `/orgs/<org>/detection/` · Sidebar › Response › Detection rules; **Download bundle**.
- **What it does:** per service type: assets, Suricata rules, suggested decoy template; a ZIP with
  `README.txt`, `suricata/exposure.rules`, `suricata/address-groups.yaml` (your verified ranges)
  and `sigma/*.yml` for firewall logs. "Rules detect the use of exposures that still exist; removing
  the exposure is still the fix."

### DE-2 Decoys and shared indicators
- **Where:** `/orgs/<org>/decoys/` · Sidebar › Response › Decoys.
- **What it does:** explains decoys ("a fake system placed inside your network… any interaction is
  a strong alert"); lists services marked as decoys (IM-4); imports decoy logs (Conpot JSON or the
  generic JSON-lines schema); **Download STIX bundle** with a TLP label and a period: only public
  source addresses that touched your decoys, never your exposure data; suggested decoy templates.
- **States and messages:** "No service is marked as a decoy…"; "Imported N events; N lines
  rejected."; "Choose a TLP label and a period."

### DE-3 Guide
- `docs/guides/detection-and-deception.md`: using the bundle, placing decoys, sharing indicators,
  drills.

## 15. Notices (NO)

### NO-1 Notices list
- **Where:** `/orgs/<org>/notices/` · Sidebar › Response › Notices; **New notice**.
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
  fix, the TLP label, how to reply or opt out; never exploit details.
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

## 16. Metrics (ME)

### ME-1 Remediation metrics
- **Where:** `/orgs/<org>/metrics/` · Sidebar › Reporting › Metrics.
- **What it does:** Open findings (overdue), Fixed, Risk accepted, Fixed within target, Fixed within
  30 / 90 days, open findings by priority, notice outcomes by channel. "A fix and an accepted risk
  are counted apart: accepting a risk is never a remediation."

### ME-2 Opt-in public statistics
- **Where:** Metrics › "Public statistics" (**Contribute to public statistics**, **Save
  preference**); public page `/stats/` (header › Public statistics) and `/stats.json`.
- **What it does:** off by default; only counts by country, sector and category, monthly and frozen
  until the next month; cells with fewer than 10 findings or 3 organizations suppressed; never
  addresses, names or vendors.
- **States and messages:** "Preference saved."; "Not enough contributed data to publish any figures
  yet."

## 17. Reports (RP)

### RP-1 Executive report
- **Where:** `/orgs/<org>/reports/` · Sidebar › Reporting › Report (and Overview › Report).
- **What it does:** posture score (0–100) with its three parts and weights (exposure 50, posture
  checks 30, detection coverage 20); "How the score moved" (daily snapshots); key numbers (open,
  resolved, median time to fix, median time to detect); top risks with NIST CSF 2.0 and CIS v8
  codes; NIST CSF 2.0 table (gaps and met per outcome, Recover has no automated evidence); CIS
  Controls v8 table. Prints to PDF.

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
- **Where:** **Evidence pack (ZIP)** on the report and on the Audit log.
- **What it does:** `report.html`, `report.json`, the two CSVs, one JSON per CSF 2.0 subcategory and
  per CIS control with the evidence for and against it, `audit/chain.json`, `manifest.json` (SHA-256
  and size of every file and the chain head) and `SHA256SUMS` (checkable with `sha256sum -c`).
- **Why it matters:** one file to hand to an auditor that proves what was found and fixed, and that
  nothing was edited afterwards.

## 18. Tamper-evident audit log (AU)

### AU-1 Audit log page
- **Where:** `/orgs/<org>/reports/audit` · Sidebar › Reporting › Audit log.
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
  report and finding views, search-engine runs, deadline events (the actions seen in the walkthrough
  include `scope.proof_started`, `testing.run_started`, `notice.approved`, `finding.overdue`).

## 19. Safe by design (SD)

### SD-1 What Breakwater will never do
- **Where:** `ETHICS.md` hard limits; printable rules document section 5; ADR 0006.
- **What it does:** nothing outside a verified scope; no Internet-wide, country-wide, sector-wide or
  vendor-wide search; no denial of service, brute force, fuzzing, state changes, data writes,
  persistence, exploit code or credential lists; no patient data or medical images; no public lists
  of exposed systems; level 3 and third-party notices always need a second person.
- **Why it matters:** the tool cannot be turned into a weapon against others, and it cannot break
  your own systems.

### SD-2 Every control together
- Verified scopes (SC), scope lock (SC-8), egress guard (AV-7), signed levels (AV-3), protected
  packs (KP-2), rate limits, testing window, emergency stop (AV-10), two-person rules, tamper-evident
  audit (AU), data minimisation (banners cut to 256 characters, no screenshots, IP addresses treated
  as personal data with retention jobs).

## 20. Operators and periodic jobs (OP)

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
| Record posture scores | day |
| Search-engine lookups | day |
| Surface monitoring | week |

In local mode the daily and more frequent jobs run once when the server starts; the weekly one waits
a week.

### OP-3 Settings an owner may touch
- `SHODAN_API_KEY`, `AUDIT_RETENTION_DAYS`, `DECOY_EVENT_RETENTION_DAYS`,
  `SURFACE_SNAPSHOT_RETENTION_DAYS`, `ACTIVE_TESTING_ENABLED` (instance-wide switch),
  `ACTIVE_TESTING_MAX_PROBES_PER_MINUTE`, `ACTIVE_TESTING_MAX_TARGETS`, `DRILL_SYSLOG_SOURCES`.

### OP-4 Admin and health check
- **Where:** header › Admin (`/admin/`, superusers); `/healthz` answers `{"status": "ok"}`.

### OP-5 Accounts and deployment
- Docker Compose (`web`, `worker`, `beat`, PostgreSQL, Valkey) behind a TLS proxy; accounts created
  by the operator; MFA recommended at the proxy or identity provider (`ETHICS.md`, "For instance
  operators").

## 21. Glossary terms (GL)

Terms that appear in the app and need a plain definition the first time: attack surface, scope,
CIDR / address block, domain, host name, DNS, TXT record, reverse DNS, HTTPS, TLS, certificate,
certificate transparency, MX, NS, CNAME / alias, SPF, DKIM, DMARC, MTA-STS, BIMI, DNSSEC,
security.txt, HTTP security headers (HSTS, CSP), RDAP, CERT / CSIRT, attestation, candidate, scope
lock, Shadowserver, Shodan, banner, port, service, endpoint, fingerprint, knowledge pack, CVE, KEV,
EPSS, exploit, exposure, automatable, human impact, priority (Immediate, Urgent, Planned, Monitor),
exposure chain, finding, remediation, response target / SLA, risk acceptance, retest, verified
fixed, rules of engagement, egress guard, testing window, maintenance window, protected equipment,
emergency stop, probe, level 0–3, controlled simulation, detection drill, SIEM, syslog, webhook,
HMAC, ATT&CK technique, Suricata, Sigma, decoy / honeypot, STIX, TLP, notice, k-anonymity, NIST CSF
2.0, CIS Controls v8, posture score, evidence pack, SHA-256, hash chain, manifest, audit log, anchor,
documentation addresses, local mode, two-person rule, subdomain takeover, ACME.
