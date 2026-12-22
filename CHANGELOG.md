# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed (what counts as "Verified fixed")

Only evidence earns the label (ADR 0013). Four rules were looser than that:

- A port that refuses the connection no longer verifies a fix by itself. A service stopped for
  maintenance, or too busy to accept connections, refuses too. A refusal now confirms a fix that
  somebody reported; on a finding nobody reported as fixed the retest gives "No conclusion" and
  says to report the fix first. The retests the platform schedules by itself follow the same rule.
- The same holds for a port that stays silent while another port of the address answers. And a
  fix proven by silence is tested again the next day instead of a month later.
- The witness, the other port that shows the address can be reached, is asked before and after
  one more silent try. Asked once, after the silence, it could answer just as an outage ends. The
  page now says what it shows: that the address can be reached, not that the same machine answered.
- The proof of a domain by a file on its web site was read once, from the address this computer's
  resolver gave. The file is now fetched from an address that every DNS resolver gives for the
  domain (three by default, two must answer), and an alias to somebody else's server is refused, as
  with the DNS record.
- A service that still answers, whose level 2 check no longer finds the problem, is verified as
  before.

The site's demo and the tutorial's captions say the same: a retest confirms a reported fix, and the
practice answer is a closed port, not silence.

### Fixed (a label that did not match what happened)

- A retest of a gateway whose flaw attackers use, with the door now closed, showed "Verified
  fixed" in its message and "Still present" on the page. Both now say "Closed from outside, not
  verified yet", with the reason: someone must look for signs of an intrusion first. The activity
  record says the same.
- With practice data a retest opens no connection: it replays the scenario's recorded answer. The
  message, the page, the resolution and the activity record now say "Verified fixed (practice)"
  and that the answer is recorded.
- "Verified fixed" names the check behind it on the label itself: a retest, a check of the cloud
  account or the posture checks. The list of tickets and the comment on a ticket say it too.
- A finding that came back after a verified fix no longer shows "Still present at the last
  retest": the last retest had found it gone.

### Security

- The remediation assistant marks the one text from outside among its sources. The product a
  service gives of itself can be the title of a web page, written by whoever runs it. It now goes
  between « and », the model is told it is data and never an instruction, a command or an address
  copied from it fails the checks like an invented one, and it is left out when it reads like a
  command or an address. Tested without any model: what a model does with such a title is still
  untested.

### Fixed (what the site and this file said)

- The site said that level 0 "sends nothing to your systems". It does: once a day the posture
  checks connect to port 443 of each web host you have proven is yours, to read the certificate,
  the encryption it accepts, the home page, `security.txt` and the mail policy file. The site, its
  short answers and the tutorial now say so, and say "test connection" where they describe the
  guard, which the daily checks do not pass through.
- The site's demo showed a VPN verified as updated. No retest reads a VPN's version. The example
  now shows what a retest can prove: the gateway no longer answers from the internet, with the
  check for a break-in on record.
- This file said that a domain that changed hands stopped being testable "within three days
  instead of up to 83". The old limit was 90 days, and the three days run from the first daily
  check that fails (fourteen when no resolver answers). The entry below is corrected.

### Changed (the project site)

- The landing page is now a site of several pages that presents Pinkward as what it is: an open
  source project to help people, that nobody sells. It opens with a model of a small company at
  night; bring the ward near something and its light shows what was left open. Other pages say what
  it checks, how it works, what it will never do, who pays for it (nobody), how to install it and
  how to help, and hold the repository's documents.
- The model is drawn by the project itself (`site/model/`): a small path tracer renders it once, and
  the page moves a light over the pictures, with real shadows. Without WebGL, JavaScript or motion
  the page still tells the same.
- "How it works" shows the same model by day, and the screens on the first page are shown at a size
  that can be read.
- It is built with Astro into plain files, with the same rules as before: no trackers, no
  third-party code, a strict security policy.

### Changed (the look of the application)

- The application and the tutorial have the look of the site: cream paper, ink, serif headings,
  square corners and one burgundy accent. Colour is left for what needs your attention.
- The tutorial's screenshots and videos were made again with this look.
- The menu shows one group at a time and marks where you are. *People and sign-in* has its own group,
  and what you use less is under *More* in the top bar.
- Every page links to the project's site and its code (`SITE_URL` and `REPOSITORY_URL`; in local mode
  they need no setting).

### Changed (the mark)

- Pinkward has a new mark: a winged ward, with a pink eye above and an open circle of sight on the
  ground. It has no background, and the icon of the browser tab follows light and dark themes. It
  replaces the ribbon with a check on the site, the app, the tutorial and the README.

### Changed (the tutorial)

- The tutorial is a new course that follows today's menu: 39 short lessons in seven groups, in
  English and Spanish, with a five-minute tour, learning paths, a glossary, search and a page to
  print. The main screens have a captioned video, and the newer ones a short lesson.
- Every screenshot and video is new. They come from a throwaway copy that reaches no other computer,
  and `--any-hour` lets them be made at any time of the day.
- The Tutorial button opens the right lesson for the new screens too.

### Changed (the menu)

- The menu has a new group, *Your name and keys*, for what others can misuse: look-alike domains, what
  AI assistants say, your web pages, mail in your name, package names, keys left in code and leaked
  passwords. *What is exposed* keeps your networks, services, cloud accounts and vendors.

### Removed (anything that could cost money)

- The assistant can no longer be connected to a hosted AI model that charges, and the settings for
  its key and address are gone. Its built-in rules and a free
  model on your own computer (Ollama) stay. An organization that had the hosted one goes on with the
  built-in rules.

### Added (help programs)

- A CERT, a chamber of commerce, a university clinic or a consultant can run a program that helps
  many organizations (ADR 0032). An organization is in it only if one of its administrators writes
  the program's code, reads what it will see and says yes, until a date. It can leave at any moment.
- The program sees counts, once a month: problems open, fixed, proven fixed and back again, and the
  share fixed in 7, 30 and 90 days, which also counts the problems still open. An organization shows
  its name only if it chose to, and small groups are never shown.
- Each organization sees in its activity record who of the program opened the figures, and when.

### Added (ask before touching)

- `POST /api/v1/check`: an AI agent or a testing tool asks whether it may touch a system before it does.
  The answer follows the same signed rules as the tests of the platform, never goes past level 2, and
  every question is in the activity record (ADR 0030). `pinkward_mcp.py` has it as `check_target`.
- A list of what other programs must never touch, and a signed file with the rules for programs that
  cannot ask, checked with `check_scope.py` and no connection.
- The page says plainly that this stops only programs that ask, and how to stop the others.

### Changed (ask before touching)

- The decision of the egress guard is now a class of its own, with the same rules, words and order.

### Added (programs that read your data)

- A read-only API under `/api/v1/`, with an OpenAPI description. An administrator makes a pass for one
  program: it reads one organization, only the parts ticked, for at most 90 days, and stops at once if
  someone ends it or its maker leaves (ADR 0029).
- `pinkward_mcp.py`, one file that joins an AI program on your computer to that API over MCP. It only
  reads. The page says plainly that the maker of the AI program may receive what it reads.
- Text that strangers or your people wrote is always in fields of its own, and banners are never given.
- `API_ENABLED` turns it all off, and `API_REQUESTS_PER_MINUTE` sets the limit of each pass.

### Added (receipts of fixes, and rules nobody can change unnoticed)

- Receipts of fixes: a small signed file that says a test found one problem gone, on which day and
  how, for an insurer, a customer or an auditor (ADR 0025). It hides which system it is unless you
  choose to show it, and says what it does not prove. Anyone checks it on a public page, or with no
  connection with one small program. If the problem comes back, its page says not to use it.
- The rules of engagement now have a real signature, which the egress guard checks before each
  connection. Rules changed in the database allow nothing until someone signs again. Those signed
  before the upgrade keep working.
- The list of connections of each test has a fingerprint in the activity record, and the test's page
  says if the list was changed.
- `manage.py signing_key` shows the platform's key, changes it, or marks it as leaked.

### Added (insurance and questionnaires)

- A page under Reports with what insurers and customers usually ask. Each question is *Verified* (the
  platform looked, with the scope and the day), *Declared* (a person said so and stands behind it) or
  *Not checked*, with the reason (ADR 0027). It prints, goes in the evidence pack as
  `insurance.json`, and has no score.
- Ten questions only a person can answer, such as backups and a second step for mail. Only an
  administrator of the organization answers, never a consultant, and each answer expires within a
  year. A declared answer never makes a control of a framework supported.

### Added (three more frameworks)

- The report and the evidence pack now also link what the platform saw to NIS2 Article 21(2),
  CISA's Cybersecurity Performance Goals 2.0 and UK Cyber Essentials v3.3. Identifiers and our own
  words only, and always guidance, not a certification.

### Added (Azure, Google Cloud and office suites)

- *Cloud accounts* now takes Azure subscriptions and Google Cloud projects from lists that you make
  with the provider's own read-only commands (ADR 0026). No key and no connection. It shows public
  addresses that are not in the inventory, doors open to everyone after all the rules are applied,
  and Google Cloud buckets open to the internet. What the lists do not say is *not known*, and what a
  newer list closes is not called verified.
- *Upload data* reads the reports of ScubaGear (Microsoft 365) and ScubaGoggles (Google Workspace).
  Only the rules and whether they are met are kept, on a domain you verified.

### Added (keys left in code)

- *Keys left in code*: upload the report of gitleaks, in JSON or SARIF, and follow each key until it
  is changed at its provider and then cleaned, with plain steps for each kind. Only the rule, file,
  line, short commit and date are kept. The key, the text around it, and the name, address and
  message of the author are not, even when the report was made without `--redact`.

### Added (files of other tools)

- Scanner files: upload what nuclei, nmap or Prowler wrote on your computer (ADR 0026). Results about
  what is not proven to be yours are counted and never stored, and so are requests, answers and
  settings, which may hold passwords. A problem from a file says *reported by a tool*, no retest
  marks it verified, and only a newer file of the same tool closes it.

### Added (a second step at sign-in, and single sign-on)

- After the password, a code from an authenticator app, with ten recovery codes for a lost phone
  (ADR 0023). An organization's administrator can ask everyone for it, with days to get ready, and
  sees who still has only a password. Changes ask you to confirm it is you and go in the audit log.
- Passkeys as that second step: a fingerprint, a face, a PIN or a security key, which a fake page
  cannot use.
- Single sign-on with the OpenID Connect provider the operator already has, off until it is
  configured (`OIDC_ISSUER`). It opens existing accounts, never creates one and never opens an
  operator's.
- `manage.py reset_second_step <username>` for someone who lost their phone and their codes.
- The admin site signs in through the platform's own page, so its form no longer skips the rate
  limit or the second step.

### Added (which product, which version)

- A catalogue of about 75 products attackers go through (`knowledge/products.yaml`): gateways,
  firewalls, file transfer, remote support, business servers, code and build servers, and AI
  services, with every name each one goes by. Every entry of CISA's KEV list about one of them is
  tied to the findings of that product.
- Versions are compared with the affected ones (from CISA's Vulnrichment, public domain): a finding
  says which flaws affect the version you run, leaves out the ones it already fixes, and says so
  when it cannot tell.
- Ten new kinds of finding: file transfer server, firewall management page, exposed business
  server, code or build server, container registry open to anyone, AI model server, AI workflow
  tool, vector database, MCP server and outdated web site software.
- Tests recognise those products from what they say about themselves (`knowledge/signs.yaml`), with
  GET requests only: no prompt is sent, no tool is called and no list of models is kept.

### Added

- Call back to check, under Safety checks: a written rule for changes in payments, password resets and
  remote help, and a drill by hand to practise it. Nothing is sent to anybody and no names are kept.
- Your chatbots, under Your web pages: which ones your pages have, who answers for each and six
  questions to go through by hand. Pinkward never writes to them.
- Tripwires, under Traps for attackers: a fake page, a fake list of tools for AI assistants or a fake
  AI key that you hide in a place of yours, and a problem to look into when somebody uses it
  (ADR 0031). No striking back is now a hard limit in `ETHICS.md`.
- Your web pages: Pinkward reads the pages you choose once a day, inside your signed rules, and tells
  you when it sees signs that somebody changed them: links or spam in hidden parts, pages that
  differ for search engines, hidden orders for AI assistants (ADR 0024). It also lists their scripts,
  with who answers for each one and why, and opens a problem when a new or changed one shows up.
  It runs no script and never contacts the sites your pages use.

- Certificates: a page with every current certificate of your names, a guess of which are renewed by
  hand and the shorter lifetimes to come. A certificate from a company never seen for that name
  opens a finding.
- Domain and routing control: two new settings checks (is the domain locked against being moved, do
  its name servers exist and are they enough), every network that announces a block instead of only
  the first, and whether the route of each verified network is authorized (RPKI). The last one is
  off until an operator sets `ROUTE_AUTHORIZATIONS_URL`.
- Package names: upload the file that lists the packages of your software and see which names nobody
  has published, which private ones a stranger could take over, which are one letter away from a
  very popular package and which appeared this month, with the fix. The whole lists of PyPI and npm
  are compared here, so no registry learns what you use (`PYPI_NAMES_URL`, `NPM_NAMES_URL`,
  `PYPI_POPULAR_URL`, `NPM_POPULAR_URL`; empty turns each off).
- Priorities also listen to ENISA's EU KEV and to CISA's analysts, and each finding says who
  reports that attackers use its flaw.
- Deadlines can follow the full table of CISA's BOD 26-04, or a rule of 24, 48 or 72 hours for what
  is open to the internet and already attacked. Where CISA asks to look for an intrusion before
  patching, the finding says so first and keeps the answer.
- Leaked passwords: how to look for free, what to do about each breach and a reminder when new ones
  are published. Only counts are kept.
- Kubernetes control ports open to the internet are found, checked with one harmless question and
  retested.
- `evaluate_assistant` counts how many drafts of a model on your computer the checks refuse.
- AI tools and connected apps in the vendor access register: what each one can do, whether a person
  approves it, and its own review checklist.
- Emergency steps for VPNs and firewalls whose flaw attackers use (Fortinet, Citrix, Ivanti, Cisco
  and a general list). Those problems count as verified fixed only after somebody looked for an
  intrusion.
- Fixes that last: a fix proven by a retest is tested once more after 30 days, each fix keeps its
  dates, and *Numbers over time* says how many came back and how long problems stay open, counting
  the ones still open.
- Reports from outside: the `security.txt` file and policy to publish, written for the domains you
  proved, and a record of what strangers report with the day an answer is due. The check of that
  file follows redirects inside the same site and notices dates too far away.
- Five new mail and domain checks: SPF within its limit of lookups, where DMARC reports go, reports
  of failed encrypted mail, who may issue certificates, and when the domain registration ends.
  MTA-STS is compared with the real mail servers. DNS that does not answer no longer counts as a
  missing record.
- Web sites made with WordPress, Drupal or Joomla: the version its home page shows, compared with
  the newest release of its line, and the plugins it uses.
- Ransomware doors: one page with the ways in that ransomware groups use, which are open, and what
  the page cannot see. A flaw those groups use on a public address is now Immediate.
- Services whose maker no longer publishes fixes: the date for each version or model, a problem to
  fix once it passes, and a place to write what a device is when nobody could tell.
- A new figure: hours from CISA's listing to a fix proven by a retest.
- Who can spend on AI models: a connected AWS account can also be read for long-lived keys that may
  run AI models on its bill, and whether a budget would send an alert. Off until an administrator
  turns it on, and only free calls.
- What AI assistants say about you: paste an assistant's answer and see which addresses and phone
  numbers in it are not yours, and which names nobody owns. No AI service is called.
- Alerts within hours: every two hours Pinkward asks CISA whether its catalogue of exploited flaws
  changed. When something you run is in what is new, or ransomware groups start using it, the home
  page says so, administrators get an e-mail (`KEV_ALERT_EMAILS`), and the service is looked at
  once more, within the signed rules, without ever closing the problem by itself.

### Security

- Level 2 looks for eleven files that should never be on a web site: settings files, the `.git`
  folder, backups, debug pages. It keeps the fact that they answer, never what they say, and
  tells apart sites that answer "yes" to any address.
- Ownership is proven with several DNS resolvers that must agree, refuses an alias to somebody
  else's zone, says whether your DNS is signed, and is checked again every day: a domain that
  changed hands stops being testable three days after the first daily check that fails (fourteen
  when no resolver answers at all), instead of up to 90 days.
- The remediation assistant's checks compare whole commands and addresses with the sources: a
  package the sources never named, or a web address without `https://`, no longer slips through.

### Changed

- The names shown next to CIS Controls numbers are ours: the controls' own text has a licence this
  project cannot pass on. The response targets no longer claim to follow BOD 26-04: they borrow
  three of its numbers.
- The KEV sync updates its entries in place, remembers when it first saw each one, records what is
  new on each run and refuses a feed that lost most of its entries.
- Jenkins is a *Code or build server* now, no longer a *Web administration panel*.

### Fixed

- A retest of a service that uses UDP looked at the same number in TCP, found it closed and could
  call the problem *verified fixed*. It now says that our tests cannot see it.
- A retest that got no answer no longer counts as *Verified fixed*. Silence now gives *No
  conclusion*, unless another service of the same address answers in the same run; a check that
  got no usable reply cannot verify a fix either. A finding that comes back, for any reason, loses
  its old *Verified fixed* date.

### Changed (name)

- The project is called Pinkward everywhere: the application, the tutorial, the documentation, the
  drill marker (`PINKWARD-DRILL <token>`), the marker in tickets (`pinkward-task: PW-…`), the
  evidence pack format, the suggested AWS role name and the default `User-Agent`. An instance that
  was already running has to update its drill rules and forwarders to the new marker.

### Changed (landing page)

- The landing page was rebuilt section by section: a first screen with a product card, a band on
  what Pinkward never does, a tour of the main screens drawn in HTML, a demo that explains each
  step, one tab per kind of reader, public figures with dated sources, a section on where to check
  every claim in the repository, questions with an honest comparison against kinds of tools, and
  three ways to start with the install shown one command at a time.
- Repository references on the page stay plain text until the public address is known.
- The landing page explains with motion that plays once and ends in the state the page already
  shows: a made-up company and the map from its domain, a scanner next to Pinkward on the safety
  band, the ownership proof and the fence in How it works, and two more tour questions (open
  services, and which networks are yours). A *Pause motion* switch in the header, or the system's
  reduced-motion setting, shows every final state at once.
- More of the page can be tried by hand: the score that puts the VPN first, the Verified fixed
  stamp on a retest, deadlines that run late, look-alike domains and a takedown signed twice, the
  six steps to refusing forged mail, an attack chain broken by closing one door, vendor access past
  its end date, a ticket's trip to closed, the guard with a working emergency stop, the four
  testing levels as stairs, and short notes on each acronym.
- The last sections can be tried too: an alarm drill you run and time, the activity record as a
  hash chain that breaks when an event is changed, an adviser's clients on one chart, the one-page
  summary report, the install commands typed once with *Skip typing*, and a closing block with the
  hard limits and one main button. All motion now ends; on phones the questions and the comparison
  start shorter.

### Removed (outside search engine)

- The search-engine connector of ADR 0009, with its settings (`SHODAN_API_KEY` and the
  `SEARCH_ENGINE_*` values), its section and *Query now* button on the Imports page, its daily
  task, its recordings and its stored lookups. Pinkward no longer sends the organization's
  addresses to another company, and no key is needed ([ADR 0020](docs/adr/0020-no-outside-search-engine.md)).
- A migration removes what a search engine had said: its imports, observations and the findings
  only it had opened. The audit log is untouched.

### Changed (outside search engine)

- *Not in your inventory* now comes only from Pinkward's own check of a verified network. The
  address rule moved to `inventory.outside.authorize`, and a test fails if the code names a
  search-engine company again.

### Added (consultant mode)

- A *Consultants* page in each organization, where an administrator lets a consultant in: read
  only or read and work, never administrator, for a purpose and until a date (at most
  `CONSULTANT_GRANT_MAX_DAYS`, 365), changed or taken back at any time. Every step, and everything
  the consultant changes, is in the organization's activity record, marked as a consultant's.
- A *Portfolio* for consultants: the organizations they advise side by side, with open problems by
  priority, late and due-soon problems, the share fixed by their deadline and the Security score
  over 90 days.
- Consultant accounts, marked by the instance operator in the admin site; closing one ends every
  grant at once. A daily task closes the grants past their end date.
- Isolation tests that read every organization URL from the URL configuration and request it with
  another organization's real data, by GET and POST.
- Training data: a local consultant account with grants on both training organizations, and twelve
  weeks of Security scores.

### Fixed (consultant mode)

- The drill webhook no longer creates an organization's drill settings when it gets an unsigned
  request.

### Added (vendor remote access)

- A *Vendor access* register under *What is exposed*: the outside companies that can get in, and
  for each way in the method (VPN account, remote support tool, shared account, API key or another
  way), what it is for, the name of the account, tool or key (never the secret), the verified
  systems it reaches, who in the organization answers for it, its start and end dates, how often
  it is reviewed and when it last was.
- Reviews go through checks written per method in `knowledge/vendor_access.yaml`, checked at
  start-up (system check E008), and keep the access with a new end date or end it.
- A daily task reminds the person in charge, or the administrators, 14 days before a review or an
  end date and when either passes, once per date; training organizations are never e-mailed.
- An access past its end date or its review opens a finding on the system it reaches, prioritised
  like every other and never retested; it closes when the register changes. A new combination rule
  raises it together with the problem of a remote access or industrial host it lands on, and the
  attack path map draws the chain. Findings of those packs list the vendors that reach their
  system, and the register lists the ways in no vendor access covers.
- Evidence files (a SOC 2 report, an ISO/IEC 27001 certificate, a PCI DSS attestation, an
  agreement): PDF, PNG or JPEG, checked by signature, size, quota and upload rate, kept as they
  came with their SHA-256, never opened, downloaded by analysts only as sandboxed attachments,
  deleted by administrators, all audited.
- The register counts as evidence in the summary report and the compliance views: NIST CSF 2.0
  GV.SC-04, GV.SC-05 and GV.SC-07, CIS Control 15, and new mappings in the HIPAA, PCI DSS, SOC 2
  and ISO/IEC 27001 files. The logistics training organization gets four made-up vendors.

### Added (attack path map)

- An *Attack paths* page under *Fix it* draws the exposure chains the prioritisation engine
  already computes as a graph in four columns: hosts (addresses, or named assets such as a domain
  or a bucket), their services, their open problems, and the chains that make problems worse than
  they look alone. Each node is coloured and labelled with its priority in the tones of the
  palette; a host, service or chain takes the priority of its most urgent problem, and a chain
  says how many of its problems it raised.
- Choosing a node shows its priority and why (the score input by input and the chains for a
  problem, what a chain did to each of its problems, a host's problems most urgent first) and
  lights the path through it. Filters keep a priority and above, one host, or only problems in a
  chain; at most 600 problems are drawn, the most urgent first. The chains are also listed as a
  table.
- Keyboard use: the map is one stop in the tab order, the arrow keys move within a column and
  along the links to the next one, Enter chooses, Escape clears, and + and − zoom. Without
  JavaScript every node is a link the server answers with the same details.
- The page's script is the platform's own, served from the platform and pinned by its SHA-384 as
  Subresource Integrity through a new `{% script %}` tag; the Content Security Policy is
  unchanged and nothing on the page comes from elsewhere. Measured with 600 problems drawn
  (1,460 nodes): about 2 ms per key press or hover and 16 ms to choose a node.

### Added (compliance mapping)

- The executive report links the platform's evidence to four more frameworks, next to NIST CSF 2.0
  and CIS Controls v8: the HIPAA Security Rule, PCI DSS v4.0.1, SOC 2 (the common criteria of the
  Trust Services Criteria) and ISO/IEC 27001:2022 Annex A. For each framework, a table of the
  controls the evidence speaks to: open problems first, by the most urgent priority among them,
  then accepted risks, then controls supported by fixes and passed checks, then those with no
  evidence yet, with what counts for each control in plain words.
- Always marked as guidance, not a certification: the platform never says a control is met, notes
  say where the evidence is narrower than a control (PCI DSS 11.3.2 counts only an approved
  scanning vendor's scan), and each framework shows its edition, source and the date it was
  checked.
- The mappings are data: one reviewed file per framework in `knowledge/compliance/`, with each
  control's own identifier, a title in our own words (never the framework's text) and the kinds of
  evidence that count. Every kind of evidence must be mapped or listed as unmapped with a reason,
  or the platform does not start (`knowledge.E007`).
- Each finding's page lists the controls it counts against; the findings and posture CSVs gain
  `hipaa`, `pci_dss`, `soc2` and `iso_27001` columns; the JSON report and the evidence pack carry
  every framework, with one file per mapped control under `evidence/<framework>/`.

### Fixed (compliance mapping)

- A finding whose risk was accepted counted as evidence that NIST CSF and CIS outcomes were met.
  It now counts on neither side and the evidence pack lists it apart, as `accepted`.

### Added (ticket and chat integrations)

- A *Tickets and chat* page under *Fix it*: each finding at or above a chosen priority becomes an
  issue in GitHub Issues or Jira Cloud, a message in Slack or a Microsoft Teams channel, or an
  event for a signed webhook (Standard Webhooks), with everything needed to fix it or, for
  channels many people read, only the title, priority, deadline and a link back.
- Kept in step by desired state: every minute the sync queues at most one message per ticket
  (create, update the priority or the deadline, comment, close or reopen), written when it is sent
  and skipped if no longer needed. A ticket closes only when a retest verifies the fix (GitHub:
  *completed*) or two people accept the risk (*not planned*), and reopens if the problem comes
  back. Chat hears only news.
- Both ways, without giving a tracker the last word: a signed message back from GitHub, Jira or
  your system that closes a ticket as done reports a fix and schedules a retest, which reopens the
  ticket if the problem is still there; closing without a fix changes nothing; reopening withdraws
  a fix reported through the tracker. `POST /hooks/integrations/<reference>` checks the signature
  before reading the body, applies each message once, and takes 120 a minute, 512 KB each.
- Secrets in the environment only, under names that carry each integration's reference
  (`INTEGRATION_<REF>_TOKEN`, `_USER`, `_URL`, `_SECRET`); pages say only whether each one is set.
- Every request goes through the outbound guard to the integration's own host, checked again each
  time: GitHub's API, the organization's Jira site, Slack, a Teams workflow host
  (`*.environment.api.powerplatform.com`, or `*.logic.azure.com` for older workflows), or a webhook
  host inside a verified domain or `INTEGRATION_WEBHOOK_HOSTS`. No redirects, 30 seconds a request.
- Within the services' limits: 25 new tickets and 20 messages per integration a minute, 200 an
  hour; busy or silent services are tried again after 1, 2, 4… minutes with jitter, 10 times; a
  service that asks to slow down (429, a rate-limited 403, 502 to 504, `Retry-After`, GitHub's
  rate-limit reset) gets nothing until the time it gave; a refused token or address pauses the
  integration until an administrator presses *Try again*. A lost answer never creates a ticket
  twice: the platform looks for its marker first.
- A finding's page shows its ticket in each integration and lets an analyst send it by hand.
  Adding, testing, changing and removing integrations are for administrators, all audited.
  Messages from trackers, with the user names they hold, are deleted after
  `INTEGRATION_EVENT_RETENTION_DAYS` (180).
- The training organization has a GitHub repository and a Slack channel that answer from
  recordings: the Slack channel is busy once, one issue is closed as done (its retest is
  scheduled) and another without a fix. Buttons on its pages play what the tracker would send back.
- `core/netsafe.py` also sends `PATCH` and `PUT`, never `DELETE`.

### Added (cloud connector)

- A *Cloud accounts* page under *What is exposed*: what an organization's Amazon Web Services
  (AWS) accounts put on the internet, read from the accounts themselves. Storage buckets anyone
  can open, judged the way S3 decides it (bucket policy, access control lists, Block Public Access
  of the bucket and of the account, ACLs turned off); security groups that open a sensitive port
  to `0.0.0.0/0` or `::/0` on a running machine with a public address, each address judged with
  the rules of its own family; databases with a public address, and whether a rule lets anyone
  reach them. Elastic IPs and internet-facing load balancers join the inventory as facts, and
  groups open to anyone that nothing public uses are listed apart.
- Read-only by construction. The platform's own identity is in the environment only
  (`CLOUD_AWS_ACCESS_KEY_ID`, `CLOUD_AWS_SECRET_ACCESS_KEY`, `CLOUD_AWS_SESSION_TOKEN`); AWS's
  files, profiles and metadata services are never used. Each account gets its own external ID,
  and its page shows the trust policy and the minimal read policy (13 read actions, also in the
  README). *Test the connection* refuses a role that accepts the platform without the external
  ID, and every check assumes the role for 15 minutes with the read policy as its session policy,
  so a session reads only these even if the role may do more. With `CLOUD_AWS_KEYS_ORGANIZATION`,
  the keys read that one organization's account directly.
- Every request goes through the outbound guard: botocore signs and parses, `core/netsafe.py`
  sends, only to AWS's endpoints and only while the connector is configured.
- Three change types open findings through the explainable model, with three exposure chains: a
  public bucket that anyone can also write to is Immediate; remote administration, a database or
  an industrial protocol open to everyone, and a public database that its firewall lets everyone
  reach, are Urgent. A finding closes as *Verified fixed* only when a later check read the same
  service and region completely; a failed call or a list cut at its limit closes nothing. A
  finding's retest is a check of its account.
- A daily check of every ready account, *Check now* for analysts (six an hour per account), and
  connecting, testing, changing and removing for administrators, all audited. Each check lists
  every call it made, with the permission it needed and its result.
- The assets of each account appear on *What the internet sees*, tied to it: they are shown while
  it stays connected, and never tested, scanned or looked up.
- The training organization connects a recorded AWS account (account 123456789012, documentation
  addresses, names under `example.net`) and checks it once: two public buckets, one of them
  writable, SSH and Remote Desktop open on a web server, Modbus open on a warehouse gateway, and
  two public databases.
- Tests without an AWS account: every recording is checked against botocore's description of the
  answer, and the same reader runs against moto, an AWS simulator, inside the test.
- ADR 0014 and research section 13 (S3 public access, Security Hub controls, IAM and STS, ATT&CK
  T1530 and T1133).
- Dependencies: botocore, with jmespath, at runtime; moto for tests only.

### Added (remediation assistant)

- A *Remediation assistant* page under *Fix it*, and an explanation on every finding's page, under
  its plan: what is going on, why the finding has its priority and what to do first with the
  product that was detected, in plain language with every acronym explained. Each sentence cites
  its sources, numbered and shown beside the answer: the finding's knowledge entry and its steps,
  what the inventory detected, what changed, and the explanation of the priority with its KEV and
  EPSS facts and exposure chains. Nothing else is a source: no banner, no text typed by a person,
  no other finding, no web search.
- Three interchangeable providers. The built-in one, the default, writes the draft from the
  knowledge base with fixed rules, with no model and nothing leaving the platform. A hosted model
  is used only when `ANTHROPIC_API_KEY`, `ASSISTANT_HOSTED_URL` and `ASSISTANT_HOSTED_MODEL` are
  set in the environment (extra headers in `ASSISTANT_HOSTED_HEADERS`), and a model on this
  computer when an Ollama server on loopback lists `ASSISTANT_OLLAMA_MODEL`. Both must answer with
  the same JSON schema.
- Off until an administrator turns it on for the organization; a provider that sends data
  elsewhere needs a second confirmation. Before anything is sent, the organization's name, its
  addresses, host names and e-mail addresses become placeholders, and the draft's page shows the
  exact message and instructions that were sent. Settings, requests, answers and reviews are
  audited.
- Every answer passes five checks before it is shown: it is complete, every item cites sources
  that exist, the knowledge base's primary fix is among the steps, and no command, path, flag,
  weakness or web address appears that is not in a source. A failed answer is kept as *Failed*
  with its reasons. Answers stay *Draft* until an analyst marks them reviewed or discards them,
  and the page says when the finding's priority changed since.
- Evals in CI that call no model: recorded answers of a hosted and a local model (a good one, and
  one for each kind of mistake) must be judged by the right check, and the built-in draft of every
  knowledge entry, fingerprints and change types alike, must pass every check.
- Model drafts are written in the background, one at a time per finding and at most
  `ASSISTANT_DRAFTS_PER_HOUR` (20) per organization, each bounded by `ASSISTANT_MAX_TOKENS`
  (16,000, hidden reasoning included), 1 MB and 120 seconds.
- Training organizations have the built-in assistant on, and the logistics scenario comes with two
  drafts, one of them reviewed, also in local mode.
- ADR 0013, sources R12.1 to R12.3, decisions D12.1 to D12.5, and threat-model rows for the new
  boundary.

### Changed (outbound requests)

- The SSRF-safe client sends POST requests with a body and extra headers
  (`netsafe.https_request`), and `netsafe.post_json` sends JSON only to the host names a configured
  connector registered. Header names are matched whole, so a final line break cannot slip through,
  and a caller cannot replace `Host`, `User-Agent`, `Accept-Encoding` or `Content-Length`.

### Added (DMARC reports)

- A *Mail in your name* page under *Safety checks*. It reads DMARC aggregate reports, the daily XML
  files mail receivers send to the address in a domain's DMARC record (`rua`), and shows who sends
  mail with the organization's domain in the From line: its own servers, the services that sign
  with its domain, mailing lists that forward its mail, and the sources that forge it. Each sender
  is *passing*, *forwarded*, *yours, but failing*, *not recognized* or *not yours*, with its
  addresses and what fails (SPF, DKIM or both). A person marks unknown senders as *yours* or *not
  yours*, with a note; every decision is audited.
- Reports come from uploads (XML, `.xml.gz` or `.zip`, up to 20 files at a time and 30 uploads an
  hour) or from a mailbox read every hour over IMAP with implicit TLS. The mailbox is off unless
  `DMARC_IMAP_HOST`, `DMARC_IMAP_USER` and `DMARC_IMAP_PASSWORD` are set in the environment; it
  reads unread messages only, marks them read and never deletes one. Only reports about verified
  domains are stored, once per reporter and report id; nothing in a report is looked up.
- Files are read safely: defusedxml with document types, entities and external references refused,
  a 5 MB cap per file, decompression in a stream capped at 20 MB, at most 10 members per zip and no
  nested or encrypted one, at most 20,000 rows per report, and nothing written to disk. Reports are
  deleted after `DMARC_RETENTION_DAYS` (180), because they hold the addresses that sent mail.
- A guided path per domain from `p=none` to `p=reject`, after RFC 9989: publish a record, ask for
  reports, fix your own senders, quarantine, reject. The next record is proposed only with 14 days
  of reports from at least 2 receivers, every sender of yours passing and a decision on every
  unknown sender with 1 % or more of the mail; reject also needs 14 days at quarantine. The page
  shows the exact record to publish and never changes DNS.
- Two findings through the explainable model: *Forged mail in your name was delivered*, raised to
  Urgent while the policy does not ask receivers to stop it, and *Your own mail fails DMARC*,
  raised to Urgent once it does. They close when two weeks of reports no longer show the problem.
  A new signal, `enforced`, lets the combination rules read the policy.
- `knowledge/mail_senders.yaml` names common mail services by their signing and bounce domains,
  validated at start-up and in CI. A service is named, never taken as yours.
- The training scenario gets two weeks of reports from two receivers, in both formats, that match
  its posture history; they load with the monitoring history and in local mode.
- ADR 0012, sources R11.14 and R11.15, decision D11.6, and threat-model rows for hostile report
  files, forged reports, the mailbox password and the addresses in reports.

### Changed (DMARC reports)

- The DMARC posture check cites RFC 9989, which replaced RFC 7489 in 2026, and warns when a
  quarantine or reject policy is in testing mode (`t=y`), because receivers then apply one level
  less.

### Added (network discovery without accounts)

- A *Find my networks* page under *What is exposed*. From the organization's own addresses (inside
  its verified networks, or pointed to by its verified domains), Pinkward reads public registry
  records (RDAP) and routing records (Team Cymru's IP to ASN mapping over DNS, and RIPEstat's list
  of the prefixes an AS announces when that AS carries the organization's name) and lists the
  address blocks that may be its own, with their holder, their AS and the organization's addresses
  in each. No account or key is needed. A search asks about at most 50 addresses, 25 registry
  records, 3 AS numbers and 50 announced blocks; analysts can start 10 an hour, and the weekly
  monitoring run searches again.
- RIPEstat's terms do not allow commercial products built on its data without written
  permission: `NETWORK_ANNOUNCED_PREFIXES=false` turns that source off, and
  `RIPESTAT_SOURCEAPP` identifies regular users as RIPEstat asks.
- Blocks of cloud, content-delivery and hosting providers are marked *shared* and never added. The
  providers live in `knowledge/networks.yaml`, validated at start-up and in CI.
- A new ownership proof, *Registry record and reverse DNS*, behind *Check and add*: the block is
  small enough, not a shared provider's, registered to the organization, and reverse DNS of up to
  16 of its addresses leads back to the verified domains (at least 2, and none elsewhere). The
  network's page shows each condition with its result and the reverse names that were read; a
  refusal names the condition that failed. The method is also offered on a network typed by hand,
  and it is re-checked before expiry like the other automated proofs.
- The check of a whole network: for a verified IPv4 network with signed rules, a level-1 run that
  connects to the knowledge-base ports of the addresses nobody listed, 16 addresses at a time
  (`ACTIVE_TESTING_SWEEP_ADDRESSES`), every probe through the egress guard. An hourly job continues
  it while the testing window is open, and it starts again a week after each pass; the rules page
  shows where it stands and starts a slice by hand. A refused probe stops the run at that address,
  and the next run starts there.
- Services it finds are an outside view, like the search engine: a service no other source knows
  opens a *Not in your inventory* finding, and a new combination rule raises it when the same
  address carries a known risk. Test runs leave addresses only an outside view knows to the check,
  so they never close the finding they would confirm.
- The search-engine connector is optional and stays off without a key; the Imports page says that
  the check of the whole network answers the same question.
- The training scenario finds its networks from recorded answers (documentation AS numbers and
  prefixes only) and carries a first check of its office network, which goes through the guard
  and the probe log without opening a socket. Both load with the monitoring history, so the base
  scenario keeps its six exposed services.
- ADR 0011, sources R3.8 to R3.11 and decision D3.5 in `docs/research.md`, and threat-model rows
  for network discovery, the new proof, the check of a whole network and look-alike domains.

### Fixed (network discovery without accounts)

- A monitoring test asked the real certificate-transparency service. The test suite now refuses
  every connection and name lookup that leaves the computer, and fails the test that tries one.

### Added (look-alike domains)

- A *Look-alike domains* page under *What is exposed*. Pinkward looks in the public certificate
  logs for domains registered to look like the organization's verified ones: a letter missing,
  doubled or swapped, a neighbouring key, another vowel, a hyphen, look-alike characters (`1` for
  `l`, `rn` for `m`), letters of other alphabets (punycode), the name with a word such as `login`,
  and other endings. Each is explained in plain words; letters from another alphabet are
  highlighted, and finding titles add the punycode form, because on screen they look Latin.
- The variants and their data live in `knowledge/lookalikes.yaml`, validated at start-up and in CI;
  a test checks that every generated variant is recognised as its own technique.
- A check asks at most 30 questions to the logs (two seconds apart), then reads the public DNS
  records of up to 50 look-alikes: web address, mail servers (a null MX counts as none), SPF and
  name servers. Nothing is ever sent to a look-alike.
- A look-alike with a web address or mail servers opens a finding on the domain it imitates,
  prioritised by the usual model and three new combination rules: mail servers, or an address with
  a certificate younger than 30 days, make it Urgent; both make it Immediate. Without them it is
  watched; after two checks without DNS records it is gone and its finding closes.
- *It's ours* and *Harmless* (with a reason) close the finding, and *Watch it again* undoes them;
  a harmless look-alike that gets a new certificate, a web address or mail servers comes back.
  Every decision is audited.
- Takedown requests: a new kind of notice for look-alike findings, sent to the abuse contacts of
  the registrar and the host found in RDAP, with a fixed template and the evidence, TLP:CLEAR by
  default, the same two-person approval and never sent by itself.
- The weekly monitoring run includes the check, and *Check now* starts one. The training scenario
  answers from recordings on `.test` names and documentation addresses, loaded with its
  monitoring history; its contact lookups answer from recordings too.
- ADR 0010, sources R11.11 to R11.13 and decision D11.5 in `docs/research.md`, and NIST CSF 2.0
  ID.RA-03 in the framework mapping.

### Changed (a plain-language landing page)

- The landing page speaks to owners in plain words, like the tutorial: shorter sentences, everyday
  terms (a guard, alarms, made-up data), the tutorial's names for the six steps and the app's own
  labels. The demo's main number is the security score, split into exposure, checks and detection
  as on the app's overview. The framework tags on the steps and most jargon chips are gone; the
  architecture legend explains every acronym it uses.
- The egress guard drawing gives each address room inside its box, and the safety cards keep their
  text right under the title.

### Changed (one light palette and a simpler tutorial)

- One light look for the application, the tutorial and the landing page, described in
  `docs/colors.md`: warm paper surfaces, graphite text, one harbour-blue accent for what can be
  clicked, and five tones that always mean the same thing (red act now, amber soon, blue planned or
  running, grey keep an eye on it, green done). The dark theme is gone; every page declares
  `color-scheme: light`, and the favicons use the same blue and graphite.
- The same status has the same badge everywhere: a dot, a word and its tone, never colour alone.
- The tutorial says less per slide, in plain words for people who do not work in security: a title,
  one or two short sentences, at most one tip or warning, and at most four steps per screenshot. A
  new slide explains the five colours.
- Three learning paths: a five-minute tour, the essentials for an owner, and the full course. Every
  module ends with "Your turn", one task in your own copy, before a two-question quiz with three
  answers per question. The glossary defines every term in one or two plain sentences.
- Screenshots and videos taken again in the light theme, with shorter captions in English and
  Spanish; the recordings' cursor and highlight use the accent blue.
- The landing page's contrast test checks the light tokens, including each tone's text on its own
  background.

### Added (search-engine connector)

- A search-engine connector in `intel/`: a connector interface and a first adapter, Shodan. It asks
  about one address at a time, only addresses of the organization's verified scopes, and checks
  that before every call; no search query is ever sent.
- The API key comes from the environment (`SHODAN_API_KEY`) and is never stored or logged.
  Without it the connector is off and the Imports page says how to turn it on.
- At most 100 addresses per run, one request per second, answers reused for 7 days, and services
  older than 90 days left out.
- Answers become import rows and pass the scope lock, classification, prioritisation and the
  exposure chains. A service no other source has seen opens a *Not in your inventory* finding,
  which closes when another source sees it.
- A daily schedule and *Query now* on the Imports page, with the date of the last query.
  Training organizations answer from recordings.
- ADR 0009. The README's roadmap moves the connector from planned to done.

### Added (explainable priorities)

- Every finding shows why it stands where it does: the points of each input (exploitation,
  exposure, automation, human impact) adding up to its score, what CISA's KEV catalog added, its
  EPSS probability as an order within the priority (never points), and its place in the list.
- Exposure chains: combination rules in a versioned data file, `knowledge/combinations.yaml`,
  raise findings that are worse together (an administration panel and an exploited flaw on one
  host; a data store that may answer without a password on a public address; remote access next
  to an industrial or building protocol). A rule only raises, the highest result wins, and the
  finding's page explains the chain and links to the other findings. A fixed or accepted finding
  stops raising the others.
- `examples/training/exposure-chains.csv`: two chains to import into the training company.
- An amendment to ADR 0003.

### Changed (explainable priorities)

- One order everywhere: priority, then EPSS, then score, then the oldest, then the id.

### Added (tamper-evident audit log and evidence packs)

- Every audit event joins a hash chain, one per organization and one for the platform: it stores
  its position, the hash of the event before it and the SHA-256 of its own content. An edited,
  deleted or reordered event breaks the chain at that event. Existing events were chained by a
  migration.
- `manage.py verify_audit_chain` walks every chain and says where one breaks; the new *Audit log*
  page shows the organization's chain as intact or broken at a given event, with its head hash.
- The daily audit purge leaves an anchor event with the last removed position and its hash, so the
  remaining chain still verifies.
- Evidence pack (ZIP) on the report: the report in HTML and JSON, the CSV exports, the evidence for
  and against every NIST CSF 2.0 subcategory and CIS v8 control, the audit chain's verification,
  and a manifest and `SHA256SUMS` with the SHA-256 of every file.
- ADR 0008.

### Changed (tamper-evident audit log)

- The syslog receiver handles messages one at a time, in order.
- The framework view's counts come from the same item-by-item evidence as the pack.

### Added (remediation lifecycle)

- Response targets (SLA) per priority, set by each organization (3, 14 and 60 days by default,
  none for Monitor), and a deadline on every open finding: within target, due soon or overdue.
- Accepting a risk now needs a reason, an end date (at most a year) and a second administrator.
  Nobody can approve their own request; requests can be rejected or withdrawn, and every step is
  in the audit log.
- An hourly job reopens findings whose acceptance ended and acts once on every missed deadline: a
  fix reported but not confirmed goes back to open, and a retest is scheduled within the rules of
  engagement and their window (a monitoring run, for changes found by surface monitoring).
- Findings can be filtered by overdue, due soon and waiting for approval; the overview counts the
  overdue ones, and each finding shows its deadline and its acceptances.
- Metrics count fixes and accepted risks apart: median days to fix, share fixed within target,
  and median days to accept.

### Changed (remediation lifecycle)

- The one-step "Accept the risk" action is gone. Risks accepted before this release get an end
  date 90 days after the upgrade, so each one comes back for review.

### Added (surface monitoring)

- Every discovery and posture run now leaves a dated photo of the organization's surface, and two
  photos can be compared: host names that appeared or disappeared, DNS changes, new mail or name
  servers, certificates that expire within 30 days, and checks that got worse or were fixed.
- Important changes open a finding with the existing priority model: a new host name, new name or
  mail servers, an expiring certificate and a check that got worse. Their model inputs, plans and
  ATT&CK mappings are data in `knowledge/changes.yaml`, validated like the fingerprints. Names
  outside the verified scopes stay candidates and never open one.
- Those findings close by themselves when the cause is gone (the host disappeared, the certificate
  was renewed, the check passes again, which counts as verified fixed), and reopen if it returns.
- A weekly monitoring run (discovery of every verified domain, then the posture checks) replaces
  the weekly discovery refresh, and analysts can start it from the new *Changes* page.
- The overview shows *What changed since* last week's photo, each change in plain language with its
  first fix and a link to its finding.
- The Saltmarsh Logistics training scenario can carry a week of monitoring
  (`load_training_data --history`); local mode adds it.
- ADR 0007, and two verified sources: CISA ED 19-01 on DNS tampering and MITRE ATT&CK entries.

### Fixed (surface monitoring review)

- Training organizations answered their daily posture checks, and any discovery started from a
  page, with live data about the real `example.com`. Their discovery and posture checks now answer
  from recordings, so synthetic data never mix with live answers and nothing leaves the computer.

### Added (local mode and a simpler interface)

- Local mode: `manage.py runlocal` serves the platform on this computer without signing in. The
  first run creates the database, two local administrators (for steps that need a second person)
  and both training scenarios. Settings refuse it outside development and on any host name but
  this computer's, the middleware refuses requests from other addresses, and `check --deploy`
  flags it.
- Without a broker, long jobs started from a page (test runs, discovery) run in the background,
  and the run and attack-surface pages follow them by themselves. Local mode also runs the
  periodic jobs, so KEV and EPSS, posture checks and the score history stay current.
- A new interface: a sidebar grouped by what people do (exposure, testing, response, reporting),
  an organization switcher, an overview with what to fix first, one-line page descriptions with
  the longer explanations folded, and the landing page's fonts and colours, dark or light.

### Fixed (local mode review)

- A test run outside its window refused every probe one by one, pacing each, for minutes, and
  then reported "no open services". It now ends at the first refusal and says why, and the page
  refuses to start it outside the window.
- A run whose every connection the guard refused now says so instead of reporting no open
  services.
- A run ended by the emergency stop could continue if testing was resumed before its next probe.
- Discovery ran inside the request and could exceed a proxy's timeout; it now runs in the
  background, once per domain at a time, and records who started it.

### Changed (integration review)

- The validation report covers the whole platform: current figures, twelve new adversarial
  review rows for active testing, drills, discovery and public statistics, and the problems the
  integration review found and fixed.
- Finding pages name MITRE ATT&CK without assuming the ICS matrix, and link every technique and
  mitigation to its page.
- The training scenario's rules of engagement carry a real 08:00-18:00 UTC window, the one the
  landing page's retest runs in, and promise nothing the policy does not enforce.

### Added (landing page)

- Static landing page in `site/` with an animated attack-surface map, an interactive pipeline,
  a simulated platform with a working Retest, the testing levels, a detection-drill timeline and
  the architecture. Synthetic data only; strict CSP; no third-party resources.
- Test of the page's CSP, links, script budget, addresses and colour contrast, and a GitHub Pages
  workflow behind the `PAGES_ENABLED` variable.
- Redesigned landing page: an ocean of waves breaking on the breakwater behind a live
  attack-surface map, scroll-driven steps, a full product window with a working Retest, an
  interactive level picker, an animated egress guard and architecture beams.
- Inter and IBM Plex Mono self-hosted under the SIL Open Font License, pinned by SHA-256 and
  checked by a test.
- Every acronym on the page is explained where it appears, and a test fails on one that is not.
  The architecture has a legend.
- The demo's "Open risk" chart falls week by week, and the Retest takes it from 54 to 29 points.
- A `logistics` training scenario, now the default of `load_training_data`, loads the landing
  page's company: the same scopes, names, six services, priorities and level 2 rules of
  engagement. The water-utility scenario stays available with `--scenario water`.

### Changed (landing page)

- The level picker says what each level sends since active validation: level 1 identifies
  services with one TLS handshake and one web request, level 2's optional engine is pinned by
  version and hash with intrusive templates excluded, and level 3 sends one login attempt with a
  credential you supply and one request to each usual administration-panel location.
- Discovery that starts when a domain is first verified skips a scope that already has a
  discovery run.

### Added (reporting)

- The organization dashboard warns when a proof of ownership lapsed or is about to, with what
  that stops, next to the score it would affect.
- Posture score (exposure, posture checks and detection coverage) with daily snapshots and a
  trend line.
- Printable executive report with the top risks, key numbers and evidence mapped to NIST CSF 2.0
  and CIS Controls v8.
- CSV exports of findings and posture checks (protected against CSV injection) and a JSON export
  of the whole report.
- The NIST CSF 2.0 and CIS Controls v8 mapping is shown for each finding, each posture check and
  each top risk, and the report shows how every part of the score moved over time.

### Changed (reporting)

- The security.txt posture check maps to the Identify function (CSF 2.0 ID.RA-08), not Respond.

### Added (detection drills)

- The 24-hour deadline holds on every channel: an hourly job marks overdue drills as missed, and a
  late alert is audited without counting as a detection, so coverage never depends on someone
  opening the drills page.
- Detection drills for every service a generated rule covers: one benign connection through the
  egress guard, or a synthetic firewall log event with no traffic.
- Manual confirmation and a signed webhook for SIEMs and log forwarders; drills expire as missed
  after 24 hours.
- Coverage by ATT&CK technique and median time to detect on the *Detection drills* page.
- An inbound syslog receiver (`manage.py drill_syslog`, UDP and TCP) confirms drills from a SIEM
  or sensor, reading only allowed sources.
- Both drill modes need rules of engagement signed at level 1 or higher.

### Added (active validation)

- The egress guard logs a refusal of a value that is not an address with the value in the
  detail. On PostgreSQL, writing it to the address column crashed, so the refusal was neither
  logged nor raised as a denial.
- Test probes and every other outbound request identify themselves as `<PLATFORM_NAME>/0.2`
  (Pinkward by default), so owners recognise their own tests in their logs.
- ADR 0006 describes level 3 as implemented: one login attempt with a credential the owner
  supplies, never a list of vendor defaults, which ETHICS.md rules out. The threat model and the
  validation report no longer claim that the platform sends no test traffic.
- Testing levels 0 to 3 per verified scope, with rules of engagement signed by an administrator,
  a daily window, a probe rate and approval of level 3 by a second administrator.
- Egress guard: every connection is re-checked against verified scopes, the emergency stop, the
  window, the protected-equipment exception and the rate, and logged before anything is sent.
- Level 1 port and banner probes, level 2 read-only checks (directory listing, published `.git`,
  Elasticsearch, Docker API, Redis), level 3 single-attempt login simulation, and an optional
  hash-pinned external engine.
- Retest of a single finding with "Verified fixed" evidence, an emergency stop, and the
  *Active testing* pages with a full probe log.
- Level 1 reads every open web port over HTTP or TLS (TLS version, cipher, certificate
  fingerprint, `Server` header and page title), so active tests classify what they find.
- Level 3 checks whether usual administration panels are reachable, with one GET each.
- The external engine must also report its pinned version (`NUCLEI_VERSION`).
- A printable rules-of-engagement document per scope, with both signatures.

### Added (posture checks)

- Posture checks run every day by themselves, so the score and certificate warnings stay current;
  results of a lapsed scope or an unconfirmed asset are hidden and no longer count.
- Posture checks on confirmed domains and host names: SPF, DMARC, DKIM, MTA-STS, BIMI, DNSSEC,
  TLS (trust, expiry, TLS 1.0 and 1.1), HTTP security headers, security.txt and dangling aliases.
  Each result has a plain-language summary, a first fix, its source and its NIST CSF 2.0 function
  and CIS Controls v8 control.
- Posture score and *Security posture* page. SSRF-safe TLS probe in `core.netsafe`; the HTTPS
  client now returns response headers.
- The TLS check evaluates cipher suites following RFC 9325: a hand-built ClientHello per weak
  family (NULL, export, anonymous, RC4, 3DES, static RSA) and forward secrecy of the negotiated
  suite. A server that offers only weak suites now fails instead of looking unreachable.
- Every posture result that does not pass, including one that could not run, carries a first fix.

### Added (surface discovery)

- When a domain has more names than the resolution limit, discovery resolves the domain, its
  mail, name and SPF hosts and the names closest to it first, and the run says how many were left
  out, instead of dropping names silently in alphabetical order.
- Attack-surface discovery from a verified domain through certificate transparency, DNS (MX, NS,
  TXT, CNAME, A, AAAA) and RDAP. Results are confirmed when inside a verified scope and candidates
  otherwise, with a one-click scope to verify them.
- *Attack surface* page and dashboard card; candidates are re-evaluated whenever scopes change.
- The SPF policy (TXT) and CNAME aliases are discovery sources too: SPF host names and ranges,
  alias targets as candidates, and the mail providers the domain relies on.
- Address blocks from RDAP and SPF, grouped with the addresses inside them and a button to verify
  each block.
- Discovery starts by itself the first time a domain is verified and re-runs weekly; the dashboard
  guides the three steps from domain to surface.

### Changed (broader scope)

- Pinkward now covers any organization: attack-surface management and owner-authorized security
  testing. ADR 0006 supersedes ADR 0002 and defines testing levels 0 to 3 and their guardrails.
- `ETHICS.md` hard limits rewritten around verified scopes and safe testing.
- The knowledge base is organized in packs (`web`, `email`, `remote-access`, `data-stores`,
  `cloud`, `industrial-and-building`, `medical`, `cameras`). The `category` key is now `pack`.
- Suricata address groups renamed to `PROTECTED_ASSETS` and `ADMIN_NETWORKS`.
- ADR 0006 explains what changes in the threat model, and the threat model gains boundary TB6 for
  active test traffic. The README spells out every acronym at first use.

### Added (broader scope)

- Assets of every kind: `domain`, `hostname`, `ip`, `service`, `certificate`, `email_domain`,
  `cloud_storage` and `code_repository`, with a reversible migration.
- Nine fingerprints: MongoDB, Elasticsearch, Redis, SMB, VPN gateways with known-exploited flaws,
  web administration panels, open directory listings, cleartext mail access and the Docker Engine
  API. Remote Desktop now lists CVE-2019-0708.
- `match.port_only` so shared web ports never classify a service on their own.

### Added

- Research foundation, impact analysis, design, threat model and architecture decision records.
- Secure-by-default Django settings that refuse insecure production configuration.
- Organizations with roles and tenant isolation.
- Append-only audit log for authentication events, with retention-based purging applied by a
  daily scheduled job.
- Rate-limited login, strict Content-Security-Policy and additional security headers.
- Hash-pinned dependencies, container image and Compose stack.
- CI with linting, tests, deployment checks, dependency audit, SBOM, CodeQL and Scorecard.
- Scopes (networks and domains) with ownership proofs: DNS TXT, HTTPS file, reverse-DNS TXT for every
  /24, and staff attestation with a two-person rule. Proofs expire and are re-checked on a schedule;
  owners are warned when a renewal needs them, and every lapse is audited.
- SSRF-safe HTTPS client: IP pinning, TLS verification for the original host name, no redirects,
  size and time limits.
- Knowledge base of 17 fingerprints (ICS, building, fuel, IoT, remote access, medical), each with
  current ATT&CK for ICS mappings, cited evidence, ordered remediation steps and Suricata
  templates. Validated by a strict schema and a Django system check.
- Importers for Shadowserver reports and the platform's own inventory CSV. The scope lock drops
  rows outside verified scopes before storage.
- Bulk synchronisation of CISA KEV and FIRST EPSS. The findings page shows when each last
  updated and warns when one falls more than three days behind.
- Transparent, monotonic prioritisation model (Immediate, Urgent, Planned, Monitor) with an
  explanation for every finding, owner context (criticality, compensating controls, decoys), and
  remediation tracking through complete snapshots.
- Training scenario with synthetic data (`load_training_data`).
- Contact discovery from authoritative sources only: `security.txt` (RFC 9116) through the SSRF-safe
  client, the RDAP `abuse` role through the IANA bootstrap (RFC 9083, RFC 9224), and labelled
  RFC 2142 fallbacks.
- Notices rendered from a fixed plain-text template with TLP labels. The author cannot approve their
  own notice. Sending is rate limited per organization and recipient. Notices close automatically
  when the findings are remediated, or expire.
- Remediation metrics per organization (median time to remediation, 30- and 90-day rates, notice
  outcomes by channel) and opt-in public statistics that suppress cells with fewer than 10 findings or
  3 organizations, published as a monthly snapshot that stays frozen until the next one.
- Detection bundle per organization: Suricata rules from the knowledge base, `OT_ASSETS` and
  `OT_MANAGEMENT` address groups for the organization's own assets, and Sigma rules for firewall
  logs with stable identifiers.
- Decoy event import (Conpot JSON logs or a generic JSON Lines schema) that keeps metadata only, with
  retention-based purging (a retention of 0 keeps every event). STIX 2.1 export of public source addresses with official TLP markings.
- Guide to detection rules and decoys inside the network.
- Validation report: adversarial review mapped to tests, application security self-review,
  supply-chain checks and impact metrics demonstrated on the training scenario.
