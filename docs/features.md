# What Pinkward does, in detail

The [README](../README.md) gives the short version. Each feature below links to its design or
decision record where there is one; [`design.md`](design.md) describes the architecture.

- **Proves ownership before anything else.** Detailed data and every test are limited to networks
  and domains your organization has proven it controls: a text record in its DNS (the internet's
  name system), a file on its HTTPS web site, a reverse-DNS record, public registry and reverse-DNS
  records that already name you, or an attestation by your CERT.
  Everyone else sees aggregates.
- **Maps your surface in minutes.** Type your domain, publish one DNS TXT record, and Pinkward
  starts by itself: it lists your host names, mail servers, aliases and address blocks from
  certificate logs, DNS (including your SPF mail policy) and registry records. Anything outside
  your verified scopes waits as a candidate until you prove it is yours.
- **Watches it change.** Every discovery and posture run leaves a dated photo of the surface, and
  a weekly run compares them: new host names, DNS changes, new mail or name servers, certificates
  that expire within 30 days and checks that got worse. The overview says what changed since last
  week, each change in plain words with its first fix; the important ones open a finding with the
  usual priority model and close by themselves when the cause is gone.
- **Spots domains that pretend to be you.** It looks in the public certificate logs for names
  registered to look like your verified domains (a swapped letter, a "1" for an "l", letters from
  another alphabet, your name with "login") and reads their public DNS records to see whether they
  can host a site or send mail. The dangerous ones become findings with the usual priority model;
  you mark the rest as yours or harmless, and prepare a takedown request for the registrar that a
  second person approves. Nothing is ever sent to the look-alike itself.
- **Checks what AI assistants say about you.** Ask any assistant where to sign in or whom to call,
  paste the answer, and Pinkward tells you which addresses and phone numbers are not yours, and
  which names nobody owns yet, so an attacker could register them. It calls no AI service and keeps
  none of the text. A wrong name can be watched like any look-alike domain.
- **Reads your own web pages for changes you did not make.** Choose up to ten pages. Once a day it
  asks for each one as an ordinary visitor, as one that comes from a search and like a search engine,
  always with its own name, and looks for links and spam in hidden parts, visits sent elsewhere and
  hidden orders for AI assistants. It lists the scripts of each page, asks who answers for them and
  why, and warns when a new one appears or an integrity hash changes, as PCI DSS asks for payment
  pages. It never contacts the sites your pages use, and it says what it cannot see.
- **Helps you check a strange request by another way.** Six answers make a page to print: what to do
  before paying to a new account, resetting a password or letting somebody help from afar. Then you
  practise it in the room: Pinkward gives a scene and a random word, and you write down if the check
  was made and how long it took. It sends no fake message or call and keeps no names, only counts by area.
- **Lists your chatbots.** It recognises some common chat products in the pages it already read, and you add
  the rest. For each one it asks who answers for it, which company is behind it and six things to
  check by hand, such as what it can read, what it can do and who turns it off. Pinkward never talks to
  a chatbot, so the answers are what a person said.
- **Tells you when somebody uses something fake.** Make a fake page of your site, a fake list of tools
  for AI assistants or a fake AI key, and hide it in a place of yours. If somebody uses the hidden
  ones, it opens a problem that a person closes with a note; robots that try public pages are shown as
  background. Everybody gets the same short refusal, nothing they send is kept, and Pinkward never
  strikes back ([ADR 0031](adr/0031-tripwires.md)).
- **Looks at the names of the packages in your software.** Upload `requirements.txt`,
  `pyproject.toml`, `poetry.lock`, `uv.lock`, `package.json` or `package-lock.json` and see names
  nobody has published (made up, or private and unprotected), private names a stranger could take
  over, names one letter away from a very popular package and names that appeared this month, each
  with its fix. The file is not kept, and PyPI and npm never learn what you use: their whole lists
  are fetched and compared here.
- **Finds your networks, with no account anywhere.** From the addresses you already have, it
  reads public registry records (RDAP) and routing records (BGP, through Team Cymru and RIPEstat)
  to list the address blocks that may be yours, and leaves out cloud and hosting blocks shared
  with other customers. A block is added only when the registry names you and its reverse DNS
  (the name each address points back to) leads to your verified domains. Then, inside your signed
  rules, a level-1 check walks the addresses nobody listed, a slice at a time, and marks every
  service it finds there as *Not in your inventory*.
- **Tells you who could take your domain or your addresses.** Whether the domain is locked against
  being moved, on hold or about to be released; whether its name servers exist and depend on one
  account; every network that announces your verified blocks, and, if the operator turns it on,
  whether the holder authorized it (RPKI). The public list is fetched whole, so nobody learns
  which networks are yours.
- **Needs no outside search engine.** Pinkward finds what is exposed with its own check, so no
  key, account or third party is needed, and your addresses are never sent to another company
  ([ADR 0020](adr/0020-no-outside-search-engine.md)).
- **Checks the basics every company needs.** Mail authentication (SPF, DKIM, DMARC, MTA-STS),
  TLS versions, cipher suites and certificates, web security headers, `security.txt`, DNSSEC and aliases that point nowhere, each with a
  plain-language result and the first fix.
- **Keeps a list of your certificates.** Who issued each one, when it ends, which server shows it
  and whether it looks renewed by hand, next to the calendar that will cut them to 100 days in 2027
  and 47 in 2029. When a company that never issued one for a name of yours does so, you are told.
- **Shows who sends mail in your name.** DMARC is the DNS record that tells mail receivers what
  to do with mail that claims to come from your domain but fails its checks, and where to send a
  daily report about it. Upload those reports (or let Pinkward read the mailbox they arrive in)
  and it lists every server and service that sent mail as you: yours and passing, yours but
  failing, forwarded by a mailing list, or forging you. Then it walks you from `p=none` (watch
  only) to `p=reject` (refuse forged mail), and proposes the next record only once the reports
  show it will not block your own mail.
- **Covers the whole surface, in packs.** Knowledge packs for web, email, remote access, data
  stores, cloud, cameras, building and factory systems, medical equipment, file transfer servers,
  business servers, code and build servers, and AI services. Each entry explains
  what the service is, why its exposure matters and how to fix it.
- **Knows which product it is, and which flaws it has.** A catalogue of the products attackers go
  through ties every flaw CISA lists as exploited to the ones you run, and compares your version
  with the affected ones: the finding says *affected*, leaves out what your version already fixes,
  and says so when it cannot tell.
- **Finds AI services left open.** Model servers, workflow tools, vector databases and MCP servers
  on your own addresses are recognised with plain read requests. Pinkward never sends a prompt,
  never calls a tool, and never keeps the names of your models.
- **Follows what your other tools found.** Upload the file of nuclei, nmap or Prowler, three free
  scanners. What is not proven to be yours is thrown away, passwords in the file are never kept,
  and each problem says *reported by a tool*: only a newer file of that tool closes it.
- **Follows keys left in your code.** Run gitleaks, a free program, on your computer and upload its
  report. You see where each key is and how to change it at its provider, first of all, and clean
  the code after. The key itself is never kept, shown or tried, not even a part of it.
- **Looks at Azure and Google Cloud without a key.** You run a few read-only commands of the
  provider and upload what they print. You see the public addresses nobody listed, the doors open to
  everyone once all the rules are applied, and what cannot be known from the lists. The reports of
  ScubaGear and ScubaGoggles, CISA's free checks of Microsoft 365 and Google Workspace, can be
  uploaded too.
- **Turns exposure data into a plan.** It imports the reports that ethical scanning projects
  already send to network owners (for example Shadowserver), or your own inventory. Findings are
  matched against the Known Exploited Vulnerabilities catalog of CISA (the US Cybersecurity and
  Infrastructure Security Agency) and the Exploit Prediction Scoring System (EPSS) published by
  FIRST, the global forum of incident response teams, and prioritised with a transparent model. You
  get ordered, plain-language remediation steps, and every finding shows why it stands where it
  does: the points of each input, what CISA's catalog added, and the exposure chains (an
  administration panel next to an exploited flaw, remote access next to a building controller)
  that raised it. The chains are rules in a versioned data file.
- **Draws how your problems connect.** *Attack paths* lays out every host, its services, their
  problems and the chains between them in four columns, coloured and labelled by priority. Choose
  a node to see why it has its priority and the path through it; filter by priority or host. It
  works from the keyboard and without JavaScript, stays fluid with 600 problems, and its only
  script is the platform's own, pinned by its hash.
- **Keeps track of how vendors get in.** *Vendor access* is a register of the outside companies
  that can reach your systems: by VPN, a remote support tool, a shared account or an API key,
  to which systems, who answers for each access, until when, and when it was last reviewed. It
  reminds the person in charge before each review and end date, opens a problem to fix when an
  access lapses (raised when it lands on remote access or an industrial controller), and keeps
  the reports vendors send you, such as a SOC 2 report, without ever opening them. It never scans
  or looks up anything of a vendor's.
- **Lets the consultants who advise you in, on your terms.** An administrator can let a
  consultant, such as a managed security provider, see the organization (read only) or also work
  on it (like an analyst), never as an administrator, for a purpose and until a date, and take
  it back at once. Everything they do is in your activity record. A consultant gets a portfolio
  that compares the organizations they advise: open problems by priority, late ones, fixes made
  on time and how the Security score moves.
- **Joins a help program, if you want to.** A chamber of commerce, a university clinic, a national
  response team or a consultant can help many small organizations at once. With the code they give
  you, an administrator reads what the program will see and decides. It gets counts once a month,
  never your problems, and your name only if you choose so. You leave with one button, and your
  activity record says who looked.
- **Tells you when your web site needs an update.** It recognises WordPress, Drupal and Joomla from
  the home page, says which version it shows and whether a newer one has fixes, and lists the
  plugins it can see. It asks for nothing a visitor would not.
- **Follows passwords other companies lost.** It explains how to look your domain up for free, says
  what to do about each breach (an infected computer comes first) and tells you when to look again.
  It keeps counts, never addresses or passwords.
- **Keeps a list of AI tools and connected apps.** What each one may do, whether a person approves
  it, who answers for it and when it is reviewed. It lists what you write down: from outside nobody
  can see them.
- **Asks whether somebody was already inside.** When attackers use a flaw of your VPN or firewall,
  it gives the steps in order, each with its source, and does not call the problem fixed until
  someone looked for an intrusion.
- **Checks that a fix lasts.** A month after a test proved a fix, it tests again. You see which
  problems came back and how long yours stay open, without hiding the ones nobody closed.
- **Lets honest strangers warn you.** It writes the `security.txt` file and a plain policy for the
  systems you proved are yours, checks that they are published, and keeps track of each report and
  the day you promised to answer.
- **Shows you the doors ransomware uses.** Remote Desktop, VPN pages, file sharing, backup servers
  and forgotten vendor accounts: which ones are open on your systems and which have a flaw those
  groups already use. The page also says what it cannot see, such as a trap in an e-mail.
- **Tells you what will never be fixed again.** For each service whose version we know, whether its
  maker still publishes security fixes and until when, with the page that says so. Once the date
  passes it becomes a problem with a plan: upgrade it, or replace it. You can write the maker,
  product and version yourself, and imports will not change them.
- **Lets you choose how fast is fast enough.** Set the days for each priority, follow the table of
  CISA's order for US agencies (BOD 26-04), or give yourself 24, 48 or 72 hours for what is open to
  the internet and attackers already use. When CISA asks to look for an intruder before patching,
  that comes first in the plan.
- **Tells you who can spend your money on AI models.** If you ask for it, the same connection lists
  the long-lived keys of the account that can run AI models, and says whether any budget would send
  an alert. Thieves use such keys to run up large bills. It makes only calls that AWS does not
  charge for.
- **Reads what your cloud account exposes, without changing anything in it.** Connect an Amazon
  Web Services (AWS) account through a read-only role, and it lists the storage buckets anyone can
  open, the firewall rules (security groups) that let the whole internet reach remote
  administration or a database, the public addresses of your machines and load balancers, and
  the databases with a public address. Each one joins your inventory and opens a prioritised
  finding, which closes as *Verified fixed* when a later check no longer sees it. The role may make
  13 reads of how things are set up, and never reads a file.
- **Sends each fix where your team already works, and keeps it in step.** Each finding above the
  priority you choose becomes an issue in GitHub or Jira, a message in Slack or Microsoft Teams,
  or a signed message to your own system. The platform updates the ticket when the priority or the
  deadline changes, closes it when a retest verifies the fix and reopens it if the problem comes
  back. When someone closes it as done in the tracker, that only reports a fix: a retest decides.
  Tokens stay in the server's environment, and every message back must be signed.
- **Explains each finding in plain words, and shows where every sentence comes from.** An
  optional assistant writes what is going on, why the finding has its priority and what to do
  first with the product you actually run, citing the knowledge base and the explanation of the
  priority beside every sentence. The built-in version uses no AI model and sends nothing
  anywhere; a model on your own computer (Ollama, free) can write it instead, after
  names and addresses are hidden. Every answer is checked for invented commands, weaknesses and
  links, and stays a *Draft* until a person reviews it.
- **Holds you to a deadline.** Each priority has a response target you set (3, 14 and 60 days by
  default), and every finding shows whether it is within target, due soon or overdue. Accepting a
  risk takes a reason, an end date and a second administrator; when the acceptance or the deadline
  runs out, the finding reopens by itself and a retest is scheduled.
- **Tests itself safely, and proves the fix.** Graded tests on what you have proven you own:
  open ports, read-only weakness checks and single-attempt login simulations, each behind signed
  rules of engagement. One click retests a finding someone reported as fixed, and marks it *Verified fixed* with evidence.
- **Speaks to management and auditors.** A posture score with its trend, a printable executive
  report, evidence mapped to the Cybersecurity Framework 2.0 of the US National Institute of
  Standards and Technology (NIST CSF 2.0) and to the CIS Controls v8 of the Center for Internet
  Security, and CSV and JSON exports. One click downloads an evidence pack: the report, the
  evidence behind every outcome and control, and a manifest with the SHA-256 of each file.
- **Points to the controls your auditors ask about.** The same evidence linked to the HIPAA
  Security Rule (the US health-data rule), PCI DSS 4.0.1 (the payment card industry's standard),
  SOC 2 (the Trust Services Criteria a CPA firm examines), ISO/IEC 27001:2022 Annex A, NIS2
  Article 21 (the European directive), CISA's performance goals 2.0 and UK Cyber Essentials: for
  each control, open problems first by priority, what fixes and passed checks support, and where
  there is no evidence yet. Identifiers only, in our own words, and always marked as guidance,
  not a certification.
- **Helps with the insurer's questions, without promising anything.** One page to print answers what
  insurers usually ask, and says for each line whether Pinkward checked it (where and when), a named
  person declared it, or nobody knows. It gives no score and never says you can be insured
  ([ADR 0027](adr/0027-declared-answers.md)).
- **Asks for more than a password.** A free authenticator app or a passkey (fingerprint, face, PIN
  or security key) gives a second step at sign-in, with recovery codes for the day you lose it. An administrator can ask everyone in the
  organization, consultants included, for it: people get days to prepare, and nobody is locked out.
  If you already have a sign-in provider (OpenID Connect), people can use it here too.
- **Keeps a log nobody can quietly rewrite.** Every audit event carries the hash of the one before
  it, per organization, so a changed, deleted or reordered event shows; the retention purge leaves
  an anchor, and `manage.py verify_audit_chain` and the *Audit log* page say where a chain breaks.
  The connections of each test have a fingerprint in it, and the rules of engagement carry a
  signature that is checked before each connection.
- **Gives you a receipt for a fix.** When a test finds a problem gone, make a small signed file for
  your insurer, a customer or an auditor. It says what was tested, when and how, and what it does not
  prove; it hides which system it is unless you choose otherwise. Anyone can check it, even with no
  connection ([ADR 0025](adr/0025-signed-rules-and-receipts.md)).
- **Coordinates notices.** CERTs can find the authoritative contact (the `security.txt` file of a
  web site, or the `abuse` contact in RDAP, the public registry of who holds each address block),
  draft a short notice, have a second person approve it, and track the outcome.
- **Measures what matters.** Time to remediation per finding, plus opt-in public statistics that
  suppress any group smaller than ten.
- **Checks that your alarms ring.** Detection drills send one harmless connection, or give you
  one synthetic log line, that your rules should catch, then measure time to detect and coverage
  by ATT&CK technique.
- **Helps you defend what you cannot remove yet.** Suricata and Sigma rules generated for your own
  address ranges, and guidance for decoys inside your network.
- **Lets your programs read, and only read.** A pass for one program, with an end date, opens a JSON API
  with the score, the problems and why each one matters. One small file joins an AI program to it. Text
  that others wrote comes labelled, and the page says who may end up with the data.
- **Answers "may I touch this?" to AI agents and other tools.** They ask before each connection and get
  yes or no by the rules you signed. It stops only programs that ask, and the page says how to stop the
  others.
