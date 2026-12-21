// What Pinkward looks at, in the order of the app's menu. `lesson` is the tutorial lesson that
// shows the screen; `doc` is the decision record or document with the reasoning.
export interface Check { name: string; text: string; lesson: string; doc?: string }
export interface Group { id: string; title: string; ask: string; tone: string; shot: string; alt: string; checks: Check[] }

export const groups: Group[] = [
  {
    id: "exposed", title: "What is exposed", ask: "What do I have out there?", tone: "blue", shot: "surface",
    alt: "The app's page of names and addresses found in public records, each with how it was found and where it points.",
    checks: [
      { name: "Names, addresses and services", text: "Starts from your domain and lists the hosts, mail servers and addresses that public records already show. Anything not proven yours waits for you.", lesson: "surface" },
      { name: "What changed this week", text: "Keeps a dated picture every week and compares: new names, certificates about to end, settings that got worse.", lesson: "changes", doc: "adr/0007-surface-monitoring" },
      { name: "Networks you forgot", text: "Finds address blocks that may be yours when the registry, the routing records and the reverse names all agree.", lesson: "networks", doc: "adr/0011-network-discovery" },
      { name: "Cloud accounts", text: "Reads an Amazon account with a role that cannot change anything, and lists of Azure and Google Cloud that you upload.", lesson: "cloud", doc: "adr/0014-cloud-connector" },
      { name: "Outside companies with a way in", text: "A register of who can enter, to which systems, who answers for it and until when.", lesson: "vendors", doc: "adr/0018-vendor-remote-access" },
      { name: "Files from other free tools", text: "Follows what nuclei, nmap and Prowler found, after dropping everything that is not proven yours.", lesson: "upload", doc: "adr/0026-files-of-other-tools" },
    ],
  },
  {
    id: "names", title: "Your name and your keys", ask: "What could someone misuse?", tone: "gray", shot: "mail-senders",
    alt: "The app's list of every server that sent mail using the company's name, sorted into yours, unknown and forged.",
    checks: [
      { name: "Look-alike domains", text: "Finds addresses registered to pass as yours: a swapped letter, a 1 for an l, your name plus \"login\".", lesson: "lookalikes", doc: "adr/0010-lookalike-domains" },
      { name: "Mail sent in your name", text: "Reads the daily reports of mail providers, separates your own senders from forgers, and walks you to refusing the forged ones.", lesson: "mail", doc: "adr/0012-dmarc-reports" },
      { name: "What AI assistants say about you", text: "Paste an answer and see which addresses and phone numbers are not yours. It calls no assistant itself.", lesson: "names" },
      { name: "Your own web pages", text: "Reads up to ten pages a day and looks for hidden links, new scripts and visits sent somewhere else.", lesson: "names", doc: "adr/0024-reading-your-own-web-pages" },
      { name: "Keys left in code and leaked passwords", text: "Shows where a key was left and how to change it. The key itself is never kept or shown.", lesson: "names" },
    ],
  },
  {
    id: "checks", title: "Safety checks", ask: "Are the basics in order?", tone: "amber", shot: "posture",
    alt: "The app's page of settings checked for the company's domains, each with a result in plain words.",
    checks: [
      { name: "Mail, web and name settings", text: "Checks what you publish about mail, encryption, web headers and names that point nowhere, each with its first fix.", lesson: "posture" },
      { name: "Certificates", text: "Who issued each one, when it ends, and which ones look renewed by hand.", lesson: "certificates" },
      { name: "Tests on your own systems", text: "Four levels, from only reading to one planned rehearsal. Each needs rules that somebody signed, with hours, pace and a stop button.", lesson: "testing", doc: "adr/0006-owner-authorized-active-validation" },
      { name: "Alarm drills", text: "Sends one harmless signal that your alarms should catch, and times them.", lesson: "drills" },
      { name: "Calling back", text: "A page to print and a drill to practise: check a strange request by another way before paying or resetting a password.", lesson: "askfirst" },
    ],
  },
  {
    id: "fix", title: "Fix it", ask: "What do I do first?", tone: "red", shot: "finding-vpn",
    alt: "A problem in the app: a remote access gateway with a known flaw, the steps to close it in order, and its deadline.",
    checks: [
      { name: "One list, worst first", text: "Up to seven points from four questions, with the public list or fact behind each point on the page.", lesson: "priorities", doc: "adr/0003-prioritization-model" },
      { name: "Steps in plain words", text: "What to do, in order, with a deadline you set. Accepting a risk takes a reason, an end date and a second person.", lesson: "problems" },
      { name: "How problems connect", text: "A map of systems, problems and the chains between them, so you can see which fix cuts the path.", lesson: "paths", doc: "adr/0017-attack-path-map" },
      { name: "The doors ransomware uses", text: "Remote desktops, VPN pages, backup servers and old vendor accounts: which of yours are open.", lesson: "doors" },
      { name: "Traps", text: "A fake page, file or key in a place of yours. If somebody touches it, you hear about it.", lesson: "traps", doc: "adr/0031-tripwires" },
    ],
  },
  {
    id: "prove", title: "Prove it", ask: "Is it really fixed?", tone: "green", shot: "retest-fixed",
    alt: "The same kind of problem after a new check: marked Verified fixed, with the date and what the check saw.",
    checks: [
      { name: "The same check, run again", text: "A problem closes as fixed only when a new check no longer finds it. A check that got no answer proves nothing.", lesson: "proof" },
      { name: "Signed receipts", text: "A small file that says what was tested, when and how. Anyone can check it, even with no connection.", lesson: "receipts", doc: "adr/0025-signed-rules-and-receipts" },
      { name: "A one-page report", text: "How exposed you are, what is late and what was fixed, for the person who signs off.", lesson: "report" },
      { name: "A record nobody can quietly rewrite", text: "Every event carries the fingerprint of the one before, so a change shows.", lesson: "audit", doc: "adr/0008-tamper-evident-audit-log" },
    ],
  },
];
