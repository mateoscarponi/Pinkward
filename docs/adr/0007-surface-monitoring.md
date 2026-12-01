# ADR 0007: Surface monitoring with dated photos

- **Status:** accepted
- **Date:** 2026-11-30

## Context

Discovery and the posture checks gave a photo of an organization's surface, and each run replaced
the last one. Nobody could tell what had changed since last week: a test host that appeared in
certificate logs, a domain whose name servers moved, a certificate about to expire, a DMARC policy
that went back to `p=none`. Those changes are where incidents start. Attackers who stole DNS
accounts changed A, MX and NS records to intercept traffic, and CISA asked agencies to audit their
records and watch certificate logs for that reason (R11.9). Adversaries also search public
certificate data for new names (R11.10).

## Decision

1. **A photo after every run.** After each discovery run and each posture run, the platform stores
   a dated `SurfaceSnapshot` per organization. A photo is the previous one with the part the run
   observed replaced: the names, addresses, aliases and mail and name servers of one verified
   domain, or every posture check with certificate expiry dates. Each photo is complete on its
   own, so **any two can be compared**.
2. **A pure comparison.** `monitoring.compare` reads two photos and lists, in plain language with
   a first fix: host names that appeared or disappeared, DNS changes, new mail or name servers,
   certificates that expire within 30 days, and checks that got worse or were fixed.
3. **Important changes are findings, prioritised by the existing model.** A new host name, new
   name or mail servers, an expiring certificate and a check that got worse open a finding on the
   confirmed name. Their inputs to the model of ADR 0003 (exploitation evidence, automatability,
   human impact) are data in `knowledge/changes.yaml`, validated strictly like the fingerprints
   (ADR 0004), so every priority is explained the same way. Names outside the verified scopes
   stay candidates and never open a finding (ADR 0001).
4. **Findings close by themselves when the cause is gone.** The host disappeared, the certificate
   was renewed or the check passes again (*verified fixed*). Changes only the owner can judge
   (a new host, new servers) close at the next photo after the owner reported them as fixed.
5. **The existing scheduler runs it.** A weekly Celery beat entry runs discovery for every verified
   domain and then the posture checks, per organization; it replaces the weekly discovery
   refresh. Analysts can start the same run from the *Changes* page.
6. **No new traffic and no new dependency.** Monitoring only re-uses discovery (public records) and
   the posture checks, through the same scope lock and SSRF-safe clients.

Public sources fail now and then, so a photo keeps what it could not observe: names found only in
certificate logs stay when the logs did not answer, a name is gone only after two discoveries in a
row miss it, an empty MX or NS answer needs confirming, and a check that could not run keeps its
previous verdict.

## Alternatives considered

- **Diff the live tables instead of storing photos.** Assets and check results keep only their
  latest state and merge DNS details over time, so a removed record or a disappeared host could
  not be seen. Rejected.
- **Store change events only.** Events show what happened between consecutive runs, but cannot
  answer "what changed since 1 November" without replaying them. Photos answer both; findings
  keep the history of what mattered.
- **One finding type per posture check, or findings for every change.** Too many types, and
  routine DNS changes (cloud addresses rotate) would bury the important ones. DNS changes and
  removed hosts are reported, not turned into findings; an alias is compared by its target, never
  by the provider's addresses.

## Consequences

- Photos hold IP addresses, which are personal data: they are kept for
  `SURFACE_SNAPSHOT_RETENTION_DAYS` (180 by default; 0 keeps all), and the latest one always.
- Monitoring findings count in the score and the reports like any other finding, but stay out of
  the public statistics, which describe exposed services only.
- A removal is reported one run later than it happens, the price of never reporting a whole surface
  as gone because one lookup failed.
- The first photo of a domain is its baseline: verifying a domain never reports its surface as new.
