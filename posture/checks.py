"""Posture checks that any organization needs, using only what its own domain publishes.

Every check reads public information: DNS records, the TLS handshake a browser performs, the
response headers of the home page and two well-known files. No check sends anything a normal
visitor or mail server would not send. Each result explains the problem in plain language, gives
the first fix and cites its source.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.resolver
from django.conf import settings

from core import netsafe
from knowledge.lookalikes import get_data
from lookalikes.variants import registrable
from notices.contacts import domain_dates

from . import website

PASS, WARN, FAIL, INFO, ERROR = "pass", "warn", "fail", "info", "error"
NXDOMAIN = object()

SPF_LOOKUPS, SPF_EMPTY = 10, 2  # RFC 7208, section 4.6.4
DOMAIN_FAIL_DAYS, DOMAIN_WARN_DAYS = 14, 45
MAX_NAME_SERVERS = 13

# Selectors used by the most common mail platforms. DKIM keys cannot be listed, only guessed.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "dkim")

SOURCES = {
    "spf": "https://www.rfc-editor.org/rfc/rfc7208",
    "dmarc": "https://www.rfc-editor.org/rfc/rfc9989",
    "dmarc_reports": "https://www.rfc-editor.org/rfc/rfc9990",
    "dkim": "https://www.rfc-editor.org/rfc/rfc6376",
    "tls_reports": "https://www.rfc-editor.org/rfc/rfc8460",
    "caa": "https://www.rfc-editor.org/rfc/rfc8659",
    "domain_expiry": "https://www.rfc-editor.org/rfc/rfc9083",
    "domain_lock": "https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en",
    "name_servers": "https://www.rfc-editor.org/rfc/rfc2182",
    "mta_sts": "https://www.rfc-editor.org/rfc/rfc8461",
    "bimi": "https://bimigroup.org/",
    "tls": "https://www.rfc-editor.org/rfc/rfc9325",
    "headers": "https://owasp.org/www-project-secure-headers/",
    "hsts": "https://www.rfc-editor.org/rfc/rfc6797",
    "security_txt": "https://www.rfc-editor.org/rfc/rfc9116",
    "dnssec": "https://www.rfc-editor.org/rfc/rfc4033",
    "dangling": "https://learn.microsoft.com/en-us/azure/security/fundamentals/subdomain-takeover",
}


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    applies_to: str  # "domain" or "hostname"
    csf_function: str  # NIST CSF 2.0 function
    cis_control: int  # CIS Controls v8 control number
    source: str


@dataclass
class Result:
    check: Check
    status: str
    summary: str
    fix: str = ""
    evidence: dict = field(default_factory=dict)


CHECKS = {
    check.id: check
    for check in (
        Check("spf", "SPF: who may send mail for the domain", "domain", "Protect", 9, "spf"),
        Check(
            "dmarc", "DMARC: what receivers do with forged mail", "domain", "Protect", 9, "dmarc"
        ),
        Check("spf_lookups", "SPF: within its limit", "domain", "Protect", 9, "spf"),
        Check(
            "dmarc_reports", "DMARC: reports that arrive", "domain", "Detect", 9, "dmarc_reports"
        ),
        Check("dkim", "DKIM: signed outgoing mail", "domain", "Protect", 9, "dkim"),
        Check("mta_sts", "MTA-STS: encrypted mail delivery", "domain", "Protect", 3, "mta_sts"),
        Check("tls_reports", "TLS reports: mail that fails", "domain", "Detect", 9, "tls_reports"),
        Check("caa", "CAA: who may issue certificates", "domain", "Protect", 3, "caa"),
        Check("domain_expiry", "Domain registration", "domain", "Identify", 1, "domain_expiry"),
        Check("domain_lock", "Domain lock", "domain", "Protect", 12, "domain_lock"),
        Check(
            "name_servers",
            "Name servers: who answers for the domain",
            "domain",
            "Protect",
            12,
            "name_servers",
        ),
        Check("bimi", "BIMI: brand logo in inboxes", "domain", "Protect", 9, "bimi"),
        Check("dnssec", "DNSSEC: signed DNS answers", "domain", "Protect", 12, "dnssec"),
        Check("tls", "TLS: versions, cipher and certificate", "hostname", "Protect", 3, "tls"),
        Check("headers", "HTTP security headers", "hostname", "Protect", 16, "headers"),
        Check(
            "security_txt",
            "security.txt: how to report a problem",
            "hostname",
            "Identify",
            17,
            "security_txt",
        ),
        Check(
            "dangling_cname",
            "Dangling DNS alias (subdomain takeover)",
            "hostname",
            "Identify",
            1,
            "dangling",
        ),
    )
}


class NoDnsAnswer(Exception):
    """No server answered the question."""


def _resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    if settings.DNS_RESOLVERS:
        resolver.nameservers = settings.DNS_RESOLVERS
    resolver.lifetime = 4.0
    return resolver


def dns_lookup(name: str, rdtype: str):
    """Records of *rdtype* at *name*: a list of strings, or ``NXDOMAIN`` if the name is absent."""
    try:
        answer = _resolver().resolve(name, rdtype)
    except dns.resolver.NXDOMAIN:
        return NXDOMAIN
    except dns.resolver.NoAnswer:
        return []
    except dns.exception.DNSException as exc:
        # Silence is not "there is no record": the check says it could not run.
        raise NoDnsAnswer(f"{name} {rdtype}: {type(exc).__name__}") from exc
    if rdtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", errors="replace").strip() for r in answer]
    return [r.to_text().rstrip(".").lower() for r in answer]


def _txt(lookup, name: str) -> list[str]:
    values = lookup(name, "TXT")
    return [] if values is NXDOMAIN else list(values)


def _result(check_id: str, status: str, summary: str, fix: str = "", **evidence) -> Result:
    return Result(CHECKS[check_id], status, summary, fix, evidence)


# --- Mail ----------------------------------------------------------------------------------------


def check_spf(domain: str, lookup) -> Result:
    records = [r for r in _txt(lookup, domain) if r.lower().startswith("v=spf1")]
    if not records:
        return _result(
            "spf",
            FAIL,
            "There is no SPF record, so anyone can send mail that claims to be you.",
            'Publish a TXT record such as "v=spf1 include:<your mail provider> -all", or '
            '"v=spf1 -all" if the domain sends no mail.',
        )
    if len(records) > 1:
        return _result(
            "spf",
            FAIL,
            "There are several SPF records; receivers ignore all of them.",
            "Merge them into a single TXT record.",
            records=records,
        )
    record = records[0].lower()
    if re.search(r"(^|\s)[+]?all(\s|$)", record):
        return _result(
            "spf",
            FAIL,
            'The SPF record ends in "+all", which allows every sender.',
            'Replace "+all" with "-all".',
            record=records[0],
        )
    if "?all" in record or not re.search(r"[-~]all", record):
        return _result(
            "spf",
            WARN,
            "The SPF record does not reject unknown senders.",
            'End the record with "-all" (or "~all" while you test).',
            record=records[0],
        )
    if "~all" in record:
        return _result(
            "spf",
            WARN,
            'SPF only soft-fails unknown senders ("~all").',
            'Move to "-all" once DMARC reports show all your senders pass.',
            record=records[0],
        )
    return _result(
        "spf", PASS, "SPF rejects mail from servers you did not list.", record=records[0]
    )


def _dmarc_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        key, _, value = part.strip().partition("=")
        if key:
            tags[key.strip().lower()] = value.strip().lower()
    return tags


def check_dmarc(domain: str, lookup) -> Result:
    records = [r for r in _txt(lookup, f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not records:
        return _result(
            "dmarc",
            FAIL,
            "There is no DMARC policy, so forged mail from your domain is delivered.",
            'Publish "v=DMARC1; p=none; rua=mailto:<reports address>" at _dmarc, read the '
            "reports, then move to p=quarantine and p=reject.",
        )
    tags = _dmarc_tags(records[0])
    policy = tags.get("p", "")
    if policy in ("quarantine", "reject") and tags.get("t") == "y":
        # Testing mode (RFC 9989, which replaced pct): receivers apply one level less.
        applied = "quarantine" if policy == "reject" else "none"
        return _result(
            "dmarc",
            WARN,
            f"DMARC is in testing mode (t=y): receivers treat p={policy} as p={applied}.",
            "Remove t=y once the reports show your own mail passes.",
            record=records[0],
        )
    if policy == "reject" or (policy == "quarantine" and tags.get("pct", "100") == "100"):
        return _result(
            "dmarc", PASS, f"DMARC asks receivers to {policy} forged mail.", record=records[0]
        )
    if policy == "quarantine":
        return _result(
            "dmarc",
            WARN,
            "DMARC quarantines only part of the forged mail.",
            "Raise pct to 100, then move to p=reject.",
            record=records[0],
        )
    return _result(
        "dmarc",
        WARN,
        "DMARC is in monitoring mode (p=none): forged mail still arrives.",
        "Once reports show your own mail passes, move to p=quarantine, then p=reject. The Mail "
        "in your name page reads the reports and proposes each record.",
        record=records[0],
    )


_SPF_TERM = re.compile(r"[+?~-]?([a-z0-9._-]*)([:=/]?)(.*)", re.S)


class _SpfCount:
    """Follows an SPF record the way a receiver does, counting its DNS lookups (R28.1)."""

    COSTLY = ("include", "a", "mx", "ptr", "exists")

    def __init__(self, lookup):
        self.lookup = lookup
        self.lookups = self.empty = 0
        self.broken = ""  # an included name without exactly one SPF record
        self.branches: dict[str, int] = {}

    def read(self, domain: str, seen: tuple[str, ...] = ()) -> None:
        if domain in seen:
            return  # a loop
        records = [r for r in _txt(self.lookup, domain) if r.lower().startswith("v=spf1")]
        if len(records) != 1:
            self.broken = self.broken or domain
            return
        terms = records[0].lower().split()[1:]
        final = any(re.fullmatch(r"[+?~-]?all", term) for term in terms)
        for term in terms:
            if self.lookups > 3 * SPF_LOOKUPS:
                return  # far past the limit already
            name, separator, value = _SPF_TERM.fullmatch(term).groups()
            follows = {"include": ":", "redirect": "="}.get(name)
            if follows and follows == separator and not (name == "redirect" and final):
                self._count(value, seen, domain)
            elif name in self.COSTLY:
                self.lookups += 1
                target = value.split("/")[0] if separator == ":" else domain
                if name in ("a", "mx") and "%" not in target:
                    self._empty_answer(target, "MX" if name == "mx" else "A")

    def _count(self, target: str, seen, domain: str) -> None:
        self.lookups += 1
        if "%" in target:
            return  # a macro: its value depends on each message
        before = self.lookups
        self.read(target.rstrip("."), (*seen, domain))
        if not seen:
            self.branches[target] = 1 + self.lookups - before

    def _empty_answer(self, target: str, rdtype: str) -> None:
        found = self.lookup(target, rdtype)
        if found is NXDOMAIN or (not found and rdtype == "MX"):
            self.empty += 1


def check_spf_lookups(domain: str, lookup) -> Result:
    records = [r for r in _txt(lookup, domain) if r.lower().startswith("v=spf1")]
    if len(records) != 1:
        return _result(
            "spf_lookups", INFO, "There is no single SPF record to count.", "Fix SPF first."
        )
    count = _SpfCount(lookup)
    count.read(domain)
    evidence = {"lookups": count.lookups, "by_include": count.branches}
    if count.broken:
        return _result(
            "spf_lookups",
            FAIL,
            f"SPF includes {count.broken[:120]}, which has no valid SPF record. Receivers then "
            "treat your whole record as broken.",
            "Remove that include, or ask that provider for the right name.",
            **evidence,
        )
    if count.lookups > SPF_LOOKUPS or count.empty > SPF_EMPTY:
        problem = (
            f"SPF needs {count.lookups} DNS lookups and the limit is {SPF_LOOKUPS}"
            if count.lookups > SPF_LOOKUPS
            else f"SPF names {count.empty} servers that do not exist and the limit is {SPF_EMPTY}"
        )
        return _result(
            "spf_lookups",
            FAIL,
            f"{problem}, so receivers treat it as broken.",
            "Remove the services you no longer use to send mail. Give the rest a subdomain of "
            "their own, such as news.<your domain>, with its own SPF record.",
            **evidence,
        )
    if count.lookups >= SPF_LOOKUPS - 1:
        return _result(
            "spf_lookups",
            WARN,
            f"SPF needs {count.lookups} DNS lookups and the limit is {SPF_LOOKUPS}. One more "
            "service can break it.",
            "Remove the services you no longer use to send mail before you add another one.",
            **evidence,
        )
    return _result(
        "spf_lookups",
        PASS,
        f"SPF needs {count.lookups} DNS lookups, within the limit of {SPF_LOOKUPS}.",
        **evidence,
    )


def _report_hosts(value: str) -> list[str]:
    """The domains of the mail addresses in a ``rua`` tag, without their size limit."""
    found = re.findall(r"mailto:[^,\s@]+@([a-z0-9._-]+)", value.lower())
    return list(dict.fromkeys(host.rstrip(".") for host in found))[:10]


def _related(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain) or domain.endswith("." + host)


def check_dmarc_reports(domain: str, lookup) -> Result:
    records = [r for r in _txt(lookup, f"_dmarc.{domain}") if r.lower().startswith("v=dmarc1")]
    if not records:
        return _result(
            "dmarc_reports",
            INFO,
            "There is no DMARC record to ask for reports.",
            "Publish DMARC first.",
        )
    hosts = _report_hosts(_dmarc_tags(records[0]).get("rua", ""))
    if not hosts:
        return _result(
            "dmarc_reports",
            WARN,
            "DMARC asks for no reports, so nobody tells you who sends mail in your name.",
            "Add rua=mailto:<an address you read> to the record at _dmarc.",
            record=records[0],
        )
    for host in hosts:
        if host != domain and lookup(host, "A") is NXDOMAIN:
            return _result(
                "dmarc_reports",
                FAIL,
                f"DMARC reports go to {host[:120]}, a name that does not exist. Whoever registers "
                "it receives the list of everyone who sends mail for you.",
                "Change the rua address to one you control today.",
                host=host,
            )
    for host in hosts:
        permission = f"{domain}._report._dmarc.{host}"
        if not _related(host, domain) and not any(
            r.lower().startswith("v=dmarc1") for r in _txt(lookup, permission)
        ):
            return _result(
                "dmarc_reports",
                WARN,
                f"DMARC reports go to {host[:120]}, which has not said it accepts them. Senders "
                "drop those reports.",
                f'Ask that service to publish "v=DMARC1" at {permission[:200]}, or use an address '
                "of your own domain.",
                host=host,
            )
    return _result("dmarc_reports", PASS, "DMARC reports have a valid address.", hosts=hosts)


def check_tls_reports(domain: str, lookup) -> Result:
    records = [
        r for r in _txt(lookup, f"_smtp._tls.{domain}") if r.lower().startswith("v=tlsrptv1")
    ]
    if any(re.search(r"rua\s*=\s*(mailto|https):", r.lower()) for r in records):
        return _result("tls_reports", PASS, "Senders tell you when encrypted mail fails to arrive.")
    fix = 'Publish a TXT record at _smtp._tls with "v=TLSRPTv1; rua=mailto:<an address you read>".'
    if records:
        return _result(
            "tls_reports",
            WARN,
            "The TLS reports record has no valid address.",
            fix,
            record=records[0],
        )
    if any(r.lower().startswith("v=stsv1") for r in _txt(lookup, f"_mta-sts.{domain}")):
        return _result(
            "tls_reports",
            WARN,
            "You ask senders for encrypted mail (MTA-STS), but nobody tells you when it fails.",
            fix,
        )
    return _result(
        "tls_reports",
        INFO,
        "Nobody tells you when encrypted mail to you fails. It matters once you publish MTA-STS.",
        fix,
    )


def check_caa(domain: str, lookup) -> Result:
    labels = domain.split(".")
    for start in range(len(labels) - 1):
        name = ".".join(labels[start:])
        records = lookup(name, "CAA")
        if records and records is not NXDOMAIN:
            break
    else:
        return _result(
            "caa",
            INFO,
            "Any certificate company may issue a certificate for your domain.",
            "Publish a CAA record that names the one or two you use. Ask whoever runs your web "
            "site and mail first: a company left out can no longer renew.",
        )
    allowed = {
        value.split(";")[0].strip()
        for value in re.findall(r'issue(?:wild)?\s+"([^"]*)"', " ".join(records))
    }
    if not re.search(r"\bissue\s", " ".join(records)):
        return _result(
            "caa",
            INFO,
            "There is a CAA record, but it does not limit who may issue certificates.",
            'Add a record such as 0 issue "<your certificate company>".',
            at=name,
        )
    named = ", ".join(sorted(allowed - {""})) or "nobody"
    return _result(
        "caa", PASS, f"Certificates for your domain may only come from: {named[:200]}.", at=name
    )


def check_domain_expiry(domain: str, dates, now: datetime) -> Result:
    try:
        found = dates(domain)
    except Exception as exc:  # any answer of an outside registry, however malformed
        return _result(
            "domain_expiry",
            ERROR,
            "The registry did not answer.",
            "Nothing to fix: it is asked again tomorrow.",
            error=type(exc).__name__,
        )
    expires = (found or {}).get("expiration")
    if not expires:
        return _result(
            "domain_expiry",
            INFO,
            "The registry of this domain does not publish when it expires.",
            "Look up the date where you bought the domain and turn on automatic renewal.",
        )
    days = (expires - now).days
    evidence = {"domain": found["domain"], "expires": expires.isoformat(), "days": days}
    if days < DOMAIN_WARN_DAYS:
        when = f"expired on {expires.date()}" if days < 0 else f"expires on {expires.date()}"
        return _result(
            "domain_expiry",
            FAIL if days < DOMAIN_FAIL_DAYS else WARN,
            f"The registration of {found['domain']} {when}. If it lapses, anyone can buy the name "
            "and receive your mail.",
            "Renew it where you bought it, turn on automatic renewal and check that the card and "
            "the contact address there still work.",
            **evidence,
        )
    return _result(
        "domain_expiry", PASS, f"The domain is registered until {expires.date()}.", **evidence
    )


# States of a registration in which the domain does not work or is about to be somebody else's
# (RFC 8056 names them, ICANN explains them), the most pressing first.
REGISTRATION_TROUBLE = (
    (
        ("pending delete", "redemption period"),
        FAIL,
        "The registration of {name} ended and the name is on its way to being released. Then "
        "anyone can buy it and receive your mail.",
        "Call the company where you bought it today and ask to restore it.",
    ),
    (
        ("client hold", "server hold"),
        FAIL,
        "{name} is on hold: it is kept out of the internet's name system, so your site and mail "
        "do not work.",
        "Ask the company where you bought it why, and what it needs to lift the hold.",
    ),
    (
        ("pending transfer",),
        WARN,
        "A move of {name} to another registration company is under way.",
        "If you did not ask for it, call the company where you bought it now and have it stopped.",
    ),
)


def check_domain_lock(domain: str, dates) -> Result:
    """Whether the registry refuses to move the domain away, as its public record says it."""
    try:
        found = dates(domain) or {}
    except Exception as exc:  # any answer of an outside registry, however malformed
        return _result(
            "domain_lock",
            ERROR,
            "The registry did not answer.",
            "Nothing to fix: it is asked again tomorrow.",
            error=type(exc).__name__,
        )
    statuses = found.get("statuses") or []
    name = found.get("domain", domain)
    evidence = {"domain": name, "statuses": statuses}
    for states, status, summary, fix in REGISTRATION_TROUBLE:
        if set(states) & set(statuses):
            return _result("domain_lock", status, summary.format(name=name), fix, **evidence)
    if any(state == "locked" or state.endswith("transfer prohibited") for state in statuses):
        return _result(
            "domain_lock",
            PASS,
            f"{name} is locked: it cannot be moved to another company until it is unlocked.",
            **evidence,
        )
    fix = (
        "Turn on the transfer lock (also called registrar lock) where you bought the domain, and "
        "a second step at sign-in for that account."
    )
    if not statuses or len(name.rpartition(".")[2]) == 2:
        # Registries of country domains set their own rules, and many have no such lock.
        return _result(
            "domain_lock",
            INFO,
            f"Not known: the registry of {name} does not say whether it is locked.",
            fix + " Some country domains have no such lock.",
            **evidence,
        )
    return _result(
        "domain_lock",
        WARN,
        f"{name} is not locked. Someone who gets into the account where you bought it, or tricks "
        "that company, can move the domain away with your web site and mail.",
        fix,
        **evidence,
    )


def check_name_servers(domain: str, lookup) -> Result:
    """Whether the name servers exist, are enough, and hang from more than one name."""
    records = lookup(domain, "NS")
    servers = [] if records is NXDOMAIN else sorted(records)[:MAX_NAME_SERVERS]
    if not servers:
        return _result(
            "name_servers",
            INFO,
            "No name servers are listed for this name. That is normal for a name inside another "
            "domain, which answers for it.",
            "Verify the domain above it to have its name servers checked.",
        )
    data = get_data()
    evidence = {"servers": servers}
    missing = [server for server in servers if lookup(server, "A") is NXDOMAIN]
    if missing:
        owner = registrable(missing[0], data)
        free = bool(owner) and lookup(owner, "SOA") is NXDOMAIN
        return _result(
            "name_servers",
            FAIL,
            f"Your domain sends people to a name server that does not exist: {missing[0]}. "
            + (
                f"Nobody seems to own {owner}: whoever registers it can answer for your domain."
                if free
                else "Some of the questions about your domain get no answer."
            ),
            "Where you bought the domain, remove that name server from the list or correct it.",
            missing=missing,
            **evidence,
        )
    if len(servers) == 1:
        return _result(
            "name_servers",
            WARN,
            f"A single name server answers for your domain ({servers[0]}). If it stops, your site "
            "and mail stop.",
            "Ask your DNS provider for a second one and add it where you bought the domain.",
            **evidence,
        )
    owners = sorted({registrable(server, data) or server for server in servers})
    if len(owners) == 1:
        return _result(
            "name_servers",
            INFO,
            f"All your name servers are under {owners[0]}. That is common, but one account and "
            "one company decide where your site and mail go.",
            "Turn on a second step at sign-in for that account and keep a copy of your DNS "
            "records outside it.",
            **evidence,
        )
    return _result(
        "name_servers",
        PASS,
        f"{len(servers)} name servers answer for your domain, under {len(owners)} different "
        "domains. They may still belong to one company.",
        **evidence,
    )


def check_dkim(domain: str, lookup) -> Result:
    found = [
        s
        for s in DKIM_SELECTORS
        if any("p=" in r for r in _txt(lookup, f"{s}._domainkey.{domain}"))
    ]
    if found:
        return _result("dkim", PASS, "Outgoing mail is signed with DKIM.", selectors=found)
    return _result(
        "dkim",
        INFO,
        "No DKIM key was found under the common selector names. Keys cannot be listed, so check "
        "your mail platform.",
        "Turn on DKIM signing in your mail platform and publish its key.",
        selectors_tried=list(DKIM_SELECTORS),
    )


def _not_in_policy(policy: str, records) -> list[str]:
    """Mail servers of the domain that no ``mx:`` line of its MTA-STS policy covers."""
    allowed = re.findall(r"^\s*mx:\s*(\S+)", policy, re.M)
    servers = [] if records is NXDOMAIN else [r.split()[-1].rstrip(".") for r in records]
    return [
        server
        for server in servers
        if "." in server
        and server not in allowed
        and "*." + server.partition(".")[2] not in allowed
    ]


def check_mta_sts(domain: str, lookup, fetch) -> Result:
    records = [r for r in _txt(lookup, f"_mta-sts.{domain}") if r.lower().startswith("v=stsv1")]
    if not records:
        return _result(
            "mta_sts",
            WARN,
            "Mail sent to you can be downgraded to unencrypted delivery.",
            "Publish an MTA-STS policy (a TXT record at _mta-sts and a policy file at "
            "https://mta-sts.<domain>/.well-known/mta-sts.txt), starting in testing mode.",
        )
    try:
        policy = fetch(f"mta-sts.{domain}", "/.well-known/mta-sts.txt")
    except (netsafe.FetchError, netsafe.UnsafeDestinationError) as exc:
        return _result(
            "mta_sts",
            FAIL,
            "The MTA-STS record exists but its policy file cannot be read.",
            "Serve the policy file over HTTPS with a valid certificate.",
            error=str(exc),
        )
    text = policy.body.decode("utf-8", errors="replace").lower()
    if policy.status != 200 or "version: stsv1" not in text:
        return _result(
            "mta_sts",
            FAIL,
            "The MTA-STS policy file is missing or malformed.",
            "Serve a policy with version, mode, mx and max_age lines.",
            http_status=policy.status,
        )
    mode = re.search(r"mode:\s*(\w+)", text)
    mode = mode.group(1) if mode else ""
    left_out = _not_in_policy(text, lookup(domain, "MX"))
    if left_out:
        return _result(
            "mta_sts",
            FAIL if mode == "enforce" else WARN,
            f"The MTA-STS policy leaves out {left_out[0][:120]}, one of your mail servers. Senders "
            + ("refuse" if mode == "enforce" else "will refuse, once it is enforced,")
            + " to deliver to it.",
            "Add an mx line for each mail server and change the id of the _mta-sts record.",
            mode=mode,
            left_out=left_out[:5],
        )
    if mode != "enforce":
        return _result(
            "mta_sts",
            WARN,
            f"MTA-STS is in {mode or 'an unknown'} mode.",
            "Move to mode: enforce once TLS reports show no failures.",
            mode=mode,
        )
    return _result("mta_sts", PASS, "Senders must deliver your mail over verified TLS.", mode=mode)


def check_bimi(domain: str, lookup) -> Result:
    records = [
        r for r in _txt(lookup, f"default._bimi.{domain}") if r.lower().startswith("v=bimi1")
    ]
    if records:
        return _result(
            "bimi",
            PASS,
            "A BIMI record publishes your logo for authenticated mail.",
            record=records[0],
        )
    return _result(
        "bimi",
        INFO,
        "No BIMI record. It is optional and needs DMARC enforcement first.",
        "After p=quarantine or p=reject, publish a BIMI record with your logo.",
    )


def check_dnssec(domain: str, lookup) -> Result:
    records = lookup(domain, "DS")
    if records and records is not NXDOMAIN:
        return _result("dnssec", PASS, "The domain is signed with DNSSEC.", ds=list(records)[:4])
    return _result(
        "dnssec",
        WARN,
        "DNS answers for the domain are not signed (no DNSSEC).",
        "Enable DNSSEC at your DNS provider and publish the DS record at your registrar.",
    )


# --- Web -----------------------------------------------------------------------------------------


def check_tls(hostname: str, probe, now: datetime) -> Result:
    try:
        info = probe(hostname)
    except (netsafe.FetchError, netsafe.UnsafeDestinationError) as exc:
        return _result(
            "tls",
            ERROR,
            "No HTTPS service could be reached on port 443.",
            "If this name should serve a web site, check that port 443 is open and serves TLS. "
            "If it should not, remove the DNS record.",
            error=str(exc),
        )
    if not info.trusted and info.weak_ciphers:
        return _result(
            "tls",
            FAIL,
            "Modern browsers cannot connect: the server only offers weak cipher suites "
            f"({', '.join(info.weak_ciphers)}).",
            "Enable TLS 1.2 and 1.3 with forward-secret AEAD suites, such as ECDHE with AES-GCM "
            "or ChaCha20-Poly1305, and disable the weak ones.",
            weak_ciphers=list(info.weak_ciphers),
            error=info.error,
        )
    if not info.trusted:
        return _result(
            "tls",
            FAIL,
            "Browsers do not trust the certificate.",
            "Install a certificate from a public authority that covers this name.",
            error=info.error,
        )
    evidence = {
        "version": info.version,
        "cipher": info.cipher,
        "legacy_versions": list(info.legacy_versions),
        "weak_ciphers": list(info.weak_ciphers),
        "forward_secrecy": info.forward_secrecy,
        "unchecked_ciphers": list(info.unchecked_ciphers),
        "not_before": info.not_before.isoformat() if info.not_before else "",
        "not_after": info.not_after.isoformat() if info.not_after else "",
        "issuer": info.issuer[:120],
        "serial": info.serial[:80],
    }
    forbidden = {name for name, _ in netsafe.FORBIDDEN_CIPHERS}
    broken = [name for name in info.weak_ciphers if name in forbidden]
    discouraged = [name for name in info.weak_ciphers if name not in forbidden]
    issues = []
    if broken:
        issues.append(
            (
                FAIL,
                f"The server still accepts broken cipher suites ({', '.join(broken)}): "
                "traffic can be read or tampered with.",
                "Disable NULL, export, anonymous and RC4 cipher suites.",
            )
        )
    if info.not_after and info.not_after < now + timedelta(days=14):
        issues.append(
            (
                FAIL,
                "The certificate expires within 14 days.",
                "Renew it now and automate renewal (for example with ACME).",
            )
        )
    if info.legacy_versions:
        issues.append(
            (
                WARN,
                f"The server still accepts {', '.join(info.legacy_versions)}, "
                "which are deprecated.",
                "Disable TLS 1.0 and 1.1; keep TLS 1.2 and 1.3.",
            )
        )
    if discouraged:
        issues.append(
            (
                WARN,
                f"The server still accepts weak cipher suites ({', '.join(discouraged)}).",
                "Offer only suites with forward secrecy and authenticated encryption, "
                "such as ECDHE with AES-GCM or ChaCha20-Poly1305.",
            )
        )
    if not info.forward_secrecy:
        issues.append(
            (
                WARN,
                f"Browsers connect without forward secrecy ({info.cipher}): "
                "a stolen server key would decrypt recorded traffic.",
                "Prefer ECDHE key exchange, or enable TLS 1.3.",
            )
        )
    if info.not_after and now + timedelta(days=14) <= info.not_after < now + timedelta(days=30):
        issues.append(
            (WARN, "The certificate expires within 30 days.", "Renew it and automate renewal.")
        )
    if issues:
        status = FAIL if any(level == FAIL for level, _, _ in issues) else WARN
        return _result(
            "tls",
            status,
            " ".join(text for _, text, _ in issues),
            " ".join(fix for _, _, fix in issues),
            **evidence,
        )
    return _result(
        "tls",
        PASS,
        f"Modern TLS ({info.version}) with forward secrecy, no weak cipher suites and a trusted "
        "certificate.",
        **evidence,
    )


HEADER_RULES = (
    ("strict-transport-security", "Strict-Transport-Security (forces HTTPS)"),
    ("content-security-policy", "Content-Security-Policy (limits injected scripts)"),
    ("x-content-type-options", "X-Content-Type-Options: nosniff"),
    ("referrer-policy", "Referrer-Policy"),
)


def check_headers(hostname: str, fetch) -> Result:
    try:
        response = fetch(hostname, "/")
    except (netsafe.FetchError, netsafe.UnsafeDestinationError) as exc:
        return _result(
            "headers",
            ERROR,
            "The home page could not be fetched over HTTPS.",
            "Check that the site loads over HTTPS with a trusted certificate, then run the checks "
            "again.",
            error=str(exc),
        )
    headers = response.headers
    web = website.read(response.body, headers) if response.status == 200 else {}
    missing = [label for name, label in HEADER_RULES if not headers.get(name)]
    csp = headers.get("content-security-policy", "")
    if not headers.get("x-frame-options") and "frame-ancestors" not in csp:
        missing.append("Frame protection (X-Frame-Options or CSP frame-ancestors)")
    hsts = headers.get("strict-transport-security", "")
    age = re.search(r"max-age=(\d+)", hsts)
    if hsts and (not age or int(age.group(1)) < 15552000):
        missing.append("A Strict-Transport-Security max-age of at least 180 days")
    if not missing:
        return _result(
            "headers",
            PASS,
            "All recommended security headers are present.",
            http_status=response.status,
            web=web,
        )
    status = FAIL if "strict-transport-security" not in headers else WARN
    return _result(
        "headers",
        status,
        f"{len(missing)} recommended security header(s) missing.",
        "Add: " + "; ".join(missing) + ".",
        missing=missing,
        http_status=response.status,
        web=web,
    )


def _fetch_security_txt(hostname: str, fetch) -> tuple[netsafe.FetchResult, str]:
    """The file, after at most two redirects inside the same site, or the other site's name.

    RFC 9116 allows redirects and warns that one can lead to somebody else's file.
    """
    host, path = hostname, "/.well-known/security.txt"
    for _ in range(3):
        response = fetch(host, path)
        target = response.headers.get("location", "")
        if response.status not in (301, 302, 303, 307, 308) or not target:
            break
        url = urlsplit(urljoin(f"https://{host}{path}", target))
        host, path = (url.hostname or "").lower(), url.path or "/"
        if url.scheme != "https" or url.port not in (None, 443) or not _related(host, hostname):
            return response, host or "an address without a name"
    return response, ""


def check_security_txt(hostname: str, fetch, now: datetime) -> Result:
    try:
        response, elsewhere = _fetch_security_txt(hostname, fetch)
    except (netsafe.FetchError, netsafe.UnsafeDestinationError) as exc:
        return _result(
            "security_txt",
            ERROR,
            "The file could not be fetched over HTTPS.",
            "Check that the site loads over HTTPS, then publish /.well-known/security.txt with "
            "Contact and Expires lines.",
            error=str(exc),
        )
    if elsewhere:
        return _result(
            "security_txt",
            INFO,
            f"The file is on another site ({elsewhere[:120]}), which was not visited.",
            "Check that the other site is yours and that its file is up to date.",
        )
    text = response.body.decode("utf-8", errors="replace")
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and not key.startswith("#"):
            fields.setdefault(key.strip().lower(), value.strip())
    if response.status != 200 or "contact" not in fields:
        return _result(
            "security_txt",
            WARN,
            "There is no security.txt, so people who find a problem do not know how to tell you.",
            "Publish /.well-known/security.txt with Contact and Expires lines.",
            http_status=response.status,
        )
    try:
        expires = datetime.fromisoformat(re.sub(r"[zZ]$", "+00:00", fields.get("expires", "")))
    except ValueError:
        expires = None
    if expires is None or expires.tzinfo is None or expires < now:
        return _result(
            "security_txt",
            WARN,
            "security.txt has no valid Expires date or has expired.",
            "Add or update the Expires line (at most a year ahead).",
        )
    if expires > now + timedelta(days=370):
        return _result(
            "security_txt",
            WARN,
            "security.txt expires more than a year from now, so nobody will review it in time.",
            "Set Expires to at most a year ahead.",
        )
    if not response.headers.get("content-type", "text/plain").lower().startswith("text/plain"):
        return _result(
            "security_txt",
            WARN,
            "security.txt is not served as plain text, so some tools do not read it.",
            "Serve it with the content type text/plain.",
        )
    return _result(
        "security_txt",
        PASS,
        "security.txt tells people how to report a problem.",
        contact=fields["contact"][:120],
    )


def _asked(check_id: str, check: Callable, *args) -> Result:
    try:
        return check(*args)
    except NoDnsAnswer as exc:
        return _result(
            check_id,
            ERROR,
            "DNS did not answer, so this was not checked.",
            "Nothing to fix yet: it is asked again tomorrow.",
            error=str(exc)[:200],
        )


def check_dangling_cname(hostname: str, cnames: list[str], lookup) -> Result:
    if not cnames:
        return _result("dangling_cname", PASS, "The name is not an alias.")
    target = cnames[0]
    if lookup(target, "A") is NXDOMAIN and lookup(target, "AAAA") is NXDOMAIN:
        return _result(
            "dangling_cname",
            FAIL,
            f"The name points to {target}, which no longer exists. Someone who registers that "
            "name at the provider can serve content on your subdomain.",
            "Delete the CNAME record, or re-create the resource it points to.",
            target=target,
        )
    return _result("dangling_cname", PASS, f"The alias target {target} exists.", target=target)


# --- Running ---------------------------------------------------------------------------------


def run_domain_checks(
    domain: str,
    *,
    lookup=dns_lookup,
    fetch=netsafe.https_get,
    dates: Callable = domain_dates,
    now: datetime | None = None,
) -> list[Result]:
    now = now or datetime.now(UTC)
    dates = cache(dates)  # one question to the registry for the checks that read its record
    return [
        _asked("spf", check_spf, domain, lookup),
        _asked("spf_lookups", check_spf_lookups, domain, lookup),
        _asked("dmarc", check_dmarc, domain, lookup),
        _asked("dmarc_reports", check_dmarc_reports, domain, lookup),
        _asked("dkim", check_dkim, domain, lookup),
        _asked("mta_sts", check_mta_sts, domain, lookup, fetch),
        _asked("tls_reports", check_tls_reports, domain, lookup),
        _asked("bimi", check_bimi, domain, lookup),
        _asked("dnssec", check_dnssec, domain, lookup),
        _asked("caa", check_caa, domain, lookup),
        check_domain_expiry(domain, dates, now),
        check_domain_lock(domain, dates),
        _asked("name_servers", check_name_servers, domain, lookup),
    ]


def home_or_file(hostname: str, path: str) -> netsafe.FetchResult:
    """A home page whole enough to see what it is built with; any other file, up to 32 KB."""
    if path == "/":
        return netsafe.https_get(hostname, path, max_bytes=website.HOME_BYTES)
    return netsafe.https_get(hostname, path, max_bytes=32 * 1024)


def run_hostname_checks(
    hostname: str,
    *,
    cnames: list[str] | None = None,
    lookup: Callable = dns_lookup,
    fetch: Callable = home_or_file,
    probe: Callable = netsafe.tls_probe,
    now: datetime | None = None,
) -> list[Result]:
    now = now or datetime.now(UTC)
    results = [_asked("dangling_cname", check_dangling_cname, hostname, cnames or [], lookup)]
    if results[0].status == FAIL:
        return results  # nothing to read from a name that points nowhere
    return [
        *results,
        check_tls(hostname, probe, now),
        check_headers(hostname, fetch),
        check_security_txt(hostname, fetch, now),
    ]
