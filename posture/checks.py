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

import dns.exception
import dns.resolver
from django.conf import settings

from core import netsafe

from . import website

PASS, WARN, FAIL, INFO, ERROR = "pass", "warn", "fail", "info", "error"
NXDOMAIN = object()

# Selectors used by the most common mail platforms. DKIM keys cannot be listed, only guessed.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "dkim")

SOURCES = {
    "spf": "https://www.rfc-editor.org/rfc/rfc7208",
    "dmarc": "https://www.rfc-editor.org/rfc/rfc9989",
    "dkim": "https://www.rfc-editor.org/rfc/rfc6376",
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
        Check("dkim", "DKIM: signed outgoing mail", "domain", "Protect", 9, "dkim"),
        Check("mta_sts", "MTA-STS: encrypted mail delivery", "domain", "Protect", 3, "mta_sts"),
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
    except dns.exception.DNSException:
        return []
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
        "not_after": info.not_after.isoformat() if info.not_after else "",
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


def check_security_txt(hostname: str, fetch, now: datetime) -> Result:
    try:
        response = fetch(hostname, "/.well-known/security.txt")
    except (netsafe.FetchError, netsafe.UnsafeDestinationError) as exc:
        return _result(
            "security_txt",
            ERROR,
            "The file could not be fetched over HTTPS.",
            "Check that the site loads over HTTPS, then publish /.well-known/security.txt with "
            "Contact and Expires lines.",
            error=str(exc),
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
    return _result(
        "security_txt",
        PASS,
        "security.txt tells people how to report a problem.",
        contact=fields["contact"][:120],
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


def run_domain_checks(domain: str, *, lookup=dns_lookup, fetch=netsafe.https_get) -> list[Result]:
    return [
        check_spf(domain, lookup),
        check_dmarc(domain, lookup),
        check_dkim(domain, lookup),
        check_mta_sts(domain, lookup, fetch),
        check_bimi(domain, lookup),
        check_dnssec(domain, lookup),
    ]


def home_or_file(hostname: str, path: str) -> netsafe.FetchResult:
    """A home page whole enough to see what it is built with; any other file, short."""
    if path == "/":
        return netsafe.https_get(hostname, path, max_bytes=website.HOME_BYTES)
    return netsafe.https_get(hostname, path)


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
    results = [check_dangling_cname(hostname, cnames or [], lookup)]
    if results[0].status == FAIL:
        return results  # nothing to read from a name that points nowhere
    return [
        *results,
        check_tls(hostname, probe, now),
        check_headers(hostname, fetch),
        check_security_txt(hostname, fetch, now),
    ]
