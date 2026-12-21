"""Recorded answers for the Saltmarsh Logistics training scenario.

Training organizations hold synthetic data on documentation names and addresses (example.com,
RFC 5737). Their discovery and posture checks answer from these recordings instead of the
internet: training data never mixes with live answers about the real example.com, and nothing is
sent anywhere. ``today=False`` gives last week's answers, for the monitoring history.

Between last week and today:

* ``files.example.com`` and ``status.example.com`` appeared; ``status.example.com`` is an alias of
  a status-page provider outside the verified scopes;
* ``www.example.com`` moved from 192.0.2.80 to 198.51.100.7;
* DMARC went from ``p=reject`` to ``p=none``;
* ``www.example.com`` published its security.txt;
* the certificate of ``vpn.example.com`` is twelve days from expiry (it always is);
* a company that never issued one for ``shop.example.com`` before did so today.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from django.utils import timezone

from core import netsafe

from .discovery import issuer_company

DOMAIN = "example.com"
STATUS = "status.example.com"
STATUS_PROVIDER = "saltmarsh.statuspage.example.net"
NAME_SERVERS = ["ns1.dns-provider.example.net", "ns2.dns-provider.example.net"]
LAST_WEEK = {
    "www.example.com": ["192.0.2.80"],
    "vpn.example.com": ["192.0.2.10"],
    "mx.example.com": ["192.0.2.25"],
    "shop.example.com": ["198.51.100.7"],
}
TODAY = {
    **LAST_WEEK,
    "www.example.com": ["198.51.100.7"],
    "files.example.com": ["198.51.100.8"],
}
CERTIFICATE_DAYS = 12  # the VPN certificate nobody renews
GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
}


def names(*, today: bool = True) -> set[str]:
    """Host names discovery finds, besides the domain and its mail server."""
    return set(TODAY if today else LAST_WEEK) | ({STATUS} if today else set())


def certificate(name: str, *, new_company: bool = False) -> dict:
    """The recorded certificate of ``name``, as the certificate logs list it."""
    issuer, lifetime, left = "C=US, O=Let's Encrypt, CN=R11", 90, 80
    if name == "vpn.example.com":
        issuer, lifetime, left = "O=Example Certificates Ltd", 199, CERTIFICATE_DAYS
    elif new_company:
        issuer, lifetime, left = "O=Another Example Authority", 90, 89
    ends = timezone.now().astimezone(UTC) + timedelta(days=left)
    kind = "new" if new_company else "old"
    return {
        "issuer_name": issuer,
        "name_value": name,
        "serial_number": hashlib.sha256(f"{kind} {name}".encode()).hexdigest()[:32],
        "not_before": (ends - timedelta(days=lifetime)).isoformat(),
        "not_after": ends.isoformat(),
    }


def discovery_sources(*, today: bool = True) -> dict:
    """Certificate logs, DNS and RDAP, as ``inventory.discovery.collect`` expects them."""
    addresses = TODAY if today else LAST_WEEK

    def ct(domain):
        found = {name for name in names(today=today) if name.endswith("." + domain)}
        listed = [certificate(name) for name in sorted((found - {"mx.example.com"}) | {domain})]
        if today:
            listed.append(certificate("shop.example.com", new_company=True))
        return listed

    def lookup(name, rdtype):
        if name == DOMAIN:
            return {"MX": ["mx.example.com"], "TXT": ["v=spf1 mx -all"]}.get(rdtype, [])
        if name == STATUS and today and rdtype == "CNAME":
            return [STATUS_PROVIDER]
        if rdtype == "A":
            return list(addresses.get(name, []))
        return []

    return {"ct": ct, "lookup": lookup, "rdap": lambda ip: {}}


def posture_sources(*, today: bool = True) -> dict:
    """DNS, HTTPS and TLS answers, as ``posture.checks`` expects them."""
    from posture import checks

    def lookup(name, rdtype):
        if (name, rdtype) == (DOMAIN, "TXT"):
            return ["v=spf1 mx -all"]
        if (name, rdtype) == (f"_dmarc.{DOMAIN}", "TXT"):
            policy = "p=none" if today else "p=reject"
            return [f"v=DMARC1; {policy}; rua=mailto:dmarc@example.com"]
        if (name, rdtype) == (f"selector1._domainkey.{DOMAIN}", "TXT"):
            return ["v=DKIM1; k=rsa; p=MIIBIjANBgkqh"]
        if (name, rdtype) == (DOMAIN, "NS"):
            return list(NAME_SERVERS)
        if name in NAME_SERVERS and rdtype == "A":
            return ["203.0.113.53"]
        if (name, rdtype) == (STATUS_PROVIDER, "A"):
            return ["203.0.113.40"]
        if rdtype in ("A", "AAAA"):
            return checks.NXDOMAIN
        return []

    def fetch(host, path):
        if path == "/.well-known/security.txt":
            if host == "www.example.com" and today:
                body = b"Contact: mailto:security@example.com\nExpires: 2027-06-30T00:00:00Z\n"
                return netsafe.FetchResult(200, body, False, "198.51.100.7", {})
            return netsafe.FetchResult(404, b"", False, "192.0.2.1", {})
        if host == "mx.example.com":
            raise netsafe.FetchError("no web server on the mail host")
        headers = dict(GOOD_HEADERS)
        if host == "vpn.example.com":
            headers.pop("content-security-policy")
        page = b""
        if host == "www.example.com":
            page = (
                b'<meta name="generator" content="WordPress 6.4.2">'
                + "".join(
                    f'<script src="/wp-content/plugins/{name}/a.js"></script>'
                    for name in ("contact-form-7", "woocommerce")
                ).encode()
            )
        return netsafe.FetchResult(200, page, False, "192.0.2.1", headers)

    def dates(domain):
        ends = timezone.now() + timedelta(days=30)
        return {"domain": domain, "expiration": ends, "statuses": ["active"]}

    def probe(host):
        shown = certificate(host)
        return netsafe.TlsInfo(
            trusted=True,
            version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256",
            not_before=datetime.fromisoformat(shown["not_before"]),
            not_after=datetime.fromisoformat(shown["not_after"]),
            issuer=issuer_company(shown["issuer_name"]),
            serial=shown["serial_number"].lstrip("0"),
        )

    return {"lookup": lookup, "fetch": fetch, "probe": probe, "dates": dates}
