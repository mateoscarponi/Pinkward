"""Recorded answers for the networks of the Saltmarsh Logistics training scenario (ADR 0011).

Everything uses documentation resources: AS numbers 64496-64511 (RFC 5398), the prefixes of
RFC 5737 and RFC 3849, and names under example.com and example.net. Nothing is sent anywhere.

* AS64500, "Saltmarsh Logistics Ltd", announces the two verified office and web networks and an
  IPv6 block nobody verified yet: 2001:db8:5a17::/48. Its VPN and mail server have addresses
  there whose reverse names point back to vpn.example.com and mx.example.com, so the block can be
  proven with the registry and reverse DNS.
* careers.example.com is hosted by Example Hosting (AS64510) in 203.0.113.0/24: a shared block,
  never added.
"""

from __future__ import annotations

import ipaddress

from django.utils import timezone

from .sources import Sources

SALTMARSH = {
    "registrant": "Saltmarsh Logistics Ltd",
    "registrant_handle": "ORG-SL1-TEST",
    "rdap": "https://rdap.registry.example.org/",
}
HOSTING = {
    "registrant": "Example Hosting Ltd",
    "registrant_handle": "ORG-EH1-TEST",
    "rdap": "https://rdap.registry.example.net/",
}
BLOCKS = {
    "192.0.2.0/24": {"name": "SALTMARSH-OFFICE", "handle": "NET-TEST-1", **SALTMARSH},
    "198.51.100.0/24": {"name": "SALTMARSH-WEB", "handle": "NET-TEST-2", **SALTMARSH},
    "2001:db8:5a17::/48": {"name": "SALTMARSH-V6", "handle": "NET6-TEST-1", **SALTMARSH},
    "203.0.113.0/24": {"name": "EXAMPLE-HOSTING-NET", "handle": "NET-TEST-9", **HOSTING},
}
ROUTES = {
    "192.0.2.0/24": 64500,
    "198.51.100.0/24": 64500,
    "2001:db8:5a17::/48": 64500,
    "203.0.113.0/24": 64510,
}
# Who the holders authorized, as rows of the public list of route authorizations (RPKI). The web
# network has none, so the scenario shows both answers.
AUTHORIZATIONS = {"192.0.2.0/24": [{"asn": 64500, "prefix": "192.0.2.0/24", "max_length": 24}]}
AS_NAMES = {
    64500: "SALTMARSH-AS - Saltmarsh Logistics Ltd, ZZ",
    64510: "EXAMPLE-HOSTING - Example Hosting Ltd, ZZ",
}
ANNOUNCED = {
    64500: ["192.0.2.0/24", "198.51.100.0/24", "2001:db8:5a17::/48"],
    64510: ["203.0.113.0/24"],
}
# Addresses that verified names point to, as discovery would record them (AAAA and A records).
ADDRESSES = {
    "2001:db8:5a17::10": "vpn.example.com",
    "2001:db8:5a17::25": "mx.example.com",
    "203.0.113.80": "careers.example.com",
}


def _dns_table() -> dict[tuple[str, str], list[str]]:
    table: dict[tuple[str, str], list[str]] = {
        ("vpn.example.com", "A"): ["192.0.2.10"],
        ("mx.example.com", "A"): ["192.0.2.25"],
        ("careers.example.com", "A"): ["203.0.113.80"],
    }
    for address, name in ADDRESSES.items():
        if ":" in address:
            table[(name, "AAAA")] = [address]
        reverse = ipaddress.ip_address(address).reverse_pointer
        own = name.endswith(".example.com") and ":" in address
        table[(reverse, "PTR")] = [name if own else "host-80.hosting.example.net"]
    for address, name in (("192.0.2.10", "vpn.example.com"), ("192.0.2.25", "mx.example.com")):
        table[(ipaddress.ip_address(address).reverse_pointer, "PTR")] = [name]
    return table


DNS = _dns_table()


def _block(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    for block in BLOCKS:
        network = ipaddress.ip_network(block)
        if network.version == address.version and address in network:
            return block
    return ""


def registry(ip: str) -> dict:
    block = _block(ip)
    if not block:
        return {}
    return {"network": block, **BLOCKS[block]}


def routing(ip: str) -> dict:
    block = _block(ip)
    return {"asn": ROUTES[block], "asns": [ROUTES[block]], "prefix": block} if block else {}


def sources() -> Sources:
    return Sources(
        registry=registry,
        routing=routing,
        as_name=lambda asn: AS_NAMES.get(int(asn), ""),
        announced=lambda asn: list(ANNOUNCED.get(int(asn), [])),
        dns=lambda name, rdtype: list(DNS.get((name.rstrip(".").lower(), rdtype), [])),
    )


def add_addresses(organization) -> int:
    """The addresses discovery would have found for the scenario's names (AAAA and hosting)."""
    from inventory.models import Asset

    now = timezone.now()
    added = 0
    for address, name in ADDRESSES.items():
        _, created = Asset.objects.get_or_create(
            organization=organization,
            kind=Asset.Kind.IP,
            identifier=address,
            defaults={
                "status": Asset.Status.CANDIDATE,
                "discovered_via": "dns",
                "details": {"sources": ["dns"], "hostnames": [name]},
                "first_seen": now,
                "last_seen": now,
            },
        )
        added += created
    return added


def record_training_search(organization, user) -> bool:
    """The scenario's first network search, once, through the real pipeline."""
    from . import routes, services
    from .models import NetworkSearch

    if NetworkSearch.objects.filter(organization=organization).exists():
        return False
    if not organization.scopes.active().filter(value="example.com").exists():
        return False
    add_addresses(organization)
    services.search_networks(
        organization, trigger=NetworkSearch.Trigger.TRAINING, user=user, src=sources()
    )
    routes.store(routes.seen(organization.scopes.active(), routing=routing), AUTHORIZATIONS)
    return True
