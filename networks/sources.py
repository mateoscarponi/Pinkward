"""Public records about the organization's own addresses (ADR 0011). None needs an account.

* **RDAP** (the regional registries, found through the IANA bootstrap): the registered block that
  holds an address, and its registrant.
* **Team Cymru's IP to ASN mapping**, over DNS: the routed prefix and the origin AS of an address,
  and the name of an AS.
* **RIPEstat** ``announced-prefixes``: every prefix an AS announces. Its terms forbid commercial
  products built on it without the RIPE NCC's written permission, so it can be turned off
  (``NETWORK_ANNOUNCED_PREFIXES``).
* **DNS**: reverse names (PTR) and the addresses they point back to.

Every function returns plain data and raises nothing for a missing record; the callers count
lookups and keep only the type of an error.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass

import requests
from django.conf import settings

from inventory.discovery import dns_lookup

RIPESTAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json"
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_ANNOUNCED = 500


@dataclass(frozen=True)
class Sources:
    """Where a search or an ownership check reads its answers: the internet, or recordings."""

    registry: Callable[[str], dict]  # address -> RDAP facts
    routing: Callable[[str], dict]  # address -> {"asn", "asns", "prefix"}
    as_name: Callable[[int], str]
    announced: Callable[[int], list[str]]  # AS number -> prefixes
    dns: Callable[[str, str], list[str]]  # (name, record type) -> values


def _vcard_name(entity: dict) -> str:
    vcard = entity.get("vcardArray") or []
    properties = vcard[1] if len(vcard) == 2 and isinstance(vcard[1], list) else []
    found = {}
    for prop in properties:
        if isinstance(prop, list) and len(prop) == 4 and prop[0] in {"fn", "org"}:
            value = prop[3]
            if isinstance(value, list):
                value = " ".join(str(part) for part in value if part)
            found[prop[0]] = str(value).strip()
    return found.get("org") or found.get("fn") or ""


def _registrant(entities, depth: int = 0) -> tuple[str, str]:
    """(name, handle) of the first entity with the registrant role, searched breadth first."""
    if depth > 3 or not isinstance(entities, list):
        return "", ""
    for entity in entities:
        if isinstance(entity, dict) and "registrant" in [
            str(role).lower() for role in entity.get("roles", []) or []
        ]:
            return _vcard_name(entity)[:200], str(entity.get("handle", ""))[:120]
    for entity in entities:
        if isinstance(entity, dict):
            name, handle = _registrant(entity.get("entities"), depth + 1)
            if name or handle:
                return name, handle
    return "", ""


def block_of(data: dict) -> str:
    """The block an RDAP IP network object describes, as one CIDR (the first one)."""
    for item in data.get("cidr0_cidrs", []) or []:
        prefix = item.get("v4prefix") or item.get("v6prefix")
        if prefix and isinstance(item.get("length"), int):
            try:
                return str(ipaddress.ip_network(f"{prefix}/{item['length']}", strict=False))
            except ValueError:
                continue
    try:
        start = ipaddress.ip_address(data["startAddress"])
        end = ipaddress.ip_address(data["endAddress"])
        return str(next(ipaddress.summarize_address_range(start, end)))
    except (KeyError, TypeError, ValueError, StopIteration):
        return ""


def registry_record(ip: str, *, fetch=None) -> dict:
    """RDAP facts about the block that holds ``ip``: network, name, handle, registrant."""
    from notices import contacts

    fetch = fetch or contacts._get_json
    base = contacts.rdap_base_url(ip, fetch=fetch)
    if base is None:
        return {}
    data = fetch(f"{base.rstrip('/')}/ip/{ipaddress.ip_address(ip)}")
    if not isinstance(data, dict):
        return {}
    registrant, registrant_handle = _registrant(data.get("entities"))
    return {
        "network": block_of(data),
        "name": str(data.get("name", ""))[:120],
        "handle": str(data.get("handle", ""))[:120],
        "registrant": registrant,
        "registrant_handle": registrant_handle,
        "rdap": base[:200],
    }


def routing_name(ip: str) -> str:
    """The Team Cymru DNS name for ``ip``: reversed octets or nibbles, then the zone."""
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        return address.reverse_pointer.removesuffix(".in-addr.arpa") + ".origin.asn.cymru.com"
    return address.reverse_pointer.removesuffix(".ip6.arpa") + ".origin6.asn.cymru.com"


def parse_routing(records: list[str]) -> dict:
    """``64500 | 192.0.2.0/24 | ZZ | arin | 2026-01-01`` -> {"asn": 64500, "prefix": ...}.

    ``asns`` holds every AS that announces the prefix, in one record (``64500 64501 | ...``) or
    several: a second one may be a second provider, or somebody announcing what is not theirs.
    """
    route: dict = {}
    for record in records:
        fields = [field.strip() for field in record.split("|")]
        if len(fields) < 2:
            continue
        asns = [int(value) for value in fields[0].split() if value.isdigit()]
        try:
            prefix = str(ipaddress.ip_network(fields[1], strict=False))
        except ValueError:
            continue
        if asns and not route:
            route = {"asn": asns[0], "asns": [], "prefix": prefix}
        if asns and prefix == route["prefix"]:
            route["asns"] += [asn for asn in asns if asn not in route["asns"]]
    return route


def routing(ip: str, *, lookup=dns_lookup) -> dict:
    return parse_routing(lookup(routing_name(ip), "TXT"))


def parse_as_name(records: list[str]) -> str:
    """``64500 | ZZ | arin | 2026-01-01 | SALTMARSH-AS - Saltmarsh Logistics Ltd, ZZ``."""
    for record in records:
        fields = [field.strip() for field in record.split("|")]
        if len(fields) >= 5 and fields[4]:
            return fields[4][:200]
    return ""


def as_name(asn: int, *, lookup=dns_lookup) -> str:
    return parse_as_name(lookup(f"AS{int(asn)}.asn.cymru.com", "TXT"))


def parse_announced(data) -> list[str]:
    prefixes = []
    items = ((data or {}).get("data") or {}).get("prefixes") or []
    for item in items[:MAX_ANNOUNCED]:
        try:
            prefixes.append(str(ipaddress.ip_network(str(item.get("prefix")), strict=False)))
        except (AttributeError, ValueError):
            continue
    return list(dict.fromkeys(prefixes))


def announced(asn: int) -> list[str]:
    """Prefixes the AS announces, from RIPEstat (no account; see the module docstring)."""
    params = {"resource": f"AS{int(asn)}"}
    if settings.RIPESTAT_SOURCEAPP:
        params["sourceapp"] = settings.RIPESTAT_SOURCEAPP
    response = requests.get(
        RIPESTAT_URL,
        params=params,
        headers={"User-Agent": settings.OUTBOUND_USER_AGENT, "Accept": "application/json"},
        timeout=(5, 20),
        stream=True,
    )
    try:
        response.raise_for_status()
        body = response.raw.read(MAX_JSON_BYTES + 1, decode_content=True)
    finally:
        response.close()
    if len(body) > MAX_JSON_BYTES:
        raise ValueError("RIPEstat answer too large")
    return parse_announced(json.loads(body or b"{}"))


def live() -> Sources:
    return Sources(
        registry=registry_record,
        routing=routing,
        as_name=as_name,
        announced=announced,
        dns=dns_lookup,
    )
