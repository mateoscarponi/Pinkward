"""Discover an organization's attack surface, starting from one of its verified domains.

Discovery uses public records only, and it never starts from free text: the seed is always a
domain scope with a valid ownership proof.

* **Certificate transparency** (crt.sh) lists host names that appeared in public certificates.
* **DNS** gives the mail servers (MX), name servers (NS), aliases (CNAME), mail-policy records
  (TXT) and the addresses (A, AAAA) of every host name.
* **RDAP** names the network block that holds each address and who registered it.

Everything found becomes an asset. It is *confirmed* when it falls inside an active scope of the
organization, and a *candidate* otherwise. Candidates are never tested and are shown only to the
organization that ran the discovery, with a link to verify them.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import dns.exception
import dns.resolver
import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core.audit import record
from notices.contacts import rdap_base_url
from scopes.models import Scope

from .models import Asset, DiscoveryRun

CT_URL = "https://crt.sh/"
CT_MAX_BYTES = 8 * 1024 * 1024
MAX_HOSTNAMES = 500
MAX_RESOLVED = 200
MAX_RDAP_LOOKUPS = 25
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class DiscoveryError(Exception):
    pass


@dataclass
class Found:
    """What discovery learned about one domain, before it is stored."""

    hostnames: dict[str, set[str]] = field(default_factory=dict)  # name -> sources
    addresses: dict[str, set[str]] = field(default_factory=dict)  # ip -> host names
    records: dict[str, dict[str, list[str]]] = field(default_factory=dict)  # name -> type -> data
    networks: dict[str, dict[str, str]] = field(default_factory=dict)  # ip -> RDAP facts
    errors: list[str] = field(default_factory=list)

    def add_hostname(self, name: str, source: str) -> None:
        name = normalise_hostname(name)
        if name and (name in self.hostnames or len(self.hostnames) < MAX_HOSTNAMES):
            self.hostnames.setdefault(name, set()).add(source)


def normalise_hostname(value: str) -> str:
    name = value.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name if HOSTNAME.match(name) else ""


# --- Sources -----------------------------------------------------------------------------------


def _fetch_ct(domain: str) -> list[dict]:
    response = requests.get(
        CT_URL,
        params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
        headers={"User-Agent": settings.OUTBOUND_USER_AGENT, "Accept": "application/json"},
        timeout=(5, 30),
        stream=True,
    )
    try:
        response.raise_for_status()
        body = response.raw.read(CT_MAX_BYTES + 1, decode_content=True)
    finally:
        response.close()
    if len(body) > CT_MAX_BYTES:
        raise DiscoveryError("Certificate transparency response too large; results truncated.")
    data = json.loads(body or b"[]")
    return data if isinstance(data, list) else []


def ct_hostnames(domain: str, *, fetch: Callable[[str], list[dict]] = _fetch_ct) -> set[str]:
    """Host names under *domain* that appear in certificate transparency logs."""
    names: set[str] = set()
    for entry in fetch(domain):
        if not isinstance(entry, dict):
            continue
        for raw in str(entry.get("name_value", "")).splitlines():
            name = normalise_hostname(raw)
            if name and (name == domain or name.endswith("." + domain)):
                names.add(name)
    return names


def _resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    if settings.DNS_RESOLVERS:
        resolver.nameservers = settings.DNS_RESOLVERS
    resolver.lifetime = 4.0
    return resolver


def dns_lookup(name: str, rdtype: str) -> list[str]:
    try:
        answer = _resolver().resolve(name, rdtype)
    except dns.exception.DNSException:
        return []
    values = []
    for rdata in answer:
        if rdtype == "TXT":
            values.append(b"".join(rdata.strings).decode("utf-8", errors="replace").strip())
        elif rdtype == "MX":
            values.append(str(rdata.exchange).rstrip(".").lower())
        else:
            values.append(rdata.to_text().rstrip(".").lower())
    return values


def rdap_network(ip: str, *, fetch=None) -> dict[str, str]:
    """The network block that holds *ip*, from the authoritative RDAP server."""
    from notices import contacts

    fetch = fetch or contacts._get_json
    try:
        base = rdap_base_url(ip, fetch=fetch)
        if base is None:
            return {}
        data = fetch(f"{base.rstrip('/')}/ip/{ipaddress.ip_address(ip)}")
    except (requests.RequestException, ValueError):
        return {}
    cidrs = []
    for item in data.get("cidr0_cidrs", []) or []:
        prefix = item.get("v4prefix") or item.get("v6prefix")
        if prefix and isinstance(item.get("length"), int):
            cidrs.append(f"{prefix}/{item['length']}")
    if not cidrs and data.get("startAddress") and data.get("endAddress"):
        try:
            start = ipaddress.ip_address(data["startAddress"])
            end = ipaddress.ip_address(data["endAddress"])
            cidrs = [str(net) for net in ipaddress.summarize_address_range(start, end)]
        except (TypeError, ValueError):
            cidrs = []
    return {
        "network": cidrs[0] if cidrs else "",
        "name": str(data.get("name", ""))[:120],
        "handle": str(data.get("handle", ""))[:120],
        "rdap": base,
    }


def is_reportable_address(address) -> bool:
    """Public addresses, plus documentation ranges where training data are allowed."""
    from scopes.validators import _is_documentation

    if address.is_global and not address.is_multicast:
        return True
    network = ipaddress.ip_network(address)
    return settings.ALLOW_DOCUMENTATION_RANGES and _is_documentation(network)


# --- Discovery ---------------------------------------------------------------------------------


def collect(
    domain: str,
    *,
    ct: Callable[[str], set[str]] = ct_hostnames,
    lookup: Callable[[str, str], list[str]] = dns_lookup,
    rdap: Callable[[str], dict[str, str]] = rdap_network,
) -> Found:
    found = Found()
    found.add_hostname(domain, "seed")
    try:
        for name in sorted(ct(domain)):
            found.add_hostname(name, "ct")
    except (requests.RequestException, ValueError, DiscoveryError) as exc:
        found.errors.append(f"Certificate transparency unavailable: {exc.__class__.__name__}.")

    zone: dict[str, list[str]] = {}
    for rdtype in ("MX", "NS", "TXT"):
        zone[rdtype] = lookup(domain, rdtype)
    found.records[domain] = zone
    for mx in zone["MX"]:
        found.add_hostname(mx, "dns_mx")
    for ns in zone["NS"]:
        found.add_hostname(ns, "dns_ns")

    for name in sorted(found.hostnames)[:MAX_RESOLVED]:
        entry = found.records.setdefault(name, {})
        cname = lookup(name, "CNAME")
        if cname:
            entry["CNAME"] = cname
        for rdtype in ("A", "AAAA"):
            for value in lookup(name, rdtype):
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    continue
                if is_reportable_address(address):
                    entry.setdefault(rdtype, []).append(str(address))
                    found.addresses.setdefault(str(address), set()).add(name)

    for ip in sorted(found.addresses)[:MAX_RDAP_LOOKUPS]:
        facts = rdap(ip)
        if facts:
            found.networks[ip] = facts
    return found


def _in_scope(scopes: Iterable[Scope], *, ip: str = "", hostname: str = "") -> Scope | None:
    for scope in scopes:
        if (ip and scope.contains_ip(ip)) or (hostname and scope.contains_hostname(hostname)):
            return scope
    return None


def _upsert(organization, *, kind, identifier, scope, source, details, now) -> tuple[Asset, bool]:
    status = Asset.Status.CONFIRMED if scope else Asset.Status.CANDIDATE
    asset, created = Asset.objects.get_or_create(
        organization=organization,
        kind=kind,
        identifier=identifier,
        defaults={
            "scope": scope,
            "status": status,
            "discovered_via": source,
            "details": details,
            "first_seen": now,
            "last_seen": now,
        },
    )
    if not created:
        asset.scope, asset.status, asset.last_seen = scope, status, now
        asset.details = {**asset.details, **details}
        asset.save(update_fields=["scope", "status", "last_seen", "details"])
    return asset, created


def store(organization, run: DiscoveryRun, found: Found) -> None:
    now = timezone.now()
    scopes = list(organization.scopes.active())
    seed = run.scope.value
    confirmed = candidates = 0

    def count(asset: Asset) -> None:
        nonlocal confirmed, candidates
        if asset.status == Asset.Status.CONFIRMED:
            confirmed += 1
        else:
            candidates += 1

    zone = found.records.get(seed, {})
    if zone.get("MX"):
        asset, _ = _upsert(
            organization,
            kind=Asset.Kind.EMAIL_DOMAIN,
            identifier=seed,
            scope=run.scope,
            source="dns_mx",
            details={"mx": zone["MX"], "txt": zone.get("TXT", [])[:20]},
            now=now,
        )
        count(asset)

    for name, sources in sorted(found.hostnames.items()):
        kind = Asset.Kind.DOMAIN if name == seed else Asset.Kind.HOSTNAME
        records = found.records.get(name, {})
        details = {"sources": sorted(sources)}
        details.update({rdtype.lower(): values for rdtype, values in records.items()})
        asset, _ = _upsert(
            organization,
            kind=kind,
            identifier=name,
            scope=_in_scope(scopes, hostname=name),
            source=sorted(sources)[0],
            details=details,
            now=now,
        )
        count(asset)

    for ip, names in sorted(found.addresses.items()):
        details = {"hostnames": sorted(names)[:20]}
        if ip in found.networks:
            details["rdap"] = found.networks[ip]
        asset, _ = _upsert(
            organization,
            kind=Asset.Kind.IP,
            identifier=ip,
            scope=_in_scope(scopes, ip=ip),
            source="dns",
            details=details,
            now=now,
        )
        count(asset)

    run.hostnames_found = len(found.hostnames)
    run.addresses_found = len(found.addresses)
    run.confirmed, run.candidates = confirmed, candidates
    run.errors = found.errors[:20]
    run.finished_at = timezone.now()
    run.save()


def run_discovery(scope: Scope, *, user=None, request=None, **sources) -> DiscoveryRun:
    if scope.kind != Scope.Kind.DOMAIN or not scope.is_active:
        raise DiscoveryError("Discovery starts only from a verified domain.")
    run = DiscoveryRun.objects.create(organization=scope.organization, scope=scope, started_by=user)
    found = collect(scope.value, **sources)
    with transaction.atomic():
        store(scope.organization, run, found)
    record(
        "discovery.run",
        request=request,
        actor=user,
        organization=scope.organization,
        target=run,
        hostnames=run.hostnames_found,
        addresses=run.addresses_found,
        candidates=run.candidates,
    )
    return run


def reconcile(organization) -> int:
    """Promote or demote named assets after the organization's scopes changed."""
    scopes = list(organization.scopes.active())
    changed = 0
    named = Asset.objects.filter(organization=organization).exclude(kind=Asset.Kind.SERVICE)
    for asset in named:
        if asset.kind == Asset.Kind.IP:
            scope = _in_scope(scopes, ip=asset.identifier)
        else:
            scope = _in_scope(scopes, hostname=asset.identifier)
        status = Asset.Status.CONFIRMED if scope else Asset.Status.CANDIDATE
        if asset.status != status or asset.scope_id != (scope.pk if scope else None):
            asset.status, asset.scope = status, scope
            asset.save(update_fields=["status", "scope"])
            changed += 1
    return changed


def suggested_scope(asset: Asset) -> tuple[str, str]:
    """What to verify to promote a candidate: (kind, value)."""
    if asset.kind == Asset.Kind.IP:
        network = (asset.details.get("rdap") or {}).get("network", "")
        try:
            net = ipaddress.ip_network(network)
        except ValueError:
            net = None
        if net is not None and (
            (net.version == 4 and net.prefixlen >= 20) or (net.version == 6 and net.prefixlen >= 48)
        ):
            return Scope.Kind.CIDR, str(net)
        prefix = 32 if ":" not in asset.identifier else 128
        return Scope.Kind.CIDR, f"{asset.identifier}/{prefix}"
    labels = asset.identifier.split(".")
    return Scope.Kind.DOMAIN, ".".join(labels[-2:]) if len(labels) > 2 else asset.identifier
