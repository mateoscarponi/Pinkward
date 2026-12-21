"""Discover an organization's attack surface, starting from one of its verified domains.

Discovery uses public records only, and it never starts from free text: the seed is always a
domain scope with a valid ownership proof.

* **Certificate transparency** (crt.sh) lists host names that appeared in public certificates.
* **DNS** gives the mail servers (MX), name servers (NS), aliases (CNAME) and the addresses
  (A, AAAA) of every host name. The SPF policy in the domain's TXT records names the host names
  and address ranges allowed to send its mail. Alias targets and SPF hosts become discovered
  names too.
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
from datetime import UTC, datetime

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
# When there are more names than MAX_RESOLVED, resolve the domain and the hosts its own DNS
# names first, then the names closest to the domain (www, vpn, mail before deep test names).
SOURCE_PRIORITY = {"seed": 0, "dns_mx": 1, "dns_ns": 1, "dns_txt": 1}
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
    aliases: dict[str, set[str]] = field(default_factory=dict)  # CNAME target -> alias names
    mail_providers: set[str] = field(default_factory=set)  # SPF includes outside the domain
    spf_networks: set[str] = field(default_factory=set)  # SPF ip4/ip6 ranges
    errors: list[str] = field(default_factory=list)
    certificates: list[dict] = field(default_factory=list)  # as ``logged_certificates`` reads them
    ct_ok: bool = (
        True  # certificate logs answered (names missing from a failed answer are not gone)
    )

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
    return ct_search(f"%.{domain}")


def ct_search(query: str) -> list[dict]:
    """Unexpired certificates whose names match ``query`` in the crt.sh JSON interface.

    ``%`` is the wildcard: ``%.example.com`` is every name under example.com, ``%example%`` every
    name that contains it. Look-alike checks (ADR 0010) use the same client and limits.
    """
    response = requests.get(
        CT_URL,
        params={"q": query, "output": "json", "exclude": "expired"},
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


def _names_of(entry: dict, domain: str) -> set[str]:
    names = {normalise_hostname(raw) for raw in str(entry.get("name_value", "")).splitlines()}
    return {name for name in names if name == domain or name.endswith("." + domain)}


def ct_hostnames(entries: list[dict], domain: str) -> set[str]:
    """Host names under *domain* that appear in certificate transparency logs."""
    names: set[str] = set()
    for entry in entries:
        if isinstance(entry, dict):
            names |= _names_of(entry, domain)
    return names


def ct_time(value) -> datetime | None:
    """A crt.sh time (``2026-12-01T10:00:00``, UTC), or None."""
    try:
        moment = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def issuer_company(distinguished_name: str) -> str:
    """The company in an issuer's name: ``C=US, O="DigiCert, Inc.", CN=...`` is DigiCert, Inc."""
    for part in ("O", "CN"):
        found = re.search(rf'(?:^|,)\s*{part}=("[^"]*"|[^,]*)', distinguished_name)
        if found:
            return found[1].strip('" ')[:120]
    return ""


def logged_certificates(entries: list[dict], domain: str) -> list[dict]:
    """Issuer, dates and names under *domain* of each certificate in the logs, once each: a
    certificate is logged twice, before and after it is issued."""
    found: dict[tuple[str, str], dict] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        names = _names_of(entry, domain)
        issuer = issuer_company(str(entry.get("issuer_name", "")))
        serial = str(entry.get("serial_number", "")).lower().lstrip("0")[:80]
        starts, ends = ct_time(entry.get("not_before")), ct_time(entry.get("not_after"))
        if names and issuer and serial and starts and ends:
            found[issuer, serial] = {
                "issuer": issuer,
                "serial": serial,
                "names": sorted(names)[:100],
                "not_before": starts,
                "not_after": ends,
            }
    return list(found.values())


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


SPF_HOST_MECHANISMS = ("include:", "a:", "mx:", "exists:", "redirect=")
MAX_SPF_TERMS = 40


def parse_spf(records: Iterable[str], domain: str) -> dict[str, set[str]]:
    """Host names and address ranges named by the domain's SPF policy (RFC 7208).

    Hosts under the domain belong to the organization; hosts elsewhere are mail providers.
    Macros (``%{...}``) are skipped: they only make sense at delivery time.
    """
    result: dict[str, set[str]] = {
        "hosts": set(),
        "providers": set(),
        "addresses": set(),
        "networks": set(),
    }
    for txt in records:
        if not txt.lower().startswith("v=spf1"):
            continue
        for term in txt.split()[1:MAX_SPF_TERMS]:
            term = term.lstrip("+-~?")
            low = term.lower()
            if "%" in term:
                continue
            if low.startswith(("ip4:", "ip6:")):
                value = term[4:]
                try:
                    network = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    continue
                if network.num_addresses == 1:
                    result["addresses"].add(str(network.network_address))
                else:
                    result["networks"].add(str(network))
                continue
            for prefix in SPF_HOST_MECHANISMS:
                if low.startswith(prefix):
                    name = normalise_hostname(term[len(prefix) :].split("/")[0])
                    if not name:
                        break
                    inside = name == domain or name.endswith("." + domain)
                    result["hosts" if inside else "providers"].add(name)
                    break
    return result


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
    ct: Callable[[str], list[dict]] = _fetch_ct,
    lookup: Callable[[str, str], list[str]] = dns_lookup,
    rdap: Callable[[str], dict[str, str]] = rdap_network,
) -> Found:
    found = Found()
    found.add_hostname(domain, "seed")
    try:
        entries = ct(domain)
        for name in sorted(ct_hostnames(entries, domain)):
            found.add_hostname(name, "ct")
        found.certificates = logged_certificates(entries, domain)
    except (requests.RequestException, ValueError, DiscoveryError) as exc:
        found.ct_ok = False
        found.errors.append(f"Certificate transparency unavailable: {exc.__class__.__name__}.")

    zone: dict[str, list[str]] = {}
    for rdtype in ("MX", "NS", "TXT"):
        zone[rdtype] = lookup(domain, rdtype)
    found.records[domain] = zone
    for mx in zone["MX"]:
        found.add_hostname(mx, "dns_mx")
    for ns in zone["NS"]:
        found.add_hostname(ns, "dns_ns")
    spf = parse_spf(zone["TXT"], domain)
    for host in sorted(spf["hosts"]):
        found.add_hostname(host, "dns_txt")
    found.mail_providers = spf["providers"]
    found.spf_networks = spf["networks"]
    for value in sorted(spf["addresses"]):
        if is_reportable_address(ipaddress.ip_address(value)):
            found.addresses.setdefault(value, set())

    for name in resolution_order(found)[:MAX_RESOLVED]:
        entry = found.records.setdefault(name, {})
        cname = lookup(name, "CNAME")
        if cname:
            entry["CNAME"] = cname
            for target in cname:
                target = normalise_hostname(target)
                if target and target != name:
                    found.aliases.setdefault(target, set()).add(name)
                    found.add_hostname(target, "dns_cname")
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


def resolution_order(found: Found) -> list[str]:
    """Names in the order they are resolved; says so in the run when some are left out."""

    def key(name: str):
        rank = min(SOURCE_PRIORITY.get(source, 2) for source in found.hostnames[name])
        return rank, name.count("."), name

    names = sorted(found.hostnames, key=key)
    if len(names) > MAX_RESOLVED:
        found.errors.append(
            f"{len(names) - MAX_RESOLVED} of {len(names)} names were not resolved in this run "
            f"(limit {MAX_RESOLVED}): the domain, its mail and name servers and the names closest "
            "to it went first."
        )
    return names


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
        asset.scope, asset.status, asset.last_seen = scope, asset.status_with(scope), now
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
    if zone.get("MX") or found.mail_providers or found.spf_networks:
        asset, _ = _upsert(
            organization,
            kind=Asset.Kind.EMAIL_DOMAIN,
            identifier=seed,
            scope=run.scope,
            source="dns_mx" if zone.get("MX") else "dns_txt",
            details={
                "mx": zone.get("MX", []),
                "txt": zone.get("TXT", [])[:20],
                "mail_providers": sorted(found.mail_providers)[:20],
                "spf_networks": sorted(found.spf_networks)[:20],
            },
            now=now,
        )
        count(asset)

    for name, sources in sorted(found.hostnames.items()):
        kind = Asset.Kind.DOMAIN if name == seed else Asset.Kind.HOSTNAME
        records = found.records.get(name, {})
        details = {"sources": sorted(sources)}
        details.update({rdtype.lower(): values for rdtype, values in records.items()})
        if name in found.aliases:
            details["alias_of"] = sorted(found.aliases[name])[:20]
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
        if not names:
            details["spf"] = True
        if ip in found.networks:
            details["rdap"] = found.networks[ip]
        asset, _ = _upsert(
            organization,
            kind=Asset.Kind.IP,
            identifier=ip,
            scope=_in_scope(scopes, ip=ip),
            source="dns" if names else "dns_txt",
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


def run_discovery(
    scope: Scope, *, user=None, request=None, run: DiscoveryRun | None = None, **sources
) -> DiscoveryRun:
    if scope.kind != Scope.Kind.DOMAIN or not scope.is_active:
        raise DiscoveryError("Discovery starts only from a verified domain.")
    if run is None:
        run = DiscoveryRun.objects.create(
            organization=scope.organization, scope=scope, started_by=user
        )
    if not sources and scope.organization.is_training:
        from .training import discovery_sources

        sources = discovery_sources()  # synthetic data never meets live answers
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
    from .signals import discovery_finished

    discovery_finished.send(sender=DiscoveryRun, run=run, found=found)
    return run


DISCOVERED_KINDS = (Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME, Asset.Kind.EMAIL_DOMAIN, Asset.Kind.IP)


def reconcile(organization) -> int:
    """Promote or demote discovered assets after the organization's scopes changed."""
    scopes = list(organization.scopes.active())
    changed = 0
    named = Asset.objects.filter(organization=organization, kind__in=DISCOVERED_KINDS)
    for asset in named:
        if asset.kind == Asset.Kind.IP:
            scope = _in_scope(scopes, ip=asset.identifier)
        else:
            scope = _in_scope(scopes, hostname=asset.identifier)
        status = asset.status_with(scope)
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


def _cidr_suggestion(network: str) -> str:
    """The block itself when a proof can cover it, otherwise nothing (see the proof size limits)."""
    try:
        net = ipaddress.ip_network(network)
    except ValueError:
        return ""
    if (net.version == 4 and net.prefixlen >= 20) or (net.version == 6 and net.prefixlen >= 48):
        return str(net)
    return ""


def address_blocks(organization) -> list[dict]:
    """Address blocks found through RDAP and SPF, with the addresses seen inside them."""
    scopes = list(organization.scopes.active())
    blocks: dict[str, dict] = {}
    ips = Asset.objects.filter(organization=organization, kind=Asset.Kind.IP).order_by("identifier")
    for asset in ips:
        facts = asset.details.get("rdap") or {}
        network = facts.get("network", "")
        if not network:
            continue
        block = blocks.setdefault(
            network,
            {
                "network": network,
                "holder": facts.get("name", ""),
                "sources": {"RDAP"},
                "addresses": [],
            },
        )
        block["addresses"].append(asset.identifier)
    email = Asset.objects.filter(organization=organization, kind=Asset.Kind.EMAIL_DOMAIN)
    for asset in email:
        for network in asset.details.get("spf_networks", []):
            block = blocks.setdefault(
                network, {"network": network, "holder": "", "sources": set(), "addresses": []}
            )
            block["sources"].add("SPF")
    result = []
    for network, block in sorted(blocks.items()):
        try:
            net = ipaddress.ip_network(network)
        except ValueError:
            continue
        verified = any(
            scope.kind == Scope.Kind.CIDR and net.subnet_of(scope.network())
            for scope in scopes
            if scope.network() is not None and scope.network().version == net.version
        )
        block["sources"] = sorted(block["sources"])
        block["verified"] = verified
        block["suggestion"] = "" if verified else _cidr_suggestion(network)
        result.append(block)
    return result


ROLE = {
    "seed": "Your domain",
    "ct": "Certificate",
    "dns_mx": "Mail server",
    "dns_ns": "Name server",
    "dns_txt": "Named in SPF",
    "dns_cname": "Alias target",
    "dns": "Address",
    "aws": "In your AWS account",
    "azure": "In your Azure subscription",
    "gcp": "In your Google Cloud project",
}


def role(asset: Asset) -> str:
    return ROLE.get(asset.discovered_via, asset.get_kind_display())
