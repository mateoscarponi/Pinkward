"""Find the organization's networks, and prove they are its own (ADR 0011).

*Find my networks* starts from the organization's own addresses, never from typed text: those
inside its verified networks and those its verified domains point to. Registry (RDAP) and routing
(Team Cymru) records name the block and the AS of each one; when the AS carries the
organization's name, RIPEstat lists its other prefixes. Every block becomes a candidate, visible
to the organization's members only, and nothing in it is tested.

An administrator proves a candidate with ``check_ownership``: the size limits, no shared provider,
a registrant that names the organization, and reverse DNS that points back to its verified domains
and nowhere else. The same check renews the proof when it is about to expire.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.models import Asset
from knowledge.networks import NetworkData, get_data
from scopes.models import OwnershipProof, Scope

from . import sources as live_sources
from .models import NetworkCandidate, NetworkSearch

MAX_ADDRESSES = 50
MAX_REGISTRY_LOOKUPS = 25
MAX_ASNS = 3
MAX_PREFIXES = 50
SAMPLE = 16
MIN_CONFIRMED = 2
MAX_KEPT_ADDRESSES = 20
# The proof size limits: the same as the reverse-DNS TXT proof (scopes.verification).
SIZE = {4: (20, 32), 6: (48, 128)}
_PARENTHESES = re.compile(r"\([^)]*\)")


def sources_for(organization):
    if organization.is_training:
        from . import training

        return training.sources()
    return live_sources.live()


def _address(value: str):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def own_addresses(organization) -> list[str]:
    """The organization's addresses that may be looked up: inside a verified network, or pointed
    to by a name under a verified domain (``inventory.outside.authorize``)."""
    from inventory.outside import OutOfScope, authorize

    values = set()
    assets = Asset.objects.filter(organization=organization, is_decoy=False)
    for asset in assets.filter(kind=Asset.Kind.IP):
        values.add(asset.identifier)
    for asset in assets.exclude(ip__isnull=True):
        values.add(str(asset.ip))
    ordered = sorted(
        (address for address in map(_address, values) if address is not None),
        key=lambda address: (address.version, int(address)),
    )
    found = []
    for address in ordered:
        try:
            found.append(authorize(organization, str(address)).ip)
        except OutOfScope:
            continue
        if len(found) >= MAX_ADDRESSES:
            break
    return found


def organization_words(organization, data: NetworkData) -> set[str]:
    """The words that must appear in a registrant's name: "(training)" and the like left out."""
    return data.name_words(_PARENTHESES.sub(" ", organization.name))


def verified_network(organization, network) -> Scope | None:
    for scope in organization.scopes.active():
        scope_network = scope.network()
        if (
            scope_network is not None
            and scope_network.version == network.version
            and network.subnet_of(scope_network)
        ):
            return scope
    return None


def anchor_handles(organization) -> dict[str, str]:
    """Registrant handles of blocks the organization verified another way: handle -> network."""
    anchors = {}
    candidates = NetworkCandidate.objects.filter(
        organization=organization, status=NetworkCandidate.Status.VERIFIED
    ).exclude(holder_handle="")
    for candidate in candidates:
        scope = verified_network(organization, ipaddress.ip_network(candidate.network))
        if scope is None:
            continue
        methods = set(
            scope.proofs.filter(status=OwnershipProof.Status.VERIFIED).values_list(
                "method", flat=True
            )
        )
        if methods - {OwnershipProof.Method.REGISTRY_RDNS}:
            anchors.setdefault(candidate.holder_handle, candidate.network)
    return anchors


def origins(route: dict) -> list[int]:
    """Every AS that announces the route."""
    return route.get("asns") or ([route["asn"]] if route.get("asn") else [])


def shared_provider(data: NetworkData, asns: list[int], names: tuple[str, ...]):
    """The shared provider that any of the origins, or a name of the block, points to."""
    for asn in asns or [None]:
        provider = data.provider_for(asn=asn, names=names)
        if provider is not None:
            return provider
    return None


def classify(candidate: NetworkCandidate, organization, data: NetworkData) -> str:
    network = ipaddress.ip_network(candidate.network)
    if verified_network(organization, network) is not None:
        candidate.provider = ""
        return NetworkCandidate.Status.VERIFIED
    provider = shared_provider(
        data,
        candidate.origin_asns or [candidate.origin_asn],
        (candidate.holder, candidate.network_name, candidate.as_name),
    )
    candidate.provider = provider.name if provider else ""
    if provider is not None:
        return NetworkCandidate.Status.SHARED
    low, _ = SIZE[network.version]
    if network.prefixlen < low:
        return NetworkCandidate.Status.TOO_LARGE
    if candidate.status == NetworkCandidate.Status.NOT_PROVEN:
        return NetworkCandidate.Status.NOT_PROVEN
    return NetworkCandidate.Status.CANDIDATE


# --- Find my networks ---------------------------------------------------------------------------


def running(organization):
    return NetworkSearch.objects.filter(
        organization=organization,
        finished_at__isnull=True,
        started_at__gte=timezone.now() - timedelta(minutes=30),
    )


# What a public source may raise: network errors (requests' included), and answers it could
# not read. Only the type is kept.
SOURCE_ERRORS = (OSError, ValueError, TypeError, KeyError)


def _ask(errors: list[str], what: str, call, *args, default):
    try:
        return call(*args)
    except SOURCE_ERRORS as exc:
        errors.append(f"{what}: {type(exc).__name__}")
        return default


def collect(organization, src, *, data: NetworkData, search: NetworkSearch) -> dict[str, dict]:
    """Blocks found from the organization's own addresses: network -> facts."""
    blocks: dict[str, dict] = {}
    errors: list[str] = []

    def block(network: str, how: str) -> dict:
        facts = blocks.setdefault(
            network,
            {
                "found_via": [],
                "addresses": [],
                "holder": "",
                "holder_handle": "",
                "network_name": "",
                "registry": "",
                "origin_asn": None,
                "origin_asns": [],
                "as_name": "",
            },
        )
        if how not in facts["found_via"]:
            facts["found_via"].append(how)
        return facts

    addresses = own_addresses(organization)
    search.addresses = len(addresses)
    asns: dict[int, None] = {}
    for ip in addresses:
        if search.registry_lookups < MAX_REGISTRY_LOOKUPS:
            search.registry_lookups += 1
            facts = _ask(errors, f"registry record for {ip}", src.registry, ip, default={})
            if facts.get("network"):
                entry = block(facts["network"], "rdap")
                entry["addresses"].append(ip)
                entry["holder"] = facts.get("registrant") or facts.get("name", "")
                entry["holder_handle"] = facts.get("registrant_handle", "")
                entry["network_name"] = facts.get("name", "")
                entry["registry"] = facts.get("rdap", "")
        search.routing_lookups += 1
        route = _ask(errors, f"routing record for {ip}", src.routing, ip, default={})
        if route.get("prefix"):
            entry = block(route["prefix"], "routing")
            if ip not in entry["addresses"]:
                entry["addresses"].append(ip)
            entry["origin_asn"] = route["asn"]
            entry["origin_asns"] = origins(route)
            asns.update(dict.fromkeys(entry["origin_asns"]))
    names = {
        asn: _ask(errors, f"name of AS{asn}", src.as_name, asn, default="")
        for asn in list(asns)[: MAX_ASNS * 3]
    }
    for entry in blocks.values():
        if entry["origin_asn"] in names:
            entry["as_name"] = names[entry["origin_asn"]]
    own = organization_words(organization, data)
    ours = [
        asn
        for asn, name in names.items()
        if own and own <= data.name_words(name) and data.provider_for(asn=asn) is None
    ][:MAX_ASNS]
    if settings.NETWORK_ANNOUNCED_PREFIXES:
        listed = 0  # announced blocks taken in this search, all AS numbers together
        for asn in ours:
            if listed >= MAX_PREFIXES:
                break
            search.announced_lookups += 1
            prefixes = _ask(
                errors, f"announced prefixes of AS{asn}", src.announced, asn, default=[]
            )
            for prefix in prefixes[: MAX_PREFIXES - listed]:
                entry = block(prefix, "announced")
                entry["origin_asn"] = asn
                entry["origin_asns"] = list(dict.fromkeys([asn, *entry["origin_asns"]]))
                entry["as_name"] = names.get(asn, "")
                listed += 1
    # Blocks known only from routing records still need their registrant.
    for network, entry in sorted(blocks.items()):
        if entry["holder"] or search.registry_lookups >= MAX_REGISTRY_LOOKUPS:
            continue
        search.registry_lookups += 1
        first = str(ipaddress.ip_network(network).network_address)
        facts = _ask(errors, f"registry record for {network}", src.registry, first, default=None)
        if facts is None:
            continue
        entry["holder"] = facts.get("registrant") or facts.get("name", "")
        entry["holder_handle"] = facts.get("registrant_handle", "")
        entry["network_name"] = facts.get("name", "")
        entry["registry"] = facts.get("rdap", "")
    search.errors = errors[:20]
    return blocks


def store(organization, blocks: dict[str, dict], *, data: NetworkData, now) -> tuple[int, int]:
    """Save the candidates. Returns (candidates, new)."""
    new = 0
    for network, facts in sorted(blocks.items()):
        candidate = NetworkCandidate.objects.filter(
            organization=organization, network=network
        ).first()
        if candidate is None:
            candidate = NetworkCandidate(organization=organization, network=network, first_seen=now)
            new += 1
        candidate.found_via = sorted(set(candidate.found_via) | set(facts["found_via"]))
        kept = list(dict.fromkeys([*facts["addresses"], *candidate.addresses]))
        candidate.addresses = kept[:MAX_KEPT_ADDRESSES]
        for field in ("holder", "holder_handle", "network_name", "registry", "as_name"):
            if facts[field]:
                setattr(candidate, field, facts[field][:200])
        if facts["origin_asn"]:
            candidate.origin_asn = facts["origin_asn"]
            candidate.origin_asns = facts["origin_asns"]
        candidate.last_seen = now
        candidate.status = classify(candidate, organization, data)
        candidate.save()
    return len(blocks), new


def search_networks(
    organization, *, trigger=NetworkSearch.Trigger.MANUAL, user=None, src=None, search=None
) -> NetworkSearch:
    """Find the blocks around the organization's addresses. Errors keep their type only. A
    search a person started is created by the page first, so the page shows it running."""
    data = get_data()
    if search is None:
        search = NetworkSearch.objects.create(
            organization=organization, trigger=trigger, started_by=user
        )
    try:
        src = src or sources_for(organization)
        blocks = collect(organization, src, data=data, search=search)
        with transaction.atomic():
            search.candidates, search.new = store(
                organization, blocks, data=data, now=timezone.now()
            )
    except Exception:
        search.errors = [*search.errors, "The search failed; the next one starts again."][:20]
        search.finished_at = timezone.now()
        search.save()
        raise
    search.finished_at = timezone.now()
    search.save()
    record(
        "networks.search",
        actor=user,
        organization=organization,
        target=search,
        addresses=search.addresses,
        candidates=search.candidates,
        new=search.new,
        errors=len(search.errors),
    )
    return search


# --- Ownership: registry record and reverse DNS --------------------------------------------------


def holder_matches(organization, holder: str, handle: str, data: NetworkData) -> tuple[bool, str]:
    anchors = anchor_handles(organization)
    if handle and handle in anchors:
        return True, f"Same registrant ({handle}) as {anchors[handle]}, which you verified."
    own = organization_words(organization, data)
    if holder and own and own <= data.name_words(holder):
        return True, f"The registry names {holder}."
    if not holder:
        return False, "The registry record names no registrant."
    return False, f"The registry names {holder}, not {organization.name}."


def sample(network, known: list[str]) -> list[str]:
    """At most SAMPLE addresses: the organization's known ones first, then spread evenly."""
    chosen = list(dict.fromkeys(known))[:SAMPLE]
    if network.num_addresses <= SAMPLE:
        spread = [str(address) for address in network]
    else:
        step = network.num_addresses // (SAMPLE + 1)
        spread = [str(network[step * index]) for index in range(1, SAMPLE + 1)]
    for address in spread:
        if len(chosen) >= SAMPLE:
            break
        if address not in chosen:
            chosen.append(address)
    return chosen


def _under(name: str, domains: list[str]) -> str:
    for domain in domains:
        if name == domain or name.endswith("." + domain):
            return domain
    return ""


def reverse_dns(network, organization, src, known: list[str]) -> dict:
    """Reverse names of a sample of the block, checked against the verified domains."""
    domains = sorted(
        organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).values_list("value", flat=True)
    )
    confirmed, foreign, rows = [], [], []

    def lookup(name: str, rdtype: str) -> list[str]:
        try:
            return [str(value) for value in src.dns(name, rdtype)]
        except SOURCE_ERRORS:
            return []

    for ip in sample(network, known):
        reverse = ipaddress.ip_address(ip).reverse_pointer
        for name in lookup(reverse, "PTR")[:3]:
            name = name.rstrip(".").lower()
            domain = _under(name, domains)
            if not domain:
                foreign.append((ip, name))
                rows.append({"address": ip, "name": name, "result": "another domain"})
                continue
            forward = set(lookup(name, "A")) | set(lookup(name, "AAAA"))
            if ip in forward:
                confirmed.append((ip, name))
                rows.append({"address": ip, "name": name, "result": "points back"})
            else:
                rows.append({"address": ip, "name": name, "result": "does not point back"})
    return {"confirmed": confirmed, "foreign": foreign, "rows": rows}


def check_ownership(organization, value: str, *, src=None, data: NetworkData | None = None):
    """The four conditions of the registry-and-reverse-DNS proof, each with what was seen."""
    data = data or get_data()
    src = src or sources_for(organization)
    network = ipaddress.ip_network(value, strict=False)
    conditions = []
    low, high = SIZE[network.version]
    size_ok = low <= network.prefixlen <= high
    conditions.append(
        {
            "name": "size",
            "ok": size_ok,
            "detail": f"/{network.prefixlen} is within /{low} to /{high}."
            if size_ok
            else f"Only blocks from /{low} to /{high} can be proven this way; split it or ask "
            "for an attestation.",
        }
    )
    first = str(network.network_address)
    errors: list[str] = []
    facts = _ask(errors, "registry", src.registry, first, default=None)
    if facts is None:
        facts = {"error": errors[-1]}
    route = _ask(errors, "routing", src.routing, first, default={})
    as_label = (
        _ask(errors, "AS name", src.as_name, route["asn"], default="") if route.get("asn") else ""
    )
    holder = facts.get("registrant") or facts.get("name", "")
    provider = shared_provider(data, origins(route), (holder, facts.get("name", ""), as_label))
    conditions.append(
        {
            "name": "not shared",
            "ok": provider is None,
            "detail": "No cloud, content-delivery or hosting provider holds or routes it."
            if provider is None
            else f"{provider.name} holds or routes it: shared blocks are never added.",
        }
    )
    registered = ipaddress.ip_network(facts["network"]) if facts.get("network") else None
    covers = registered is not None and (
        registered.version == network.version and network.subnet_of(registered)
    )
    if facts.get("error"):
        match, why = False, "The registry did not answer; try again later."
    elif not covers:
        match, why = False, "No registry record covers the whole block."
    else:
        match, why = holder_matches(organization, holder, facts.get("registrant_handle", ""), data)
    conditions.append({"name": "registry", "ok": match, "detail": why})
    known = [
        ip
        for ip in own_addresses(organization)
        if ipaddress.ip_address(ip).version == network.version
        and ipaddress.ip_address(ip) in network
    ]
    names = reverse_dns(network, organization, src, known)
    confirmed, foreign = names["confirmed"], names["foreign"]
    if foreign:
        ip, name = foreign[0]
        detail = f"{ip} points to {name}, outside your verified domains: the block may be shared."
    elif len(confirmed) < MIN_CONFIRMED:
        detail = (
            f"{len(confirmed)} of the sampled addresses point back to your domains; "
            f"{MIN_CONFIRMED} are needed."
        )
    else:
        detail = f"{len(confirmed)} sampled addresses point to your domains and back."
    conditions.append(
        {
            "name": "reverse DNS",
            "ok": len(confirmed) >= MIN_CONFIRMED and not foreign,
            "detail": detail,
        }
    )
    return {
        "ok": all(condition["ok"] for condition in conditions),
        "conditions": conditions,
        "holder": holder[:200],
        "holder_handle": facts.get("registrant_handle", "")[:120],
        "origin_asn": route.get("asn"),
        "as_name": as_label,
        "reverse_names": names["rows"][: SAMPLE * 3],
        "checked_at": timezone.now().isoformat(),
    }


def failed_condition(result: dict) -> str:
    for condition in result["conditions"]:
        if not condition["ok"]:
            return condition["detail"]
    return ""


def verify(candidate: NetworkCandidate, *, user, request=None, src=None) -> dict:
    """Check a candidate and, when every condition holds, add it as a verified network."""
    from scopes.validators import normalize_network

    if candidate.status in (
        NetworkCandidate.Status.SHARED,
        NetworkCandidate.Status.TOO_LARGE,
        NetworkCandidate.Status.VERIFIED,
    ):
        raise ValidationError("This network cannot be added this way.")
    organization = candidate.organization
    result = check_ownership(organization, candidate.network, src=src)
    now = timezone.now()
    candidate.evidence = result
    candidate.checked_at = now
    if result["holder_handle"]:
        candidate.holder_handle = result["holder_handle"]
    if not result["ok"]:
        candidate.status = NetworkCandidate.Status.NOT_PROVEN
        candidate.save()
        record(
            "network.not_proven",
            request=request,
            actor=user,
            organization=organization,
            target=candidate,
            network=candidate.network,
            reason=failed_condition(result),
        )
        return result
    with transaction.atomic():
        value = normalize_network(candidate.network)
        scope, _ = Scope.objects.get_or_create(
            organization=organization, kind=Scope.Kind.CIDR, value=value
        )
        OwnershipProof.objects.create(
            scope=scope,
            method=OwnershipProof.Method.REGISTRY_RDNS,
            status=OwnershipProof.Status.VERIFIED,
            requested_by=user,
            justification="; ".join(condition["detail"] for condition in result["conditions"])[
                :2000
            ],
            challenge_expires_at=now,
            verified_at=now,
            last_checked_at=now,
            attempts=1,
            valid_until=now + timedelta(days=settings.OWNERSHIP_PROOF_TTL_DAYS),
        )
        scope.refresh_verification()
        candidate.status = NetworkCandidate.Status.VERIFIED
        candidate.save()
    record(
        "network.verified",
        request=request,
        actor=user,
        organization=organization,
        target=scope,
        network=candidate.network,
        method=OwnershipProof.Method.REGISTRY_RDNS,
        holder=result["holder"],
        reverse_names=sum(1 for row in result["reverse_names"] if row["result"] == "points back"),
    )
    return result
