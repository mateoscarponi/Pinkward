"""Whether the holder of a verified network authorized the route that carries it (research R44).

RPKI lets the holder of an address block sign which AS may announce it. Asking a service about one
block would tell it who is looking, so the whole public list is fetched, the same file for
everybody, and only the rows about verified networks are kept. The route itself comes from the
routing records that *Find my networks* already reads (``sources``).

The states are those of RFC 6811. A list that is short or lacks a registry is refused: a missing row
would read as "no authorization", which nobody checked.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Iterable
from datetime import timedelta
from typing import BinaryIO

from django.conf import settings
from django.utils import timezone

from packages.lists import FAILURES, ListError, download
from scopes.models import Scope

from . import sources
from .models import NetworkRoute
from .services import SOURCE_ERRORS, origins

logger = logging.getLogger(__name__)
HEADER = "ASN,IP Prefix,Max Length,Trust Anchor"
REGISTRIES = {"afrinic", "apnic", "arin", "lacnic", "ripe"}
MIN_ROWS = 500_000  # 1,049,628 on 2026-12-20
FRESH = timedelta(days=7)
State = NetworkRoute.State
MEANING = {
    State.VALID: "The holder of the block authorized this announcement.",
    State.INVALID: "The holder authorized another network, or a larger block than this one. Parts "
    "of the internet drop this route, so some people may not reach you. If you did not change "
    "provider, call the one that carries the block today: someone else may be announcing it.",
    State.NOT_FOUND: "Nobody published who may announce this block, so a false announcement is "
    "harder to stop. Ask whoever holds the block (you, or the provider that rents it to you) to "
    "publish a route authorization (ROA).",
    State.UNKNOWN: "No route was seen for this network, or it was not looked at this week.",
}
TONES = {State.VALID: "pass", State.INVALID: "fail", State.NOT_FOUND: "warn"}


def seen(
    scopes: Iterable[Scope], *, routing: Callable[[str], dict] = sources.routing
) -> list[tuple[Scope, dict]]:
    """The route that carries the first address of each network. One that could not be asked is
    left out, so what was known about it stays."""
    found = []
    for scope in scopes:
        network = scope.network()
        if network is None:
            continue
        try:
            found.append((scope, routing(str(network.network_address))))
        except SOURCE_ERRORS:
            logger.warning("No routing record for scope %s", scope.pk)
    return found


def _covering(prefix: str) -> set[str]:
    """The block and every larger one that holds it, written as the list writes them."""
    network = ipaddress.ip_network(prefix)
    return {str(network.supernet(new_prefix=size)) for size in range(network.prefixlen + 1)}


def read_list(source: BinaryIO, prefixes: Iterable[str]) -> dict[str, list[dict]]:
    """The authorizations that cover each prefix, from the whole list, a line at a time."""
    wanted: dict[str, list[str]] = {}
    for prefix in set(prefixes):
        for block in _covering(prefix):
            wanted.setdefault(block, []).append(prefix)
    if not source.readline().decode("ascii", "replace").startswith(HEADER):
        raise ListError("the list has another format")
    found: dict[str, list[dict]] = {}
    registries, rows = set(), 0
    for line in source:
        asn, block, longest, registry = line.decode("ascii", "replace").strip().split(",")[:4]
        rows += 1
        registries.add(registry)
        for prefix in wanted.get(block, ()):
            entry = {
                "asn": int(asn.removeprefix("AS")),
                "prefix": block,
                "max_length": int(longest),
            }
            found.setdefault(prefix, []).append(entry)
    if rows < MIN_ROWS or not registries >= REGISTRIES:
        raise ListError("the list is not complete")
    return found


def state_of(prefix: str, asns: list[int], authorizations: list[dict]) -> str:
    """RFC 6811 for each AS that announces the prefix. One that is not allowed decides."""
    if not prefix or not asns:
        return State.UNKNOWN
    if not authorizations:
        return State.NOT_FOUND
    length = ipaddress.ip_network(prefix).prefixlen
    allowed = {entry["asn"] for entry in authorizations if length <= entry["max_length"]}
    return State.VALID if set(asns) <= allowed - {0} else State.INVALID


def store(routes: list[tuple[Scope, dict]], authorizations: dict[str, list[dict]]) -> None:
    now = timezone.now()
    for scope, route in routes:
        prefix, asns = route.get("prefix", ""), origins(route)
        covering = authorizations.get(prefix, [])
        NetworkRoute.objects.update_or_create(
            scope=scope,
            defaults={
                "prefix": prefix,
                "origins": asns,
                "state": state_of(prefix, asns, covering),
                "checked_at": now,
            },
        )


def refresh(*, fetch=download, routing=sources.routing) -> int:
    """The daily look at every verified network. Nothing is fetched when there is none."""
    if not settings.ROUTE_AUTHORIZATIONS_URL:
        return 0
    networks = Scope.objects.active().filter(kind=Scope.Kind.CIDR).select_related("organization")
    routes = seen(
        [scope for scope in networks if not scope.organization.is_training], routing=routing
    )
    if not routes:
        return 0
    try:
        with fetch(settings.ROUTE_AUTHORIZATIONS_URL) as source:
            found = read_list(source, [route["prefix"] for _, route in routes if route])
    except FAILURES as exc:  # what is stored stays, with its date
        logger.warning("Route authorizations not read: %s", exc.__class__.__name__)
        return 0
    store(routes, found)
    return len(routes)


def visible(organization) -> list[NetworkRoute]:
    """The routes of the networks verified today. An old answer is shown as not known."""
    routes = list(
        NetworkRoute.objects.filter(scope__in=organization.scopes.active()).select_related("scope")
    )
    for route in routes:
        fresh = organization.is_training or route.checked_at > timezone.now() - FRESH
        state = State(route.state) if fresh else State.UNKNOWN
        route.label, route.meaning = state.label, MEANING[state]
        route.tone = TONES.get(state, "neutral")
    return routes
