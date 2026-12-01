"""What every search-engine connector shares (ADR 0009).

A search engine has already scanned the internet: asking it what it saw sends no packet to the
organization's systems. Breakwater asks only about addresses of the organization's own verified
scopes, and checks that before every call (``authorize``). It never runs a search: a query is
always one address, so nobody can use the platform to find other people's systems.

An address may be asked about when it lies inside a verified network of the organization, or when
discovery found that a name under one of its verified domains points to it. Results come back as
import rows (``inventory.importers.Row``) and go through the same scope lock, classification and
prioritisation as any import.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from dataclasses import dataclass

from inventory.importers import Row


class OutOfScope(Exception):
    """The address is not in a verified scope of the organization: it is never asked about."""


class ConnectorError(Exception):
    """The engine could not answer. The message never contains the API key."""


@dataclass(frozen=True)
class Target:
    ip: str
    reason: str  # why it may be asked about, in plain words
    scope_id: int


def authorize(organization, ip: str) -> Target:
    """The check before every call to an engine."""
    from inventory.models import Asset
    from scopes.models import Scope

    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise OutOfScope(f"{ip!r} is not an address.") from None
    scopes = list(organization.scopes.active())
    for scope in scopes:
        network = scope.network()
        if network is not None and address.version == network.version and address in network:
            return Target(str(address), f"inside the verified network {scope.value}", scope.pk)
    domains = [scope for scope in scopes if scope.kind == Scope.Kind.DOMAIN]
    resolved = Asset.objects.filter(
        organization=organization, kind=Asset.Kind.IP, identifier=str(address)
    ).first()
    if resolved is not None:
        for name in resolved.details.get("hostnames", []):
            for scope in domains:
                if scope.contains_hostname(name):
                    return Target(
                        str(address),
                        f"{name}, under the verified domain {scope.value}, points to it",
                        scope.pk,
                    )
    raise OutOfScope(f"{address} is not in a verified scope of this organization.")


class Connector(ABC):
    """A search engine that answers about one address at a time."""

    name = ""
    label = ""
    # Shown when the connector is off, in the page and in logs.
    off_message = ""

    @property
    @abstractmethod
    def enabled(self) -> bool: ...

    @abstractmethod
    def lookup(self, target: Target, *, prefer=None) -> list[Row]:
        """What the engine saw on ``target`` (already authorized), as import rows.

        ``prefer(name)`` picks, among the host names of a service, the one to keep (the one
        under a verified domain), so the scope lock can accept it.
        """
