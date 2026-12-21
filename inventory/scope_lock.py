"""The scope lock: the single gate between imported data and the database (ADR 0001).

Rows that do not fall inside one of the organization's *active* scopes are discarded before
anything is stored. That is what makes it impossible to use the platform to hold, or display,
data about other people's systems.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from scopes.models import Scope


class ScopeIndex:
    def __init__(self, scopes: Iterable[Scope]):
        scopes = [scope for scope in scopes if scope.is_active]
        self._networks = sorted(
            ((scope, scope.network()) for scope in scopes if scope.kind == Scope.Kind.CIDR),
            key=lambda pair: pair[1].prefixlen,
            reverse=True,  # most specific network wins
        )
        self._domains = sorted(
            (scope for scope in scopes if scope.kind == Scope.Kind.DOMAIN),
            key=lambda scope: len(scope.value),
            reverse=True,
        )

    def __bool__(self) -> bool:
        return bool(self._networks or self._domains)

    @property
    def scopes(self) -> list[Scope]:
        return [scope for scope, _ in self._networks] + list(self._domains)

    def match(self, ip: str, hostname: str = "") -> Scope | None:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for scope, network in self._networks:
            if address.version == network.version and address in network:
                return scope
        return self.match_name(hostname)

    def match_name(self, hostname: str) -> Scope | None:
        """The verified domain that contains a name, if there is one."""
        if hostname:
            for scope in self._domains:
                if scope.contains_hostname(hostname):
                    return scope
        return None
