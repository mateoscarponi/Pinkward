"""What the readers of uploaded lists share (ADR 0026): which ports a firewall opens to anyone.

A list of rules is not what is open: a rule with more priority may close what another opens, and
in Azure two firewalls stand in line. So the rules are applied in order, on sets of ports kept as
the bits of a number.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import product

from inventory.scanners import record_of

from .base import OpenRule

EVERY_PORT = (1 << 65536) - 1
RANGE = re.compile(r"(\d{1,5})(?:-(\d{1,5}))?")
NOT_UPLOADED = "Not uploaded"

# A small file can hold thousands of cards behind one firewall with thousands of ports. Reading it
# costs one for the other, so both the work and what is kept have an end.
MOST_WORK = 1_000_000
MOST_RULES = 50_000

Ports = dict[tuple[int, str], int]  # (address family, transport) -> the ports as bits


class TooMuch(Exception):
    """The lists ask for more work than one upload may take."""


def size_of(value) -> int:
    """How many entries there are in a rule, with those inside."""
    if isinstance(value, dict):
        return 1 + sum(map(size_of, value.values()))
    return sum(1 + size_of(item) for item in value) if isinstance(value, list) else 0


class Budget:
    """What one upload may still cost."""

    def __init__(self) -> None:
        self.work, self.rules = MOST_WORK, MOST_RULES

    def spend(self, work: int) -> None:
        self.work -= work
        if self.work < 0:
            raise TooMuch

    def keep(self, rules: list[OpenRule]) -> list[OpenRule]:
        self.rules -= len(rules)
        if self.rules < 0:
            raise TooMuch
        return rules


@dataclass(frozen=True)
class Decision:
    """A rule as it applies to anyone on the internet, for one machine."""

    name: str
    allow: bool
    families: tuple[int, ...]
    transports: tuple[str, ...]
    ports: int


def ports_of(texts: Iterable) -> int:
    """The ports in texts such as "22" or "8000-8100". "*" or no text at all is every port."""
    texts = [str(text).strip() for text in texts]
    if not texts or "*" in texts:
        return EVERY_PORT
    ports = 0
    for text in texts:
        match = RANGE.fullmatch(text)
        if not match:
            raise ValueError("unknown port")
        first, last = int(match[1]), int(match[2] or match[1])
        if not first <= last <= 65535:
            raise ValueError("unknown port")
        ports |= ((1 << (last - first + 1)) - 1) << first
    return ports


def opened(decisions: Iterable[Decision]) -> dict[str, Ports]:
    """What each rule opens to anyone. The first rule that speaks of a port decides it."""
    decided: Ports = {}
    result: dict[str, Ports] = {}
    for rule in decisions:
        for key in product(rule.families, rule.transports):
            fresh = rule.ports & ~decided.get(key, 0)
            decided[key] = decided.get(key, 0) | rule.ports
            if rule.allow and fresh:
                ports = result.setdefault(rule.name, {})
                ports[key] = ports.get(key, 0) | fresh
    return result


def open_rules(group: str, name: str, ports: Ports) -> list[OpenRule]:
    """The same ports in the shape every provider uses."""
    rules = []
    for family, source in ((4, "0.0.0.0/0"), (6, "::/0")):
        tcp, udp = ports.get((family, "tcp"), 0), ports.get((family, "udp"), 0)
        if tcp == udp == EVERY_PORT:
            rules.append(OpenRule(group, name, "all", 0, 65535, source))
            continue
        for transport, bits in (("tcp", tcp), ("udp", udp)):
            for match in re.finditer("1+", format(bits, "b")[::-1]):
                first, last = match.start(), match.end() - 1
                rules.append(OpenRule(group, name, transport, first, last, source))
    return rules


def flat(item) -> dict:
    """The command shows the fields one level up from where the provider's API has them."""
    item = record_of(item)
    return {**item, **record_of(item.get("properties"))}
