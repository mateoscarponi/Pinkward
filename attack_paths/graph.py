"""The attack path map (ADR 0017): the exposure chains the prioritisation engine already computes,
drawn as a graph with one column per kind of node.

- **Host**: an address, or a named asset such as a domain, a host name or a storage bucket.
- **Service**: an address and port on that host.
- **Problem**: an open finding, with the priority the explainable model gave it (ADR 0003).
- **Chain**: a combination rule (``knowledge/combinations.yaml``) that matched problems of one
  host, or facts of one problem. It takes the priority of its most urgent problem, and says how
  many of its problems it raised: a chain can also join a problem that was already that urgent.

Nothing here decides anything: priorities and chains are read from each finding's stored decision,
so the map always says what the finding pages say. Findings come from the organization's open,
visible findings only (ADR 0001), already in the platform's stable order.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from knowledge.registry import definition
from remediation import prioritization
from remediation.prioritization import PRIORITY_RANK

from . import layout

# Most urgent first.
PRIORITIES = tuple(sorted(PRIORITY_RANK, key=PRIORITY_RANK.__getitem__, reverse=True))
KINDS = ("host", "service", "problem", "chain")
KIND_NAMES = {"host": "Host", "service": "Service", "problem": "Problem", "chain": "Chain"}
# The most problems one map draws: the most urgent first, the rest behind the filters.
MAX_PROBLEMS = 600
# What fits on one line of a node; the full name is in its tooltip, its label and its details.
LABEL_LENGTH = 25
KEY = re.compile(r"^(?:[hsf][1-9][0-9]{0,11}|c-[a-z0-9-]{1,80}(?:-[1-9][0-9]{0,11})+)$")


@dataclass
class Node:
    key: str
    kind: str
    label: str
    title: str
    priority: str
    parent: str = ""
    children: list[str] = field(default_factory=list)
    finding: object = None
    asset: object = None
    chain: dict | None = None
    # How many drawn chains a problem is part of.
    chains: int = 0
    # Where the layout put it: the top left corner, in pixels.
    x: float = 0.0
    y: float = 0.0
    # How hosts of the same priority are ordered: addresses by number, then names.
    order: tuple = ()

    @property
    def layer(self) -> int:
        return KINDS.index(self.kind)

    @property
    def rank(self) -> int:
        return PRIORITY_RANK.get(self.priority, 0)

    @property
    def priority_label(self) -> str:
        return self.priority.capitalize()


@dataclass
class Graph:
    nodes: dict[str, Node]
    edges: list[tuple[str, str]]
    # Every host with an open problem, for the filter: (key, label), whatever the filters.
    hosts: list[tuple[str, str]]
    total: int
    truncated: bool
    width: float = 0.0
    height: float = 0.0
    paths: list[dict] = field(default_factory=list)

    def of_kind(self, kind: str) -> list[Node]:
        return [node for node in self.nodes.values() if node.kind == kind]

    @property
    def problems(self) -> int:
        return len(self.of_kind("problem"))


def short(text: str, length: int = LABEL_LENGTH) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= length else text[: length - 1].rstrip() + "…"


def host_order(label: str) -> tuple:
    """Addresses in numeric order (192.0.2.9 before 192.0.2.10), then names alphabetically."""
    try:
        address = ipaddress.ip_address(label)
    except ValueError:
        return (1, 0, 0, label.lower())
    return (0, address.version, int(address), "")


def most_urgent(priorities: Iterable[str]) -> str:
    return max(priorities, key=lambda p: PRIORITY_RANK.get(p, 0), default="monitor")


def chains_of(finding) -> list[dict]:
    return (finding.decision or {}).get("combinations") or []


def _host_identity(asset) -> tuple:
    """Services and addresses group by address; anything else is a host of its own."""
    if asset.is_service or asset.kind == asset.Kind.IP:
        return ("ip", asset.ip or asset.identifier)
    return ("name", asset.kind, asset.identifier)


def _service_name(asset) -> str:
    return getattr(definition(asset.fingerprint_id) if asset.fingerprint_id else None, "name", "")


def _chain_key(rule: str, members: list[int]) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", rule.lower()).strip("-")[:80] or "rule"
    return f"c-{slug}-" + "-".join(str(member) for member in members)


def _entry_key(finding, entry: dict) -> str:
    """The chain a finding's stored combination belongs to: its rule and all its problems."""
    members = sorted({finding.pk, *(other["id"] for other in entry.get("with", []))})
    return _chain_key(entry["rule"], members)


def build(
    findings: Iterable,
    *,
    minimum: str = "monitor",
    host: str = "",
    chains_only: bool = False,
    limit: int = MAX_PROBLEMS,
) -> Graph:
    """The graph of ``findings`` (open, visible, ranked), filtered and laid out.

    ``minimum`` keeps problems of that priority or more urgent, ``host`` the problems of one host
    (a key from ``Graph.hosts``) and ``chains_only`` the problems that are part of a chain. A chain
    is drawn when at least one of its problems is.
    """
    findings = list(findings)
    identity = {finding.pk: _host_identity(finding.asset) for finding in findings}
    host_key: dict[tuple, str] = {}
    host_label: dict[str, str] = {}
    for finding in sorted(findings, key=lambda f: f.asset_id):
        key = host_key.setdefault(identity[finding.pk], f"h{finding.asset_id}")
        host_label.setdefault(key, identity[finding.pk][-1])
    hosts = sorted(host_label.items(), key=lambda item: (host_order(item[1]), item[0]))

    floor = PRIORITY_RANK.get(minimum, 1)
    kept = [
        finding
        for finding in findings
        if PRIORITY_RANK.get(finding.priority, 0) >= floor
        and (not host or host_key[identity[finding.pk]] == host)
        and (not chains_only or chains_of(finding))
    ]
    truncated = len(kept) > limit
    kept = kept[:limit]

    nodes: dict[str, Node] = {}
    edges: list[tuple[str, str]] = []
    hostnames: dict[str, set[str]] = {}
    for finding in kept:
        asset = finding.asset
        hkey = host_key[identity[finding.pk]]
        if hkey not in nodes:
            label = host_label[hkey]
            if identity[finding.pk][0] == "name":
                label = f"{asset.Kind(asset.kind).label}: {label}"
            nodes[hkey] = Node(
                key=hkey,
                kind="host",
                label=short(host_label[hkey]),
                title=label,
                priority=finding.priority,
                asset=asset,
                order=host_order(host_label[hkey]),
            )
        if asset.hostname:
            hostnames.setdefault(hkey, set()).add(asset.hostname)
        parent = hkey
        if asset.is_service:
            skey = f"s{asset.pk}"
            if skey not in nodes:
                name = _service_name(asset)
                nodes[skey] = Node(
                    key=skey,
                    kind="service",
                    label=short(f"{asset.port}/{asset.transport} {name}".strip()),
                    title=f"{asset.endpoint} · {name}" if name else asset.endpoint,
                    priority=finding.priority,
                    parent=hkey,
                    asset=asset,
                )
                nodes[hkey].children.append(skey)
                edges.append((hkey, skey))
            parent = skey
        pkey = f"f{finding.pk}"
        nodes[pkey] = Node(
            key=pkey,
            kind="problem",
            label=short(finding.title),
            title=finding.title,
            priority=finding.priority,
            parent=parent,
            finding=finding,
            asset=asset,
        )
        nodes[parent].children.append(pkey)
        edges.append((parent, pkey))
        for key in {parent, hkey}:
            nodes[key].priority = most_urgent([nodes[key].priority, finding.priority])
    for hkey, names in hostnames.items():
        nodes[hkey].title += " · " + ", ".join(sorted(names))

    chains: dict[str, dict] = {}
    for finding in kept:
        for entry in chains_of(finding):
            ckey = _entry_key(finding, entry)
            members = sorted({finding.pk, *(other["id"] for other in entry.get("with", []))})
            chain = chains.setdefault(
                ckey,
                {
                    "rule": entry["rule"],
                    "name": entry.get("name", entry["rule"]),
                    "explanation": entry.get("explanation", ""),
                    "evidence": list(entry.get("evidence", [])),
                    "members": members,
                    "entries": {},
                    "others": {},
                },
            )
            chain["entries"][finding.pk] = entry
            for other in entry.get("with", []):
                chain["others"].setdefault(other["id"], other)
    for ckey, chain in chains.items():
        drawn = [f"f{member}" for member in chain["members"] if f"f{member}" in nodes]
        chain["hidden"] = len(chain["members"]) - len(drawn)
        chain["raised"] = sum(1 for entry in chain["entries"].values() if entry.get("raised"))
        nodes[ckey] = Node(
            key=ckey,
            kind="chain",
            label=short(chain["name"]),
            title=chain["name"],
            priority=most_urgent(entry["to"] for entry in chain["entries"].values()),
            children=drawn,
            chain=chain,
        )
        for member in drawn:
            edges.append((member, ckey))
            nodes[member].chains += 1

    graph = Graph(nodes=nodes, edges=edges, hosts=hosts, total=len(findings), truncated=truncated)
    layout.place(graph)
    return graph


# --- What a node says when it is chosen ----------------------------------------------------------


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def aria_label(node: Node, graph: Graph) -> str:
    """What a screen reader says for a node: its kind, name, priority and connections."""
    if node.kind == "host":
        services = sum(1 for key in node.children if graph.nodes[key].kind == "service")
        problems = len(_problems_under(node, graph))
        return (
            f"Host {node.title}: most urgent {node.priority_label}, "
            f"{_count(services, 'service')}, {_count(problems, 'problem')}"
        )
    if node.kind == "service":
        problems = len(node.children)
        return (
            f"Service {node.title}: most urgent {node.priority_label}, "
            f"{_count(problems, 'problem')}"
        )
    if node.kind == "problem":
        tail = f", in {_count(node.chains, 'chain')}" if node.chains else ""
        return f"Problem: {node.title}, priority {node.priority_label}{tail}"
    count = len(node.children)
    raised = node.chain["raised"] if node.chain else 0
    return (
        f"Chain: {node.title}, most urgent {node.priority_label}, "
        f"raised {raised or 'none'} of its {_count(count, 'problem')}"
    )


def _problems_under(node: Node, graph: Graph) -> list[Node]:
    found = []
    for key in node.children:
        child = graph.nodes[key]
        found.extend([child] if child.kind == "problem" else _problems_under(child, graph))
    return found


def path_of(graph: Graph, key: str) -> set[str]:
    """The nodes on the paths through one node: its host, service, problems and chains, and the
    other problems of those chains with their own services."""
    node = graph.nodes[key]
    found: set[str] = set()

    def up(current: str) -> None:
        while current:
            found.add(current)
            current = graph.nodes[current].parent

    def down(current: str) -> None:
        found.add(current)
        for child in graph.nodes[current].children:
            if graph.nodes[child].kind != "chain":
                down(child)

    if node.kind == "chain":
        found.add(key)
        for member in node.children:
            up(member)
        return found
    up(key)
    down(key)
    problems = {k for k in found if graph.nodes[k].kind == "problem"}
    for chain in graph.of_kind("chain"):
        if problems.intersection(chain.children):
            found.add(chain.key)
            for member in chain.children:
                up(member)
    return found


def details(graph: Graph, key: str) -> dict:
    """Everything the panel shows for one node: its priority and why."""
    node = graph.nodes[key]
    shown = {"node": node, "kind": KIND_NAMES[node.kind]}
    if node.kind == "problem":
        finding = node.finding
        decision = finding.decision or {}
        shown.update(
            breakdown=prioritization.breakdown(decision),
            rule=decision.get("rule", ""),
            base=decision.get("base_priority") or finding.priority,
            chains=[{**entry, "key": _entry_key(finding, entry)} for entry in chains_of(finding)],
            cves=finding.cves or [],
        )
    elif node.kind == "chain":
        chain = node.chain
        members = []
        for member in chain["members"]:
            drawn = graph.nodes.get(f"f{member}")
            entry = chain["entries"].get(member)
            other = chain["others"].get(member, {})
            members.append(
                {
                    "id": member,
                    "key": f"f{member}" if drawn else "",
                    "title": drawn.title if drawn else other.get("title", ""),
                    "endpoint": drawn.asset.endpoint if drawn else other.get("endpoint", ""),
                    "entry": entry,
                }
            )
        shown.update(chain=chain, members=members)
    else:
        problems = sorted(_problems_under(node, graph), key=lambda p: -p.rank)
        shown.update(
            problems=problems,
            services=[graph.nodes[k] for k in node.children if graph.nodes[k].kind == "service"],
            top=problems[0] if problems else None,
        )
    return shown
