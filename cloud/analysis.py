"""What a normalized snapshot exposes (ADR 0014, section 4).

Provider-neutral: storage open to anyone, sensitive ports that firewall rules open to anyone on
running machines with public addresses (each address judged with the rules of its own family),
and databases with a public address, reachable when a rule also opens their port.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache

from knowledge.registry import get_knowledge_base

from .providers.base import Database, Machine, OpenRule, Snapshot

STORAGE = "cloud-storage-public"
FIREWALL = "cloud-firewall-open"
DATABASE = "cloud-database-public"
AI_KEYS = "cloud-ai-keys"
TYPES = (STORAGE, FIREWALL, DATABASE, AI_KEYS)

# Security Hub control EC2.19 (R13.2): the ports AWS calls high risk when a rule opens them to
# 0.0.0.0/0 or ::/0, with plain names.
HIGH_RISK_PORTS = {
    20: "FTP data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP mail",
    110: "POP3 mail",
    135: "Windows RPC",
    143: "IMAP mail",
    445: "Windows file sharing (SMB)",
    1433: "Microsoft SQL Server",
    1434: "Microsoft SQL Server browser",
    3000: "web application (often for development)",
    3306: "MySQL",
    3389: "Remote Desktop (RDP)",
    4333: "ahsp",
    5000: "web application (often for development)",
    5432: "PostgreSQL",
    5500: "fcp-addr-srvr1",
    5601: "OpenSearch Dashboards",
    8080: "web proxy",
    8088: "web (legacy port)",
    8888: "web (alternative port)",
    9200: "OpenSearch",
    9300: "OpenSearch",
}
# Remote administration and databases among them.
CRITICAL_PORTS = frozenset({22, 23, 135, 445, 1433, 1434, 3306, 3389, 5432, 5601, 9200, 9300})
# Knowledge-base packs whose ports are critical when anyone can reach them.
CRITICAL_PACKS = frozenset(
    {
        "remote-access",
        "data-stores",
        "industrial-and-building",
        "medical",
        "cameras",
        "cloud",
        "file-transfer",
        "business-servers",
        "ci-cd",
        "ai-services",
    }
)
# What each provider calls its things, and how to close a door in it.
WORDS = {
    "aws": {
        "account": "AWS account",
        "machine": "Instance",
        "firewall": "security group",
        "close": "In security group {names}, remove the inbound rules from {source} for {ports}.",
    },
    "azure": {
        "account": "Azure subscription",
        "machine": "Machine",
        "firewall": "network security group",
        "close": (
            "In network security group {names}, remove the inbound rules that let {source} reach "
            "{ports}, or accept only the addresses that need it. With two groups, closing one of "
            "them is enough."
        ),
    },
    "gcp": {
        "account": "Google Cloud project",
        "machine": "Instance",
        "firewall": "firewall rule",
        "close": (
            "Change firewall rule {names} so that it no longer accepts {source} for {ports}, or "
            "delete it if nobody needs it."
        ),
    },
}
BLOCK = {
    "aws": "Turn on Block Public Access (all four settings)",
    "gcp": "Set public access prevention to enforced",
}
SHOWN_PORTS = 6  # in a finding's title and text; the details keep them all


@dataclass(frozen=True)
class Port:
    number: int
    transport: str
    name: str
    critical: bool

    @property
    def label(self) -> str:
        suffix = " (UDP)" if self.transport == "udp" else ""
        return f"{self.name} on port {self.number}{suffix}"


@lru_cache(maxsize=1)
def sensitive_ports() -> dict[tuple[int, str], Port]:
    """EC2.19's ports, plus every port the knowledge base identifies on its own, by its name."""
    ports = {
        (number, "tcp"): Port(number, "tcp", name, number in CRITICAL_PORTS)
        for number, name in HIGH_RISK_PORTS.items()
    }
    for fingerprint in get_knowledge_base().all():
        if not fingerprint.port_only:
            continue  # shared web ports never identify a service on their own (D11.2)
        for transport in fingerprint.transports:
            for number in fingerprint.ports:
                known = ports.get((number, transport))
                critical = fingerprint.pack in CRITICAL_PACKS or bool(known and known.critical)
                ports[(number, transport)] = Port(number, transport, fingerprint.name, critical)
    return ports


def reached(rule: OpenRule) -> list[Port]:
    """The sensitive ports a rule opens."""
    transports = ("tcp", "udp") if rule.protocol == "all" else (rule.protocol,)
    return sorted(
        (
            port
            for (number, transport), port in sensitive_ports().items()
            if transport in transports and rule.first_port <= number <= rule.last_port
        ),
        key=lambda port: (port.number, port.transport),
    )


def reportable(ip: str) -> bool:
    """A public address (documentation ranges count where training data are allowed)."""
    from inventory.discovery import is_reportable_address

    try:
        return is_reportable_address(ipaddress.ip_address(ip))
    except ValueError:
        return False


@dataclass(frozen=True)
class Exposure:
    """One thing a check found open, and the finding it opens."""

    type: str
    kind: str  # the inventory kind of the asset: cloud_storage, ip or hostname
    identifier: str
    region: str
    service: str  # the (service, region) that must be read completely to close it
    subject: str  # what it is, for the finding's title
    text: str
    fix: str
    signals: dict[str, bool] = field(default_factory=dict)
    details: dict = field(default_factory=dict)


def _join(items: list[str]) -> str:
    return ", ".join(items[:-1]) + (" and " if len(items) > 1 else "") + items[-1]


def _labels(ports: list[Port], *, names_only: bool = False, shown: int = SHOWN_PORTS) -> str:
    texts = []
    for port in ports:
        text = port.name if names_only else port.label
        if text not in texts:
            texts.append(text)
    if len(texts) > shown:
        texts = [*texts[:shown], f"{len(texts) - shown} more"]
    return _join(texts)


def _rules_text(rules: list[OpenRule]) -> str:
    """The rules to remove, as the security group shows them: "ports 22 and 3389", "all traffic"."""
    singles, ranges = [], []
    for protocol, first, last in sorted({(r.protocol, r.first_port, r.last_port) for r in rules}):
        udp = " (UDP)" if protocol == "udp" else ""
        if protocol == "all":
            ranges.append("all traffic")
        elif first == last:
            singles.append(f"{first}{udp}")
        elif first == 0 and last == 65535:
            ranges.append(f"every {protocol.upper()} port")
        else:
            ranges.append(f"ports {first}-{last}{udp}")
    if singles:
        ranges.insert(0, ("port " if len(singles) == 1 else "ports ") + _join(singles))
    return _join(ranges)


def _group_names(snapshot: Snapshot, region: str, groups) -> str:
    names = []
    for group in groups:
        name = snapshot.group_names.get(f"{region}/{group}", "")
        if snapshot.provider != "aws":
            names.append(name)  # its id is a long path that only the provider's programs use
        else:
            names.append(f"{group} ({name})" if name else group)
    return ", ".join(names)


def _open_ports(snapshot: Snapshot, region: str, groups, family: int):
    """For one address family: sensitive port -> the groups whose rules open it to anyone, and
    those rules."""
    found: dict[Port, set[str]] = {}
    opening: list[OpenRule] = []
    for group in groups:
        for rule in snapshot.rules.get(f"{region}/{group}", []):
            ports = reached(rule) if rule.family == family else []
            if ports:
                opening.append(rule)
            for port in ports:
                found.setdefault(port, set()).add(group)
    return found, opening


def machine_exposures(snapshot: Snapshot) -> list[Exposure]:
    exposures = []
    for machine in snapshot.machines:
        if not machine.may_answer:
            continue
        for address in machine.addresses:
            if not reportable(address):
                continue
            found, opening = _open_ports(
                snapshot, machine.region, machine.groups, 6 if ":" in address else 4
            )
            if found:
                exposures.append(_machine_exposure(snapshot, machine, address, found, opening))
    return exposures


def _machine_exposure(
    snapshot: Snapshot, machine: Machine, address: str, found, opening: list[OpenRule]
) -> Exposure:
    ports = sorted(found, key=lambda port: (not port.critical, port.number, port.transport))
    groups = sorted({group for owners in found.values() for group in owners})
    named = f"{machine.name} ({machine.id})" if machine.name else machine.id
    source = "::/0" if ":" in address else "0.0.0.0/0"
    names = _group_names(snapshot, machine.region, groups)
    words = WORDS[snapshot.provider]
    running = " The list does not say if it is on now." if machine.state == "unknown" else ""
    return Exposure(
        type=FIREWALL,
        kind="ip",
        identifier=address,
        region=machine.region,
        service="ec2",
        subject=f"{_labels(ports, names_only=True, shown=3)} on {machine.name or machine.id}",
        text=(
            f"{words['machine']} {named} in {machine.region} has the public address {address}, "
            f"and {words['firewall']} {names} lets anyone on the internet ({source}) reach "
            f"{_labels(ports)}.{running}"
        ),
        fix=words["close"].format(names=names, source=source, ports=_rules_text(opening)),
        signals={"critical_port": any(port.critical for port in ports)},
        details={
            "instance": machine.id,
            "name": machine.name,
            "groups": groups,
            "ports": [port.label for port in ports],
            "source": source,
        },
    )


def database_exposures(snapshot: Snapshot) -> list[Exposure]:
    exposures = []
    for database in snapshot.databases:
        if database.public and database.host:
            exposures.append(_database_exposure(snapshot, database))
    return exposures


def _opens(snapshot: Snapshot, database: Database) -> list[str]:
    """The groups of the database that open its port, or all traffic, to anyone."""
    groups = []
    for group in database.groups:
        for rule in snapshot.rules.get(f"{database.region}/{group}", []):
            if rule.protocol in ("tcp", "all") and (
                database.port is None or rule.first_port <= database.port <= rule.last_port
            ):
                groups.append(group)
                break
    return groups


def _database_exposure(snapshot: Snapshot, database: Database) -> Exposure:
    opened = _opens(snapshot, database)
    endpoint = f"{database.host}:{database.port}" if database.port else database.host
    text = (
        f"Database {database.id} ({database.engine or 'unknown engine'}) in {database.region} has "
        f"a public address: {endpoint}."
    )
    if opened:
        text += (
            f" Security group {_group_names(snapshot, database.region, opened)} lets anyone on "
            "the internet try to connect."
        )
    else:
        text += (
            " Its security groups do not open its port to everyone, so only the addresses they "
            "allow can try to connect."
        )
    return Exposure(
        type=DATABASE,
        kind="hostname",
        identifier=database.host,
        region=database.region,
        service="rds",
        subject=database.id,
        text=text,
        fix=(
            f"Modify database {database.id} so it is not publicly accessible, and reach it from "
            "inside your network instead."
        ),
        signals={"reachable": bool(opened)},
        details={
            "database": database.id,
            "engine": database.engine,
            "port": database.port,
            "groups": list(database.groups),
            "open_groups": opened,
        },
    )


def storage_exposures(snapshot: Snapshot) -> list[Exposure]:
    exposures = []
    for storage in snapshot.storage:
        if storage.public and storage.complete:
            text = (
                f"Bucket {storage.name} in {storage.region} is open to the internet. "
                + " ".join(storage.reasons)
            )
            exposures.append(
                Exposure(
                    type=STORAGE,
                    kind="cloud_storage",
                    identifier=snapshot.storage_id(storage),
                    region=storage.region,
                    service="s3",
                    subject=storage.name,
                    text=text,
                    fix=(
                        f"{BLOCK[snapshot.provider]} for bucket {storage.name}, unless it must "
                        "serve files to the public."
                    ),
                    signals={"writable": storage.write},
                    details={
                        "reasons": list(storage.reasons),
                        "guardrails": list(storage.guardrails),
                    },
                )
            )
    return exposures


def ai_overview(snapshot: Snapshot) -> dict:
    """Who can spend on AI models, and whether anyone would notice; {} when nobody asked."""
    if not snapshot.ai_checked:
        return {}
    long_lived = [i for i in snapshot.ai_identities if i.long_lived]
    return {
        "read": snapshot.read("iam", ""),
        "long_lived": sorted(long_lived, key=lambda i: (i.oldest_key or "9", i.name)),
        "others": len(snapshot.ai_identities) - len(long_lived),
        "budgets_read": snapshot.read("budgets", ""),
        "alerts": snapshot.ai_alerts,
        "unlogged": sorted(r for r, logged in snapshot.ai_logging.items() if not logged),
        "logged": sorted(r for r, logged in snapshot.ai_logging.items() if logged),
    }


def ai_exposures(snapshot: Snapshot) -> list[Exposure]:
    """One finding for the account: keys that never expire and may run AI models."""
    overview = ai_overview(snapshot)
    owners = overview.get("long_lived") or []
    if not owners:
        return []
    keys = sum(owner.long_lived for owner in owners)
    oldest = min((owner.oldest_key for owner in owners if owner.oldest_key), default="")
    silent = overview["budgets_read"] and not overview["alerts"]
    text = (
        f"{keys} long-lived key{'s' if keys != 1 else ''} of {len(owners)} "
        f"user{'s' if len(owners) != 1 else ''} can run AI models on this account's bill"
        + (f"; the oldest dates from {oldest}." if oldest else ".")
    )
    if silent:
        text += (
            " We see no budget in this account that would send an alert, so the bill would be the "
            "first sign. If the main account of your AWS organization watches the spending, that "
            "alert is not visible from here."
        )
    return [
        Exposure(
            type=AI_KEYS,
            kind="cloud_account",
            identifier=f"{snapshot.provider}:{snapshot.account}",
            region="",
            service="iam",
            subject=f"AWS account {snapshot.account}",
            text=text,
            fix=(
                "The account's page here lists the users. For each one, take away the permission "
                "to run models (bedrock:InvokeModel) if it does not need it, or delete the key "
                "and let the program use an IAM role, whose keys expire by themselves."
            ),
            signals={"no_alert": bool(silent)},
            details={"keys": keys, "users": len(owners), "oldest": oldest},
        )
    ]


def exposures(snapshot: Snapshot) -> list[Exposure]:
    return (
        storage_exposures(snapshot)
        + machine_exposures(snapshot)
        + database_exposures(snapshot)
        + ai_exposures(snapshot)
    )


def idle_groups(snapshot: Snapshot) -> list[dict]:
    """Groups with sensitive ports open to anyone that no running public address uses now."""
    used = set()
    for machine in snapshot.machines:
        if machine.may_answer:
            used.update(f"{machine.region}/{group}" for group in machine.groups)
    for database in snapshot.databases:
        if database.public:
            used.update(f"{database.region}/{group}" for group in database.groups)
    idle = []
    for key, rules in sorted(snapshot.rules.items()):
        ports = sorted({port for rule in rules for port in reached(rule)}, key=lambda p: p.number)
        if ports and key not in used:
            region, _, group = key.partition("/")
            every = any(rule.first_port == 0 and rule.last_port == 65535 for rule in rules)
            idle.append(
                {
                    "region": region,
                    "group": group,
                    "name": snapshot.group_names.get(key, ""),
                    "ports": "every port" if every else _labels(ports, names_only=True, shown=4),
                    "critical": any(port.critical for port in ports),
                }
            )
    return idle
