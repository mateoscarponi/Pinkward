"""A Google Cloud project, read from the lists its owner uploads (ADR 0026, research R43).

Not visible in them: firewall policies of the organization, a folder or the network, load
balancers, clusters and managed databases.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

from inventory.importers import clean_text
from inventory.scanners import listed, record_of

from .base import Address, Call, Machine, Snapshot, Storage
from .files import EVERY_PORT, NOT_UPLOADED, Budget, Decision, open_rules, opened, ports_of, size_of

ACCOUNT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
PROJECT = re.compile(r"/projects/([^/]+)/")
TRANSPORTS = {
    "all": ("tcp", "udp"),
    "tcp": ("tcp",),
    "udp": ("udp",),
    "6": ("tcp",),
    "17": ("udp",),
}
PUBLIC = {"allUsers": "Anyone", "allAuthenticatedUsers": "Anyone with a Google account"}
# Parts of the names of the roles that let somebody write, delete or change who may.
WRITES = ("admin", "writer", "creator", "owner", "editor", "objectuser")
DEFAULT_PRIORITY = 1000
# The machines' list is cut to these fields: whole, it holds start-up scripts, often with keys.
MACHINE_FIELDS = "json(name,id,zone,status,tags.items,networkInterfaces,serviceAccounts[].email)"
LISTS = {
    "machines": (
        "Machines",
        f'gcloud compute instances list --project={{}} --format="{MACHINE_FIELDS}"',
    ),
    "firewalls": (
        "Firewall rules",
        "gcloud compute firewall-rules list --project={} --format=json",
    ),
    "addresses": (
        "Reserved addresses",
        "gcloud compute addresses list --project={} --format=json",
    ),
    "buckets": (
        "Buckets",
        "gcloud storage buckets list --project={} --raw "
        '--format="json(name,location,iamConfiguration)"',
    ),
    "public": (
        "Permissions open to everyone",
        "gcloud asset search-all-iam-policies --scope=projects/{} "
        '--query="memberTypes:(allUsers OR allAuthenticatedUsers)" --format=json',
    ),
}


def command(list_id: str, account: str) -> str:
    return f"{LISTS[list_id][1].format(account)} > google-{list_id}.json"


def _last(url) -> str:
    return clean_text(url, 500).rstrip("/").rpartition("/")[2][:90]


def _project(item: dict) -> str:
    """The project an entry belongs to, as its own addresses say."""
    for field in ("selfLink", "zone", "region", "network"):
        if match := PROJECT.search(str(item.get(field) or "")):
            return match[1]
    return ""


def _path(url) -> str:
    """A network without the version of the API in front, to compare two of them."""
    return "/projects/" + str(url or "").partition("/projects/")[2]


def _ip(value) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "")))
    except ValueError:
        return ""


def _rules(rule: dict) -> Iterator[Decision]:
    """An inbound rule as it applies to anyone on the internet."""
    allow = bool(rule.get("allowed"))
    sources = {str(source) for source in listed(rule.get("sourceRanges"))}
    if not sources and not rule.get("sourceTags") and not rule.get("sourceServiceAccounts"):
        sources = {"0.0.0.0/0"}
    # A block that names where it applies may not cover this machine, so it closes nothing here.
    if not allow and rule.get("destinationRanges"):
        return
    families = tuple(f for f, any_ in ((4, "0.0.0.0/0"), (6, "::/0")) if any_ in sources)
    for part in listed(rule.get("allowed") or rule.get("denied")):
        part = record_of(part)
        yield Decision(
            name=clean_text(rule.get("name"), 63),
            allow=allow,
            families=families,
            transports=TRANSPORTS.get(str(part.get("IPProtocol")).lower(), ()),
            ports=ports_of(listed(part.get("ports"))) if part.get("ports") else EVERY_PORT,
        )


def _order(rule: dict) -> tuple[int, bool]:
    """The lowest number decides, and at the same number a block wins."""
    priority = rule.get("priority")
    return (DEFAULT_PRIORITY if priority is None else int(priority), bool(rule.get("allowed")))


class _Reader:
    def __init__(self, account: str, lists: dict[str, list]):
        self.account, self.refused = account, 0
        self.snapshot = Snapshot(provider="gcp", account=account)
        self.budget = Budget()
        self.lists = lists
        for key, (label, _) in LISTS.items():
            self.snapshot.calls.append(
                Call(
                    service=label,
                    region="",
                    operation="",
                    count=len(lists.get(key, ())),
                    error="" if key in lists else NOT_UPLOADED,
                )
            )

    def _mine(self, key: str) -> list[dict]:
        """Only what belongs to the project the owner named. The rest is counted."""
        items = [record_of(item) for item in self.lists.get(key, ())]
        mine = [item for item in items if _project(item) == self.account]
        self.refused += len(items) - len(mine)
        return mine

    def network(self) -> None:
        used: set[str] = set()
        rules = [
            rule
            for rule in self._mine("firewalls")
            if str(rule.get("direction") or "INGRESS").upper() == "INGRESS"
            and rule.get("disabled") is not True
        ]
        self.work = size_of(rules)  # for each connection of a machine
        complete = {"machines", "firewalls"} <= set(self.lists)
        for machine in self._mine("machines"):
            for interface in listed(machine.get("networkInterfaces")):
                complete = self._interface(machine, record_of(interface), rules, used) and complete
        for address in self._mine("addresses"):
            ip = _ip(address.get("address"))
            external = str(address.get("addressType") or "EXTERNAL").upper() == "EXTERNAL"
            if ip and external and ip not in used:
                users = ", ".join(_last(user) for user in listed(address.get("users"))[:3])
                region = _last(address.get("region")) or "global"
                self.snapshot.addresses.append(Address(ip, region, users))
        if complete:
            self.snapshot.complete.add(("ec2", "*"))

    def _interface(self, machine: dict, interface: dict, rules: list[dict], used) -> bool:
        """One connection of a machine to a network. False if what is open is not known."""
        configs = listed(interface.get("accessConfigs"))
        ips = [_ip(record_of(config).get("natIP")) for config in configs]
        for config in listed(interface.get("ipv6AccessConfigs")):
            ips.append(_ip(record_of(config).get("externalIpv6")))
        ips = tuple(ip for ip in ips if ip)
        if not ips:
            return True
        used.update(ips)
        name, network = clean_text(machine.get("name"), 63), _path(interface.get("network"))
        region = _last(machine.get("zone")).rpartition("-")[0]
        # The rules of a network shared by another project are in that project.
        known = "firewalls" in self.lists and network.startswith(f"/projects/{self.account}/")
        tags = {str(tag) for tag in listed(record_of(machine.get("tags")).get("items"))}
        people = {str(record_of(a).get("email")) for a in listed(machine.get("serviceAccounts"))}
        self.budget.spend(self.work)
        try:
            decisions = [
                decision
                for rule in sorted(rules, key=_order)
                if _path(rule.get("network")) == network and _targets(rule, tags, people)
                for decision in _rules(rule)
            ]
            found = opened(decisions)
        except (TypeError, ValueError):
            known, found = False, {}
        groups = []
        for rule_name, ports in found.items():
            group = f"{name}:{rule_name}"
            groups.append(group)
            self.snapshot.rules[f"{region}/{group}"] = self.budget.keep(
                open_rules(group, rule_name, ports)
            )
            self.snapshot.group_names[f"{region}/{group}"] = rule_name
        self.snapshot.machines.append(
            Machine(
                id=clean_text(machine.get("id"), 40) or name,
                name=name,
                region=region,
                state=clean_text(machine.get("status"), 20).lower() or "unknown",
                addresses=ips,
                groups=tuple(groups),
                rules_known=known,
            )
        )
        return known

    def storage(self) -> None:
        """Buckets with the permissions that everyone has on them."""
        public: dict[str, list[tuple[str, str]]] = {}
        for policy in self.lists.get("public", ()):
            policy = record_of(policy)
            service, _, bucket = str(policy.get("resource")).removeprefix("//").partition("/")
            if service != "storage.googleapis.com":
                continue
            for binding in listed(record_of(policy.get("policy")).get("bindings")):
                binding = record_of(binding)
                for member in listed(binding.get("members")):
                    if member in PUBLIC:
                        role = clean_text(binding.get("role"), 100)
                        public.setdefault(bucket, []).append((member, role))
        for bucket in map(record_of, self.lists.get("buckets", ())):
            if name := clean_text(bucket.get("name"), 222):
                self._bucket(name, bucket, public.get(name, []))
        if {"buckets", "public"} <= set(self.lists):
            self.snapshot.complete.add(("s3", ""))

    def _bucket(self, name: str, bucket: dict, grants: list[tuple[str, str]]) -> None:
        access = record_of(bucket.get("iamConfiguration"))
        prevented = access.get("publicAccessPrevention") == "enforced"
        uniform = record_of(access.get("uniformBucketLevelAccess")).get("enabled") is True
        said = tuple(f"{PUBLIC[member]} has the role {role}." for member, role in grants)
        is_public = bool(grants) and not prevented
        self.snapshot.storage.append(
            Storage(
                name=name,
                region=clean_text(bucket.get("location"), 40).lower(),
                public=is_public,
                write=is_public
                and any(part in role.lower() for _, role in grants for part in WRITES),
                reasons=said if is_public else (),
                blocked=(f"Public access prevention is on. {' '.join(said)}".strip(),)
                if prevented
                else (),
                guardrails=(),
                acls_disabled=uniform,
                # Without uniform access each file may have its own permissions, which no list has.
                complete=prevented or is_public or (uniform and "public" in self.lists),
            )
        )


def _targets(rule: dict, tags: set[str], people: set[str]) -> bool:
    wanted_tags, wanted_people = rule.get("targetTags"), rule.get("targetServiceAccounts")
    if not wanted_tags and not wanted_people:
        return True
    return bool(tags & {str(t) for t in listed(wanted_tags)}) or bool(
        people & {str(p) for p in listed(wanted_people)}
    )


def read(account: str, lists: dict[str, list]) -> tuple[Snapshot, int]:
    """What the lists show, and how many entries belong to another project."""
    reader = _Reader(account, lists)
    reader.network()
    reader.storage()
    return reader.snapshot, reader.refused
