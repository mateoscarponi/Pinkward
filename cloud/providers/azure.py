"""An Azure subscription, read from the lists its owner uploads (ADR 0026, research R43).

Not visible in them: rules a network manager sets above the firewalls, load balancers and other
services with an address of their own, and the containers inside a storage account.
"""

from __future__ import annotations

import ipaddress
import re

from inventory.importers import clean_text
from inventory.scanners import listed, record_of

from .base import Address, Call, Machine, Snapshot, Storage
from .files import (
    NOT_UPLOADED,
    Budget,
    Decision,
    Ports,
    flat,
    open_rules,
    opened,
    ports_of,
    size_of,
)

ACCOUNT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SUBSCRIPTION = re.compile(r"/subscriptions/([^/]+)/", re.IGNORECASE)
TRANSPORTS = {"*": ("tcp", "udp"), "tcp": ("tcp",), "udp": ("udp",)}
ANYONE = {4: {"*", "any", "internet", "0.0.0.0/0"}, 6: {"*", "any", "internet", "::/0"}}
# Each list: what it is called in the form, and the command that writes it.
LISTS = {
    "addresses": ("Public addresses", "az network public-ip list"),
    "cards": ("Network cards", "az network nic list"),
    "firewalls": ("Network security groups", "az network nsg list"),
    "storage": ("Storage accounts", "az storage account list"),
}


def command(list_id: str, account: str) -> str:
    return f"{LISTS[list_id][1]} --subscription {account} --output json > azure-{list_id}.json"


def _id(value) -> str:
    """Azure compares its ids without regard to capital letters."""
    return str(record_of(value).get("id") or "").lower()


def _name(identifier: str) -> str:
    return clean_text(identifier.rstrip("/").rpartition("/")[2], 90)


def _texts(rule: dict, one: str, many: str) -> list[str]:
    return [str(text) for text in [*listed(rule.get(one)), *listed(rule.get(many))] if text]


def _applies(rule: dict, private: list[str], asgs: set[str]) -> bool | None:
    """Whether a rule is about this network card, or None when the list does not say."""
    groups = {_id(group) for group in listed(rule.get("destinationApplicationSecurityGroups"))}
    if groups:
        return bool(groups & asgs)
    places = _texts(rule, "destinationAddressPrefix", "destinationAddressPrefixes")
    if not places or set(places) & {"*", "0.0.0.0/0"}:
        return True
    unclear = not private
    for place in places:
        try:
            network = ipaddress.ip_network(place, strict=False)
        except ValueError:
            unclear = True  # a name such as VirtualNetwork
            continue
        if any(ipaddress.ip_address(ip) in network for ip in private):
            return True
    return None if unclear else False


def _decisions(firewall: dict, private: list[str], asgs: set[str]) -> list[Decision]:
    """The inbound rules that decide for anyone on the internet, in the order Azure reads them.
    In doubt a rule opens and does not close, so that a doubt is never shown as safe."""
    rules = [flat(rule) for rule in listed(firewall.get("securityRules"))]
    rules = [rule for rule in rules if str(rule.get("direction")).lower() == "inbound"]
    decisions = []
    for rule in sorted(rules, key=lambda rule: int(rule.get("priority") or 0)):
        allow = str(rule.get("access")).lower() == "allow"
        applies = _applies(rule, private, asgs)
        if applies is False or (applies is None and not allow):
            continue
        if not allow and set(_texts(rule, "sourcePortRange", "sourcePortRanges")) - {"*"}:
            continue
        sources = {t.lower() for t in _texts(rule, "sourceAddressPrefix", "sourceAddressPrefixes")}
        decisions.append(
            Decision(
                name="",
                allow=allow,
                families=tuple(family for family, names in ANYONE.items() if sources & names),
                transports=TRANSPORTS.get(str(rule.get("protocol")).lower(), ()),
                ports=ports_of(_texts(rule, "destinationPortRange", "destinationPortRanges")),
            )
        )
    return decisions


def _through(firewalls: list[dict], private: list[str], asgs: set[str]) -> Ports:
    """What passes every firewall in line: the one of the subnet and the one of the card. With
    none, a public address of today (Standard) lets nothing in."""
    each = [opened(_decisions(fw, private, asgs)).get("", {}) for fw in firewalls]
    if not each:
        return {}
    keys = set.intersection(*(set(ports) for ports in each))
    result = {}
    for key in keys:
        result[key] = each[0][key] & each[-1][key]
    return result


class _Reader:
    def __init__(self, account: str, lists: dict[str, list]):
        self.account, self.refused = account, 0
        self.snapshot = Snapshot(provider="azure", account=account)
        self.budget = Budget()
        self.lists = {key: self._mine(items) for key, items in lists.items()}
        for key, (_, text) in LISTS.items():
            missing = key not in self.lists
            self.snapshot.calls.append(
                Call(
                    service=text,
                    region="",
                    operation="",
                    count=len(self.lists.get(key, ())),
                    error=NOT_UPLOADED if missing else "",
                )
            )

    def _mine(self, items: list) -> dict[str, dict]:
        """Only what belongs to the subscription the owner named. The rest is counted."""
        mine = {}
        for item in items:
            identifier = _id(item)
            match = SUBSCRIPTION.match(identifier)
            if match and match[1] == self.account:
                mine[identifier] = flat(item)
            else:
                self.refused += 1
        return mine

    def network(self) -> None:
        if not {"addresses", "cards", "firewalls"} <= set(self.lists):
            self._addresses(set())
            return
        by_subnet = {
            _id(subnet): firewall
            for firewall in self.lists["firewalls"].values()
            for subnet in listed(firewall.get("subnets"))
        }
        used: set[str] = set()
        complete = True
        for identifier, card in self.lists["cards"].items():
            complete = self._card(identifier, card, by_subnet, used) and complete
        self._addresses(used)
        self._idle(by_subnet)
        if complete:
            self.snapshot.complete.add(("ec2", "*"))

    def _card(self, identifier: str, card: dict, by_subnet, used: set[str]) -> bool:
        """One network card with public addresses. False if something about it is not known."""
        configurations = [flat(item) for item in listed(card.get("ipConfigurations"))]
        public = {_id(c.get("publicIPAddress")): c for c in configurations}
        public.pop("", None)
        if not public:
            return True
        found = [self.lists["addresses"].get(key) for key in public]
        ips = tuple(ip for ip in (_ip(address) for address in found if address) if ip)
        used.update(ips)
        known, ports = None not in found, {}
        own = _id(card.get("networkSecurityGroup"))
        firewalls = [self.lists["firewalls"].get(own)] if own else []
        subnets = {_id(c.get("subnet")) for c in public.values()}
        firewalls += [by_subnet[subnet] for subnet in sorted(subnets) if subnet in by_subnet]
        # The retired Basic addresses are open when no firewall stands in front.
        basic = any(_sku(address) == "basic" for address in found if address)
        if None in firewalls or len(subnets) > 1 or (basic and not firewalls):
            known, firewalls = False, []
        private = [ip for ip in (_ip(c, "privateIPAddress") for c in configurations) if ip]
        asgs = {_id(g) for c in configurations for g in listed(c.get("applicationSecurityGroups"))}
        rules = sum(size_of(firewall.get("securityRules")) for firewall in firewalls)
        self.budget.spend(rules * max(1, len(private)))
        try:
            ports = _through(firewalls, private, asgs)
        except (TypeError, ValueError):
            known = False
        region = clean_text(card.get("location"), 40).lower()
        names = " and ".join(_name(_id(firewall)) for firewall in firewalls)
        if ports:
            self.snapshot.rules[f"{region}/{identifier}"] = self.budget.keep(
                open_rules(identifier, names, ports)
            )
        self.snapshot.group_names[f"{region}/{identifier}"] = names
        self.snapshot.machines.append(
            Machine(
                id=_name(identifier),
                name=_name(_id(card.get("virtualMachine"))),
                region=region,
                state="unknown",  # the list of network cards does not say
                addresses=ips,
                groups=(identifier,) if firewalls else (),
                rules_known=known,
            )
        )
        return known

    def _addresses(self, used: set[str]) -> None:
        """Public addresses that no machine uses: free ones, and those of other services."""
        for address in self.lists.get("addresses", {}).values():
            ip = _ip(address)
            if ip and ip not in used:
                holder = _id(address.get("ipConfiguration")).split("/")
                # /subscriptions/x/resourceGroups/x/providers/Microsoft.Network/<kind>/<name>/...
                attached = " ".join(holder[7:9]) if len(holder) > 8 else ""
                region = clean_text(address.get("location"), 40).lower()
                self.snapshot.addresses.append(Address(ip, region, clean_text(attached, 120)))

    def _idle(self, by_subnet) -> None:
        """Firewalls that open ports to everyone and that nothing uses yet."""
        cards = {_id(card.get("networkSecurityGroup")) for card in self.lists["cards"].values()}
        attached = cards | {_id(firewall) for firewall in by_subnet.values()}
        for identifier, firewall in self.lists["firewalls"].items():
            if identifier in attached or listed(firewall.get("networkInterfaces")):
                continue
            self.budget.spend(size_of(firewall.get("securityRules")))
            try:
                ports = _through([firewall], [], set())
            except (TypeError, ValueError):
                continue
            region, name = clean_text(firewall.get("location"), 40).lower(), _name(identifier)
            if ports:
                self.snapshot.rules[f"{region}/{identifier}"] = self.budget.keep(
                    open_rules(identifier, name, ports)
                )
                self.snapshot.group_names[f"{region}/{identifier}"] = name

    def storage(self) -> None:
        """Whether a storage account lets its containers be public. Which ones are is not listed,
        so an account that allows it is never called open, and never called closed."""
        for identifier, account in self.lists.get("storage", {}).items():
            rules = record_of(account.get("networkRuleSet") or account.get("networkAcls"))
            blocked = []
            if account.get("allowBlobPublicAccess") is False:
                blocked.append("The storage account does not allow public containers.")
            if str(account.get("publicNetworkAccess")).lower() == "disabled":
                blocked.append("It does not answer to the internet.")
            elif str(rules.get("defaultAction")).lower() == "deny":
                blocked.append("Its firewall lets in only the networks it names.")
            self.snapshot.storage.append(
                Storage(
                    name=_name(identifier),
                    region=clean_text(account.get("location"), 40).lower(),
                    public=False,
                    write=False,
                    reasons=(),
                    blocked=tuple(blocked),
                    guardrails=(),
                    acls_disabled=False,
                    complete=bool(blocked),
                )
            )


def _ip(item: dict, field: str = "ipAddress") -> str:
    try:
        return str(ipaddress.ip_address(str(item.get(field) or "")))
    except ValueError:
        return ""


def _sku(address: dict) -> str:
    return str(record_of(address.get("sku")).get("name")).lower()


def read(account: str, lists: dict[str, list]) -> tuple[Snapshot, int]:
    """What the lists show, and how many entries belong to another subscription."""
    reader = _Reader(account, lists)
    reader.network()
    reader.storage()
    return reader.snapshot, reader.refused
