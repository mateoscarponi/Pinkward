"""Who sends mail in a domain's name, from its reports only (ADR 0012).

Rows are grouped into senders by what the receivers reported, never by looking anything up:

1. an address inside one of the organization's verified networks: its own server;
2. otherwise the first DKIM signature that passed, by domain (and by selector for the
   organization's own domains: each selector usually belongs to one service);
3. otherwise the envelope domain when SPF passed;
4. otherwise the address alone.

A sender is the organization's when it is its server, signs with its domain's key, is allowed
by its SPF record, or a person said so. A known mail service is named and gets a hint, but only a
person can say that it sends for the organization: anyone can open an account at a mail service.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from django.db.models import Max, Min, Sum
from django.utils import timezone

from inventory.models import Asset
from knowledge.mail_senders import Service, get_catalog
from scopes.models import Scope

from .models import MailDomain, Record, Report, SenderDecision

WINDOW_DAYS = 14
PASSING_RATE = 0.98
# An unrecognized sender with this share of the mail needs a person's decision before the policy
# is raised: it may be a service someone forgot.
DECISION_SHARE = 0.01
DELIVERED = ("none", "pass", "")
STATUSES = {
    "failing": "Yours, but failing",
    "unrecognized": "Not recognized",
    "not_yours": "Not yours",
    "forwarded": "Forwarded",
    "passing": "Passing",
}
ORDER = tuple(STATUSES)


@dataclass
class Sender:
    key: str
    kind: str  # address, signed or spf
    label: str
    detail: str
    own: bool
    service: Service | None = None
    decision: SenderDecision | None = None
    messages: int = 0
    passed: int = 0
    forwarded: int = 0  # failing messages a receiver called forwarded
    delivered: int = 0  # failing messages, not forwarded, that receivers delivered
    dkim_failed: int = 0
    spf_failed: int = 0
    addresses: Counter = field(default_factory=Counter)
    spf_domains: Counter = field(default_factory=Counter)
    share: float = 0.0
    status: str = ""

    @property
    def failed(self) -> int:
        return self.messages - self.passed

    @property
    def rate(self) -> float:
        return self.passed / self.messages if self.messages else 1.0

    @property
    def percent(self) -> int:
        """Messages that pass, in whole percent, rounded down so 99.6 % never reads 100 %."""
        return int(self.rate * 100)

    @property
    def yours(self) -> bool:
        if self.decision is not None:
            return self.decision.verdict == SenderDecision.Verdict.OURS
        return self.own

    @property
    def status_label(self) -> str:
        return STATUSES.get(self.status, self.status)

    @property
    def needs_decision(self) -> bool:
        return self.status == "unrecognized" and self.share >= DECISION_SHARE

    @property
    def top_addresses(self) -> list[tuple[str, int]]:
        return self.addresses.most_common(5)

    @property
    def return_domains(self) -> list[tuple[str, int]]:
        """Envelope (SPF) domains, most messages first. A template cannot call Counter methods:
        it looks names up as keys first, and a Counter answers 0 for any key."""
        return self.spf_domains.most_common(5)

    @property
    def what_fails(self) -> str:
        if not self.failed:
            return ""
        parts = []
        if self.dkim_failed:
            parts.append("DKIM")
        if self.spf_failed:
            parts.append("SPF")
        return " and ".join(parts)


@dataclass
class Analysis:
    domain: MailDomain
    since: datetime
    senders: list[Sender]
    messages: int = 0
    passed: int = 0
    reports: int = 0
    reporters: list[str] = field(default_factory=list)
    first_report_at: datetime | None = None
    last_report_at: datetime | None = None

    @property
    def rate(self) -> float | None:
        return self.passed / self.messages if self.messages else None

    @property
    def percent(self) -> int | None:
        return int(self.rate * 100) if self.rate is not None else None

    @property
    def coverage_days(self) -> int:
        if self.first_report_at is None or self.last_report_at is None:
            return 0
        # Rounded: receivers often end a day at 23:59:59.
        return round((self.last_report_at - self.first_report_at).total_seconds() / 86400)

    def by_status(self, *statuses: str) -> list[Sender]:
        return [sender for sender in self.senders if sender.status in statuses]

    @property
    def forged(self) -> list[Sender]:
        """Senders that are not the organization's, whose failing mail was delivered."""
        return [s for s in self.by_status("unrecognized", "not_yours") if s.delivered]

    @property
    def forged_delivered(self) -> int:
        return sum(sender.delivered for sender in self.forged)

    @property
    def failing(self) -> list[Sender]:
        return self.by_status("failing")

    @property
    def undecided(self) -> list[Sender]:
        return [sender for sender in self.senders if sender.needs_decision]

    def groups(self) -> list[tuple[str, str, list[Sender]]]:
        return [(status, STATUSES[status], self.by_status(status)) for status in ORDER]


def _under(name: str, domains: list[str]) -> bool:
    return any(name == domain or name.endswith("." + domain) for domain in domains)


def _networks(organization) -> list:
    networks = []
    for scope in Scope.objects.active().filter(organization=organization, kind=Scope.Kind.CIDR):
        try:
            networks.append(ipaddress.ip_network(scope.value))
        except ValueError:
            continue
    return networks


def _network_of(address: str, networks: list):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    return next((n for n in networks if n.version == ip.version and ip in n), None)


def identify(row: dict, *, networks: list, own_domains: list[str], training: bool) -> Sender:
    """The sender of one group of rows, before its numbers are added."""
    address = row["source_ip"]
    network = _network_of(address, networks)
    if network is not None:
        return Sender(
            key=f"ip:{address}",
            kind="address",
            label=address,
            detail=f"Your server, in the verified network {network}",
            own=True,
        )
    signer, selector = row["signed_by"], row["selector"]
    catalog = get_catalog()
    if signer:
        own = _under(signer, own_domains)
        if own:
            key = f"dkim:{signer}/{selector}" if selector else f"dkim:{signer}"
            where = f"{selector}._domainkey.{signer}" if selector else signer
            return Sender(
                key=key,
                kind="signed",
                label=f"Signed with your key {where}",
                detail=f"Mail that a service signs with the DKIM key of {signer}",
                own=True,
            )
        service = catalog.service_for([signer], training=training)
        return Sender(
            key=f"dkim:{signer}",
            kind="signed",
            label=service.name if service else signer,
            detail=f"Signs its mail as {signer}, not as your domain",
            own=False,
            service=service,
        )
    if row["spf_result"] == "pass" and row["spf_domain"]:
        domain = row["spf_domain"]
        own = _under(domain, own_domains)
        service = None if own else catalog.service_for([domain], training=training)
        if own:
            label = f"Allowed by the SPF record of {domain}"
        else:
            label = service.name if service else domain
        return Sender(
            key=f"spf:{domain}",
            kind="spf",
            label=label,
            detail=f"Uses {domain} as its return address, and SPF allows it there",
            own=own,
            service=service,
        )
    return Sender(
        key=f"ip:{address}",
        kind="address",
        label=address,
        detail="An address outside your verified networks, with no signature that passed",
        own=False,
    )


def _status(sender: Sender) -> str:
    if sender.decision is not None and sender.decision.verdict == SenderDecision.Verdict.NOT_OURS:
        return "not_yours"
    if sender.rate >= PASSING_RATE:
        return "passing"
    if sender.forwarded * 2 >= sender.failed:
        return "forwarded"
    return "failing" if sender.yours else "unrecognized"


def _hostnames(organization, addresses) -> dict[str, str]:
    names = {}
    rows = (
        Asset.objects.filter(organization=organization, ip__in=list(addresses))
        .exclude(hostname="")
        .order_by("hostname")
        .values_list("ip", "hostname")
    )
    for address, hostname in rows:
        names.setdefault(address, hostname)
    return names


def analyze(domain: MailDomain, *, now: datetime | None = None) -> Analysis:
    """The senders of ``domain`` over the last 14 days, with their numbers and status."""
    now = now or timezone.now()
    since = now - timedelta(days=WINDOW_DAYS)
    organization = domain.organization
    networks = _networks(organization)
    own_domains = list(
        Scope.objects.active()
        .filter(organization=organization, kind=Scope.Kind.DOMAIN)
        .values_list("value", flat=True)
    )
    decisions = {decision.sender: decision for decision in domain.decisions.all()}
    rows = (
        Record.objects.filter(report__domain=domain, report__end__gte=since)
        .values(
            "source_ip",
            "signed_by",
            "selector",
            "spf_domain",
            "spf_result",
            "passed",
            "forwarded",
            "disposition",
            "dkim_aligned",
            "spf_aligned",
        )
        .annotate(messages=Sum("count"))
        .order_by()
    )
    senders: dict[str, Sender] = {}
    for row in rows:
        found = identify(
            row, networks=networks, own_domains=own_domains, training=organization.is_training
        )
        sender = senders.setdefault(found.key, found)
        count = row["messages"] or 0
        sender.messages += count
        sender.addresses[row["source_ip"]] += count
        if row["spf_domain"]:
            sender.spf_domains[row["spf_domain"]] += count
        if row["passed"]:
            sender.passed += count
            continue
        if not row["dkim_aligned"]:
            sender.dkim_failed += count
        if not row["spf_aligned"]:
            sender.spf_failed += count
        if row["forwarded"]:
            sender.forwarded += count
        elif row["disposition"] in DELIVERED:
            sender.delivered += count
    own_addresses = [s.key[3:] for s in senders.values() if s.kind == "address" and s.own]
    hostnames = _hostnames(organization, own_addresses) if own_addresses else {}
    total = sum(sender.messages for sender in senders.values())
    for sender in senders.values():
        sender.decision = decisions.get(sender.key)
        sender.share = sender.messages / total if total else 0.0
        sender.status = _status(sender)
        address = sender.key[3:] if sender.kind == "address" else ""
        if address in hostnames:
            sender.label = f"{hostnames[address]} ({address})"
    ordered = sorted(senders.values(), key=lambda s: (ORDER.index(s.status), -s.messages, s.label))
    window = Report.objects.filter(domain=domain, end__gte=since)
    # Report ids are unique per reporter, and two receivers may share a name.
    reporters = dict(window.values_list("reporter_key", "reporter"))
    overall = Report.objects.filter(domain=domain).aggregate(first=Min("begin"), last=Max("end"))
    return Analysis(
        domain=domain,
        since=since,
        senders=ordered,
        messages=total,
        passed=sum(sender.passed for sender in senders.values()),
        reports=window.count(),
        reporters=sorted(reporters.values()),
        first_report_at=overall["first"],
        last_report_at=overall["last"],
    )
