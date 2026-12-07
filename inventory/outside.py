"""Which addresses belong to the organization, and what only Breakwater's own check has seen.

Breakwater finds exposed services itself (ADR 0020): the check of a whole verified network
(ADR 0011) connects to the organization's own addresses, inside its testing window. No outside
company or search engine is ever asked.

- ``authorize`` is the rule for every address that is looked up or tested: it lies inside a
  verified network of the organization, or a name under one of its verified domains points to it.
- A service that only the network check has seen, and that no other source (the inventory, a
  report, a test) knows, is marked *Not in your inventory* with a finding of its own. It closes
  when another source lists it.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from django.utils import timezone

from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import combinations
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import Observation

NOT_IN_INVENTORY = key_for("not-in-inventory")
# What Breakwater's own check sees alone is "not in your inventory" (ADR 0011, ADR 0020).
DISCOVERY_SOURCES = ("sweep",)


class OutOfScope(Exception):
    """The address is not in a verified scope of the organization: it is never checked."""


@dataclass(frozen=True)
class Target:
    ip: str
    reason: str  # why it may be checked, in plain words
    scope_id: int


def authorize(organization, ip: str) -> Target:
    """The check before an address of the organization is looked up or tested."""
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


def known_elsewhere(asset) -> bool:
    """True when a source other than the network check has seen the service."""
    return Observation.objects.filter(asset=asset).exclude(source__in=DISCOVERY_SOURCES).exists()


def _seen_by(asset) -> str:
    product = f" ({asset.product})" if asset.product else ""
    network = asset.scope.value if asset.scope else "your network"
    return f"The check of {network} found {asset.endpoint}{product}, and no other source knows it."


def mark_not_in_inventory(organization, batch, *, when) -> int:
    """Open a *Not in your inventory* finding on every service only the network check has seen."""
    kind = definition(NOT_IN_INVENTORY)
    opened = 0
    assets = {
        observation.asset
        for observation in batch.observations.select_related("asset", "asset__organization")
    }
    for asset in sorted(assets, key=lambda a: a.pk):
        if asset.is_decoy or known_elsewhere(asset):
            continue
        finding, created = Finding.objects.get_or_create(
            asset=asset,
            fingerprint_id=NOT_IN_INVENTORY,
            defaults={
                "organization": organization,
                "title": kind.name,
                "first_seen": asset.first_seen,
                "last_seen": asset.last_seen,
                "opened_at": when,
            },
        )
        if not created and finding.status == Finding.Status.RESOLVED:
            finding.status, finding.resolved_at, finding.resolution = Finding.Status.OPEN, None, ""
            finding.reopened_count += 1
            finding.opened_at = when
        finding.last_seen = max(finding.last_seen, asset.last_seen)
        finding.change = {
            "kind": "not_in_inventory",
            "source": "the check of the whole network",
            "subject": asset.endpoint,
            "text": _seen_by(asset),
            "detected_at": when.isoformat(),
        }
        remediation.assess(finding, asset, kind, reported_cves=[])
        finding.save()
        if created:
            opened += 1
            PlanStep.objects.bulk_create(
                PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
                for number, step in enumerate(kind.steps(name=asset.endpoint), start=1)
            )
    combinations.apply(organization)
    return opened


def resolve_inventoried(organization, assets, *, source: str) -> int:
    """A service another source has now seen is in the inventory: its finding closes."""
    if source in DISCOVERY_SOURCES:
        return 0
    findings = Finding.objects.filter(
        organization=organization,
        fingerprint_id=NOT_IN_INVENTORY,
        status__in=Finding.ACTIVE_STATUSES,
        asset__in=assets,
    )
    now = timezone.now()
    count = 0
    for finding in findings:
        finding.status = Finding.Status.RESOLVED
        finding.resolved_at = max(now, finding.first_seen)
        finding.resolution = f"Now known to another source ({source})."
        finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
        count += 1
    return count
