"""See the verified surface from outside, through a search engine (ADR 0009).

A run asks the engine about each address of the organization's verified scopes, a few at a time:

1. the targets are the addresses inside its verified networks (known addresses first, then the
   rest of each block of up to 256 addresses) and those its verified domains point to;
2. every address is authorized again right before the call (``connectors.base.authorize``);
3. an answer is reused for ``SEARCH_ENGINE_CACHE_HOURS``, at most ``SEARCH_ENGINE_MAX_LOOKUPS``
   addresses are asked per run, and requests are paced;
4. the answer becomes import rows, and only rows inside the verified scopes are kept: the import
   goes through the scope lock, classification and prioritisation like any other;
5. a service no other source (the inventory, a report, a test) has seen is marked *Not in your
   inventory* with a finding of its own.

Training organizations get recorded answers, with no key and no request.
"""

from __future__ import annotations

import ipaddress
import logging
import time
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from core.audit import record
from inventory.models import Asset, Observation
from inventory.scope_lock import ScopeIndex
from knowledge.changes import key_for
from knowledge.registry import definition
from remediation import combinations
from remediation import services as remediation
from remediation.models import Finding, PlanStep
from scopes.models import Scope

from .connectors.base import ConnectorError, OutOfScope, Target, authorize
from .connectors.shodan import RecordedShodan, ShodanConnector
from .models import SearchEngineLookup, SearchEngineRun

logger = logging.getLogger(__name__)
NOT_IN_INVENTORY = key_for("not-in-inventory")
# Outside views: what they see alone is "not in your inventory" (ADR 0009, ADR 0011).
DISCOVERY_SOURCES = ("shodan", "sweep")
BLOCK_LIMIT = 256  # whole networks are walked only up to this many addresses


def connector_for(organization):
    if organization.is_training:
        from .recordings import scenario_for

        return RecordedShodan(scenario_for(organization))
    return ShodanConnector()


def targets(organization) -> list[Target]:
    """Every address the engine may be asked about, known ones first. Each one is authorized."""
    scopes = list(organization.scopes.active())
    networks = [s.network() for s in scopes if s.kind == Scope.Kind.CIDR]
    known = []
    for asset in Asset.objects.filter(organization=organization).exclude(ip__isnull=True):
        known.append(asset.ip)
    for asset in Asset.objects.filter(organization=organization, kind=Asset.Kind.IP):
        known.append(asset.identifier)
    rest = []
    for network in networks:
        if network.num_addresses <= BLOCK_LIMIT:
            hosts = list(network.hosts()) or [network.network_address]
            rest.extend(str(address) for address in hosts)
    ordered, seen = [], set()
    for value in sorted(set(known), key=_address_key) + rest:
        if value in seen:
            continue
        seen.add(value)
        try:
            ordered.append(authorize(organization, value))
        except OutOfScope:
            continue  # a candidate address: never asked about
    return ordered


def _address_key(value: str):
    address = ipaddress.ip_address(value)
    return (address.version, int(address))


def _prefer(organization):
    domains = [s for s in organization.scopes.active() if s.kind == Scope.Kind.DOMAIN]
    return lambda name: any(scope.contains_hostname(name) for scope in domains)


def run(
    organization,
    *,
    connector=None,
    trigger=SearchEngineRun.Trigger.SCHEDULE,
    user=None,
    sleep=time.sleep,
    now=None,
) -> SearchEngineRun | None:
    """One pass over the organization's verified scopes. None when the connector is off."""
    from inventory.services import run_import

    connector = connector or connector_for(organization)
    if not connector.enabled:
        return None
    now = now or timezone.now()
    search = SearchEngineRun.objects.create(
        organization=organization, connector=connector.name, trigger=trigger, started_by=user
    )
    found = targets(organization)
    search.targets = len(found)
    index = ScopeIndex(organization.scopes.active())
    prefer = _prefer(organization)
    pace = 0.0 if isinstance(connector, RecordedShodan) else settings.SEARCH_ENGINE_PACE_SECONDS
    fresh = SearchEngineLookup.objects.filter(
        organization=organization, connector=connector.name, expires_at__gt=now
    )
    cached = set(fresh.values_list("address", flat=True))
    rows, errors = [], []
    for target in found:
        if target.ip in cached:
            search.cached += 1
            continue
        if search.lookups >= settings.SEARCH_ENGINE_MAX_LOOKUPS:
            break  # the rest waits for the next run
        try:
            authorize(organization, target.ip)  # again, right before the request
            answer = connector.lookup(target, prefer=prefer)
            status = SearchEngineLookup.Status.FOUND if answer else SearchEngineLookup.Status.EMPTY
        except OutOfScope:
            continue
        except ConnectorError as exc:
            answer, status = [], SearchEngineLookup.Status.ERROR
            errors.append(f"{target.ip}: {exc}")
        search.lookups += 1
        # Only what lies inside the verified scopes is kept; the rest is never stored.
        inside = [row for row in answer if index.match(row.ip, row.hostname) is not None]
        search.services_found += len(answer)
        rows.extend(inside)
        SearchEngineLookup.objects.update_or_create(
            organization=organization,
            connector=connector.name,
            address=target.ip,
            defaults={
                "reason": target.reason[:200],
                "status": status,
                "services": len(inside),
                "fetched_at": now,
                "expires_at": now
                + timedelta(
                    hours=1
                    if status == SearchEngineLookup.Status.ERROR
                    else settings.SEARCH_ENGINE_CACHE_HOURS
                ),
            },
        )
        if pace:
            sleep(pace)
    if rows:
        batch = run_import(
            organization,
            rows,
            source="shodan",
            uploaded_by=user,
            filename=f"{connector.name}-{now:%Y-%m-%d}",
        )
        search.batch = batch
        search.accepted = batch.rows_accepted
        search.not_in_inventory = mark_not_in_inventory(organization, batch, when=now)
    search.errors = errors[:20]
    search.finished_at = timezone.now()
    search.save()
    record(
        "search_engine.run",
        actor=user,
        organization=organization,
        target=search,
        connector=connector.name,
        lookups=search.lookups,
        cached=search.cached,
        accepted=search.accepted,
        not_in_inventory=search.not_in_inventory,
        errors=len(errors),
    )
    return search


def known_elsewhere(asset) -> bool:
    """True when a source other than the outside views has seen the service."""
    return Observation.objects.filter(asset=asset).exclude(source__in=DISCOVERY_SOURCES).exists()


def _seen_by(source: str, asset) -> str:
    product = f" ({asset.product})" if asset.product else ""
    if source == "sweep":
        network = asset.scope.value if asset.scope else "your network"
        return (
            f"The check of {network} found {asset.endpoint}{product}, and no other source knows it."
        )
    return f"Shodan sees {asset.endpoint}{product}, and no other source does."


def mark_not_in_inventory(organization, batch, *, when, source: str = "shodan") -> int:
    """Open a *Not in your inventory* finding on every service only the outside views have seen."""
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
            "source": "the check of the whole network"
            if source == "sweep"
            else "the search-engine connector",
            "subject": asset.endpoint,
            "text": _seen_by(source, asset),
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


def status(organization) -> dict:
    """What the Imports page shows about the connector."""
    connector = connector_for(organization)
    runs = list(
        SearchEngineRun.objects.filter(organization=organization).select_related("started_by")[:5]
    )
    last = next((r for r in runs if r.finished_at), None)
    return {
        "enabled": connector.enabled,
        "recorded": isinstance(connector, RecordedShodan),
        "label": connector.label,
        "message": connector.off_message if not connector.enabled else "",
        "last": last,
        "runs": runs,
        "running": any(r.finished_at is None for r in runs),
        "lookups": SearchEngineLookup.objects.filter(organization=organization).count(),
    }
