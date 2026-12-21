"""A week of surface monitoring for the Saltmarsh Logistics training scenario.

Two photos a week apart, taken through the real pipeline from the scenario's recorded answers
(``inventory/training.py``): discovery collects and stores what it "finds", the real posture
checks read recorded DNS, HTTPS and TLS answers, and monitoring compares the photos and opens
findings. Nothing is sent to the internet.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from inventory import discovery, training
from inventory.models import DiscoveryRun
from posture import certificates, checks
from posture import services as posture
from scopes.models import Scope

from . import services
from .models import SurfaceSnapshot


def _discover(organization, scope, user, *, today: bool, when) -> None:
    found = discovery.collect(scope.value, **training.discovery_sources(today=today))
    run = DiscoveryRun.objects.create(organization=organization, scope=scope, started_by=user)
    discovery.store(organization, run, found)
    DiscoveryRun.objects.filter(pk=run.pk).update(started_at=when, finished_at=when)
    run.refresh_from_db()
    certificates.store_logged(organization, scope, found.certificates)
    services.record_discovery(run, found, taken_at=when)


def _check(organization, *, today: bool, when) -> None:
    sources = training.posture_sources(today=today)
    dates = sources.pop("dates")
    domains, hosts = posture.targets(organization)
    seen = training.names(today=today)  # only what discovery had found by then
    pending = []
    for asset in domains:
        results = checks.run_domain_checks(
            asset.identifier,
            lookup=sources["lookup"],
            fetch=sources["fetch"],
            dates=dates,
            now=when,
        )
        pending += [(asset, result) for result in results]
    for asset in hosts:
        if asset.identifier not in seen:
            continue
        results = checks.run_hostname_checks(
            asset.identifier, cnames=asset.details.get("cname", []), now=when, **sources
        )
        pending += [(asset, result) for result in results]
    posture.store_results(organization, pending, now=when)


def record_training_history(organization, user=None) -> bool:
    """Record the week of monitoring once. Returns False if the organization already has photos
    or lacks the training domain."""
    if SurfaceSnapshot.objects.filter(organization=organization).exists():
        return False
    scope = (
        organization.scopes.active().filter(kind=Scope.Kind.DOMAIN, value=training.DOMAIN).first()
    )
    if scope is None:
        return False
    now = timezone.now()
    last_week = now - timedelta(days=7, hours=2)
    _discover(organization, scope, user, today=False, when=last_week)
    _check(organization, today=False, when=last_week + timedelta(minutes=20))
    _discover(organization, scope, user, today=True, when=now - timedelta(minutes=30))
    _check(organization, today=True, when=now - timedelta(minutes=10))
    return True
