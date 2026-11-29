"""Run posture checks for an organization's confirmed domains and host names."""

from __future__ import annotations

from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.models import Asset

from . import checks
from .models import CheckResult

MAX_HOSTNAMES = 50
FAILING = {CheckResult.Status.FAIL, CheckResult.Status.WARN}


def targets(organization):
    """Confirmed, currently verified domains and host names that resolve to an address."""
    assets = Asset.objects.filter(
        organization=organization,
        status=Asset.Status.CONFIRMED,
        scope__verified_until__gt=timezone.now(),
        kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
    ).order_by("kind", "identifier")
    domains = [a for a in assets if a.kind == Asset.Kind.DOMAIN]
    hosts = [
        a for a in assets if a.details.get("a") or a.details.get("aaaa") or a.details.get("cname")
    ]
    return domains, hosts[:MAX_HOSTNAMES]


def _save(organization, asset, result: checks.Result, now) -> CheckResult:
    existing = CheckResult.objects.filter(asset=asset, check_id=result.check.id).first()
    failing = result.status in FAILING
    first_failed = None
    if failing:
        first_failed = existing.first_failed_at if existing and existing.first_failed_at else now
    obj, _ = CheckResult.objects.update_or_create(
        asset=asset,
        check_id=result.check.id,
        defaults={
            "organization": organization,
            "status": result.status,
            "summary": result.summary[:300],
            "fix": result.fix,
            "evidence": result.evidence,
            "checked_at": now,
            "first_failed_at": first_failed,
        },
    )
    return obj


def run(organization, *, user=None, request=None, **sources) -> dict[str, int]:
    domains, hosts = targets(organization)
    now = timezone.now()
    counts = dict.fromkeys(CheckResult.Status.values, 0)
    domain_sources = {k: v for k, v in sources.items() if k in ("lookup", "fetch")}
    with transaction.atomic():
        for asset in domains:
            for result in checks.run_domain_checks(asset.identifier, **domain_sources):
                counts[_save(organization, asset, result, now).status] += 1
        for asset in hosts:
            results = checks.run_hostname_checks(
                asset.identifier, cnames=asset.details.get("cname", []), now=now, **sources
            )
            for result in results:
                counts[_save(organization, asset, result, now).status] += 1
    record(
        "posture.run",
        request=request,
        actor=user,
        organization=organization,
        domains=len(domains),
        hosts=len(hosts),
        **counts,
    )
    return counts


def score(organization) -> int | None:
    """Share of checks passed, from 0 to 100; information and errors are not counted."""
    results = CheckResult.objects.filter(organization=organization).exclude(
        status__in=[CheckResult.Status.INFO, CheckResult.Status.ERROR]
    )
    total = results.count()
    if not total:
        return None
    weights = {CheckResult.Status.PASS: 1.0, CheckResult.Status.WARN: 0.5}
    earned = sum(weights.get(r.status, 0.0) for r in results)
    return round(100 * earned / total)
