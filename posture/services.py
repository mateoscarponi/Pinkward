"""Run posture checks for an organization's confirmed domains and host names."""

from __future__ import annotations

import logging

from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.models import Asset

from . import checks
from .models import CheckResult

MAX_HOSTNAMES = 50
FAILING = {CheckResult.Status.FAIL, CheckResult.Status.WARN}
logger = logging.getLogger(__name__)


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


def visible_results(organization):
    """Results the organization may see: confirmed assets in a scope that is still verified.

    The same rule as every other view (ADR 0001): a lapsed scope keeps its history, but its
    data stop being shown and stop counting towards the score.
    """
    return CheckResult.objects.filter(
        organization=organization,
        asset__status=Asset.Status.CONFIRMED,
        asset__scope__verified_until__gt=timezone.now(),
    )


def store_results(organization, pending, *, now) -> list[CheckResult]:
    """Save the results of one run together, then announce them (surface monitoring)."""
    from .signals import checks_finished

    with transaction.atomic():
        saved = [_save(organization, asset, result, now) for asset, result in pending]
    checks_finished.send(
        sender=CheckResult, organization=organization, results=saved, checked_at=now
    )
    return saved


def run(organization, *, user=None, request=None, now=None, **sources) -> dict[str, int]:
    if not sources and organization.is_training:
        from inventory.training import posture_sources

        sources = posture_sources()  # synthetic data never meets live answers
    domains, hosts = targets(organization)
    now = now or timezone.now()
    counts = dict.fromkeys(CheckResult.Status.values, 0)
    domain_sources = {k: v for k, v in sources.items() if k in ("lookup", "fetch", "dates")}
    host_sources = {k: v for k, v in sources.items() if k != "dates"}
    # Network checks first, outside any transaction: they can take minutes, and a database
    # transaction must not stay open (and hold its locks) while they wait on timeouts.
    pending = []
    for asset in domains:
        pending += [
            (asset, r)
            for r in checks.run_domain_checks(asset.identifier, now=now, **domain_sources)
        ]
    for asset in hosts:
        results = checks.run_hostname_checks(
            asset.identifier, cnames=asset.details.get("cname", []), now=now, **host_sources
        )
        pending += [(asset, result) for result in results]
    for saved in store_results(organization, pending, now=now):
        counts[saved.status] += 1
    from remediation import web_sites

    web_sites.after_checks(
        organization,
        [
            (asset, result.evidence["web"])
            for asset, result in pending
            if result.check.id == "headers" and result.evidence.get("http_status") == 200
        ],
    )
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


def run_all(**sources) -> dict[str, int]:
    """The scheduled run: every organization with something to check, one failure at a time."""
    from orgs.models import Organization

    ids = (
        Asset.objects.filter(
            status=Asset.Status.CONFIRMED,
            scope__verified_until__gt=timezone.now(),
            kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
        )
        .values_list("organization_id", flat=True)
        .distinct()
    )
    summary = {"organizations": 0, "failed": 0}
    for organization in Organization.objects.filter(pk__in=ids).order_by("pk"):
        try:
            run(organization, **sources)
            summary["organizations"] += 1
        except Exception:  # one organization's failure must not stop the others
            logger.exception("Scheduled posture checks failed for organization %s", organization.pk)
            summary["failed"] += 1
    return summary


def score(organization) -> int | None:
    """Share of checks passed, from 0 to 100; information and errors are not counted."""
    results = visible_results(organization).exclude(
        status__in=[CheckResult.Status.INFO, CheckResult.Status.ERROR]
    )
    total = results.count()
    if not total:
        return None
    weights = {CheckResult.Status.PASS: 1.0, CheckResult.Status.WARN: 0.5}
    earned = sum(weights.get(r.status, 0.0) for r in results)
    return round(100 * earned / total)
