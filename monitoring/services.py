"""Surface monitoring: take a photo after every run, compare it, and watch the surface weekly."""

from __future__ import annotations

import logging
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core.audit import record
from orgs.models import Organization
from remediation.models import Finding
from scopes.models import Scope

from . import compare, findings, snapshots
from .models import MonitoringRun, SurfaceSnapshot

logger = logging.getLogger(__name__)
# How far back the dashboard looks by default: the previous weekly photo.
DEFAULT_WINDOW_DAYS = 7
# A run that has not finished after this long is not waited for (the worker may have died).
RUN_TIMEOUT = timedelta(minutes=45)


def latest(organization) -> SurfaceSnapshot | None:
    return SurfaceSnapshot.objects.filter(organization=organization).first()


def _record(organization, build, *, source: str, taken_at, discovery_run=None) -> SurfaceSnapshot:
    """Build a photo from the previous one, store it, and act on what changed."""
    with transaction.atomic():
        # One photo at a time per organization: each builds on the one before.
        Organization.objects.select_for_update().filter(pk=organization.pk).first()
        previous = latest(organization)
        data = build(previous.data if previous else None)
        snapshot = SurfaceSnapshot.objects.create(
            organization=organization,
            taken_at=taken_at,
            source=source,
            discovery_run=discovery_run,
            hostnames=snapshots.count_hostnames(data),
            checks=snapshots.count_checks(data),
            data=data,
        )
        changes = compare.compare(previous.data if previous else None, data, now=taken_at)
        snapshot.changes = len(compare.news(changes))
        snapshot.save(update_fields=["changes"])
        findings.sync(
            organization, data, changes, source=source, when=taken_at, snapshot_id=snapshot.pk
        )
        purge(organization)
    return snapshot


def record_discovery(run, found, *, taken_at=None) -> SurfaceSnapshot:
    """The photo after a discovery run of one verified domain."""
    organization = run.organization
    taken_at = taken_at or run.finished_at or timezone.now()
    scopes = list(organization.scopes.active())

    def build(previous):
        return snapshots.with_discovery(
            previous,
            seed=run.scope.value,
            scope_id=run.scope_id,
            run_id=run.pk,
            found=found,
            scopes=scopes,
            taken_at=taken_at,
        )

    return _record(
        organization,
        build,
        source=SurfaceSnapshot.Source.DISCOVERY,
        taken_at=taken_at,
        discovery_run=run,
    )


def record_posture(organization, results, *, taken_at) -> SurfaceSnapshot:
    """The photo after a posture run: the latest result of every check."""
    scopes = list(organization.scopes.active())

    def build(previous):
        return snapshots.with_posture(previous, results=results, scopes=scopes, taken_at=taken_at)

    return _record(organization, build, source=SurfaceSnapshot.Source.POSTURE, taken_at=taken_at)


def purge(organization) -> int:
    """Delete photos older than the retention period. The latest photo is always kept.

    Photos hold IP addresses, which are personal data: they are kept only as long as needed to
    show trends. Zero keeps everything; it never means "delete everything".
    """
    days = settings.SURFACE_SNAPSHOT_RETENTION_DAYS
    if days <= 0:
        return 0
    newest = latest(organization)
    if newest is None:
        return 0
    cutoff = timezone.now() - timedelta(days=days)
    deleted, _ = (
        SurfaceSnapshot.objects.filter(organization=organization, taken_at__lt=cutoff)
        .exclude(pk=newest.pk)
        .delete()
    )
    return deleted


# --- Reading -------------------------------------------------------------------------------


def reference(organization, *, days: int = DEFAULT_WINDOW_DAYS, now=None):
    """The photo to compare the latest with: the newest one at least ``days`` old, or the
    oldest one there is."""
    newest = latest(organization)
    if newest is None:
        return None, None
    now = now or timezone.now()
    photos = SurfaceSnapshot.objects.filter(organization=organization).exclude(pk=newest.pk)
    older = photos.filter(taken_at__lte=now - timedelta(days=days)).first()
    if older is None:
        older = photos.order_by("taken_at", "pk").first()
    return older, newest


def visible(organization, changes: list[compare.Change]) -> list[compare.Change]:
    """Only changes about scopes that are still verified (ADR 0001), with their findings."""
    active = set(organization.scopes.active().values_list("pk", flat=True))
    shown = [change for change in changes if change.scope in active]
    keys = {change.key for change in shown if change.key}
    if keys:
        related = {
            (finding.asset.identifier, finding.fingerprint_id): finding
            for finding in Finding.objects.filter(
                organization=organization, fingerprint_id__in=keys
            ).select_related("asset")
        }
        for change in shown:
            change.finding = related.get((change.subject, change.key))
    return shown


def changes_since(organization, *, days: int = DEFAULT_WINDOW_DAYS, now=None) -> dict:
    """What changed between the photo ``days`` ago (or the oldest) and the latest one."""
    now = now or timezone.now()
    older, newest = reference(organization, days=days, now=now)
    if newest is None:
        return {"latest": None, "since": None, "changes": [], "important": 0}
    changes = visible(
        organization, compare.compare(older.data if older else None, newest.data, now=now)
    )
    return {
        "latest": newest,
        "since": older,
        "changes": changes,
        "important": sum(1 for change in changes if change.important),
    }


def running(organization):
    return MonitoringRun.objects.filter(
        organization=organization,
        finished_at__isnull=True,
        started_at__gte=timezone.now() - RUN_TIMEOUT,
    )


# --- Running ---------------------------------------------------------------------------------


def organizations_to_monitor():
    """Organizations with at least one verified domain: there is a surface to watch."""
    ids = Scope.objects.active().filter(kind=Scope.Kind.DOMAIN).values("organization_id")
    return Organization.objects.filter(pk__in=ids).order_by("pk")


def run(
    run: MonitoringRun,
    *,
    discovery_sources=None,
    posture_sources=None,
    lookalike_sources=None,
    network_sources=None,
) -> MonitoringRun:
    """Discover every verified domain, look up the networks around the addresses found (ADR
    0011), run the posture checks, and compare the result with the photo taken before the run.
    Each step records its own photo. Then look for domains that imitate the verified ones (ADR
    0010)."""
    from inventory import discovery
    from inventory.views import running_discoveries
    from lookalikes import services as lookalikes
    from lookalikes.models import LookalikeCheck
    from networks import services as networks
    from networks.models import NetworkSearch
    from posture import services as posture

    organization = run.organization
    run.baseline = latest(organization)
    run.save(update_fields=["baseline"])
    errors = []
    domains = organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).order_by("value")
    busy = set(running_discoveries(organization).values_list("scope_id", flat=True))
    for scope in domains:
        if scope.pk in busy:
            errors.append(
                f"Discovery of {scope.value} was already running; it records its own photo."
            )
            continue
        try:
            discovery.run_discovery(scope, user=run.started_by, **(discovery_sources or {}))
            run.domains += 1
        except Exception:  # one domain's failure must not stop the others
            logger.exception("Monitoring: discovery of scope %s failed", scope.pk)
            errors.append(f"Discovery of {scope.value} failed.")
    if networks.running(organization).exists():
        errors.append("A search for your networks was already running.")
    else:
        try:
            networks.search_networks(
                organization,
                trigger=NetworkSearch.Trigger.SCHEDULE
                if run.trigger == MonitoringRun.Trigger.SCHEDULE
                else NetworkSearch.Trigger.MANUAL,
                user=run.started_by,
                src=network_sources,
            )
        except Exception:
            logger.exception(
                "Monitoring: network search failed for organization %s", organization.pk
            )
            errors.append("The search for your networks failed.")
    try:
        posture.run(organization, user=run.started_by, **(posture_sources or {}))
    except Exception:
        logger.exception("Monitoring: posture checks failed for organization %s", organization.pk)
        errors.append("The posture checks failed.")
    if lookalikes.running(organization).exists():
        errors.append("A look-alike check was already running; it records its own results.")
    else:
        trigger = (
            LookalikeCheck.Trigger.SCHEDULE
            if run.trigger == MonitoringRun.Trigger.SCHEDULE
            else LookalikeCheck.Trigger.MANUAL
        )
        try:
            lookalikes.run_check(
                organization, user=run.started_by, trigger=trigger, sources=lookalike_sources
            )
        except Exception:
            logger.exception(
                "Monitoring: look-alike check failed for organization %s", organization.pk
            )
            errors.append("The look-alike domain check failed.")

    run.snapshot = latest(organization)
    if run.snapshot is not None:
        changes = compare.compare(run.baseline.data if run.baseline else None, run.snapshot.data)
        run.changes = len(compare.news(changes))
        run.important = sum(1 for change in compare.news(changes) if change.important)
    since = run.started_at
    run.findings_opened = Finding.objects.filter(
        organization=organization, fingerprint_id__startswith="change:", created_at__gte=since
    ).count()
    run.errors = errors[:20]
    run.finished_at = timezone.now()
    run.save()
    record(
        "monitoring.run",
        actor=run.started_by,
        organization=organization,
        target=run,
        trigger=run.trigger,
        domains=run.domains,
        changes=run.changes,
        important=run.important,
        findings_opened=run.findings_opened,
    )
    return run
