"""The finding of a device or program whose maker no longer publishes security fixes.

It follows what the inventory says it is: it opens when the maker's date passes, closes when the
version moves to a line that still gets fixes, and is not opened again after a retest or a new
import showed that the service is gone.
"""

from __future__ import annotations

from django.utils import timezone

from inventory.models import Asset, visible
from knowledge.changes import key_for
from knowledge.registry import definition
from vulns import support

from . import services
from .models import Finding, PlanStep

KEY = key_for("end-of-support")
CLOSED = "It runs a version that its maker supports."


def _change(found: support.Support, now) -> dict:
    when = f"on {found.ends}" if found.ends else "some time ago"
    text = (
        f"{found.product} {found.line}".strip()
        + f" stopped getting security fixes {when}, according to {found.source}."
    )
    if found.extended:
        text += (
            f" Its maker sells longer support until {found.extended}: if you pay for it, write "
            "that date on the page of this service."
        )
    return {
        "type": "end-of-support",
        "text": text,
        "source": "the support dates of its maker",
        "detected_at": now.isoformat(),
        "line": found.line,
        "ends": found.ends.isoformat() if found.ends else "",
        "url": found.url,
    }


def _step_values(found: support.Support) -> dict[str, str]:
    lines = ", ".join(found.current)
    return {
        "name": f"{found.product} {found.line}".strip(),
        "date": found.ends.isoformat() if found.ends else "that date",
        "fix": f"These lines still get fixes: {lines}." if lines else "Ask the maker which ones.",
    }


def refresh_asset(asset: Asset, *, now=None) -> str | None:
    """Open, reopen or close the finding of one service. Returns what happened."""
    if asset.is_decoy:
        return None
    now = now or timezone.now()
    found = support.status(asset)
    finding = Finding.objects.filter(asset=asset, fingerprint_id=KEY).first()
    if found.state != support.ENDED:
        # An unknown version closes nothing: it proves nothing.
        if finding and finding.is_active and found.state != support.UNKNOWN:
            finding.status, finding.resolved_at = Finding.Status.RESOLVED, now
            finding.resolution = CLOSED
            finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
            return "resolved"
        return None
    kind = definition(KEY)
    created = finding is None
    outcome = "opened" if created else None
    if created:
        finding = Finding(
            organization=asset.organization,
            asset=asset,
            fingerprint_id=KEY,
            title=kind.name,
            first_seen=now,
            last_seen=now,
            opened_at=now,
        )
    elif finding.status == Finding.Status.RESOLVED:
        if finding.resolution != CLOSED and asset.last_seen <= finding.resolved_at:
            return None  # the service was gone, and nobody saw it since
        finding.mark_reopened(now)
        outcome = "reopened"
    finding.last_seen = now
    finding.change = {
        **_change(found, now),
        **({} if outcome else {"detected_at": finding.change.get("detected_at", now.isoformat())}),
    }
    services.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(**_step_values(found)), start=1)
        )
    return outcome


def refresh(organization) -> dict[str, int]:
    """Every service of one organization. The caller re-applies the combination rules."""
    counts: dict[str, int] = {}
    services_seen = Asset.objects.filter(
        visible(), organization=organization, kind=Asset.Kind.SERVICE
    ).select_related("organization", "scope")
    for asset in services_seen:
        if outcome := refresh_asset(asset):
            counts[outcome] = counts.get(outcome, 0) + 1
    return counts


def refresh_all() -> int:
    """Daily: a date can pass without anything else changing."""
    from orgs.models import Organization

    from . import web_sites
    from .combinations import apply

    changed = 0
    for organization in Organization.objects.all():
        counts = refresh(organization)
        sites = Asset.objects.filter(
            visible(), organization=organization, product__in=web_sites.PRODUCTS
        ).select_related("organization", "scope")
        for asset in sites:
            if outcome := web_sites.refresh(asset):
                counts[outcome] = counts.get(outcome, 0) + 1
        if counts:
            apply(organization)
        changed += sum(counts.values())
    return changed
