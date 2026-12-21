"""The finding of a web site whose software needs an update.

The posture checks read which software and version a home page shows (``posture.website``). It is
compared with the newest release of its own line, because WordPress, Drupal and Joomla publish
their security fixes for several lines at once, and with the day the line ends (D27.2).

A page that stops showing its version closes nothing: hiding a number fixes nothing.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from inventory.models import Asset
from knowledge.registry import get_knowledge_base
from vulns import support

from . import services
from .models import Finding, PlanStep

KEY = "outdated-web-site"
CLOSED = "The site shows a version that is up to date."
GRACE = timedelta(days=14)  # to install a new release before it is a problem
PRODUCTS = ("WordPress", "Drupal", "Joomla")


def remember(asset: Asset, found: dict) -> None:
    """Keep what the home page showed. What an owner wrote about the site is never replaced."""
    details = {**asset.details, "web": found}
    if not found:
        details.pop("web")
    asset.details = details
    fields = ["details"]
    if found.get("product") in PRODUCTS and not asset.identity_by_owner:
        asset.vendor = asset.product = found["product"]
        if found.get("version"):
            asset.version = found["version"]
        elif asset.version and not asset.findings.filter(
            fingerprint_id=KEY, status__in=Finding.ACTIVE_STATUSES
        ):
            asset.version = ""  # not shown any more, and nothing open rests on it
        fields += ["vendor", "product", "version"]
    asset.save(update_fields=fields)


def problem(asset: Asset, now=None) -> str | None:
    """Why the site needs an update, "" when it does not, or None when nobody can tell."""
    now = now or timezone.now()
    found = support.status(asset, now.date())
    if found.state == support.UNKNOWN:
        return None
    name = f"{asset.product} {asset.version}"
    if found.state == support.ENDED:
        return f"{name} belongs to a line that gets no fixes" + (
            f" since {found.ends}." if found.ends else " any more."
        )
    if found.behind and found.latest_on and now.date() - found.latest_on > GRACE:
        return (
            f"{name} is not the newest release of its line: {found.latest} came out on "
            f"{found.latest_on}, with the fixes published since."
        )
    return ""


def refresh(asset: Asset, *, seen_now: bool = False, now=None) -> str | None:
    """Open, reopen or close the finding of one site. Returns what happened."""
    now = now or timezone.now()
    if asset.is_service or asset.is_decoy or asset.product not in PRODUCTS:
        return None
    text = problem(asset, now)
    finding = Finding.objects.filter(asset=asset, fingerprint_id=KEY).first()
    if text is None:
        return None
    if not text:
        if finding and finding.is_active:
            finding.status, finding.resolved_at = Finding.Status.RESOLVED, now
            finding.resolution = CLOSED
            fields = ["status", "resolved_at", "resolution", "updated_at"]
            if seen_now and not asset.identity_by_owner:
                finding.verified_fixed_at = now
                finding.verification = {"source": "monitoring", "at": now.isoformat()}
                fields += ["verified_fixed_at", "verification"]
            finding.save(update_fields=fields)
            return "resolved"
        return None
    kind = get_knowledge_base().get(KEY)
    created, outcome = finding is None, None
    if created:
        finding, outcome = (
            Finding(
                organization=asset.organization,
                asset=asset,
                fingerprint_id=KEY,
                title=kind.name,
                first_seen=now,
                opened_at=now,
            ),
            "opened",
        )
    elif finding.status == Finding.Status.RESOLVED:
        finding.mark_reopened(now)
        outcome = "reopened"
    elif finding.status == Finding.Status.MITIGATED and seen_now:
        finding.status = Finding.Status.OPEN
        finding.status_note = "Reported as fixed, but the site still shows the old version."
        outcome = "reopened"
    finding.last_seen = now
    finding.change = {
        "type": KEY,
        "text": text,
        "source": "the page itself" if not asset.identity_by_owner else "what someone here wrote",
        "detected_at": now.isoformat()
        if outcome
        else finding.change.get("detected_at", now.isoformat()),
    }
    services.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.remediation, start=1)
        )
    return outcome


def after_checks(organization, pages: list[tuple[Asset, dict]]) -> int:
    """What the home pages of one run of the posture checks showed."""
    from .combinations import apply

    changed = 0
    for asset, found in pages:
        remember(asset, found)
        changed += bool(refresh(asset, seen_now=bool(found.get("version"))))
    if changed:
        apply(organization)
    return changed
