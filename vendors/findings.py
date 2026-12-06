"""The findings of the vendor access register (ADR 0018).

An active access past its end date opens ``change:vendor-access-expired:<access>``; one past its
review, ``change:vendor-access-unreviewed:<access>``. Both are prioritised by the model of ADR 0003
from their change types, and raised by the combination rule for a lapsed vendor access on a host
that offers remote access or speaks an industrial protocol.

A finding sits on one system the access reaches: first a service that the knowledge base knows as
a way in (a pack of ``knowledge/vendor_access.yaml``), then any service, then a name. It closes
when the register changes: a review, a later end date or the end of the access. Nothing scans or
retests it.
"""

from __future__ import annotations

from datetime import date

from django.utils import timezone

from inventory.models import Asset, visible
from knowledge import vendor_access
from knowledge.changes import is_recorded, key_for
from knowledge.registry import definition, get_knowledge_base
from remediation import services as remediation
from remediation.models import Finding, PlanStep

from .models import VendorAccess, today

EXPIRED = "vendor-access-expired"
UNREVIEWED = "vendor-access-unreviewed"
TYPES = (EXPIRED, UNREVIEWED)
SOURCE = "the vendor access register"
KIND_ORDER = {
    Asset.Kind.SERVICE: 0,
    Asset.Kind.HOSTNAME: 1,
    Asset.Kind.IP: 2,
    Asset.Kind.DOMAIN: 3,
}
# How a method reads inside a sentence ("Harbor HVAC's VPN account").
IN_A_SENTENCE = {
    VendorAccess.Method.VPN: "VPN account",
    VendorAccess.Method.REMOTE_SUPPORT: "remote support tool",
    VendorAccess.Method.SHARED_ACCOUNT: "shared account",
    VendorAccess.Method.API_KEY: "API key",
    VendorAccess.Method.OTHER: "access",
}


def key(access: VendorAccess, type_id: str) -> str:
    return key_for(type_id, str(access.pk))


def keys(access: VendorAccess) -> list[str]:
    return [key(access, type_id) for type_id in TYPES]


def way_in_fingerprints() -> set[str]:
    """The knowledge-base entries of the packs that talk about vendors' remote access."""
    packs = vendor_access.packs()
    return {
        fingerprint.id for fingerprint in get_knowledge_base().all() if fingerprint.pack in packs
    }


def ways_in(organization, asset_ids=None) -> set[int]:
    """The assets of ``organization`` with an open finding of those packs."""
    found = Finding.objects.filter(
        organization=organization,
        status__in=Finding.ACTIVE_STATUSES,
        fingerprint_id__in=way_in_fingerprints(),
    )
    if asset_ids is not None:
        found = found.filter(asset_id__in=list(asset_ids))
    return set(found.values_list("asset_id", flat=True))


def anchor(access: VendorAccess, now=None) -> Asset | None:
    """The system a finding of ``access`` sits on, or None when it reaches nothing visible."""
    assets = [asset for asset in access.assets.filter(visible(now=now)) if not asset.is_decoy]
    if not assets:
        return None
    entry = ways_in(access.organization, [asset.pk for asset in assets])
    return min(
        assets,
        key=lambda asset: (
            asset.pk not in entry,
            KIND_ORDER.get(asset.kind, len(KIND_ORDER)),
            asset.endpoint,
            asset.pk,
        ),
    )


def wanted(access: VendorAccess, on: date) -> str:
    """The type of finding ``access`` needs on ``on``, or "" for none."""
    state = access.state(on)
    if state == "expired":
        return EXPIRED
    if state == "overdue":
        return UNREVIEWED
    return ""


def label(access: VendorAccess) -> str:
    return IN_A_SENTENCE.get(access.method, "access")


def _owner(access: VendorAccess) -> str:
    owner = access.owner
    if owner is None or not owner.is_active:
        return "Nobody in your organization answers for it."
    return f"{owner.get_full_name() or owner.username} answers for it."


def describe(access: VendorAccess, type_id: str) -> str:
    """One plain paragraph for the finding's page."""
    vendor = access.vendor.name
    what = f"{vendor}'s {label(access)} ({access.purpose})"
    if type_id == EXPIRED:
        text = (
            f"{what} should have ended on {access.ends_on:%Y-%m-%d}, and the register still lists "
            "it as active."
        )
    else:
        text = (
            f"The review of {what} was due on {access.next_review_on:%Y-%m-%d}; the last one was "
            f"on {access.last_reviewed_on:%Y-%m-%d}."
        )
    reached = access.assets.count()
    text += f" It reaches {reached} system{'s' if reached != 1 else ''}. {_owner(access)}"
    return text


def _date(access: VendorAccess, type_id: str) -> date:
    return access.ends_on if type_id == EXPIRED else access.next_review_on


def open_finding(access: VendorAccess, type_id: str, asset: Asset, *, when) -> str | None:
    """Open, refresh or reopen the finding of ``type_id`` for ``access`` on ``asset``. Returns what
    happened."""
    fingerprint_id = key(access, type_id)
    kind = definition(fingerprint_id)
    if kind is None:
        return None
    finding = (
        Finding.objects.filter(organization=access.organization, fingerprint_id=fingerprint_id)
        .select_related("asset")
        .first()
    )
    created = finding is None
    if created:
        finding = Finding(
            organization=access.organization,
            asset=asset,
            fingerprint_id=fingerprint_id,
            first_seen=when,
            last_seen=when,
            opened_at=when,
        )
        outcome = "opened"
    else:
        outcome = "updated"
        # The systems it reaches changed: the same problem moves with them.
        finding.asset = asset
        if finding.status == Finding.Status.RESOLVED:
            finding.status = Finding.Status.OPEN
            finding.resolved_at = None
            finding.resolution = ""
            finding.verified_fixed_at = None
            finding.reopened_count += 1
            finding.opened_at = when  # a fresh deadline from now on
            finding.overdue_since = None
            outcome = "reopened"
        elif finding.status == Finding.Status.MITIGATED:
            finding.status = Finding.Status.OPEN
            finding.status_note = "Reported as fixed, but the register still shows it."
    on = _date(access, type_id)
    finding.title = f"{kind.name}: {access.vendor.name} ({label(access)})"[:200]
    finding.last_seen = max(finding.last_seen, when)
    finding.change = {
        "type": type_id,
        "subject": access.vendor.name,
        "text": describe(access, type_id),
        "source": SOURCE,
        "vendor": access.vendor_id,
        "vendor_access": access.pk,
        "method": access.method,
        "date": on.isoformat(),
        "detected_at": when.isoformat(),
        "signals": {},
    }
    finding.retest_due_at = None
    finding.retest_note = (
        "No retest: it closes when the access is reviewed or ended in the register."
    )
    remediation.assess(finding, asset, kind, reported_cves=[])
    finding.save()
    if created:
        values = {"name": access.vendor.name, "date": f"{on:%Y-%m-%d}"}
        PlanStep.objects.bulk_create(
            PlanStep(finding=finding, order=number, title=step.title, detail=step.detail)
            for number, step in enumerate(kind.steps(**values), start=1)
        )
    return outcome


def reason_to_close(access: VendorAccess, type_id: str) -> str:
    if not access.is_active:
        when = access.ended_on or today()
        return f"The access was ended on {when:%Y-%m-%d}."
    if type_id == EXPIRED:
        return f"Its end date is now {access.ends_on:%Y-%m-%d}."
    return (
        f"It was reviewed on {access.last_reviewed_on:%Y-%m-%d}; the next review is due by "
        f"{access.next_review_on:%Y-%m-%d}."
    )


def close_finding(finding: Finding, reason: str, when) -> bool:
    if finding.status not in (*Finding.ACTIVE_STATUSES, Finding.Status.ACCEPTED):
        return False
    finding.status = Finding.Status.RESOLVED
    finding.resolved_at = max(when, finding.first_seen)
    finding.resolution = reason[:255]
    finding.save(update_fields=["status", "resolved_at", "resolution", "updated_at"])
    return True


def sync(access: VendorAccess, *, when=None, on: date | None = None) -> dict[str, int]:
    """Bring the findings of ``access`` in line with the register. Returns what happened to them."""
    when = when or timezone.now()
    on = on or timezone.localdate(when)
    counts = {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}
    needed = wanted(access, on)
    asset = anchor(access, now=when) if needed else None
    for type_id in TYPES:
        if type_id == needed and asset is not None:
            outcome = open_finding(access, type_id, asset, when=when)
            if outcome:
                counts[outcome] += 1
            continue
        existing = Finding.objects.filter(
            organization=access.organization, fingerprint_id=key(access, type_id)
        ).first()
        if existing is None:
            continue
        if type_id == needed:
            reason = "It no longer reaches any system your organization verified."
        else:
            reason = reason_to_close(access, type_id)
        if close_finding(existing, reason, when):
            counts["resolved"] += 1
    return counts


def findings_of(access: VendorAccess):
    return Finding.objects.filter(
        organization=access.organization, fingerprint_id__in=keys(access)
    ).select_related("asset")


def on_finding_page(finding: Finding) -> dict | None:
    """What the register says on a finding's page: the access a register finding follows, or the
    vendors whose active access reaches the system of a remote access or industrial finding. None
    for any other finding."""
    if is_recorded(finding.fingerprint_id):
        access_id = (finding.change or {}).get("vendor_access")
        access = (
            VendorAccess.objects.filter(organization=finding.organization, pk=access_id)
            .select_related("vendor", "owner")
            .first()
            if isinstance(access_id, int)
            else None
        )
        return {"recorded": True, "access": access.annotate() if access else None}
    kind = definition(finding.fingerprint_id)
    if getattr(kind, "pack", None) not in vendor_access.packs():
        return None
    on = today()
    accesses = [
        access.annotate(on)
        for access in VendorAccess.objects.filter(
            organization=finding.organization,
            status=VendorAccess.Status.ACTIVE,
            assets=finding.asset_id,
        ).select_related("vendor", "owner")
    ]
    return {"recorded": False, "accesses": accesses}
