"""What people do with the vendor access register, and its daily check (ADR 0018).

Every change is recorded in the organization's audit log. After each one, the access's findings
are brought in line with the register and the combination rules run again, so a priority on the
problem pages, the attack path map and the reports never waits for the daily check.

The daily check does the same for every access, then reminds the person in charge of an access
before its review or end date and when either passes, once per date. Reminders go by e-mail through
the instance's mail relay, never for a training organization.
"""

from __future__ import annotations

import logging
from datetime import date

from django.conf import settings
from django.core.mail import EmailMessage
from django.db import transaction
from django.urls import reverse
from django.utils import timezone

from core.audit import record
from orgs.models import Membership, Organization
from remediation import combinations

from . import findings
from .models import AccessReview, Vendor, VendorAccess, VendorEvidence, today
from .uploads import Checked

logger = logging.getLogger(__name__)

# The reminder of each state, with the date it is about.
REMINDERS = {
    "review_soon": "is due for review by {date}.",
    "overdue": "was due for review on {date}, and no review is recorded. A finding stays open "
    "until someone records one.",
    "ending": "ends on {date}. Turn it off then, or record a review with a new end date.",
    "expired": "should have ended on {date}, and the register still lists it as active. A "
    "finding stays open until someone ends it or records a review with a new end date.",
}
SUBJECTS = {
    "review_soon": "review {what} by {date}",
    "overdue": "the review of {what} is late",
    "ending": "{what} ends on {date}",
    "expired": "{what} is past its end date",
}


# --- After every change ------------------------------------------------------------------------


def refresh_access(access: VendorAccess, *, when=None) -> dict[str, int]:
    """Bring one access's findings in line with the register, then the organization's chains."""
    counts = findings.sync(access, when=when)
    combinations.apply(access.organization)
    return counts


def refresh(organization: Organization, *, when=None) -> dict[str, int]:
    """Bring every access's findings in line with the register, then the chains."""
    when = when or timezone.now()
    totals = {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}
    accesses = VendorAccess.objects.filter(organization=organization).select_related(
        "vendor", "owner", "organization"
    )
    for access in accesses:
        for outcome, count in findings.sync(access, when=when).items():
            totals[outcome] += count
    combinations.apply(organization)
    return totals


# --- The register ------------------------------------------------------------------------------


def create_vendor(organization, *, user, data: dict, request=None) -> Vendor:
    vendor = Vendor.objects.create(organization=organization, created_by=user, **data)
    record("vendors.vendor_added", request=request, organization=organization, target=vendor)
    return vendor


def update_vendor(vendor: Vendor, *, data: dict, request=None) -> None:
    changed = sorted(key for key, value in data.items() if getattr(vendor, key) != value)
    for key, value in data.items():
        setattr(vendor, key, value)
    vendor.save()
    record(
        "vendors.vendor_changed",
        request=request,
        organization=vendor.organization,
        target=vendor,
        fields=changed,
    )
    for access in vendor.accesses.all():
        # The vendor's name is in its findings' titles.
        findings.sync(access)


@transaction.atomic
def create_access(vendor: Vendor, *, user, data: dict, assets, request=None) -> VendorAccess:
    access = VendorAccess.objects.create(
        organization=vendor.organization, vendor=vendor, created_by=user, **data
    )
    access.assets.set(assets)
    record(
        "vendors.access_added",
        request=request,
        organization=vendor.organization,
        target=access,
        vendor=vendor.pk,
        method=access.method,
        assets=sorted(asset.pk for asset in assets),
        ends_on=access.ends_on.isoformat(),
    )
    refresh_access(access)
    return access


@transaction.atomic
def update_access(access: VendorAccess, *, data: dict, assets, request=None) -> None:
    before = {key: getattr(access, key) for key in data}
    for key, value in data.items():
        setattr(access, key, value)
    access.save()
    old_assets = set(access.assets.values_list("pk", flat=True))
    access.assets.set(assets)
    new_assets = {asset.pk for asset in assets}
    changed = sorted(key for key, value in data.items() if before[key] != value)
    record(
        "vendors.access_changed",
        request=request,
        organization=access.organization,
        target=access,
        fields=changed,
        assets_added=sorted(new_assets - old_assets),
        assets_removed=sorted(old_assets - new_assets),
    )
    refresh_access(access)


@transaction.atomic
def record_review(
    access: VendorAccess,
    *,
    user,
    decision: str,
    confirmed: list[str],
    checks: int,
    ends_on: date | None,
    note: str,
    request=None,
) -> AccessReview:
    """Record a review. Keeping the access moves its last review to today and, when given, its end
    date; ending it turns it off in the register."""
    on = today()
    keep = decision == AccessReview.Decision.KEEP
    review = AccessReview.objects.create(
        access=access,
        reviewed_on=on,
        reviewer=user,
        decision=decision,
        confirmed=list(confirmed),
        checks=checks,
        ends_on=(ends_on or access.ends_on) if keep else on,
        note=note,
    )
    access.last_reviewed_on = on
    if keep:
        if ends_on:
            access.ends_on = ends_on
    else:
        _end(access, user=user, note=note or "Ended at a review.", on=on)
    access.save()
    record(
        "vendors.access_reviewed",
        request=request,
        organization=access.organization,
        target=access,
        review=review.pk,
        decision=decision,
        confirmed=len(confirmed),
        checks=checks,
        ends_on=access.ends_on.isoformat(),
    )
    refresh_access(access)
    return review


def _end(access: VendorAccess, *, user, note: str, on: date) -> None:
    access.status = VendorAccess.Status.ENDED
    access.ended_on = on
    access.ended_by = user
    access.end_note = note[:300]
    if access.ends_on > on:
        access.ends_on = max(on, access.starts_on)


@transaction.atomic
def end_access(access: VendorAccess, *, user, note: str, request=None) -> None:
    _end(access, user=user, note=note, on=today())
    access.save()
    record(
        "vendors.access_ended",
        request=request,
        organization=access.organization,
        target=access,
        note=note[:300],
    )
    refresh_access(access)


def upload_evidence(
    vendor: Vendor, *, user, kind: str, title: str, covers_until, checked: Checked, request=None
) -> VendorEvidence:
    evidence = VendorEvidence.objects.create(
        organization=vendor.organization,
        vendor=vendor,
        kind=kind,
        title=title,
        covers_until=covers_until,
        file_name=checked.file_name,
        content_type=checked.content_type,
        size=checked.size,
        sha256=checked.sha256,
        content=checked.content,
        uploaded_by=user,
    )
    record(
        "vendors.evidence_uploaded",
        request=request,
        organization=vendor.organization,
        target=evidence,
        vendor=vendor.pk,
        kind=kind,
        size=checked.size,
        sha256=checked.sha256,
    )
    return evidence


def delete_evidence(evidence: VendorEvidence, *, request=None) -> None:
    record(
        "vendors.evidence_deleted",
        request=request,
        organization=evidence.organization,
        target=evidence,
        vendor=evidence.vendor_id,
        kind=evidence.kind,
        sha256=evidence.sha256,
    )
    evidence.delete()


# --- Reminders ---------------------------------------------------------------------------------


def due(access: VendorAccess, on: date) -> tuple[str, date] | None:
    """The reminder ``access`` needs on ``on``: its state and the date it is about."""
    state = access.state(on)
    if state in ("review_soon", "overdue"):
        return state, access.next_review_on
    if state in ("ending", "expired"):
        return state, access.ends_on
    return None


def recipients(access: VendorAccess) -> list[str]:
    """The person in charge, while a member of the organization; otherwise its administrators."""
    organization = access.organization
    owner = access.owner
    if (
        owner is not None
        and owner.is_active
        and owner.email
        and Membership.objects.filter(user=owner, organization=organization).exists()
    ):
        return [owner.email]
    admins = Membership.objects.filter(
        organization=organization, role=Membership.Role.ADMIN, user__is_active=True
    ).exclude(user__email="")
    return sorted({membership.user.email for membership in admins.select_related("user")})


def _link(access: VendorAccess) -> str:
    path = reverse("vendors:access", args=[access.organization.slug, access.pk])
    base = (settings.PLATFORM_URL or "").rstrip("/")
    return base + path


def remind(access: VendorAccess, *, on: date, now) -> str:
    """Send the reminder ``access`` needs, once per state and date. Returns ``emailed``,
    ``noted`` (recorded without an e-mail) or "" (nothing due, or already sent)."""
    reminder = due(access, on)
    if reminder is None:
        return ""
    state, day = reminder
    tag = f"{state}:{day.isoformat()}"
    if tag in (access.reminders or {}):
        return ""
    organization = access.organization
    to = recipients(access)
    emailed = bool(to) and settings.VENDOR_REMINDER_EMAILS and not organization.is_training
    what = f"{access.vendor.name}'s {findings.label(access)}"
    if emailed:
        body = (
            f"{what} ({access.purpose}) {REMINDERS[state].format(date=f'{day:%Y-%m-%d}')}\n\n"
            f"Open it in the vendor register of {organization.name}: {_link(access)}\n\n"
            "You get this message because you answer for this access, or because nobody does and "
            "you are an administrator of the organization.\n"
        )
        subject = SUBJECTS[state].format(what=what, date=f"{day:%Y-%m-%d}")
        message = EmailMessage(
            subject=f"{settings.PLATFORM_NAME}: {subject}"[:200],
            body=body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            to=to,
        )
        try:
            message.send()
        except Exception:  # the relay is down: try again at the next check
            logger.exception("Vendor reminder for access %s could not be sent", access.pk)
            return ""
    access.reminders = {**(access.reminders or {}), tag: now.isoformat()}
    access.save(update_fields=["reminders", "updated_at"])
    record(
        "vendors.reminder",
        organization=organization,
        target=access,
        state=state,
        date=day.isoformat(),
        emailed=len(to) if emailed else 0,
    )
    return "emailed" if emailed else "noted"


def last_reminder(access: VendorAccess) -> tuple[str, date, str] | None:
    """The latest reminder: its state, the date it was about and when it went out."""
    latest = None
    for tag, sent in (access.reminders or {}).items():
        state, _, day = tag.partition(":")
        if latest is None or sent > latest[2]:
            latest = (state, date.fromisoformat(day), sent)
    return latest


# --- The daily check ---------------------------------------------------------------------------


def check_all(now=None) -> dict[str, int]:
    """Every organization with a vendor access: its findings, its chains and its reminders."""
    now = now or timezone.now()
    on = timezone.localdate(now)
    totals = {"organizations": 0, "opened": 0, "reopened": 0, "resolved": 0, "reminders": 0}
    organizations = Organization.objects.filter(vendor_accesses__isnull=False).distinct()
    for organization in organizations:
        totals["organizations"] += 1
        counts = refresh(organization, when=now)
        for outcome in ("opened", "reopened", "resolved"):
            totals[outcome] += counts[outcome]
        active = VendorAccess.objects.filter(
            organization=organization, status=VendorAccess.Status.ACTIVE
        ).select_related("vendor", "owner", "organization")
        for access in active:
            if remind(access, on=on, now=now):
                totals["reminders"] += 1
    return totals
