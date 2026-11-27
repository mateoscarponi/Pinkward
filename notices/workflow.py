"""Notice lifecycle: draft → pending approval → approved → sent → acknowledged → closed.

Rules (decisions D5.2, D5.3 and D10.1):
* only findings of the sending organization can be included;
* the body is rendered from a fixed template, with an optional short note: no free-form text
  that could turn the platform into a phishing tool;
* an administrator other than the author must approve before anything is sent;
* sending is rate limited per organization and per recipient, and every step is audited.
"""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.mail import EmailMessage
from django.db import transaction
from django.template.loader import render_to_string
from django.utils import timezone

from core import ratelimit
from core.audit import record
from knowledge.registry import get_knowledge_base
from remediation.models import Finding

from .models import Notice

TLP_MEANING = {
    "TLP:CLEAR": "it may be shared without restriction.",
    "TLP:GREEN": "share it only within your community, not on public channels.",
    "TLP:AMBER": "share it only within your organization and with clients who need to know.",
    "TLP:AMBER+STRICT": "share it only within your organization.",
    "TLP:RED": "it is for you only; do not share it further.",
}
SOURCE_LABEL = {
    "shadowserver": "public scan reports delivered to network owners",
    "inventory": "the asset inventory of the reporting organization",
    "shodan": "internet search-engine records",
}


def _require(notice: Notice, *statuses: str) -> None:
    if notice.status not in statuses:
        raise ValidationError(f"This action is not possible while the notice is {notice.status}.")


def render(notice: Notice) -> None:
    knowledge = get_knowledge_base()
    findings = list(notice.findings.select_related("asset").order_by("-priority_rank"))
    items = []
    for finding in findings:
        fingerprint = knowledge.get(finding.fingerprint_id)
        steps = list(finding.steps.all()[:3])
        items.append(
            {
                "title": finding.title,
                "endpoint": finding.asset.endpoint,
                "first_seen": finding.first_seen.date().isoformat(),
                "last_seen": finding.last_seen.date().isoformat(),
                "summary": fingerprint.summary if fingerprint else "",
                "steps": [step.title for step in steps],
            }
        )
    sources = sorted({SOURCE_LABEL.get(f.asset.last_source, "public data") for f in findings})
    context = {
        "notice": notice,
        "sender": notice.organization,
        "items": items,
        "sources": " and ".join(sources) or "public data",
        "tlp_meaning": TLP_MEANING[notice.tlp],
        "platform_url": settings.PLATFORM_URL,
    }
    count = len(items)
    notice.subject = (
        f"[{notice.tlp}] Exposure notice {notice.reference}: "
        f"{count} service{'s' if count != 1 else ''} reachable from the internet"
    )[:200]
    notice.body = render_to_string("notices/email/notice.txt", context)


@transaction.atomic
def create_draft(
    organization,
    *,
    findings,
    recipient_email: str,
    contact_source: str,
    contact_detail: str = "",
    tlp: str = Notice.Tlp.AMBER_STRICT,
    note: str = "",
    user,
    request=None,
) -> Notice:
    findings = list(findings)
    if not findings:
        raise ValidationError("Select at least one finding.")
    if any(f.organization_id != organization.pk for f in findings):
        raise PermissionDenied
    if any(f.status not in Finding.ACTIVE_STATUSES or f.asset.is_decoy for f in findings):
        raise ValidationError("Only open findings on real (non-decoy) assets can be notified.")
    notice = Notice.objects.create(
        organization=organization,
        recipient_email=recipient_email.strip().lower(),
        contact_source=contact_source,
        contact_detail=contact_detail.strip()[:255],
        tlp=tlp,
        note=note.strip()[:1000],
        created_by=user,
    )
    notice.findings.set(findings)
    render(notice)
    notice.save(update_fields=["subject", "body"])
    record(
        "notice.drafted",
        request=request,
        actor=user,
        organization=organization,
        target=notice,
        findings=len(findings),
        contact_source=contact_source,
    )
    return notice


def submit(notice: Notice, *, user, request=None) -> None:
    _require(notice, Notice.Status.DRAFT)
    notice.status = Notice.Status.PENDING
    notice.submitted_at = timezone.now()
    notice.save(update_fields=["status", "submitted_at"])
    record(
        "notice.submitted",
        request=request,
        actor=user,
        organization=notice.organization,
        target=notice,
    )


def approve(notice: Notice, *, approver, request=None) -> None:
    _require(notice, Notice.Status.PENDING)
    if notice.created_by_id == approver.pk:
        raise PermissionDenied("The author of a notice cannot approve it.")
    notice.status = Notice.Status.APPROVED
    notice.approved_by = approver
    notice.approved_at = timezone.now()
    notice.save(update_fields=["status", "approved_by", "approved_at"])
    record(
        "notice.approved",
        request=request,
        actor=approver,
        organization=notice.organization,
        target=notice,
    )


def reject(notice: Notice, *, reviewer, request=None) -> None:
    _require(notice, Notice.Status.PENDING)
    notice.status = Notice.Status.DRAFT
    notice.save(update_fields=["status"])
    record(
        "notice.rejected",
        request=request,
        actor=reviewer,
        organization=notice.organization,
        target=notice,
    )


def send(notice: Notice, *, user, request=None) -> None:
    _require(notice, Notice.Status.APPROVED)
    org_ok = ratelimit.hit(
        f"notice-org:{notice.organization_id}",
        limit=settings.NOTICE_DAILY_LIMIT_PER_ORG,
        window_seconds=86_400,
    )
    recipient_ok = ratelimit.hit(
        f"notice-recipient:{notice.recipient_email}",
        limit=settings.NOTICE_DAILY_LIMIT_PER_RECIPIENT,
        window_seconds=86_400,
    )
    if not (org_ok and recipient_ok):
        raise ValidationError("Daily sending limit reached; try again tomorrow.")
    render(notice)  # findings may have changed since approval; content stays template-bound
    message = EmailMessage(
        subject=notice.subject,
        body=notice.body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[notice.recipient_email],
        reply_to=[settings.NOTICE_REPLY_TO] if settings.NOTICE_REPLY_TO else None,
        headers={"X-Exposure-Notice": notice.reference},
    )
    message.send(fail_silently=False)
    notice.status = Notice.Status.SENT
    notice.sent_at = timezone.now()
    notice.save(update_fields=["status", "sent_at", "subject", "body"])
    record(
        "notice.sent", request=request, actor=user, organization=notice.organization, target=notice
    )


def acknowledge(notice: Notice, *, user, request=None) -> None:
    _require(notice, Notice.Status.SENT)
    notice.status = Notice.Status.ACKNOWLEDGED
    notice.acknowledged_at = timezone.now()
    notice.save(update_fields=["status", "acknowledged_at"])
    record(
        "notice.acknowledged",
        request=request,
        actor=user,
        organization=notice.organization,
        target=notice,
    )


def cancel(notice: Notice, *, user, request=None) -> None:
    _require(notice, Notice.Status.DRAFT, Notice.Status.PENDING, Notice.Status.APPROVED)
    notice.status = Notice.Status.CLOSED
    notice.outcome = Notice.Outcome.CANCELLED
    notice.closed_at = timezone.now()
    notice.save(update_fields=["status", "outcome", "closed_at"])
    record(
        "notice.cancelled",
        request=request,
        actor=user,
        organization=notice.organization,
        target=notice,
    )


def refresh_outcomes(organization=None) -> int:
    """Close notices whose findings are all resolved, or that expired without a fix."""
    notices = Notice.objects.filter(status__in=Notice.OPEN_STATUSES).prefetch_related("findings")
    if organization is not None:
        notices = notices.filter(organization=organization)
    expiry = timezone.now() - timedelta(days=settings.NOTICE_EXPIRY_DAYS)
    closed = 0
    for notice in notices:
        findings = list(notice.findings.all())
        if findings and all(f.status == Finding.Status.RESOLVED for f in findings):
            notice.outcome = Notice.Outcome.REMEDIATED
            notice.closed_at = max(f.resolved_at for f in findings)
        elif notice.sent_at and notice.sent_at < expiry:
            notice.outcome = Notice.Outcome.EXPIRED
            notice.closed_at = timezone.now()
        else:
            continue
        notice.status = Notice.Status.CLOSED
        notice.save(update_fields=["status", "outcome", "closed_at"])
        closed += 1
    return closed
