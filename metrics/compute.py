"""Impact metrics (impact.md, section 8).

Success is measured as time to remediation per exposed service, not as notices sent.
Public statistics are opt-in per organization and suppress any cell with fewer than
``PUBLIC_STATS_MIN_GROUP_SIZE`` findings or fewer than ``PUBLIC_STATS_MIN_ORGANIZATIONS``
organizations, so no single organization can be singled out. Decoys never count. They are
published as a monthly snapshot that covers the previous month and stays frozen until the next.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, date, datetime, time, timedelta
from statistics import median

from django.conf import settings
from django.db import IntegrityError, transaction
from django.utils import timezone

from knowledge.registry import get_knowledge_base
from notices.models import Notice
from remediation.models import Finding

DAY = 86_400


def _days(delta: timedelta) -> float:
    return delta.total_seconds() / DAY


def _rate_within(findings: list[Finding], days: int, now) -> float | None:
    eligible = [f for f in findings if f.first_seen <= now - timedelta(days=days)]
    if not eligible:
        return None
    fixed = [
        f
        for f in eligible
        if f.status == Finding.Status.RESOLVED
        and f.resolved_at is not None
        and _days(f.resolved_at - f.first_seen) <= days
    ]
    return round(len(fixed) / len(eligible), 3)


def _hours_since_listed(finding) -> float | None:
    """Hours to a proven fix of a flaw attackers use. CISA gives the day of a listing, not the
    hour, so the figure can be off by a day."""
    added = [cve["added"] for cve in finding.cves or [] if cve.get("own") and cve.get("added")]
    if not added or finding.verified_fixed_at is None:
        return None
    listed = datetime.combine(date.fromisoformat(min(added)), time(), tzinfo=UTC)
    start = max(finding.first_seen, listed)
    return max((finding.verified_fixed_at - start).total_seconds() / 3600, 0)


def organization_summary(organization) -> dict:
    """Remediation figures for one organization. A fix and an accepted risk are counted apart:
    accepting a risk is a decision to live with it, never a remediation."""
    from remediation import sla
    from remediation.models import RiskAcceptance

    now = timezone.now()
    findings = list(
        Finding.objects.filter(organization=organization, asset__is_decoy=False).only(
            "status", "priority", "first_seen", "resolved_at", "due_at", "verified_fixed_at", "cves"
        )
    )
    resolved = [f for f in findings if f.status == Finding.Status.RESOLVED and f.resolved_at]
    ttr = [_days(f.resolved_at - f.first_seen) for f in resolved]
    listed = [hours for hours in (_hours_since_listed(f) for f in resolved) if hours is not None]
    judged = [met for met in (sla.met(f) for f in resolved) if met is not None]
    acceptances = RiskAcceptance.objects.filter(
        finding__organization=organization,
        finding__asset__is_decoy=False,
        decided_at__isnull=False,
        status__in=[
            RiskAcceptance.Status.APPROVED,
            RiskAcceptance.Status.EXPIRED,
            RiskAcceptance.Status.ENDED,
        ],
    ).select_related("finding")
    first_acceptance = {}
    for acceptance in acceptances:
        known = first_acceptance.get(acceptance.finding_id)
        if acceptance.decided_by_id and (known is None or acceptance.decided_at < known.decided_at):
            first_acceptance[acceptance.finding_id] = acceptance
    tta = [_days(a.decided_at - a.finding.first_seen) for a in first_acceptance.values()]
    by_priority = defaultdict(int)
    for finding in findings:
        if finding.status in Finding.ACTIVE_STATUSES:
            by_priority[finding.priority] += 1

    channels = []
    sent = Notice.objects.filter(organization=organization, sent_at__isnull=False)
    for value, label in Notice.ContactSource.choices:
        notices = [n for n in sent if n.contact_source == value]
        if notices:
            channels.append(
                {
                    "source": label,
                    "sent": len(notices),
                    "acknowledged": sum(1 for n in notices if n.acknowledged_at),
                    "remediated": sum(1 for n in notices if n.outcome == Notice.Outcome.REMEDIATED),
                }
            )
    return {
        "open_by_priority": [
            (value, label, by_priority.get(value, 0)) for value, label in Finding.Priority.choices
        ],
        "open": sum(by_priority.values()),
        "overdue": sum(
            1
            for f in findings
            if f.status in Finding.ACTIVE_STATUSES and f.due_at is not None and f.due_at <= now
        ),
        "resolved": len(resolved),
        "median_days_to_remediate": round(median(ttr), 1) if ttr else None,
        # From CISA's listing (or from when we first saw it, if later) to a retest that proved it.
        "median_hours_listed_to_verified": round(median(listed)) if listed else None,
        "listed_and_verified": len(listed),
        "fixed_within_target": round(sum(judged) / len(judged), 3) if judged else None,
        "accepted": sum(1 for f in findings if f.status == Finding.Status.ACCEPTED),
        "median_days_to_accept": round(median(tta), 1) if tta else None,
        "remediated_within_30_days": _rate_within(findings, 30, now),
        "remediated_within_90_days": _rate_within(findings, 90, now),
        "notice_channels": channels,
    }


def public_statistics(as_of=None) -> dict:
    """Aggregate figures; with *as_of*, the state of every finding at that moment."""
    min_findings = settings.PUBLIC_STATS_MIN_GROUP_SIZE
    min_orgs = settings.PUBLIC_STATS_MIN_ORGANIZATIONS
    categories = {fp.id: fp.category for fp in get_knowledge_base().all()}
    cells: dict[tuple, dict] = defaultdict(
        lambda: {"open": 0, "resolved": 0, "ttr": [], "orgs": set()}
    )
    # Public statistics describe exposed services. Findings opened by surface monitoring (a new
    # host, an expiring certificate) are about one organization's own changes, so they stay out.
    findings = (
        Finding.objects.filter(
            organization__contribute_to_public_statistics=True, asset__is_decoy=False
        )
        .exclude(fingerprint_id__startswith="change:")
        .select_related("organization")
    )
    if as_of is not None:
        findings = findings.filter(first_seen__lt=as_of)
    for finding in findings:
        org = finding.organization
        key = (org.country or "--", org.sector, categories.get(finding.fingerprint_id, "other"))
        resolved = finding.status == Finding.Status.RESOLVED and finding.resolved_at is not None
        resolved_later = resolved and as_of is not None and finding.resolved_at >= as_of
        if finding.status in Finding.ACTIVE_STATUSES or resolved_later:
            state = "open"
        elif resolved:
            state = "resolved"
        else:
            continue  # accepted risks are not counted
        cell = cells[key]
        cell["orgs"].add(org.pk)
        cell[state] += 1
        if state == "resolved":
            cell["ttr"].append(_days(finding.resolved_at - finding.first_seen))

    rows, suppressed = [], 0
    for (country, sector, category), cell in sorted(cells.items()):
        if cell["open"] + cell["resolved"] < min_findings or len(cell["orgs"]) < min_orgs:
            suppressed += 1
            continue
        rows.append(
            {
                "country": country,
                "sector": sector,
                "category": category,
                "open": cell["open"],
                "resolved": cell["resolved"],
                "median_days_to_remediate": round(median(cell["ttr"]), 1) if cell["ttr"] else None,
            }
        )
    contributors = len({pk for cell in cells.values() for pk in cell["orgs"]})
    period = (as_of - timedelta(days=1)) if as_of is not None else timezone.now()
    return {
        "period": period.strftime("%Y-%m"),
        "min_findings_per_cell": min_findings,
        "min_organizations_per_cell": min_orgs,
        "contributing_organizations": contributors if contributors >= min_orgs else None,
        "rows": rows,
        "suppressed_cells": suppressed,
        "license": "CC BY 4.0",
    }


def published_statistics() -> dict:
    """The current monthly snapshot: last month's figures, frozen until next month.

    Created at the first request of a month. The figures describe each finding as it stood when
    the month began, so they do not depend on when that first request arrives.
    """
    from .models import PublicSnapshot

    now = timezone.now()
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    period = (month_start - timedelta(days=1)).strftime("%Y-%m")
    snapshot = PublicSnapshot.objects.filter(period=period).first()
    if snapshot is None:
        data = public_statistics(as_of=month_start)
        try:
            with transaction.atomic():
                snapshot = PublicSnapshot.objects.create(period=period, data=data)
        except IntegrityError:  # another request published it first
            snapshot = PublicSnapshot.objects.get(period=period)
    return {**snapshot.data, "published_at": snapshot.created_at.strftime("%Y-%m-%d")}
