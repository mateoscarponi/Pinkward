"""Impact metrics (impact.md, section 8).

Success is measured as time to remediation per exposed service, not as notices sent.
Public statistics are opt-in per organization and suppress any cell with fewer than
``PUBLIC_STATS_MIN_GROUP_SIZE`` findings or fewer than ``PUBLIC_STATS_MIN_ORGANIZATIONS``
organizations, so no single organization can be singled out. Decoys never count.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from statistics import median

from django.conf import settings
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


def organization_summary(organization) -> dict:
    now = timezone.now()
    findings = list(
        Finding.objects.filter(organization=organization, asset__is_decoy=False).only(
            "status", "priority", "first_seen", "resolved_at"
        )
    )
    resolved = [f for f in findings if f.status == Finding.Status.RESOLVED and f.resolved_at]
    ttr = [_days(f.resolved_at - f.first_seen) for f in resolved]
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
        "resolved": len(resolved),
        "median_days_to_remediate": round(median(ttr), 1) if ttr else None,
        "remediated_within_30_days": _rate_within(findings, 30, now),
        "remediated_within_90_days": _rate_within(findings, 90, now),
        "notice_channels": channels,
    }


def public_statistics() -> dict:
    min_findings = settings.PUBLIC_STATS_MIN_GROUP_SIZE
    min_orgs = settings.PUBLIC_STATS_MIN_ORGANIZATIONS
    categories = {fp.id: fp.category for fp in get_knowledge_base().all()}
    cells: dict[tuple, dict] = defaultdict(
        lambda: {"open": 0, "resolved": 0, "ttr": [], "orgs": set()}
    )
    findings = Finding.objects.filter(
        organization__contribute_to_public_statistics=True, asset__is_decoy=False
    ).select_related("organization")
    for finding in findings:
        org = finding.organization
        key = (org.country or "--", org.sector, categories.get(finding.fingerprint_id, "other"))
        cell = cells[key]
        cell["orgs"].add(org.pk)
        if finding.status in Finding.ACTIVE_STATUSES:
            cell["open"] += 1
        elif finding.status == Finding.Status.RESOLVED and finding.resolved_at:
            cell["resolved"] += 1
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
    return {
        "period": timezone.now().strftime("%Y-%m"),
        "min_findings_per_cell": min_findings,
        "min_organizations_per_cell": min_orgs,
        "contributing_organizations": contributors if contributors >= min_orgs else None,
        "rows": rows,
        "suppressed_cells": suppressed,
        "license": "CC BY 4.0",
    }
