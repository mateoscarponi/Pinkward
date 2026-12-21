"""Grants, their end, and the consultant's portfolio (ADR 0019).

Every change to a grant is written to the activity record of the organization it opens, never to
another one. The portfolio reads each organization through its own grant, with the same queries
as that organization's own pages, one organization at a time.
"""

from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from accounts import second_step
from core.audit import record

from .models import Consultant, Grant, today

# The score line and the share of fixes made on time look this far back.
PORTFOLIO_DAYS = 90
# The score change compares today with the score recorded this many days ago.
TREND_DAYS = 30

END_ACTIONS = {
    Grant.EndReason.REVOKED: "consulting.access_revoked",
    Grant.EndReason.EXPIRED: "consulting.access_expired",
    Grant.EndReason.CLOSED: "consulting.access_closed",
}


def max_days() -> int:
    return settings.CONSULTANT_GRANT_MAX_DAYS


def find_consultant(value: str) -> Consultant | None:
    """An active consultant by exact username or e-mail address (case ignored), or None."""
    value = (value or "").strip()
    if not value:
        return None
    users = get_user_model().objects.filter(is_active=True, consultant__is_active=True)
    found = list(users.filter(Q(username__iexact=value) | Q(email__iexact=value))[:2])
    if len(found) != 1:  # none, or an e-mail address two accounts share
        return None
    return found[0].consultant


def consultant_for(user) -> Consultant | None:
    """The active consultant profile of ``user``, or None."""
    if user is None or not user.is_authenticated or not user.is_active:
        return None
    return Consultant.objects.filter(user=user, is_active=True).first()


def active_grants(user, on=None):
    return (
        Grant.objects.active(on)
        .filter(consultant__user=user)
        .select_related("organization", "consultant__user")
        .order_by("organization__name")
    )


def _facts(grant: Grant) -> dict:
    return {
        "consultant": grant.consultant.user.username,
        "firm": grant.consultant.firm,
        "level": grant.level,
        "ends_on": grant.ends_on.isoformat(),
    }


def grant_access(
    organization, *, consultant: Consultant, level: str, purpose: str, ends_on, by, request=None
) -> Grant:
    with transaction.atomic():
        current = Grant.objects.open().filter(organization=organization, consultant=consultant)
        if current.filter(ends_on__gte=today()).exists():
            raise ValueError("This consultant already has an open grant here.")
        # A grant past its end date that the daily check has not closed yet is closed first.
        for lapsed in current:
            end_access(lapsed, reason=Grant.EndReason.EXPIRED)
        grant = Grant.objects.create(
            organization=organization,
            consultant=consultant,
            level=level,
            purpose=purpose,
            ends_on=ends_on,
            granted_by=by,
        )
        record(
            "consulting.access_granted",
            request=request,
            actor=by,
            organization=organization,
            target=grant,
            purpose=purpose,
            **_facts(grant),
        )
    return grant


def change_access(grant: Grant, *, level: str, purpose: str, ends_on, by, request=None) -> dict:
    """Change an open grant. Returns what changed, old and new, as recorded."""
    changes = {}
    for field, value in (("level", level), ("purpose", purpose), ("ends_on", ends_on)):
        old = getattr(grant, field)
        if old != value:
            changes[field] = [str(old), str(value)]
            setattr(grant, field, value)
    if not changes:
        return {}
    grant.save(update_fields=list(changes))
    record(
        "consulting.access_changed",
        request=request,
        actor=by,
        organization=grant.organization,
        target=grant,
        changes=changes,
        consultant=grant.consultant.user.username,
    )
    return changes


def end_access(grant: Grant, *, reason: str, by=None, note: str = "", request=None, now=None):
    """End an open grant now. Its consultant loses the organization at the next page."""
    grant.ended_at = now or timezone.now()
    grant.ended_by = by
    grant.end_reason = reason
    grant.end_note = (note or "").strip()[:300]
    grant.save(update_fields=["ended_at", "ended_by", "end_reason", "end_note"])
    record(
        END_ACTIONS[reason],
        request=request,
        actor=by,
        organization=grant.organization,
        target=grant,
        note=grant.end_note,
        **_facts(grant),
    )
    return grant


def close_consultant(consultant: Consultant, *, by=None, request=None, now=None) -> int:
    """End every open grant of a consultant whose account was closed, each in its organization's
    activity record. Returns how many."""
    ended = 0
    for grant in consultant.grants.open().select_related("organization", "consultant__user"):
        end_access(grant, reason=Grant.EndReason.CLOSED, by=by, request=request, now=now)
        ended += 1
    return ended


def close_lapsed(now=None) -> dict[str, int]:
    """The daily check: close grants past their end date, and those of closed accounts."""
    now = now or timezone.now()
    on = timezone.localdate(now)
    totals = {"expired": 0, "closed": 0}
    open_grants = Grant.objects.open().select_related("organization", "consultant__user")
    for grant in open_grants.filter(ends_on__lt=on):
        end_access(grant, reason=Grant.EndReason.EXPIRED, now=now)
        totals["expired"] += 1
    closed = Q(consultant__is_active=False) | Q(consultant__user__is_active=False)
    for grant in open_grants.filter(closed):
        end_access(grant, reason=Grant.EndReason.CLOSED, now=now)
        totals["closed"] += 1
    return totals


# --- Portfolio --------------------------------------------------------------------------------


def _score_then(history, day):
    """The latest recorded score on or before ``day``, or None."""
    earlier = [snapshot for snapshot in history if snapshot.day <= day]
    return earlier[-1] if earlier else None


def organization_row(grant: Grant, *, now=None) -> dict:
    """One organization of the portfolio, computed from that organization's data only."""
    from remediation import sla
    from remediation.models import Finding
    from remediation.views import deadline_counts, visible_findings
    from reports import services as reports

    now = now or timezone.now()
    on = timezone.localdate(now)
    organization = grant.organization
    findings = visible_findings(organization)
    active = findings.filter(status__in=Finding.ACTIVE_STATUSES)
    by_priority = dict(active.values_list("priority").annotate(n=Count("id")))
    fixed = (
        findings.filter(
            status=Finding.Status.RESOLVED,
            resolved_at__gte=now - timedelta(days=PORTFOLIO_DAYS),
            due_at__isnull=False,
        )
        .select_related(None)
        .only("resolved_at", "due_at")
    )
    judged = [sla.met(finding) for finding in fixed]
    on_time = sum(1 for met in judged if met)
    score = reports.score(organization)["score"]
    history = reports.history(organization, days=PORTFOLIO_DAYS)
    points = [snapshot.score for snapshot in history if snapshot.day < on] + [score]
    then = _score_then(history, on - timedelta(days=TREND_DAYS))
    deadlines = deadline_counts(organization, now)
    return {
        "grant": grant,
        "organization": organization,
        "priorities": [
            (value, label, by_priority.get(value, 0)) for value, label in Finding.Priority.choices
        ],
        "immediate": by_priority.get(Finding.Priority.IMMEDIATE, 0),
        "urgent": by_priority.get(Finding.Priority.URGENT, 0),
        "open": sum(by_priority.values()),
        "overdue": deadlines["overdue"],
        "due_soon": deadlines["due_soon"],
        "fixed": len(judged),
        "on_time": on_time,
        "on_time_percent": round(100 * on_time / len(judged)) if judged else None,
        "score": score,
        "score_then": then.score if then else None,
        "score_since": then.day if then else None,
        "score_change": score - then.score if then else None,
        "points": points,
        "sparkline": reports.sparkline(points, width=120, height=32) if len(points) > 1 else "",
        "days_left": grant.days_left(on),
        "ending_soon": grant.state(on) == "ending",
    }


SORTS = {
    # Most to do first: the most Immediate problems, then the most late, then the lowest score.
    "attention": lambda row: (
        -row["immediate"],
        -row["overdue"],
        -row["urgent"],
        row["score"],
        row["organization"].name,
    ),
    "score": lambda row: (row["score"], row["organization"].name),
    "late": lambda row: (-row["overdue"], -row["due_soon"], row["organization"].name),
    "name": lambda row: row["organization"].name.casefold(),
}


def portfolio(user, *, sort: str = "attention", now=None) -> list[dict]:
    """The organizations ``user`` advises through an active grant, compared side by side."""
    on = timezone.localdate(now) if now else today()
    rows = [
        organization_row(grant, now=now)
        for grant in active_grants(user, on)
        # One that asks for a second step this person lacks shows no number (ADR 0023).
        if not second_step.is_blocked(user, grant.organization)
    ]
    return sorted(rows, key=SORTS.get(sort, SORTS["attention"]))
