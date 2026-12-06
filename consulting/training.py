"""Training data for consultants (ADR 0019): a score history for the training organizations, and
the grants that let the local consultant account in.

The history is made up, week by week, from the training organization's own numbers today: the
logistics company improved its settings while its problems went down; the water utility slipped
as new problems appeared. Each recorded day follows the score's own formula.
"""

from __future__ import annotations

from datetime import timedelta

from orgs.models import Organization
from reports.models import ScoreSnapshot
from reports.services import PENALTY, WEIGHTS
from reports.services import score as current_score

from . import services
from .models import Grant, today

WEEKS = 12


def _overall(parts: dict) -> int:
    available = {key: value for key, value in parts.items() if value is not None}
    total = sum(WEIGHTS[key] for key in available)
    return round(sum(WEIGHTS[key] * value for key, value in available.items()) / total)


def _slipping(organization) -> bool:
    return organization.sector == Organization.Sector.WATER


def record_training_scores(organization, *, weeks: int = WEEKS) -> int:
    """One score a week for the last ``weeks`` weeks, on days without one. Once: nothing is
    added when the organization already has a score older than 30 days. Returns how many."""
    on = today()
    if ScoreSnapshot.objects.filter(
        organization=organization, day__lt=on - timedelta(days=30)
    ).exists():
        return 0
    now = current_score(organization)
    counts, parts_now = now["open_findings"], now["parts"]
    made = 0
    for week in range(weeks, 0, -1):
        day = on - timedelta(weeks=week)
        if ScoreSnapshot.objects.filter(organization=organization, day=day).exists():
            continue
        posture = parts_now["posture"]
        if _slipping(organization):  # fewer problems then
            past = {
                **counts,
                "immediate": max(0, counts["immediate"] - (1 if week >= 9 else 0)),
                "urgent": max(0, counts["urgent"] - week // 4),
            }
        else:  # more problems then, and weaker settings
            past = {
                **counts,
                "immediate": counts["immediate"] + week // 4,
                "urgent": counts["urgent"] + week // 3,
                "planned": counts["planned"] + week // 2,
            }
            posture = None if posture is None else max(0, posture - 2 * week)
        exposure = max(0, 100 - sum(PENALTY[key] * past.get(key, 0) for key in PENALTY))
        parts = {"exposure": exposure, "posture": posture, "detection": parts_now["detection"]}
        ScoreSnapshot.objects.create(
            organization=organization,
            day=day,
            score=_overall(parts),
            exposure_score=exposure,
            posture_score=posture,
            detection_score=parts_now["detection"],
            open_findings=past,
        )
        made += 1
    return made


def record_training_grants(user, organizations, *, granted_by) -> int:
    """Let the local consultant into each training organization, once (even after it ended).
    Each grant is in that organization's activity record, by ``granted_by``."""
    consultant = user.consultant
    made = 0
    for organization in organizations:
        if Grant.objects.filter(organization=organization, consultant=consultant).exists():
            continue
        slipping = _slipping(organization)
        services.grant_access(
            organization,
            consultant=consultant,
            level=Grant.Level.VIEWER if slipping else Grant.Level.ANALYST,
            purpose=(
                "Quarterly summary for the board"
                if slipping
                else "Monthly review of what is exposed, and follow-up of the fixes"
            ),
            ends_on=today() + timedelta(days=10 if slipping else 60),
            by=granted_by,
        )
        made += 1
    return made
