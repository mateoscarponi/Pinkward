"""What a program may know: counts, and how fast problems get fixed (ADR 0032).

A problem is watched from the day the organization joined, or from the day it was found if that
is later: what was fixed before joining is not the program's doing and is none of its business.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from django.conf import settings

from metrics.compute import DAY, time_to_fix
from remediation.models import Finding, RiskAcceptance
from remediation.views import visible_findings

# Totals are rounded, so that one more problem from one month to the next cannot be read off.
ROUND_TO = 5
COUNTS = ("found", "open", "fixed", "verified", "accepted", "came_back")
DECIDED = (
    RiskAcceptance.Status.APPROVED,
    RiskAcceptance.Status.EXPIRED,
    RiskAcceptance.Status.ENDED,
)


@dataclass(frozen=True)
class Watched:
    """One problem while the organization took part. ``days`` ends at the first fix, or when
    nobody watches it any more."""

    days: float
    was_fixed: bool
    state: str  # open, fixed or accepted, at the end of the period
    verified: bool
    came_back: bool


def _watch(finding: Finding, since: datetime, until: datetime) -> Watched | None:
    start = max(finding.first_seen, since)
    later = []
    for fix in finding.fixes.all():  # oldest first
        if fix.fixed_at >= until:
            break
        if fix.fixed_at > start:
            later.append(fix)
        elif fix.came_back_at is None or fix.came_back_at >= until:
            return None  # fixed before joining, and still fixed
        else:
            start = max(start, fix.came_back_at)
    agreed = [
        acceptance
        for acceptance in finding.acceptances.all()
        if acceptance.status in DECIDED
        and acceptance.decided_by_id
        and acceptance.decided_at
        and acceptance.decided_at < until
    ]
    last = later[-1] if later else None
    if last and (last.came_back_at is None or last.came_back_at >= until):
        state = "fixed"
    elif any(acceptance.status == RiskAcceptance.Status.APPROVED for acceptance in agreed):
        state = "accepted"
    else:
        state = "open"
    end = later[0].fixed_at if later else min([until, *(a.decided_at for a in agreed)])
    return Watched(
        days=max((end - start).total_seconds() / DAY, 0),
        was_fixed=bool(later),
        state=state,
        verified=state == "fixed" and last.proven,
        came_back=any(fix.came_back_at and fix.came_back_at < until for fix in later),
    )


def watched(organization, since: datetime, until: datetime) -> list[Watched]:
    """The problems of ``organization`` between two moments. Traps never count, and neither does
    anything outside what it still proves is its own."""
    findings = (
        visible_findings(organization)
        .filter(asset__is_decoy=False, first_seen__lt=until)
        .prefetch_related("fixes", "acceptances")
    )
    return [seen for finding in findings if (seen := _watch(finding, since, until))]


def measure(problems: list[Watched]) -> dict:
    return {
        "found": len(problems),
        "open": sum(problem.state == "open" for problem in problems),
        "fixed": sum(problem.state == "fixed" for problem in problems),
        "verified": sum(problem.verified for problem in problems),
        "accepted": sum(problem.state == "accepted" for problem in problems),
        "came_back": sum(problem.came_back for problem in problems),
        **time_to_fix([(problem.days, problem.was_fixed) for problem in problems]),
    }


def _rounded(count: int) -> int | str:
    """A few must not read as none."""
    if 0 < count < ROUND_TO:
        return f"under {ROUND_TO}"
    return ROUND_TO * round(count / ROUND_TO)


def totals(groups: list[list[Watched]]) -> dict:
    """The figures of a group of organizations, or nothing if it is below the threshold of the
    public statistics. An organization without a problem hides nobody, so it does not count."""
    groups = [problems for problems in groups if problems]
    everything = [problem for problems in groups for problem in problems]
    if (
        len(groups) < settings.PUBLIC_STATS_MIN_ORGANIZATIONS
        or len(everything) < settings.PUBLIC_STATS_MIN_GROUP_SIZE
    ):
        return {}
    result = measure(everything)
    half = result["half_fixed_in_days"]
    return {
        **{key: _rounded(result[key]) for key in COUNTS},
        "half_fixed_in_days": round(half) if half is not None else None,
        "fixed_by": {
            days: round(share, 2) if share is not None else None
            for days, share in result["fixed_by"].items()
        },
    }
