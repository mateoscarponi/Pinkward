"""What happened to each fix (R32): did it hold, was it checked again, did the problem return.

A finding is one row for the life of a problem, so a second fix would erase the first. Here each
fix keeps its own row, written every time a finding is saved with a new state.
"""

from __future__ import annotations

import logging
from datetime import timedelta

from django.core.exceptions import ValidationError
from django.db.models import Q
from django.utils import timezone

from core.audit import record
from inventory.models import visible

from .models import Finding, Fix

RECHECK_AFTER = timedelta(days=30)
# A fix proven by a silent port rests on less than an answer: a service too busy to accept
# connections is silent too, for a while. It is tested again the next day.
RECHECK_SILENCE_AFTER = timedelta(days=1)
TRY_AGAIN = timedelta(days=1)
GIVE_UP_AFTER = timedelta(days=37)  # a week of tries without a clear answer
logger = logging.getLogger(__name__)


def follow(finding: Finding) -> None:
    """Bring the fixes of ``finding`` in line with its state."""
    current = finding.fixes.filter(came_back_at__isnull=True)
    if finding.status != Finding.Status.RESOLVED or finding.resolved_at is None:
        current.update(came_back_at=finding.opened_at or timezone.now(), recheck_due_at=None)
        return
    proven = finding.verified_fixed_at is not None
    fix = current.first() or Fix(finding=finding, fixed_at=finding.resolved_at)
    if fix.pk and fix.proven == proven:
        return
    fix.proven = proven
    if proven and "run" in finding.verification and not finding.organization.is_training:
        # What monitoring or a cloud check proved is looked at again every day by itself.
        silent = bool(finding.verification.get("witness"))
        fix.recheck_due_at = finding.resolved_at + (
            RECHECK_SILENCE_AFTER if silent else RECHECK_AFTER
        )
    fix.save()


def run_due_rechecks(now=None) -> dict[str, int]:
    """Test once more, a month later, the fixes a retest proved: same rules, same limits."""
    from validation import engine

    now = now or timezone.now()
    counts = {"rechecked": 0, "came_back": 0}
    due = Fix.objects.filter(
        Q(came_back_at__isnull=True), visible("finding__asset__", now), recheck_due_at__lte=now
    ).select_related("finding__asset__scope", "finding__organization")
    for fix in due:
        finding = fix.finding
        try:
            _, result = engine.retest(finding, user=None)
        except ValidationError as exc:  # outside the signed hours, or no longer allowed
            result, note = None, " ".join(exc.messages)
        else:
            note = result.label
        if result is engine.RetestResult.FIXED:
            fix.rechecked_at, fix.recheck_due_at = now, None
            counts["rechecked"] += 1
        elif result is engine.RetestResult.PRESENT:
            counts["came_back"] += 1
            continue  # saving the finding closed this fix
        elif now - fix.fixed_at > GIVE_UP_AFTER:
            fix.recheck_due_at = None  # the page says it was never checked again
        else:
            fix.recheck_due_at = now + TRY_AGAIN
        fix.save(update_fields=["rechecked_at", "recheck_due_at"])
        if fix.recheck_due_at is None:
            record(
                "finding.fix_checked_again",
                organization=finding.organization,
                target=finding,
                result=note[:300],
            )
    return counts
