"""Response deadlines (SLA) per priority, set by each organization.

A finding's deadline is the start of its current open period (when it was first seen, or when it
was last reopened) plus the organization's target for its priority. A higher priority found later
can therefore be due earlier; a reprioritisation moves the deadline at once.

States, for findings still open or reported fixed:

* **within**: more than a quarter of the time is left (and at least a day);
* **due soon**: the last quarter, or the last day;
* **overdue**: the deadline passed;
* **none**: the priority has no deadline (Monitor, unless the organization sets one).

Accepted findings have no running deadline: their acceptance has its own expiry date.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

WITHIN, DUE_SOON, OVERDUE, NONE, PAUSED, CLOSED = (
    "within",
    "due_soon",
    "overdue",
    "none",
    "paused",
    "closed",
)
LABELS = {
    WITHIN: "Within target",
    DUE_SOON: "Due soon",
    OVERDUE: "Overdue",
    NONE: "No deadline",
    PAUSED: "Risk accepted",
    CLOSED: "Closed",
}
BADGES = {
    WITHIN: "ok",
    DUE_SOON: "warn",
    OVERDUE: "fail",
    NONE: "neutral",
    PAUSED: "neutral",
    CLOSED: "neutral",
}
DUE_SOON_SHARE = 0.25
DUE_SOON_MINIMUM = timedelta(days=1)


def targets_for(organization) -> dict[str, int | None]:
    from .models import ResponseTargets

    targets = ResponseTargets.objects.filter(organization=organization).first()
    return targets.days() if targets else dict(ResponseTargets.DEFAULTS)


def start_of(finding):
    return finding.opened_at or finding.first_seen


def deadline(finding, targets: dict[str, int | None] | None = None):
    targets = targets if targets is not None else targets_for(finding.organization)
    days = targets.get(finding.priority)
    start = start_of(finding)
    if days is None or start is None:
        return None
    return start + timedelta(days=days)


def refresh(finding, targets: dict[str, int | None] | None = None) -> None:
    """Recompute the deadline of an open finding (in place). Closed ones keep theirs, so a fix
    can still be judged against the deadline it had."""
    from .models import Finding

    if finding.status in Finding.ACTIVE_STATUSES:
        finding.due_at = deadline(finding, targets)
        if finding.overdue_since and (finding.due_at is None or finding.due_at > timezone.now()):
            finding.overdue_since = None  # a later deadline: act again if it is missed


def state(finding, now=None) -> str:
    from .models import Finding

    if finding.status == Finding.Status.ACCEPTED:
        return PAUSED
    if finding.status not in Finding.ACTIVE_STATUSES:
        return CLOSED
    if finding.due_at is None:
        return NONE
    now = now or timezone.now()
    if now >= finding.due_at:
        return OVERDUE
    window = finding.due_at - start_of(finding)
    if finding.due_at - now <= max(window * DUE_SOON_SHARE, DUE_SOON_MINIMUM):
        return DUE_SOON
    return WITHIN


def describe(finding, now=None) -> dict:
    """What the pages show: the state, its label and badge, and the time left or past."""
    now = now or timezone.now()
    current = state(finding, now)
    text = LABELS[current]
    if current in (WITHIN, DUE_SOON):
        days = (finding.due_at.date() - now.date()).days
        text = f"Due {finding.due_at:%Y-%m-%d}" + (
            " (today)" if days <= 0 else f" ({days} day{'s' if days != 1 else ''} left)"
        )
    elif current == OVERDUE:
        days = (now.date() - finding.due_at.date()).days
        text = f"Overdue since {finding.due_at:%Y-%m-%d}" + (
            f" ({days} day{'s' if days != 1 else ''})" if days else ""
        )
    return {"state": current, "label": LABELS[current], "badge": BADGES[current], "text": text}


def met(finding) -> bool | None:
    """For a fixed finding: was it fixed by its deadline? None when it had none."""
    if finding.resolved_at is None or finding.due_at is None:
        return None
    return finding.resolved_at <= finding.due_at
