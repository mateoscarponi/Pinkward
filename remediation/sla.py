"""Response deadlines (SLA) per priority, set by each organization.

A finding's deadline is the start of its current open period (when it was first seen, or when it
was last reopened) plus the organization's target for its priority. A higher priority found later
can therefore be due earlier; a reprioritisation moves the deadline at once.

States, for findings still open or reported fixed:

* **within**: more than a quarter of the time is left (and at least a day);
* **due soon**: the last quarter, or the last day;
* **overdue**: the deadline passed;
* **none**: the priority has no deadline (Monitor, unless the organization sets one).

An organization may also follow the timelines of CISA's BOD 26-04 for problems with a known flaw,
and give itself 24, 48 or 72 hours for what is open to the internet and attackers already use
(``basis`` says which rule set the deadline, and why).

Accepted findings have no running deadline: their acceptance has its own expiry date.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from django.utils import timezone

from knowledge.deadlines import Row, get_table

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


class Targets(dict):
    """Days by priority, with the two optional rules of the organization."""

    def __init__(self, days, *, profile: str = "own", hours: int | None = None):
        super().__init__(days)
        self.profile = profile
        self.hours = hours


@dataclass(frozen=True)
class Basis:
    """Which rule set a finding's deadline."""

    rule: str  # "priority", "bod-26-04" or "hours"
    due: datetime | None
    start: datetime
    row: Row | None = None  # of the table, for BOD 26-04
    cve: str = ""  # the flaw that decides
    assumed: tuple[str, ...] = ()  # facts nobody published, taken as CISA takes them
    listed: bool = False  # the clock starts when CISA listed the flaw, after we first saw this
    hours: int | None = None


def targets_for(organization) -> Targets:
    from .models import ResponseTargets

    targets = ResponseTargets.objects.filter(organization=organization).first()
    return targets.days() if targets else Targets(ResponseTargets.DEFAULTS)


def start_of(finding):
    return finding.opened_at or finding.first_seen


def _own(finding) -> list[dict]:
    """The flaws that are this service's own, as far as anyone can tell."""
    return [cve for cve in finding.cves or [] if cve.get("own")]


def _clock(start: datetime, added: str) -> tuple[datetime, bool]:
    """From when we first saw it, or from CISA's listing when that came later: being told about
    a new danger today must not mean that you are already late."""
    if added:
        listed = datetime.combine(date.fromisoformat(added), time(), tzinfo=UTC)
        if listed > start:
            return listed, True
    return start, False


def _from_table(finding, start: datetime) -> Basis | None:
    """The row of BOD 26-04 that applies: the strictest among the finding's own flaws."""
    inputs = (finding.decision or {}).get("inputs") or {}
    found = []
    for cve in _own(finding):
        assumed = []
        automatable, total = cve.get("automatable"), cve.get("total_impact")
        if automatable is None:
            # CISA takes "no" when nobody assessed the flaw; for one attackers use, what we know
            # of this kind of service is a better guess.
            automatable = bool(cve.get("kev") and inputs.get("automatable"))
            assumed.append("whether it can be automated")
        if total is None:
            total = True
            assumed.append("that it gives full control")
        row = get_table().row(
            exposed=inputs.get("exposure") == "open",
            kev=bool(cve.get("kev")),
            automatable=automatable,
            total_impact=total,
        )
        clock, listed = _clock(start, cve.get("added", ""))
        due = clock + timedelta(days=row.days) if row.days else None
        found.append(Basis("bod-26-04", due, clock, row, cve["id"], tuple(assumed), listed))
    never = datetime.max.replace(tzinfo=UTC)
    return min(
        found, key=lambda b: (b.due or never, not b.row.triage, b.row.row, b.cve), default=None
    )


def basis(finding, targets: Targets | dict | None = None) -> Basis | None:
    targets = targets if targets is not None else targets_for(finding.organization)
    start = start_of(finding)
    if start is None:
        return None
    days = targets.get(finding.priority)
    result = Basis("priority", start + timedelta(days=days) if days else None, start)
    if getattr(targets, "profile", "own") == "bod-26-04":
        result = _from_table(finding, start) or result
    hours = getattr(targets, "hours", None)
    inputs = (finding.decision or {}).get("inputs") or {}
    if hours and inputs.get("exposure") == "open" and inputs.get("exploitation") == "active":
        added = [cve["added"] for cve in _own(finding) if cve.get("added")]
        clock, listed = _clock(start, min(added, default=""))
        due = clock + timedelta(hours=hours)
        if result.due is None or due < result.due:
            return Basis("hours", due, clock, row=result.row, listed=listed, hours=hours)
    return result


def deadline(finding, targets: Targets | dict | None = None):
    found = basis(finding, targets)
    return found.due if found else None


def needs_triage(finding, targets: Targets | dict | None = None) -> bool:
    """Whether to look for signs of an intrusion before the patch wipes them out: CISA asks for
    it for some flaws, and the table of BOD 26-04 for the worst rows."""
    if any(cve.get("triage") for cve in _own(finding)):
        return True
    found = basis(finding, targets)
    return bool(found and found.row and found.row.triage)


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
    window = max(finding.due_at - start_of(finding), timedelta())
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
