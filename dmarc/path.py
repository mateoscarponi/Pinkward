"""The guided path of one domain from p=none to p=reject (ADR 0012).

RFC 9989 (section 5.1) asks domain owners to publish p=none first, read the aggregate reports,
fix every legitimate stream of mail, and only then ask receivers to quarantine and to reject.
The path reads the current record from the posture check (ADR 0007) and the evidence from the
reports, and proposes the next record. It never changes DNS.

Testing mode (``t=y``, RFC 9989) and a ``pct`` under 100 (RFC 7489) count as one level lower,
because receivers then apply less than the policy names.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from django.utils import timezone

from inventory.models import Asset
from posture.models import CheckResult

from .models import MailDomain
from .senders import DECISION_SHARE, WINDOW_DAYS, Analysis

LEVELS = ("none", "quarantine", "reject")
MIN_DAYS = 14
MIN_REPORTERS = 2
STEPS = (
    (
        "publish",
        "Publish a DMARC record",
        "A text (TXT) record at _dmarc.{domain} that tells receivers what to do with mail that "
        "fails, and where to send their reports.",
    ),
    (
        "reports",
        "Ask for reports",
        "Receivers send a report about once a day to the address in the record's rua tag. "
        "Upload them here, or let your operator connect that mailbox.",
    ),
    (
        "fix",
        "Fix your own senders",
        "Every service that sends mail as {domain} must pass DMARC: signed with your domain "
        "(DKIM) or sent from an address your SPF record allows.",
    ),
    (
        "quarantine",
        "Move to quarantine",
        "Receivers put mail that fails into the spam folder.",
    ),
    ("reject", "Move to reject", "Receivers refuse mail that fails."),
    (
        "done",
        "Forged mail is refused",
        "Keep reading the reports: a new service that sends as you must pass before it starts.",
    ),
)
STEP_IDS = tuple(step[0] for step in STEPS)


@dataclass
class Step:
    id: str
    title: str
    text: str
    state: str  # done, current or todo


@dataclass
class Path:
    domain: str
    steps: list[Step]
    current: str
    record: str = ""
    proposed: str = ""
    level: str = ""
    checked_at: datetime | None = None
    blockers: list[str] = field(default_factory=list)

    @property
    def number(self) -> int:
        return STEP_IDS.index(self.current) + 1

    @property
    def title(self) -> str:
        return STEPS[STEP_IDS.index(self.current)][1]

    @property
    def enforced(self) -> bool:
        return self.level in ("quarantine", "reject")

    @property
    def ready(self) -> bool:
        return self.current in ("quarantine", "reject") and not self.blockers


def tags(record: str) -> list[tuple[str, str]]:
    """The tags of a DMARC record in their order, names in lower case, values as written."""
    found = []
    for part in record.split(";"):
        name, equals, value = part.strip().partition("=")
        if name.strip() and equals:
            found.append((name.strip().lower(), value.strip()))
    return found


def record_policy(record: str) -> dict:
    values = dict(tags(record))
    return {key: values[key].lower() for key in ("p", "t", "pct") if key in values}


def level(policy: dict) -> str:
    """What receivers apply: the policy, one level lower in testing mode or with a pct under 100.
    ``policy`` is a record's tags (p, t, pct) or the policy a report saw (p, testing, pct)."""
    name = str(policy.get("p") or "").lower()
    if name not in LEVELS:
        return "none"
    index = LEVELS.index(name)
    testing = str(policy.get("t") or policy.get("testing") or "").lower() == "y"
    try:
        partial = policy.get("pct") is not None and int(policy["pct"]) < 100
    except (TypeError, ValueError):
        partial = False
    if testing or partial:
        index = max(index - 1, 0)
    return LEVELS[index]


def proposed(record: str, new_level: str) -> str:
    """The record to publish next: the current one with ``p`` raised, without pct or t."""
    kept = [(name, value) for name, value in tags(record) if name not in ("v", "p", "pct", "t")]
    return "; ".join(["v=DMARC1", f"p={new_level}", *(f"{n}={v}" for n, v in kept)])


def first_record(domain: str) -> str:
    return f"v=DMARC1; p=none; rua=mailto:dmarc-reports@{domain}"


def posture_result(domain: MailDomain) -> CheckResult | None:
    return (
        CheckResult.objects.filter(
            organization=domain.organization,
            asset__kind=Asset.Kind.DOMAIN,
            asset__identifier=domain.name,
            check_id="dmarc",
        )
        .order_by("-checked_at")
        .first()
    )


def level_since(domain: MailDomain, current: str) -> datetime | None:
    """Since when the reports show ``current`` or higher without a break."""
    since = None
    for begin, policy in domain.reports.order_by("-begin").values_list("begin", "policy"):
        if LEVELS.index(level(policy or {})) < LEVELS.index(current):
            break
        since = begin
    return since


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def blockers(domain: MailDomain, analysis: Analysis, current_level: str, now) -> list[str]:
    """What must hold before the policy goes up one level, in words; empty when it is ready."""
    found = []
    if not analysis.reports:
        found.append(
            f"No report arrived in the last {WINDOW_DAYS} days: check that the rua address "
            "still receives them."
        )
    if analysis.coverage_days < MIN_DAYS:
        found.append(
            f"The reports cover {_plural(analysis.coverage_days, 'day')}: wait until they cover "
            f"at least {MIN_DAYS}."
        )
    if len(analysis.reporters) < MIN_REPORTERS:
        found.append(
            f"The reports come from {_plural(len(analysis.reporters), 'receiver')}: wait for at "
            f"least {MIN_REPORTERS}, so that no single report decides."
        )
    if analysis.failing:
        names = ", ".join(sender.label for sender in analysis.failing[:3])
        count = len(analysis.failing)
        found.append(
            f"{_plural(count, 'sender')} of yours {'fails' if count == 1 else 'fail'} DMARC "
            f"({names}). Fix {'it' if count == 1 else 'them'} first, or that mail will be "
            "blocked."
        )
    if analysis.undecided:
        found.append(
            f"{_plural(len(analysis.undecided), 'sender')} nobody recognized sent "
            f"{int(DECISION_SHARE * 100)} % or more of your mail: mark each one as yours or not "
            "yours."
        )
    if current_level == "quarantine":
        since = level_since(domain, "quarantine")
        days = int((now - since).total_seconds() // 86400) if since else 0
        if days < MIN_DAYS:
            found.append(
                f"The reports show quarantine for {_plural(days, 'day')}: wait for at least "
                f"{MIN_DAYS}."
            )
    return found


def build(
    domain: MailDomain,
    analysis: Analysis,
    *,
    result: CheckResult | None = None,
    now: datetime | None = None,
) -> Path:
    now = now or timezone.now()
    if result is None:
        result = posture_result(domain)
    record = str((result.evidence or {}).get("record", "")) if result is not None else ""
    path = Path(
        domain=domain.name,
        steps=[],
        current="publish",
        record=record,
        checked_at=result.checked_at if result is not None else None,
    )
    if result is None:
        path.blockers = [
            "The security settings checks have not read this domain's record yet: run them."
        ]
    elif not record:
        path.proposed = first_record(domain.name)
    else:
        path.level = level(record_policy(record))
        if "rua" not in dict(tags(record)):
            path.current = "reports"
            path.proposed = f"{record.rstrip('; ')}; rua=mailto:dmarc-reports@{domain.name}"
            path.blockers = ["The record has no rua address, so receivers send no reports."]
        elif analysis.last_report_at is None:
            path.current = "reports"
            path.blockers = [
                "No report has arrived yet. Receivers send them about once a day: upload them "
                "here when they come."
            ]
        elif path.level == "none":
            path.blockers = blockers(domain, analysis, "none", now)
            path.current = "fix" if path.blockers else "quarantine"
            path.proposed = proposed(record, "quarantine")
        elif path.level == "quarantine":
            path.current = "reject"
            path.blockers = blockers(domain, analysis, "quarantine", now)
            path.proposed = proposed(record, "reject")
        else:
            path.current = "done"
    position = STEP_IDS.index(path.current)
    finished = path.current == "done"
    for index, (step_id, title, text) in enumerate(STEPS):
        if index < position or finished:
            state = "done"
        elif index == position:
            state = "current"
        else:
            state = "todo"
        path.steps.append(Step(step_id, title, text.format(domain=domain.name), state))
    return path
