"""Keeping tickets in step with their findings (ADR 0015, sections 4 and 5).

Every minute the sync compares each finding with what its ticket was last told and queues at most
one message per ticket: create, update, close, reopen or comment. The message is written when it
is sent, from the finding as it is then, and skipped if it is no longer needed. A busy or silent
tracker gets the message again after a growing wait, and one that asks the platform to slow down
gets nothing at all until the time it gave; a refusal that only a person can fix pauses the
integration. Messages from trackers can report a fix, never confirm one: only a retest does.
"""

from __future__ import annotations

import logging
import secrets as system_random
from datetime import timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import OuterRef, Subquery
from django.utils import timezone

from core.audit import record
from inventory.models import visible
from remediation.models import Finding
from remediation.prioritization import PRIORITY_RANK

from . import kinds, secrets
from .models import Delivery, InboundEvent, Integration, TicketLink
from .transport import Refused, Retry

logger = logging.getLogger(__name__)

MAX_NEW_PER_RUN = 25  # a new integration does not flood a tracker with the whole backlog at once
MAX_SENT_PER_RUN = 50  # every integration together
# One integration stays well inside GitHub's limits on new content, 80 requests a minute and 500
# an hour, which its token's owner shares with everything else they do (R14.1). A large backlog
# takes hours instead of minutes.
MAX_SENT_EACH_PER_RUN = 20
MAX_SENT_EACH_PER_HOUR = 200
MAX_ATTEMPTS = 10
FIRST_WAIT = 60  # seconds; then 2, 4, 8... minutes
LONGEST_WAIT = 6 * 3600
LONGEST_HOLD = 3600  # the longest the whole integration waits; each message's own wait grows on
LEASE = timedelta(minutes=5)
_random = system_random.SystemRandom()

Action = Delivery.Action
State = TicketLink.State
ClosedBy = TicketLink.ClosedBy

# What a ticket learns from a message, by its reason (everything, for create, update and reopen).
TOLD = {
    "verified": ("status", "verified", "resolved"),
    "accepted": ("status",),
    "resolved": ("status", "resolved"),
    "fix_reported": ("status",),
    "not_confirmed": ("status",),
}
# Chat hears about new findings, a higher priority, verified fixes, accepted risks and reopenings.
QUIET_IN_CHAT = {
    (Action.UPDATE, "deadline"),
    (Action.NOTE, "verified"),
    (Action.NOTE, "accepted"),
    (Action.NOTE, "resolved"),
    (Action.NOTE, "fix_reported"),
    (Action.NOTE, "not_confirmed"),
}


def ready(integration) -> bool:
    """Enabled, not paused, and with its secrets (training integrations need none)."""
    if not integration.enabled or integration.paused_reason:
        return False
    return integration.organization.is_training or secrets.configured(integration)


def task_id(integration, finding) -> str:
    return f"PW-{integration.reference}-{finding.pk}"


def facts(finding) -> dict:
    """What a ticket should know about its finding."""
    resolved = finding.status == Finding.Status.RESOLVED
    return {
        "status": finding.status,
        "priority": finding.priority,
        "due": finding.due_at.date().isoformat() if finding.due_at else "",
        "verified": finding.verified_fixed_at.isoformat()
        if resolved and finding.verified_fixed_at
        else "",
        "resolved": finding.resolved_at.isoformat() if resolved and finding.resolved_at else "",
    }


def next_step(link, finding) -> tuple[str, str] | None:
    """The one message the ticket needs now, as (action, reason), or None."""
    if link.state == State.PENDING:
        return None  # its first message is still on its way
    now, told = facts(finding), link.pushed or {}
    status = finding.status
    is_open = link.state == State.OPEN
    if status == Finding.Status.RESOLVED:
        if now["verified"]:
            if told.get("verified") != now["verified"]:
                return (Action.CLOSE, "verified") if is_open else (Action.NOTE, "verified")
            return None
        if told.get("resolved") != now["resolved"]:
            return Action.NOTE, "resolved"
        return None
    if status == Finding.Status.ACCEPTED:
        if told.get("status") != Finding.Status.ACCEPTED:
            return (Action.CLOSE, "accepted") if is_open else (Action.NOTE, "accepted")
        return None
    # Open, or a fix was reported.
    if not is_open:
        if link.closed_by == ClosedBy.PLATFORM:
            return Action.REOPEN, "reopened"
        if (
            link.closed_by == ClosedBy.DONE
            and link.awaiting_verification
            and status == Finding.Status.OPEN
        ):
            return Action.REOPEN, "still_present"
        return None  # closed in the tracker without a fix: the platform does not fight it
    if told.get("priority") != now["priority"]:
        return Action.UPDATE, "priority"
    if told.get("due") != now["due"]:
        return Action.UPDATE, "deadline"
    if status == Finding.Status.MITIGATED and told.get("status") != Finding.Status.MITIGATED:
        return Action.NOTE, "fix_reported"
    if status == Finding.Status.OPEN and told.get("status") == Finding.Status.MITIGATED:
        return Action.NOTE, "not_confirmed"
    return None


def _quiet(link, action: str, reason: str) -> bool:
    if not link.integration.is_chat:
        return False
    if (action, reason) in QUIET_IN_CHAT:
        return True
    if (action, reason) == (Action.UPDATE, "priority"):
        before = PRIORITY_RANK.get((link.pushed or {}).get("priority"), 0)
        return PRIORITY_RANK[link.finding.priority] <= before  # only a higher priority is news
    return False


def _told(link, action: str, reason: str) -> None:
    """Remember what the ticket now knows, and where it stands, after ``action``."""
    now = facts(link.finding)
    if action in (Action.OPEN, Action.UPDATE, Action.REOPEN):
        link.pushed = now
    else:
        link.pushed = {**(link.pushed or {}), **{key: now[key] for key in TOLD.get(reason, ())}}
    if action == Action.OPEN:
        link.state = State.OPEN
    elif action == Action.CLOSE:
        link.state, link.closed_by = State.CLOSED, ClosedBy.PLATFORM
        link.awaiting_verification = False
    elif action == Action.REOPEN:
        link.state, link.closed_by = State.OPEN, ClosedBy.NONE
        link.awaiting_verification = False
    elif reason == "verified":
        link.awaiting_verification = False


def _queue(link, action: str, reason: str = "", *, now=None) -> Delivery | None:
    sequence = link.deliveries.count() + 1
    try:
        with transaction.atomic():
            return Delivery.objects.create(
                integration=link.integration,
                link=link,
                key=f"link{link.pk}-{sequence}",
                action=action,
                reason=reason,
                next_attempt_at=now or timezone.now(),
            )
    except IntegrityError:  # another run queued it first
        return None


def open_ticket(integration, finding, *, now=None) -> TicketLink | None:
    """Make ``finding`` a ticket of ``integration`` and queue its creation, once."""
    try:
        with transaction.atomic():
            link = TicketLink.objects.create(
                integration=integration, finding=finding, task_id=task_id(integration, finding)
            )
    except IntegrityError:
        return None
    _queue(link, Action.OPEN, now=now)
    return link


def reconcile(integration, *, now=None) -> dict[str, int]:
    """Queue what ``integration``'s tickets need now."""
    counts = {"new": 0, "queued": 0, "quiet": 0}
    if not ready(integration):
        return counts
    now = now or timezone.now()
    new = (
        Finding.objects.filter(
            visible("asset__", now),
            organization=integration.organization,
            status__in=Finding.ACTIVE_STATUSES,
            priority_rank__gte=integration.min_rank,
        )
        .exclude(ticket_links__integration=integration)
        .order_by("-priority_rank", "-score", "first_seen", "pk")[:MAX_NEW_PER_RUN]
    )
    for finding in new:
        counts["new"] += open_ticket(integration, finding, now=now) is not None
    last = Delivery.objects.filter(link=OuterRef("pk")).order_by("-created_at", "-pk")
    links = (
        integration.links.filter(visible("finding__asset__", now))
        .exclude(state=State.PENDING)
        .annotate(last_status=Subquery(last.values("status")[:1]))
        .select_related("finding__asset", "finding__organization", "integration__organization")
    )
    for link in links:
        # One message at a time per ticket; after a failure, a person decides (Try again).
        if link.last_status in (Delivery.Status.PENDING, Delivery.Status.FAILED):
            continue
        step = next_step(link, link.finding)
        if step is None:
            continue
        action, reason = step
        if _quiet(link, action, reason):
            _told(link, action, reason)
            link.save()
            counts["quiet"] += 1
        elif _queue(link, action, reason, now=now) is not None:
            counts["queued"] += 1
    return counts


def wait(attempts: int, retry_after: float | None = None) -> float:
    """Seconds before try ``attempts + 1``: 1, 2, 4... minutes up to 6 hours, give or take a
    fifth so many trackers do not all come back at once, and never sooner than asked (R14.1,
    R14.6)."""
    base = min(LONGEST_WAIT, FIRST_WAIT * 2 ** max(attempts - 1, 0))
    seconds = base * _random.uniform(0.8, 1.2)
    if retry_after is not None:
        seconds = max(seconds, float(retry_after))
    return min(seconds, LONGEST_WAIT * 1.2)


def deliver(delivery, *, now=None) -> str:
    """Send one queued message. Returns sent, retry, gave_up (tried too often), failed or
    skipped."""
    now = now or timezone.now()
    integration, link = delivery.integration, delivery.link
    if delivery.action != Action.OPEN and next_step(link, link.finding) != (
        delivery.action,
        delivery.reason,
    ):
        delivery.status = Delivery.Status.SKIPPED
        delivery.last_error = "No longer needed: the finding changed before it was sent."
        delivery.save(update_fields=["status", "last_error"])
        return "skipped"
    try:
        changes = kinds.of(integration).perform(delivery, link)
    except Retry as exc:
        delivery.attempts += 1
        delivery.response_status = exc.status
        later = now + timedelta(seconds=wait(delivery.attempts, exc.retry_after))
        if exc.slow_down:
            # The limit is the integration's, not this message's: nothing goes there before the
            # time it gave, and a limit that holds gets longer waits, up to an hour (R14.1, R14.6).
            integration.slowdowns += 1
            hold = min(wait(integration.slowdowns, exc.retry_after), LONGEST_HOLD)
            integration.waiting_until = now + timedelta(seconds=hold)
            Integration.objects.filter(pk=integration.pk).update(
                slowdowns=integration.slowdowns, waiting_until=integration.waiting_until
            )
            later = max(later, integration.waiting_until)
        if delivery.attempts >= MAX_ATTEMPTS:
            delivery.status = Delivery.Status.FAILED
            delivery.last_error = f"Gave up after {delivery.attempts} tries. {exc}"[:300]
            outcome = "gave_up"
        else:
            delivery.next_attempt_at = later
            delivery.last_error = f"{str(exc).rstrip('.')}. Trying again later."[:300]
            outcome = "retry"
        delivery.save()
        return outcome
    except Refused as exc:
        delivery.attempts += 1
        delivery.status = Delivery.Status.FAILED
        delivery.response_status = exc.status
        delivery.last_error = str(exc)
        delivery.save()
        integration.last_error = str(exc)
        if exc.whole:
            integration.paused_reason = str(exc)
        integration.save(update_fields=["last_error", "paused_reason"])
        record(
            "integration.delivery_failed",
            organization=integration.organization,
            target=integration,
            message=delivery.action,
            error=str(exc)[:200],
            paused=exc.whole,
        )
        return "failed"
    delivery.attempts += 1
    delivery.status = Delivery.Status.SENT
    delivery.sent_at = now
    delivery.last_error = ""
    delivery.response_status = None
    delivery.save()
    if changes:
        link.remote_id = changes.get("remote_id", link.remote_id)[:80]
        link.remote_url = changes.get("remote_url", link.remote_url)[:500]
    _told(link, delivery.action, delivery.reason)
    link.save()
    if integration.last_error or integration.slowdowns or integration.waiting_until:
        Integration.objects.filter(pk=integration.pk).update(
            last_error="", slowdowns=0, waiting_until=None
        )
    return "sent"


def _allowance(integration_id: int, now) -> int:
    """How many more requests one integration may get in this run, within its hourly limit."""
    recent = Delivery.objects.filter(
        integration_id=integration_id, sent_at__gt=now - timedelta(hours=1)
    ).count()
    return max(0, min(MAX_SENT_EACH_PER_RUN, MAX_SENT_EACH_PER_HOUR - recent))


def deliver_due(*, now=None, integration=None, limit: int = MAX_SENT_PER_RUN) -> dict[str, int]:
    """Send the queued messages whose time has come, oldest first, a few per integration."""
    now = now or timezone.now()
    counts = {"sent": 0, "retry": 0, "failed": 0, "skipped": 0}
    due = (
        Delivery.objects.filter(
            status=Delivery.Status.PENDING,
            next_attempt_at__lte=now,
            integration__enabled=True,
            integration__paused_reason="",
        )
        .exclude(link__isnull=True)
        .exclude(integration__waiting_until__gt=now)
    )
    if integration is not None:
        due = due.filter(integration=integration)
    due = due.select_related(
        "integration__organization", "link__finding__asset", "link__finding__organization"
    ).order_by("next_attempt_at", "pk")[: limit * 4]
    # Paused, busy or silent during this run: their other messages wait for the next one.
    stopped: set[int] = set()
    allowance: dict[int, int] = {}
    tried = 0
    for delivery in due:
        each = delivery.integration_id
        if tried >= limit:
            break
        if each in stopped or not ready(delivery.integration):
            continue
        if each not in allowance:
            allowance[each] = _allowance(each, now)
        if allowance[each] <= 0:
            continue
        # Claim it, so that a run started in parallel leaves it alone.
        claimed = Delivery.objects.filter(
            pk=delivery.pk, status=Delivery.Status.PENDING, next_attempt_at=delivery.next_attempt_at
        ).update(next_attempt_at=now + LEASE)
        if not claimed:
            continue
        try:
            outcome = deliver(delivery, now=now)
        except Exception:  # one broken message must not stop the others
            logger.exception("Delivery %s failed", delivery.pk)
            attempts = delivery.attempts + 1
            gave_up = attempts >= MAX_ATTEMPTS
            Delivery.objects.filter(pk=delivery.pk).update(
                attempts=attempts,
                status=Delivery.Status.FAILED if gave_up else Delivery.Status.PENDING,
                last_error="An unexpected error in the platform; its log has the details.",
            )
            outcome = "failed" if gave_up else "retry_alone"
        if outcome != "skipped":  # a skipped message never left the platform
            tried += 1
            allowance[each] -= 1
        if outcome in ("retry", "gave_up") or delivery.integration.paused_reason:
            stopped.add(each)
        counts[_COUNTED.get(outcome, outcome)] += 1
    return counts


# A message the platform gave up on counts as failed; one its own error held back, as a retry.
_COUNTED = {"gave_up": "failed", "retry_alone": "retry"}


def run(*, now=None, integration=None) -> dict[str, int]:
    """The job: what every ready integration needs, then what is due."""
    now = now or timezone.now()
    totals = {"new": 0, "queued": 0, "quiet": 0}
    integrations = Integration.objects.filter(enabled=True, paused_reason="").select_related(
        "organization"
    )
    if integration is not None:
        integrations = integrations.filter(pk=integration.pk)
    for each in integrations:
        for key, value in reconcile(each, now=now).items():
            totals[key] += value
    totals.update(deliver_due(now=now, integration=integration))
    return totals


# --- What trackers say --------------------------------------------------------------------------


def purge_events(*, now=None) -> int:
    """Data minimisation: forget messages from trackers after the retention period. The ticket
    keeps the time of the newest change it applied, so an old message sent again changes
    nothing even once its record is gone."""
    days = settings.INTEGRATION_EVENT_RETENTION_DAYS
    if days <= 0:
        return 0
    cutoff = (now or timezone.now()) - timedelta(days=days)
    deleted, _ = InboundEvent.objects.filter(received_at__lt=cutoff).delete()
    return deleted


def _label(link) -> str:
    if link.integration.kind == Integration.Kind.GITHUB:
        return f"issue #{link.remote_id}"
    if link.integration.kind == Integration.Kind.JIRA:
        return link.remote_id
    return link.task_id


def find_link(integration, ticket: str) -> TicketLink | None:
    if not ticket:
        return None
    links = integration.links.select_related("finding__asset", "finding__organization")
    if integration.kind == Integration.Kind.WEBHOOK:
        return links.filter(task_id=ticket).first()
    return links.filter(remote_id__iexact=ticket).first()


def _apply(link, event, now) -> str:
    from remediation import services as remediation
    from remediation.lifecycle import schedule_retest

    finding = link.finding
    where = f"{link.integration.name} ({_label(link)})"
    link.remote_updated_at = event.at or now
    if event.change == "done":
        link.state, link.closed_by = State.CLOSED, ClosedBy.DONE
        if finding.status == Finding.Status.OPEN:
            remediation.report_fixed(
                finding, user=None, note=f"Closed as done in {where} by {event.by or 'someone'}."
            )
            schedule_retest(finding, now=now)
            Finding.objects.filter(pk=finding.pk).update(
                retest_due_at=finding.retest_due_at, retest_note=finding.retest_note
            )
            link.awaiting_verification = True
            result = "The finding now waits for a retest to confirm the fix."
        elif finding.status == Finding.Status.MITIGATED:
            link.awaiting_verification = True
            result = "The fix was already reported; a retest decides."
        else:
            result = "Nothing changes: the finding is already closed in the platform."
    elif event.change == "without_fix":
        link.state, link.closed_by = State.CLOSED, ClosedBy.WITHOUT_FIX
        link.awaiting_verification = False
        if finding.status in Finding.ACTIVE_STATUSES:
            result = (
                "The finding stays open: closing a ticket does not accept a risk. That takes two "
                "people in the platform."
            )
        else:
            result = "Nothing changes: the finding is already closed in the platform."
    else:  # reopened in the tracker
        link.state, link.closed_by = State.OPEN, ClosedBy.NONE
        if finding.status == Finding.Status.MITIGATED and link.awaiting_verification:
            finding.status = Finding.Status.OPEN
            finding.status_note = f"Reopened in {where} by {event.by or 'someone'}."
            finding.save(update_fields=["status", "status_note", "updated_at"])
            result = "The fix reported through the tracker was withdrawn."
        else:
            result = "Nothing changes in the platform."
        link.awaiting_verification = False
    # The tracker already knows what it just did: no comment echoes it back.
    link.pushed = {**(link.pushed or {}), "status": finding.status}
    link.save()
    record(
        "integration.ticket_changed",
        organization=finding.organization,
        target=finding,
        integration=link.integration.pk,
        ticket=_label(link),
        change=event.change,
        by=(event.by or "")[:80],
    )
    return result


@transaction.atomic
def receive(integration, event, *, now=None) -> tuple[InboundEvent, bool]:
    """Apply a checked message once. Returns the recorded event and whether it was new."""
    now = now or timezone.now()
    existing = InboundEvent.objects.filter(integration=integration, event_id=event.event_id).first()
    if existing is not None:
        return existing, False
    link, outcome, note = None, InboundEvent.Outcome.IGNORED, "Nothing to do."
    if event.change == "ping":
        outcome, note = InboundEvent.Outcome.APPLIED, "The tracker reaches the platform."
    elif event.change in ("done", "without_fix", "open"):
        link = find_link(integration, event.ticket)
        if link is None:
            note = "Not a ticket of the platform."
        elif event.at and link.remote_updated_at and event.at <= link.remote_updated_at:
            note = "Older than a change already applied."
        else:
            note = _apply(link, event, now)
            outcome = InboundEvent.Outcome.APPLIED
    Integration.objects.filter(pk=integration.pk).update(receiving_at=now)
    try:
        with transaction.atomic():
            inbound = InboundEvent.objects.create(
                integration=integration,
                link=link,
                event_id=event.event_id,
                received_at=now,
                summary=event.summary[:300],
                outcome=outcome,
                note=note[:300],
            )
    except IntegrityError:  # the same message, received twice at the same moment
        return InboundEvent.objects.get(integration=integration, event_id=event.event_id), False
    return inbound, True
