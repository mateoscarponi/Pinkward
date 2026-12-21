"""The remediation lifecycle: response targets, risk acceptance by two people, and what happens
when a deadline or an acceptance runs out.

```
            report fixed                 fixed (retest, snapshot, monitoring)
  OPEN ───────────────────▶ MITIGATED ─────────────────────────────▶ RESOLVED
   │ ▲ ▲                        │                                       │
   │ │ └── deadline passed ─────┘ (fix not confirmed: back to open)     │
   │ └──── acceptance expired, or reopened ◀── ACCEPTED                 │
   │                                              ▲                     │
   └── acceptance requested ── second admin approves                     │
   ◀──────────────────────────── seen again ─────────────────────────────┘
```

* Anyone who can edit findings may ask to accept a risk, with a reason and an expiry date. Only
  an administrator other than the requester can approve it; nobody approves their own request.
* The day after an acceptance expires, the finding reopens with a fresh deadline and a retest is
  scheduled. A missed deadline also schedules a retest, and a fix reported but not confirmed by
  then goes back to open.
* A retest of a network service runs through the egress guard at the next moment the scope's
  rules of engagement allow; a finding opened by surface monitoring is checked again by the next
  monitoring run. Every step is written to the audit log.
* A fix proven by a retest is tested once more 30 days later, under the same rules
  (``remediation.history``).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from core.audit import record
from inventory.models import visible
from knowledge.changes import is_recorded, is_reported

from . import combinations, history, sla
from .models import Finding, ResponseTargets, RiskAcceptance

logger = logging.getLogger(__name__)
MIN_REASON = 20
MAX_ACCEPTANCE_DAYS = 365


# --- Response targets ----------------------------------------------------------------------


@transaction.atomic
def set_targets(organization, *, days: dict[str, int | None], user, request=None):
    """Store the organization's targets and move the deadline of every open finding."""
    targets, _ = ResponseTargets.objects.get_or_create(organization=organization)
    before = targets.days()
    targets.immediate_days = days["immediate"]
    targets.urgent_days = days["urgent"]
    targets.planned_days = days["planned"]
    targets.monitor_days = days["monitor"]
    targets.profile = getattr(days, "profile", targets.profile)
    targets.exploited_hours = getattr(days, "hours", targets.exploited_hours)
    targets.updated_by = user
    targets.save()
    current = targets.days()
    moved = 0
    for finding in Finding.objects.filter(
        organization=organization, status__in=Finding.ACTIVE_STATUSES
    ):
        previous = finding.due_at
        sla.refresh(finding, current)
        if finding.due_at != previous:
            finding.save(update_fields=["due_at", "overdue_since", "updated_at"])
            moved += 1
    record(
        "remediation.targets_changed",
        request=request,
        actor=user,
        organization=organization,
        target=targets,
        before=before,
        after=current,
        deadlines_moved=moved,
    )
    return targets


# --- Risk acceptance --------------------------------------------------------------------------


def pending_acceptance(finding) -> RiskAcceptance | None:
    return finding.acceptances.filter(status=RiskAcceptance.Status.PENDING).first()


def current_acceptance(finding) -> RiskAcceptance | None:
    return finding.acceptances.filter(status=RiskAcceptance.Status.APPROVED).first()


@transaction.atomic
def request_acceptance(finding, *, user, reason: str, expires_on, request=None) -> RiskAcceptance:
    reason = reason.strip()
    today = timezone.localdate()
    if finding.status not in Finding.ACTIVE_STATUSES:
        raise ValidationError("Only an open finding can have its risk accepted.")
    if len(reason) < MIN_REASON:
        raise ValidationError(
            f"Explain why the risk is accepted (at least {MIN_REASON} characters)."
        )
    if expires_on is None or expires_on <= today:
        raise ValidationError("The acceptance must end on a future date.")
    if expires_on > today + timedelta(days=MAX_ACCEPTANCE_DAYS):
        raise ValidationError(f"An acceptance lasts at most {MAX_ACCEPTANCE_DAYS} days.")
    if pending_acceptance(finding) is not None:
        raise ValidationError("A request is already waiting for a second administrator.")
    acceptance = RiskAcceptance.objects.create(
        finding=finding, reason=reason[:2000], expires_on=expires_on, requested_by=user
    )
    record(
        "finding.acceptance_requested",
        request=request,
        actor=user,
        organization=finding.organization,
        target=finding,
        acceptance=acceptance.pk,
        expires_on=expires_on.isoformat(),
    )
    return acceptance


def _require_pending(acceptance: RiskAcceptance) -> None:
    if acceptance.status != RiskAcceptance.Status.PENDING:
        raise ValidationError("This request has already been decided.")


@transaction.atomic
def approve_acceptance(acceptance: RiskAcceptance, *, approver, request=None) -> None:
    """A second administrator accepts the risk. The requester never can."""
    _require_pending(acceptance)
    if acceptance.requested_by_id is None or acceptance.requested_by_id == approver.pk:
        raise PermissionDenied("Nobody can approve their own risk acceptance.")
    finding = acceptance.finding
    if finding.status not in Finding.ACTIVE_STATUSES:
        raise ValidationError("The finding is no longer open.")
    now = timezone.now()
    acceptance.status = RiskAcceptance.Status.APPROVED
    acceptance.decided_by, acceptance.decided_at = approver, now
    acceptance.save(update_fields=["status", "decided_by", "decided_at"])
    finding.status = Finding.Status.ACCEPTED
    finding.status_note = acceptance.reason
    finding.retest_due_at = None
    finding.save(update_fields=["status", "status_note", "retest_due_at", "updated_at"])
    combinations.apply(finding.organization)  # an accepted risk no longer raises its partners
    record(
        "finding.risk_accepted",
        request=request,
        actor=approver,
        organization=finding.organization,
        target=finding,
        acceptance=acceptance.pk,
        requested_by=acceptance.requested_by_id,
        expires_on=acceptance.expires_on.isoformat(),
    )


@transaction.atomic
def reject_acceptance(acceptance: RiskAcceptance, *, reviewer, note: str = "", request=None):
    _require_pending(acceptance)
    if acceptance.requested_by_id == reviewer.pk:
        raise PermissionDenied("Withdraw your own request instead.")
    acceptance.status = RiskAcceptance.Status.REJECTED
    acceptance.decided_by, acceptance.decided_at = reviewer, timezone.now()
    acceptance.decision_note = note.strip()[:2000]
    acceptance.save(update_fields=["status", "decided_by", "decided_at", "decision_note"])
    record(
        "finding.acceptance_rejected",
        request=request,
        actor=reviewer,
        organization=acceptance.finding.organization,
        target=acceptance.finding,
        acceptance=acceptance.pk,
    )


@transaction.atomic
def withdraw_acceptance(acceptance: RiskAcceptance, *, user, request=None) -> None:
    _require_pending(acceptance)
    if acceptance.requested_by_id != user.pk:
        raise PermissionDenied("Only the person who asked can withdraw the request.")
    acceptance.status = RiskAcceptance.Status.WITHDRAWN
    acceptance.decided_at = timezone.now()
    acceptance.save(update_fields=["status", "decided_at"])
    record(
        "finding.acceptance_withdrawn",
        request=request,
        actor=user,
        organization=acceptance.finding.organization,
        target=acceptance.finding,
        acceptance=acceptance.pk,
    )


def end_acceptances(finding, *, note: str) -> int:
    """Close any approved or pending acceptance of a finding that left the accepted state."""
    return finding.acceptances.filter(
        status__in=[RiskAcceptance.Status.APPROVED, RiskAcceptance.Status.PENDING]
    ).update(status=RiskAcceptance.Status.ENDED, decision_note=note, decided_at=timezone.now())


# --- Retests --------------------------------------------------------------------------------


def _next_window(policy, now: datetime) -> datetime:
    """Now, if the rules of engagement allow tests now; otherwise when their window opens."""
    if policy.in_window(now) or policy.window_start is None:
        return now
    start = now.astimezone(UTC).replace(
        hour=policy.window_start.hour, minute=policy.window_start.minute, second=0, microsecond=0
    )
    return start if start > now else start + timedelta(days=1)


def schedule_retest(finding, *, now) -> None:
    """Plan a retest of ``finding`` (in place): when it can run, or why it cannot."""
    if is_recorded(finding.fingerprint_id):
        # Nothing to test: it follows what people record (ADR 0018).
        finding.retest_due_at = None
        finding.retest_note = (
            "No retest: it closes when the access is reviewed or ended in the vendor register."
        )
        return
    if is_reported(finding.fingerprint_id):
        finding.retest_due_at = None
        finding.retest_note = "No retest: it closes with a newer file of the tool that reported it."
        return
    asset = finding.asset
    if asset.cloud_account_id is not None and asset.cloud_account.access == "file":
        finding.retest_due_at = None
        finding.retest_note = (
            "No retest: it closes when newer lists of its cloud account no longer show it."
        )
        return
    if asset.cloud_account_id is not None:
        finding.retest_due_at = now
        finding.retest_note = "The next check of its cloud account checks it again."
        return
    if not asset.is_service:
        finding.retest_due_at = now
        finding.retest_note = "The next monitoring run checks it again."
        return
    from validation.engine import policy_for
    from validation.models import Level

    if finding.organization.is_training:
        # Documentation addresses never answer: a scheduled retest would "fix" every finding.
        finding.retest_due_at = None
        finding.retest_note = "Training data: no retest is scheduled. Use Retest to try one."
        return
    if asset.scope is None or not asset.scope.is_active:
        finding.retest_due_at = None
        finding.retest_note = "No retest: the scope is not verified."
        return
    policy = policy_for(asset.scope)
    if policy.effective_level() < Level.SAFE_ACTIVE:
        finding.retest_due_at = None
        finding.retest_note = (
            "No retest scheduled: retests need signed rules of engagement at level 1 or higher."
        )
        return
    finding.retest_due_at = _next_window(policy, now)
    finding.retest_note = f"Retest scheduled for {finding.retest_due_at:%Y-%m-%d %H:%M} UTC."


def _visible(queryset, now):
    return queryset.filter(visible("asset__", now))


def expire_acceptances(now=None) -> int:
    """Reopen findings whose acceptance ended, with a fresh deadline and a retest."""
    now = now or timezone.now()
    today = now.astimezone(UTC).date()
    expired = RiskAcceptance.objects.filter(
        status=RiskAcceptance.Status.APPROVED, expires_on__lt=today
    ).select_related("finding__asset__scope", "finding__organization")
    count = 0
    for acceptance in expired:
        with transaction.atomic():
            acceptance.status = RiskAcceptance.Status.EXPIRED
            acceptance.save(update_fields=["status"])
            finding = acceptance.finding
            if finding.status != Finding.Status.ACCEPTED:
                continue
            finding.status = Finding.Status.OPEN
            finding.status_note = f"The risk acceptance ended on {acceptance.expires_on}."
            finding.reopened_count += 1
            finding.opened_at = now
            finding.overdue_since = None
            sla.refresh(finding)
            schedule_retest(finding, now=now)
            finding.save()
            record(
                "finding.acceptance_expired",
                organization=finding.organization,
                target=finding,
                acceptance=acceptance.pk,
                expires_on=acceptance.expires_on.isoformat(),
                retest=finding.retest_note,
            )
            count += 1
            combinations.apply(finding.organization)
    return count


def enforce_deadlines(now=None) -> int:
    """Act once on every missed deadline: schedule a retest, and reopen an unconfirmed fix."""
    now = now or timezone.now()
    late = _visible(
        Finding.objects.filter(
            status__in=Finding.ACTIVE_STATUSES, due_at__lte=now, overdue_since__isnull=True
        ),
        now,
    ).select_related("asset__scope", "organization")
    count = 0
    for finding in late:
        finding.overdue_since = now
        if finding.status == Finding.Status.MITIGATED:
            finding.status = Finding.Status.OPEN
            finding.status_note = "The deadline passed before the fix was confirmed."
        schedule_retest(finding, now=now)
        finding.save()
        record(
            "finding.overdue",
            organization=finding.organization,
            target=finding,
            priority=finding.priority,
            due_at=finding.due_at.isoformat(),
            retest=finding.retest_note,
        )
        count += 1
    return count


def run_due_retests(now=None) -> dict[str, int]:
    """Run the retests that are due. A service is retested through the egress guard; a change
    found by surface monitoring waits for one monitoring run of its organization, and what a
    cloud account reports for one check of that account (ADR 0014)."""
    from validation import engine

    now = now or timezone.now()
    due = _visible(
        Finding.objects.filter(status__in=Finding.ACTIVE_STATUSES, retest_due_at__lte=now), now
    ).select_related("asset__scope", "asset__cloud_account", "organization")
    counts = {"retested": 0, "refused": 0, "monitoring": 0, "cloud": 0}
    organizations = {}
    accounts = {}
    for finding in due:
        if is_recorded(finding.fingerprint_id):
            note = (
                "No retest: it closes when the access is reviewed or ended in the vendor register."
            )
        elif finding.asset.cloud_account_id is not None:
            accounts[finding.asset.cloud_account_id] = finding.asset.cloud_account
            note = "Checked again by a check of its cloud account."
        elif finding.asset.is_service:
            try:
                _, result = engine.retest(finding, user=None)
                note = f"Scheduled retest: {result.label.lower()}."
                counts["retested"] += 1
            except ValidationError as exc:
                note = "Scheduled retest refused: " + " ".join(exc.messages)
                counts["refused"] += 1
        else:
            organizations[finding.organization_id] = finding.organization
            note = "Checked again by a monitoring run."
        Finding.objects.filter(pk=finding.pk).update(retest_due_at=None, retest_note=note[:300])
        record(
            "finding.retest_scheduled_run",
            organization=finding.organization,
            target=finding,
            result=note,
        )
    for organization in organizations.values():
        if _start_monitoring(organization):
            counts["monitoring"] += 1
    for account in accounts.values():
        if _start_cloud_check(account):
            counts["cloud"] += 1
    return counts


def _start_monitoring(organization) -> bool:
    from monitoring import services as monitoring
    from monitoring.models import MonitoringRun
    from monitoring.tasks import monitor_organization

    if monitoring.running(organization).exists():
        return False
    run = MonitoringRun.objects.create(
        organization=organization, trigger=MonitoringRun.Trigger.SCHEDULE
    )
    monitor_organization.delay(organization.pk, run.pk)
    return True


def _start_cloud_check(account) -> bool:
    from cloud import services as cloud
    from cloud.models import CloudCheck
    from cloud.tasks import check_account

    if not account.enabled:
        return False
    try:
        check = cloud.start_check(account, trigger=CloudCheck.Trigger.SCHEDULE)
    except cloud.CloudError:  # one is already running: it checks the finding too
        return False
    check_account.delay(check.pk)
    return True


def enforce(now=None) -> dict[str, int]:
    """The hourly job: acceptances that ran out, missed deadlines, then the retests now due."""
    now = now or timezone.now()
    summary = {"expired": expire_acceptances(now), "overdue": enforce_deadlines(now)}
    try:
        summary.update(run_due_retests(now))
        summary.update(history.run_due_rechecks(now))
    except Exception:  # a retest failure must not undo the state changes above
        logger.exception("Scheduled retests failed")
    return summary
