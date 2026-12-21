"""The remediation lifecycle: deadlines per priority, risk acceptance by two people, and what
happens when a deadline or an acceptance runs out."""

from datetime import UTC, datetime, time, timedelta
from importlib import import_module

import pytest
from django.apps import apps
from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.importers import Row
from inventory.models import Asset
from inventory.services import run_import
from metrics.compute import organization_summary
from orgs.models import Membership, Organization
from remediation import lifecycle, sla
from remediation.models import Finding, ResponseTargets, RiskAcceptance
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
REASON = "The controller is replaced next month; the port is filtered at the firewall."


@pytest.fixture
def team(member):
    """An organization with two administrators, an analyst, a viewer and one Immediate finding."""
    first, org, _ = member(role=Membership.Role.ADMIN, sector=Organization.Sector.WATER)
    second, _, _ = member(role=Membership.Role.ADMIN, org=org)
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    viewer, _, _ = member(role=Membership.Role.VIEWER, org=org)
    scope = verified_scope(org, "192.0.2.0/24")
    seen = timezone.now() - timedelta(hours=1)
    run_import(
        org,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=seen)],
        source="inventory",
    )
    finding = Finding.objects.get(organization=org)
    return {
        "org": org,
        "scope": scope,
        "first": first,
        "second": second,
        "analyst": analyst,
        "viewer": viewer,
        "finding": finding,
        "seen": seen,
    }


def accepted(team, *, expires_on=None):
    acceptance = lifecycle.request_acceptance(
        team["finding"],
        user=team["first"],
        reason=REASON,
        expires_on=expires_on or timezone.localdate() + timedelta(days=30),
    )
    lifecycle.approve_acceptance(acceptance, approver=team["second"])
    team["finding"].refresh_from_db()
    return acceptance


def sign_rules(team, *, window=None):
    from validation.models import Level, TestingPolicy

    start, end = window or (None, None)
    return TestingPolicy.objects.create(
        scope=team["scope"],
        level=Level.SAFE_ACTIVE,
        rules_of_engagement="Connections only, office hours.",
        contact="it@example.com",
        signed_by=team["first"],
        signed_at=timezone.now(),
        window_start=start,
        window_end=end,
    )


def audited(action, org):
    return AuditEvent.objects.filter(action=action, organization=org).exists()


# --- Deadlines -------------------------------------------------------------------------------


def test_deadlines_follow_the_priority_and_the_organizations_targets(team):
    finding, seen = team["finding"], team["seen"]
    assert finding.priority == "immediate"
    assert finding.opened_at == seen
    assert finding.due_at == seen + timedelta(days=3)
    assert sla.state(finding, seen + timedelta(hours=1)) == sla.WITHIN
    assert sla.state(finding, seen + timedelta(days=2, hours=12)) == sla.DUE_SOON
    assert sla.state(finding, seen + timedelta(days=3)) == sla.OVERDUE
    assert sla.describe(finding, seen + timedelta(days=4))["text"].startswith("Overdue since")

    lifecycle.set_targets(
        team["org"],
        days={"immediate": 1, "urgent": 7, "planned": 30, "monitor": 90},
        user=team["first"],
    )
    finding.refresh_from_db()
    assert finding.due_at == seen + timedelta(days=1)
    assert audited("remediation.targets_changed", team["org"])
    assert ResponseTargets.objects.get(organization=team["org"]).days()["monitor"] == 90


def test_monitor_findings_have_no_deadline_unless_the_organization_sets_one(team):
    finding = team["finding"]
    finding.priority = "monitor"
    sla.refresh(finding)
    assert finding.due_at is None
    assert sla.state(finding) == sla.NONE
    ResponseTargets.objects.create(organization=team["org"], monitor_days=180)
    sla.refresh(finding)
    assert finding.due_at == finding.opened_at + timedelta(days=180)


def test_the_targets_page_keeps_priorities_in_order_and_needs_an_administrator(client, team):
    url = reverse("remediation:targets", args=[team["org"].slug])
    client.force_login(team["viewer"])
    page = client.get(url)
    assert page.status_code == 200
    assert "Administrators can change them" in page.content.decode()
    assert client.post(url, {"immediate_days": 1}).status_code == 403
    client.force_login(team["first"])
    bad = {"immediate_days": 20, "urgent_days": 14, "planned_days": 60, "monitor_days": ""}
    response = client.post(url, bad)
    assert response.status_code == 400
    assert "A higher priority never gets more time" in response.content.decode()
    good = {"immediate_days": 2, "urgent_days": 10, "planned_days": 45, "monitor_days": ""}
    assert client.post(url, good).status_code == 302
    team["finding"].refresh_from_db()
    assert team["finding"].due_at == team["seen"] + timedelta(days=2)


def test_a_new_observation_after_a_fix_reopens_with_a_fresh_deadline(team):
    finding = team["finding"]
    Finding.objects.filter(pk=finding.pk).update(
        status=Finding.Status.RESOLVED, resolved_at=timezone.now()
    )
    later = timezone.now() + timedelta(days=10)
    run_import(
        team["org"],
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=later)],
        source="inventory",
    )
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.opened_at == later
    assert finding.due_at == later + timedelta(days=3)


# --- Risk acceptance by two people -------------------------------------------------------------


def test_a_risk_acceptance_needs_a_reason_an_end_date_and_a_second_administrator(client, team):
    finding, org = team["finding"], team["org"]
    client.force_login(team["analyst"])
    url = reverse("remediation:accept", args=[org.slug, finding.pk])
    until = timezone.localdate() + timedelta(days=30)
    client.post(url, {"reason": REASON, "expires_on": until.isoformat()})
    acceptance = RiskAcceptance.objects.get()
    assert acceptance.status == RiskAcceptance.Status.PENDING
    assert acceptance.requested_by == team["analyst"]
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN  # nothing changes until a second person agrees
    assert audited("finding.acceptance_requested", org)

    decide = reverse("remediation:accept_decide", args=[org.slug, finding.pk, acceptance.pk])
    assert client.post(decide, {"decision": "approve"}).status_code == 403  # analysts cannot
    client.force_login(team["second"])
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Waiting for a second administrator" in page
    assert ">Approve</button>" in page
    client.post(decide, {"decision": "approve"})
    acceptance.refresh_from_db()
    finding.refresh_from_db()
    assert acceptance.status == RiskAcceptance.Status.APPROVED
    assert acceptance.decided_by == team["second"]
    assert finding.status == Finding.Status.ACCEPTED
    assert finding.status_note == REASON
    assert sla.state(finding) == sla.PAUSED
    assert audited("finding.risk_accepted", org)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert f"Accepted until {until:%Y-%m-%d}" in page


def test_nobody_can_approve_their_own_risk_acceptance(client, team):
    finding, org = team["finding"], team["org"]
    acceptance = lifecycle.request_acceptance(
        finding,
        user=team["first"],
        reason=REASON,
        expires_on=timezone.localdate() + timedelta(days=7),
    )
    with pytest.raises(PermissionDenied):
        lifecycle.approve_acceptance(acceptance, approver=team["first"])
    with pytest.raises(PermissionDenied):
        lifecycle.reject_acceptance(acceptance, reviewer=team["first"])
    client.force_login(team["first"])
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Nobody approves their own request" in page
    assert ">Approve</button>" not in page
    decide = reverse("remediation:accept_decide", args=[org.slug, finding.pk, acceptance.pk])
    response = client.post(decide, {"decision": "approve"}, follow=True)
    assert "Nobody can approve their own risk acceptance." in response.content.decode()
    acceptance.refresh_from_db()
    finding.refresh_from_db()
    assert acceptance.status == RiskAcceptance.Status.PENDING
    assert finding.status == Finding.Status.OPEN
    assert not audited("finding.risk_accepted", org)


@pytest.mark.parametrize(
    ("reason", "days", "message"),
    [
        ("Too short.", 10, "at least 20 characters"),
        (REASON, 0, "future date"),
        (REASON, -3, "future date"),
        (REASON, lifecycle.MAX_ACCEPTANCE_DAYS + 1, "at most"),
    ],
)
def test_acceptance_requests_are_validated(team, reason, days, message):
    with pytest.raises(ValidationError, match=message):
        lifecycle.request_acceptance(
            team["finding"],
            user=team["analyst"],
            reason=reason,
            expires_on=timezone.localdate() + timedelta(days=days),
        )


def test_one_request_at_a_time_and_only_for_open_findings(team):
    until = timezone.localdate() + timedelta(days=5)
    lifecycle.request_acceptance(
        team["finding"], user=team["analyst"], reason=REASON, expires_on=until
    )
    with pytest.raises(ValidationError, match="already waiting"):
        lifecycle.request_acceptance(
            team["finding"], user=team["first"], reason=REASON, expires_on=until
        )
    Finding.objects.filter(pk=team["finding"].pk).update(status=Finding.Status.RESOLVED)
    team["finding"].refresh_from_db()
    with pytest.raises(ValidationError, match="Only an open finding"):
        lifecycle.request_acceptance(
            team["finding"], user=team["first"], reason=REASON, expires_on=until
        )
    pending = RiskAcceptance.objects.get()
    with pytest.raises(ValidationError, match="no longer open"):
        lifecycle.approve_acceptance(pending, approver=team["second"])


def test_a_request_can_be_rejected_by_another_administrator_or_withdrawn(client, team):
    finding, org = team["finding"], team["org"]
    until = timezone.localdate() + timedelta(days=5)
    first = lifecycle.request_acceptance(
        finding, user=team["analyst"], reason=REASON, expires_on=until
    )
    client.force_login(team["second"])
    decide = reverse("remediation:accept_decide", args=[org.slug, finding.pk, first.pk])
    client.post(decide, {"decision": "reject", "note": "Filter the port instead."})
    first.refresh_from_db()
    assert first.status == RiskAcceptance.Status.REJECTED
    assert first.decision_note == "Filter the port instead."
    assert audited("finding.acceptance_rejected", org)
    with pytest.raises(ValidationError, match="already been decided"):
        lifecycle.approve_acceptance(first, approver=team["first"])

    second = lifecycle.request_acceptance(
        finding, user=team["analyst"], reason=REASON, expires_on=until
    )
    with pytest.raises(PermissionDenied):
        lifecycle.withdraw_acceptance(second, user=team["first"])
    client.force_login(team["analyst"])
    client.post(reverse("remediation:accept_withdraw", args=[org.slug, finding.pk, second.pk]))
    second.refresh_from_db()
    assert second.status == RiskAcceptance.Status.WITHDRAWN
    assert audited("finding.acceptance_withdrawn", org)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN


def test_reopening_an_accepted_finding_ends_its_acceptance(client, team):
    acceptance = accepted(team)
    client.force_login(team["first"])
    url = reverse("remediation:action", args=[team["org"].slug, team["finding"].pk])
    client.post(url, {"action": "reopen"})
    acceptance.refresh_from_db()
    team["finding"].refresh_from_db()
    assert acceptance.status == RiskAcceptance.Status.ENDED
    assert team["finding"].status == Finding.Status.OPEN
    assert team["finding"].due_at > timezone.now()


# --- When an acceptance or a deadline runs out ------------------------------------------------


def test_an_ended_acceptance_reopens_the_finding_and_schedules_a_retest(team):
    sign_rules(team)
    acceptance = accepted(team, expires_on=timezone.localdate() + timedelta(days=1))
    now = timezone.now()
    assert lifecycle.expire_acceptances(now) == 0  # still valid through its last day
    later = now + timedelta(days=2)
    assert lifecycle.expire_acceptances(later) == 1
    acceptance.refresh_from_db()
    finding = team["finding"]
    finding.refresh_from_db()
    assert acceptance.status == RiskAcceptance.Status.EXPIRED
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1
    assert finding.opened_at == later
    assert finding.due_at == later + timedelta(days=3)  # a fresh deadline
    assert finding.retest_due_at == later  # rules signed, no window: right away
    assert "ended on" in finding.status_note
    assert audited("finding.acceptance_expired", team["org"])
    assert lifecycle.expire_acceptances(later) == 0


def test_a_missed_deadline_reopens_an_unconfirmed_fix_and_schedules_one_retest(client, team):
    sign_rules(team)
    finding = team["finding"]
    client.force_login(team["analyst"])
    client.post(
        reverse("remediation:action", args=[team["org"].slug, finding.pk]),
        {"action": "report_fixed", "note": "Done."},
    )
    late = finding.due_at + timedelta(minutes=1)
    assert lifecycle.enforce_deadlines(late) == 1
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.status_note == "The deadline passed before the fix was confirmed."
    assert finding.overdue_since == late
    assert finding.retest_due_at == late
    assert audited("finding.overdue", team["org"])
    assert lifecycle.enforce_deadlines(late + timedelta(hours=1)) == 0  # once per deadline


def test_without_signed_rules_no_retest_is_scheduled_and_the_page_says_why(client, team):
    finding = team["finding"]
    lifecycle.enforce_deadlines(finding.due_at + timedelta(seconds=1))
    finding.refresh_from_db()
    assert finding.retest_due_at is None
    assert "rules of engagement at level 1" in finding.retest_note
    client.force_login(team["viewer"])
    page = client.get(reverse("remediation:detail", args=[team["org"].slug, finding.pk]))
    assert "rules of engagement at level 1" in page.content.decode()


def test_retests_wait_for_the_testing_window(team):
    sign_rules(team, window=(time(8, 0), time(18, 0)))
    finding = team["finding"]
    evening = datetime(2026, 12, 1, 20, 30, tzinfo=UTC)
    lifecycle.schedule_retest(finding, now=evening)
    assert finding.retest_due_at == datetime(2026, 12, 2, 8, 0, tzinfo=UTC)
    morning = datetime(2026, 12, 1, 6, 0, tzinfo=UTC)
    lifecycle.schedule_retest(finding, now=morning)
    assert finding.retest_due_at == datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
    noon = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    lifecycle.schedule_retest(finding, now=noon)
    assert finding.retest_due_at == noon


def test_scheduled_retests_run_through_the_validation_engine(team, monkeypatch):
    from validation import engine

    finding = team["finding"]
    now = timezone.now()
    Finding.objects.filter(pk=finding.pk).update(retest_due_at=now)
    calls, fixed = [], engine.RetestResult.FIXED
    monkeypatch.setattr(engine, "retest", lambda f, user: calls.append(f.pk) or (None, fixed))
    assert lifecycle.run_due_retests(now)["retested"] == 1
    finding.refresh_from_db()
    assert calls == [finding.pk]
    assert finding.retest_due_at is None
    assert finding.retest_note == "Scheduled retest: verified fixed."

    def refused(f, user):
        raise ValidationError("The retest was refused: outside the testing window.")

    Finding.objects.filter(pk=finding.pk).update(retest_due_at=now)
    monkeypatch.setattr(engine, "retest", refused)
    assert lifecycle.run_due_retests(now)["refused"] == 1
    finding.refresh_from_db()
    assert finding.retest_note.startswith("Scheduled retest refused")
    assert audited("finding.retest_scheduled_run", team["org"])


def test_a_change_finding_is_checked_again_by_a_monitoring_run(team, monkeypatch):
    from monitoring import tasks as monitoring_tasks
    from monitoring.models import MonitoringRun

    org, now = team["org"], timezone.now()
    domain = verified_scope(org, "example.com", kind="domain")
    host = Asset.objects.create(
        organization=org,
        scope=domain,
        kind=Asset.Kind.HOSTNAME,
        identifier="files.example.com",
        first_seen=now,
        last_seen=now,
    )
    change = Finding.objects.create(
        organization=org,
        asset=host,
        fingerprint_id="change:new-host",
        title="New host name",
        priority="planned",
        first_seen=now - timedelta(days=70),
        last_seen=now,
        opened_at=now - timedelta(days=70),
        due_at=now - timedelta(days=10),
    )
    queued = []
    monkeypatch.setattr(monitoring_tasks.monitor_organization, "delay", lambda *a: queued.append(a))
    summary = lifecycle.enforce(now)
    change.refresh_from_db()
    assert summary["overdue"] >= 1
    assert summary["monitoring"] == 1
    assert change.retest_note == "Checked again by a monitoring run."
    assert queued == [(org.pk, MonitoringRun.objects.get(organization=org).pk)]


def test_the_lifecycle_runs_every_hour():
    entry = next(
        e
        for e in settings.CELERY_BEAT_SCHEDULE.values()
        if e["task"] == "remediation.enforce_deadlines"
    )
    assert entry["schedule"] == 60 * 60
    from remediation.tasks import enforce_deadlines

    assert set(enforce_deadlines()) >= {"expired", "overdue"}


# --- Pages and metrics ----------------------------------------------------------------------


def test_the_list_filters_by_status_and_deadline(client, team):
    org, finding = team["org"], team["finding"]
    run_import(
        org,
        [Row(ip="192.0.2.30", port=47808, transport="udp", protocol="bacnet")],
        source="inventory",
    )
    bacnet = Finding.objects.get(organization=org, asset__port=47808)
    Finding.objects.filter(pk=finding.pk).update(due_at=timezone.now() - timedelta(hours=1))
    client.force_login(team["viewer"])
    url = reverse("remediation:list", args=[org.slug])

    def titles(status):
        page = client.get(url, {"status": status}).content.decode()
        return [t for t in (finding.title, bacnet.title) if t in page]

    assert titles("active") == [finding.title, bacnet.title]
    assert titles("overdue") == [finding.title]
    assert titles("due_soon") == []
    lifecycle.request_acceptance(
        bacnet,
        user=team["analyst"],
        reason=REASON,
        expires_on=timezone.localdate() + timedelta(days=9),
    )
    assert titles("pending") == [bacnet.title]
    lifecycle.approve_acceptance(RiskAcceptance.objects.get(), approver=team["first"])
    assert titles("accepted") == [bacnet.title]
    assert titles("resolved") == []
    page = client.get(url, {"status": "nonsense"}).content.decode()
    assert "Overdue since" in page


def test_the_dashboard_counts_overdue_findings(client, team):
    org = team["org"]
    client.force_login(team["viewer"])
    page = client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()
    assert "Everything is on time" in page
    Finding.objects.filter(pk=team["finding"].pk).update(
        due_at=timezone.now() - timedelta(minutes=5)
    )
    page = client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()
    assert "tile-alert" in page
    assert "Not fixed in time" in page
    assert f"{reverse('remediation:list', args=[org.slug])}?status=overdue" in page


def test_metrics_count_fixes_and_accepted_risks_apart(team):
    org, finding = team["org"], team["finding"]
    run_import(
        org,
        [Row(ip="192.0.2.30", port=47808, transport="udp", protocol="bacnet")],
        source="inventory",
    )
    fixed = Finding.objects.get(organization=org, asset__port=47808)
    Finding.objects.filter(pk=fixed.pk).update(
        status=Finding.Status.RESOLVED, resolved_at=fixed.first_seen + timedelta(days=1)
    )
    accepted(team)
    acceptance = RiskAcceptance.objects.get()
    RiskAcceptance.objects.filter(pk=acceptance.pk).update(
        decided_at=finding.first_seen + timedelta(days=2)
    )
    summary = organization_summary(org)
    assert summary["resolved"] == 1
    assert summary["median_days_to_remediate"] == 1.0
    assert summary["fixed_within_target"] == 1.0
    assert summary["accepted"] == 1
    assert summary["median_days_to_accept"] == 2.0
    assert summary["open"] == 0  # an accepted risk is neither open nor fixed


def test_risks_accepted_before_two_person_approval_get_an_end_date(team):
    migration = import_module("remediation.migrations.0005_lifecycle_data")
    finding = team["finding"]
    Finding.objects.filter(pk=finding.pk).update(
        status=Finding.Status.ACCEPTED, status_note="Old one-person acceptance."
    )
    decoy_asset = Asset.objects.create(
        organization=team["org"],
        ip="192.0.2.99",
        port=23,
        first_seen=timezone.now(),
        last_seen=timezone.now(),
        scope=team["scope"],
        is_decoy=True,
    )
    Finding.objects.create(
        organization=team["org"],
        asset=decoy_asset,
        fingerprint_id="telnet",
        title="Telnet",
        status=Finding.Status.ACCEPTED,
        status_note="Marked as a decoy by the owner.",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    migration.forwards(apps, None)
    legacy = RiskAcceptance.objects.get()
    assert legacy.finding_id == finding.pk
    assert legacy.status == RiskAcceptance.Status.APPROVED
    assert legacy.expires_on == timezone.localdate() + timedelta(days=90)
    assert legacy.reason == "Old one-person acceptance."


def test_training_findings_get_no_scheduled_retest(team):
    Organization.objects.filter(pk=team["org"].pk).update(is_training=True)
    sign_rules(team)
    finding = Finding.objects.select_related("organization", "asset__scope").get(
        pk=team["finding"].pk
    )
    lifecycle.schedule_retest(finding, now=timezone.now())
    assert finding.retest_due_at is None
    assert finding.retest_note.startswith("Training data")
