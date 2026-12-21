"""The check of a whole verified network (ADR 0011): targets, the cursor, the guard, the findings
it opens, the schedule and the pages. The recorded prober never opens a socket."""

import io
from datetime import UTC, datetime, time, timedelta

import pytest
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.models import Asset, ImportBatch, Observation
from inventory.services import run_import
from orgs.models import Membership
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from validation import engine, tasks
from validation.egress import PROTECTED_REFUSAL
from validation.models import Level, Probe, TestingControl, TestingPolicy, TestRun
from validation.training import RecordedProber

NO_WAIT = {"sleep": lambda seconds: None}


def sign(scope, user, *, level=Level.SAFE_ACTIVE, rate=300, window=None):
    policy, _ = TestingPolicy.objects.get_or_create(scope=scope)
    policy.level = level
    policy.rules_of_engagement = "Level 1 checks of our own office network."
    policy.max_probes_per_minute = rate
    policy.window_start, policy.window_end = window or (None, None)
    policy.contact = "noc@example.com"
    policy.signed_by = user
    policy.signed_at = timezone.now()
    policy.save()
    return policy


@pytest.fixture
def office(member):
    """A /28 (14 addresses) with signed level-1 rules and no window. The recorded services of the
    training scenario live at 192.0.2.3:8080 and 192.0.2.5:5900."""
    user, org, _ = member(role=Membership.Role.ADMIN)
    scope = verified_scope(org, "192.0.2.0/28")
    sign(scope, user)
    scope.user = user
    return scope


def sweep(scope, **kwargs):
    run = engine.start_sweep(scope, user=None)
    return engine.execute_run(run, prober=RecordedProber(), **NO_WAIT, **kwargs)


def not_in_inventory(org):
    return Finding.objects.filter(organization=org, fingerprint_id__endswith="not-in-inventory")


# --- What it checks -------------------------------------------------------------------------------


def test_a_sweep_checks_the_next_addresses_and_continues_later(office, settings):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 5
    # The three checks run back to back here; in real life each one waits between probes.
    settings.ACTIVE_TESTING_MAX_PROBES_PER_MINUTE = 2000
    sign(office, office.user, rate=2000)
    org = office.organization
    Asset.objects.create(
        organization=org,
        kind=Asset.Kind.IP,
        identifier="192.0.2.2",
        status=Asset.Status.CONFIRMED,
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    run = sweep(office)
    assert run.status == TestRun.Status.COMPLETED, run.summary
    assert run.kind == TestRun.Kind.SWEEP
    assert run.level == Level.SAFE_ACTIVE
    assert run.sweep["first"] == "192.0.2.1"
    assert run.sweep["last"] == "192.0.2.6"
    assert (run.sweep["addresses"], run.sweep["known"], run.sweep["total"]) == (5, 1, 14)
    assert not run.sweep["complete"]
    assert not Probe.objects.filter(run=run, ip="192.0.2.2").exists()  # known: skipped
    assert run.open_services == 2
    assert "2 open services, 2 that nobody listed" in run.summary
    policy = TestingPolicy.objects.get(scope=office)
    assert policy.sweep_next == 6

    findings = not_in_inventory(org)
    assert sorted(f.asset.endpoint for f in findings) == [
        "192.0.2.3:8080/tcp",
        "192.0.2.5:5900/tcp",
    ]
    jenkins = findings.get(asset__port=8080)
    assert jenkins.change["source"] == "the check of the whole network"
    assert jenkins.change["text"].startswith("The check of 192.0.2.0/28 found 192.0.2.3:8080/tcp")
    assert "Jenkins" in jenkins.change["text"]
    batch = ImportBatch.objects.get(organization=org, source=ImportBatch.Source.SWEEP)
    assert batch.filename == f"network check {run.pk}"
    # Nobody listed the screen-sharing service, and it carries a known risk: the chain raises both.
    vnc = findings.get(asset__port=5900)
    assert [c["rule"] for c in vnc.decision["combinations"]] == ["unlisted-service-with-known-risk"]
    assert vnc.decision["combinations"][0]["raised"]

    second = sweep(office)
    assert second.sweep["first"] == "192.0.2.7"
    assert second.sweep["last"] == "192.0.2.11"
    third = sweep(office)
    assert third.sweep["addresses"] == 3
    assert third.sweep["complete"]
    assert "nothing open on the tested ports" in third.summary
    policy.refresh_from_db()
    assert policy.sweep_next == 0  # covered: the next check starts again from the beginning


def test_every_probe_goes_through_the_guard_and_the_probe_log(office, settings):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 1
    run = sweep(office)
    ports = engine.port_plan()
    probes = Probe.objects.filter(run=run)
    assert probes.filter(action="tcp").count() == len(ports)
    assert run.probes_sent + run.probes_denied == probes.count()
    protected = [port for port, flag in ports.items() if flag]
    assert protected, "the knowledge base has protected ports"
    refused = probes.filter(outcome=Probe.Outcome.DENIED)
    assert set(refused.values_list("port", flat=True)) == set(protected)
    assert set(refused.values_list("detail", flat=True)) == {PROTECTED_REFUSAL}
    assert run.status == TestRun.Status.COMPLETED  # a protected port does not stop the check


def test_a_refusal_ends_the_run_where_it_happened(office, settings):
    """The rate limit stops the second address: the next run starts there."""
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 4
    allowed = sum(1 for protected in engine.port_plan().values() if not protected)
    TestingPolicy.objects.filter(scope=office).update(max_probes_per_minute=allowed + 5)
    run = sweep(office)
    assert run.status == TestRun.Status.COMPLETED
    assert run.sweep["addresses"] == 1
    assert run.sweep["stopped_at"] == "192.0.2.2"
    assert run.sweep["refused"] == "probe rate limit reached"
    assert "The guard refused 192.0.2.2 (probe rate limit reached)" in run.summary
    assert TestingPolicy.objects.get(scope=office).sweep_next == 1
    assert not Probe.objects.filter(run=run, ip="192.0.2.3").exists()

    TestingPolicy.objects.filter(scope=office).update(max_probes_per_minute=1)
    nothing = sweep(office)
    assert nothing.summary.startswith("Nothing was checked. The guard refused 192.0.2.2")
    assert TestingPolicy.objects.get(scope=office).sweep_next == 1


class RefusingIdentify(RecordedProber):
    """Answers like the recordings, but the guard refuses the request to the open web port."""

    def identify(self, guard, ip, port):
        from validation.egress import EgressDenied

        if port in (8080,):
            raise EgressDenied("probe rate limit reached")
        return super().identify(guard, ip, port)


def test_a_refused_web_request_ends_the_run_at_that_address(office, settings):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 5
    run = engine.start_sweep(office)
    run = engine.execute_run(run, prober=RefusingIdentify(), **NO_WAIT)
    assert run.sweep["addresses"] == 2
    assert run.sweep["stopped_at"] == "192.0.2.3"
    assert run.open_services == 0
    assert TestingPolicy.objects.get(scope=office).sweep_next == 2


def test_training_organizations_answer_from_recordings(member):
    from validation import probes

    _, real, _ = member()
    _, demo, _ = member(is_training=True)
    assert engine.prober_for(real) is probes
    assert isinstance(engine.prober_for(demo), RecordedProber)


def test_a_closed_window_ends_the_run_and_keeps_the_cursor(office):
    policy = sign(office, office.user, window=(time(8, 0), time(9, 0)))
    policy.sweep_next = 3
    TestingPolicy.objects.filter(pk=policy.pk).update(sweep_next=3)
    run = sweep(office, now=datetime.combine(timezone.now().date(), time(20, 0), tzinfo=UTC))
    assert run.status == TestRun.Status.REFUSED
    assert "window closed" in run.summary
    assert run.sweep["first"] == "192.0.2.4"  # the plan is kept on the run
    assert TestingPolicy.objects.get(scope=office).sweep_next == 3


def test_the_emergency_stop_ends_a_sweep(office):
    TestingControl.objects.update_or_create(
        organization=office.organization, defaults={"stopped": True}
    )
    run = sweep(office)
    assert run.status == TestRun.Status.STOPPED


def test_a_network_already_in_the_records_needs_no_check(member):
    user, org, _ = member()
    scope = verified_scope(org, "192.0.2.0/30")
    sign(scope, user)
    for address in ("192.0.2.1", "192.0.2.2"):
        Asset.objects.create(
            organization=org,
            kind=Asset.Kind.IP,
            identifier=address,
            first_seen=timezone.now(),
            last_seen=timezone.now(),
        )
    run = sweep(scope)
    assert run.summary == (
        "Every address of this network is already in your records: nothing to check."
    )
    assert run.probes_sent == 0


def test_only_ipv4_networks_with_signed_rules_are_walked(member):
    user, org, _ = member()
    domain = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    v6 = verified_scope(org, "2001:db8::/120")
    unsigned = verified_scope(org, "198.51.100.0/28")
    for scope in (domain, v6):
        sign(scope, user)
        with pytest.raises(ValidationError, match="IPv4"):
            engine.start_sweep(scope)
        assert engine.sweep_status(scope, engine.policy_for(scope)) is None
        assert engine.sweep_targets(scope, engine.policy_for(scope), 4) == ([], {})
    with pytest.raises(ValidationError, match="signed rules"):
        engine.start_sweep(unsigned)


def test_the_cursor_wraps_when_the_network_shrank(office):
    policy = engine.policy_for(office)
    policy.sweep_next = 500
    addresses, info = engine.sweep_targets(office, policy, 2)
    assert addresses == ["192.0.2.1", "192.0.2.2"]
    assert info["position"] == 2


def test_the_status_says_where_the_check_stands(office, settings):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 4
    policy = engine.policy_for(office)
    status = engine.sweep_status(office, policy)
    assert (status["total"], status["position"], status["size"]) == (14, 0, 4)
    assert status["last"] is None
    assert status["ports"] == len(engine.port_plan())
    run = sweep(office)
    policy.refresh_from_db()
    status = engine.sweep_status(office, policy)
    assert status["position"] == 4
    assert status["last"] == run


# --- Outside views and the inventory --------------------------------------------------------------


def service(org, ip, port, *sources):
    asset = Asset.objects.create(
        organization=org,
        kind=Asset.Kind.SERVICE,
        identifier=f"{ip}:{port}/tcp",
        ip=ip,
        port=port,
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    for source in sources:
        batch = ImportBatch.objects.create(organization=org, source=source)
        Observation.objects.create(
            asset=asset, batch=batch, source=source, observed_at=timezone.now()
        )
    return asset


def test_known_addresses_leave_out_what_only_outside_views_saw(office):
    org = office.organization
    service(org, "192.0.2.6", 22, "sweep")
    service(org, "192.0.2.8", 443, "sweep", "inventory")
    service(org, "192.0.2.9", 80)  # no observation: entered some other way, still known
    service(org, "198.51.100.1", 80, "inventory")  # another network
    assert engine.known_addresses(office) == {"192.0.2.8", "192.0.2.9"}
    addresses, _ = engine.targets(office)
    assert addresses == ["192.0.2.8", "192.0.2.9"]  # a scope test leaves the rest to the sweep


def test_a_listed_service_closes_the_finding(office, settings):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 5
    org = office.organization
    sweep(office)
    finding = not_in_inventory(org).get(asset__port=8080)
    assert finding.status in Finding.ACTIVE_STATUSES
    # Seeing it again from the sweep proves nothing new.
    TestingPolicy.objects.filter(scope=office).update(sweep_next=0)
    sweep(office)
    finding.refresh_from_db()
    assert finding.status in Finding.ACTIVE_STATUSES
    run_import(org, [engine._row("192.0.2.3", 8080, product="Jenkins")], source="inventory")
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == "Now known to another source (inventory)."


# --- The schedule ---------------------------------------------------------------------------------


def test_due_sweeps(office, member, make_org):
    now = timezone.now()
    assert engine.due_sweeps(now) == [office]  # never checked
    run = TestRun.objects.create(
        organization=office.organization,
        scope=office,
        kind=TestRun.Kind.SWEEP,
        level=1,
        status=TestRun.Status.COMPLETED,
    )
    assert engine.due_sweeps(now) == []  # checked this week, and covered
    TestingPolicy.objects.filter(scope=office).update(sweep_next=6)
    assert engine.due_sweeps(now) == []  # continuing, but the last slice is not an hour old
    TestRun.objects.filter(pk=run.pk).update(started_at=now - timedelta(hours=2))
    assert engine.due_sweeps(now) == [office]
    TestingPolicy.objects.filter(scope=office).update(sweep_next=0)
    TestRun.objects.filter(pk=run.pk).update(started_at=now - timedelta(days=8))
    assert engine.due_sweeps(now) == [office]  # a week later it starts again

    running = TestRun.objects.create(
        organization=office.organization, scope=office, kind=TestRun.Kind.SCOPE, level=1
    )
    assert engine.due_sweeps(now) == []  # another test is running on it
    running.delete()
    sign(office, office.user, window=(time(8, 0), time(9, 0)))
    late = datetime.combine(now.date(), time(20, 0), tzinfo=UTC)
    assert engine.due_sweeps(late) == []  # the window is closed
    sign(office, office.user)
    TestingControl.objects.update_or_create(
        organization=office.organization, defaults={"stopped": True}
    )
    assert engine.due_sweeps(now) == []
    TestingControl.objects.filter(organization=office.organization).update(stopped=False)
    sign(office, office.user, level=Level.PASSIVE)
    assert engine.due_sweeps(now) == []

    user, training, _ = member(is_training=True)
    sign(verified_scope(training, "198.51.100.0/28"), user)
    sign(verified_scope(training, "2001:db8::/120"), user)
    assert engine.due_sweeps(now) == []  # training data are never swept for real


def test_the_hourly_task_starts_each_due_check(office, monkeypatch):
    queued = []
    monkeypatch.setattr(tasks.execute_run, "delay", lambda run_id: queued.append(run_id))
    other = verified_scope(office.organization, "198.51.100.0/28")  # no rules: cannot start
    monkeypatch.setattr(engine, "due_sweeps", lambda: [office, other])
    assert tasks.check_networks() == 1
    run = TestRun.objects.get(kind=TestRun.Kind.SWEEP)
    assert queued == [run.pk]
    event = AuditEvent.objects.get(action="testing.sweep_started")
    assert event.details == {"network": "192.0.2.0/28", "trigger": "schedule"}


# --- The pages ------------------------------------------------------------------------------------


@pytest.fixture
def started(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "validation.views.background.start", lambda task, *args: calls.append((task.name, args))
    )
    return calls


def test_an_administrator_starts_the_check_from_the_rules_page(
    client, office, member, started, settings
):
    settings.ACTIVE_TESTING_SWEEP_ADDRESSES = 4
    org = office.organization
    policy_url = reverse("validation:policy", args=[org.slug, office.pk])
    sweep_url = reverse("validation:sweep", args=[org.slug, office.pk])
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    page = client.get(policy_url).content.decode()
    assert "Check of the whole network" in page
    assert sweep_url not in page
    assert client.post(sweep_url).status_code == 403

    client.force_login(office.user)
    page = client.get(policy_url).content.decode()
    assert sweep_url in page
    assert "Next address</dt><dd>1 of 14" in page
    response = client.post(sweep_url)
    run = TestRun.objects.get(kind=TestRun.Kind.SWEEP)
    assert response.url == reverse("validation:run", args=[org.slug, run.pk])
    assert started == [("validation.execute_run", (run.pk,))]
    assert AuditEvent.objects.filter(action="testing.sweep_started", organization=org).exists()
    assert "already running" in client.post(sweep_url, follow=True).content.decode()

    engine.execute_run(run, prober=RecordedProber(), **NO_WAIT)
    page = client.get(reverse("validation:run", args=[org.slug, run.pk])).content.decode()
    assert "Check of the whole network <code>192.0.2.0/28</code>" in page
    assert "Not in your inventory" in page
    assert "the next run continues from there" in page


def test_a_running_check_counts_its_probes_as_it_goes(client, office):
    """The counters are saved when a run ends: until then the page counts the probe log."""
    run = engine.start_sweep(office, user=None)
    outcomes = (
        (22, Probe.Outcome.CLOSED),
        (502, Probe.Outcome.DENIED),
        (8080, Probe.Outcome.OPEN),
    )
    for port, outcome in outcomes:
        Probe.objects.create(
            run=run, ip="192.0.2.3", port=port, action="tcp", level=1, outcome=outcome
        )
    client.force_login(office.user)
    page = client.get(
        reverse("validation:run", args=[office.organization.slug, run.pk])
    ).content.decode()
    assert 'Checks sent</span><span class="stat">2</span>' in page
    assert 'Blocked by the safety filter</span><span class="stat">1</span>' in page
    assert 'Open services</span><span class="stat">1</span>' in page
    run.refresh_from_db()
    assert run.probes_sent == 0  # the page only reads


def test_the_check_cannot_start_when_it_must_not(client, office, started):
    org = office.organization
    client.force_login(office.user)
    sweep_url = reverse("validation:sweep", args=[org.slug, office.pk])
    sign(office, office.user, window=(time(0, 0), time(0, 1)))
    if not engine.policy_for(office).in_window():
        assert "Outside the testing window" in client.post(sweep_url, follow=True).content.decode()
    sign(office, office.user)
    TestingControl.objects.update_or_create(organization=org, defaults={"stopped": True})
    assert "Testing is stopped" in client.post(sweep_url, follow=True).content.decode()
    TestingControl.objects.filter(organization=org).update(stopped=False)
    v6 = verified_scope(org, "2001:db8::/120")
    sign(v6, office.user)
    response = client.post(reverse("validation:sweep", args=[org.slug, v6.pk]), follow=True)
    assert "Only verified IPv4 networks" in response.content.decode()
    page = client.get(reverse("validation:policy", args=[org.slug, v6.pk])).content.decode()
    assert "Check of the whole network" not in page
    assert started == []


# --- Training scenario ---------------------------------------------------------------------------


def test_the_training_check_of_the_office_network_is_recorded(make_user):
    user = make_user(username="trainer")
    call_command(
        "load_training_data",
        username=user.username,
        scenario="logistics",
        history=True,
        stdout=io.StringIO(),
    )
    org = Membership.objects.get(user=user).organization
    office = org.scopes.get(value="192.0.2.0/24")
    run = TestRun.objects.get(scope=office, kind=TestRun.Kind.SWEEP)
    assert run.status == TestRun.Status.COMPLETED, run.summary
    assert run.sweep["addresses"] == engine.TRAINING_SWEEP_ADDRESSES
    assert run.sweep["first"] == "192.0.2.1"
    assert run.sweep["last"] == "192.0.2.6"
    assert run.probes_sent > 0
    assert "that nobody listed" in run.summary
    assert office.testing_policy.max_probes_per_minute == 300
    endpoints = sorted(f.asset.endpoint for f in not_in_inventory(org))
    assert endpoints == ["192.0.2.3:8080/tcp", "192.0.2.5:5900/tcp"]
    addresses, _ = engine.targets(office)
    assert "192.0.2.3" not in addresses
    assert "192.0.2.5" not in addresses
    from validation.training import record_training_sweep

    assert record_training_sweep(org) is False  # once


def test_the_rules_page_says_when_the_check_runs_by_itself(client, office, make_user):
    client.force_login(office.user)
    url = reverse("validation:policy", args=[office.organization.slug, office.pk])
    assert "runs by itself every hour the window is open" in client.get(url).content.decode()

    user = make_user(username="trainer")
    call_command("load_training_data", username=user.username, stdout=io.StringIO())
    org = Membership.objects.get(user=user).organization
    scope = org.scopes.get(value="192.0.2.0/24")
    client.force_login(user)
    page = client.get(reverse("validation:policy", args=[org.slug, scope.pk])).content.decode()
    assert "runs only when you press the button" in page
    assert "runs by itself" not in page
