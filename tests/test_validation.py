"""Active validation: egress guard, levels, runs, retest and simulation (iteration 9)."""

from datetime import UTC, datetime, time, timedelta

import pytest
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.models import Asset
from orgs.models import Membership
from remediation import services as remediation
from remediation.models import Finding
from scopes.models import Scope
from tests.test_inventory_import import verified_scope
from validation import engine, nuclei, probes
from validation.egress import EgressDenied, EgressGuard, TestingStopped
from validation.engine import RetestResult
from validation.models import Level, Probe, TestingControl, TestingPolicy, TestRun

pytestmark = pytest.mark.django_db


class FakeSocket:
    def __init__(self, reply=b""):
        self.reply = reply
        self.sent = b""
        self.closed = False

    def settimeout(self, _):
        pass

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        data, self.reply = self.reply[:n], self.reply[n:]
        return data

    def close(self):
        self.closed = True

    # What the TLS wrapper exposes after a handshake.
    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def getpeercert(self, binary_form=False):
        return b"certificate" if binary_form else {}


def http(status=200, body=b"", headers=b""):
    return b"HTTP/1.1 %d OK\r\n%s\r\n" % (status, headers) + body


@pytest.fixture
def network(monkeypatch):
    """Map (ip, port) to a fake service. Missing entries refuse the connection."""
    services = {}
    connections = []

    def connect(self, grant):
        connections.append((grant.ip, grant.port))
        factory = services.get((grant.ip, grant.port))
        if factory is None:
            raise ConnectionRefusedError
        return factory()

    monkeypatch.setattr(EgressGuard, "connect", connect)
    monkeypatch.setattr(probes, "_tls_context", lambda: _PlainContext())
    return services, connections


class _PlainContext:
    def wrap_socket(self, sock, server_hostname=None):
        return sock


def sign(scope, user, level=Level.SAFE_ACTIVE, *, approved_by=None, **extra):
    policy = engine.policy_for(scope)
    policy.level = level
    policy.rules_of_engagement = "Weekday tests of our own office network, contact the IT lead."
    policy.contact = "it@example.com"
    policy.window_start = policy.window_end = None
    for key, value in extra.items():
        setattr(policy, key, value)
    policy.sign(user)
    if approved_by:
        policy.approve_level3(approved_by)
    policy.save()
    return policy


@pytest.fixture
def org_setup(member):
    admin, org, _ = member()
    network_scope = verified_scope(org, "192.0.2.0/24")
    domain_scope = verified_scope(org, "example.com", kind=Scope.Kind.DOMAIN)
    return admin, org, network_scope, domain_scope


def new_run(scope, user, level=Level.SAFE_ACTIVE):
    return TestRun.objects.create(
        organization=scope.organization, scope=scope, level=level, requested_by=user
    )


# --- Policy -------------------------------------------------------------------------------------


def test_effective_level_needs_signature_and_second_approval(org_setup, member):
    admin, org, scope, _ = org_setup
    policy = engine.policy_for(scope)
    policy.level = Level.SIMULATION
    policy.save()
    assert policy.effective_level() == Level.PASSIVE  # not signed
    sign(scope, admin, Level.SIMULATION)
    policy.refresh_from_db()
    assert policy.effective_level() == Level.NON_INTRUSIVE  # level 3 not approved
    policy.approve_level3(admin)
    assert policy.effective_level() == Level.NON_INTRUSIVE  # same person cannot approve
    other, _, _ = member(org=org)
    policy.approve_level3(other)
    assert policy.effective_level() == Level.SIMULATION
    scope.proofs.update(valid_until=timezone.now() - timedelta(days=1))
    scope.refresh_verification()
    policy = TestingPolicy.objects.get(pk=policy.pk)
    assert policy.effective_level() == Level.PASSIVE  # expired proof


def test_windows():
    policy = TestingPolicy(window_start=time(22, 0), window_end=time(6, 0))
    assert policy.in_window(datetime(2026, 11, 28, 23, 0, tzinfo=UTC))
    assert not policy.in_window(datetime(2026, 11, 28, 12, 0, tzinfo=UTC))
    policy = TestingPolicy(window_start=time(9, 0), window_end=time(17, 0))
    assert policy.in_window(datetime(2026, 11, 28, 12, 0, tzinfo=UTC))
    assert TestingPolicy().in_window()


# --- Egress guard -------------------------------------------------------------------------------


def test_guard_allows_only_verified_addresses_at_the_signed_level(org_setup):
    admin, _, scope, _ = org_setup
    run = new_run(scope, admin)
    guard = EgressGuard(run, resolver=lambda host: [])
    with pytest.raises(EgressDenied, match="outside the verified scopes"):
        guard.authorize("192.0.2.10", 22, level=Level.SAFE_ACTIVE, action="tcp")  # unsigned
    sign(scope, admin)
    guard = EgressGuard(run, resolver=lambda host: [])
    assert guard.authorize("192.0.2.10", 22, level=Level.SAFE_ACTIVE, action="tcp").scope == scope
    with pytest.raises(EgressDenied, match="outside the verified scopes"):
        guard.authorize("198.51.100.1", 22, level=Level.SAFE_ACTIVE, action="tcp")
    with pytest.raises(EgressDenied, match="outside the verified scopes"):
        guard.authorize("192.0.2.10", 22, level=Level.NON_INTRUSIVE, action="tcp")
    with pytest.raises(EgressDenied, match="non-public"):
        guard.authorize("10.0.0.1", 22, level=Level.SAFE_ACTIVE, action="tcp")
    with pytest.raises(EgressDenied, match="not an IP"):
        guard.authorize("example.com", 22, level=Level.SAFE_ACTIVE, action="tcp")
    run.refresh_from_db()
    assert Probe.objects.filter(run=run, outcome=Probe.Outcome.DENIED).count() == 5


def test_shared_infrastructure_gets_http_on_the_verified_host_name_only(org_setup):
    admin, _, _, domain = org_setup
    sign(domain, admin)
    run = new_run(domain, admin)
    guard = EgressGuard(run, resolver=lambda host: ["198.51.100.7"])
    grant = guard.authorize(
        "198.51.100.7", 443, level=Level.SAFE_ACTIVE, action="http", hostname="www.example.com"
    )
    assert grant.scope == domain
    with pytest.raises(EgressDenied):
        guard.authorize(
            "198.51.100.7", 22, level=Level.SAFE_ACTIVE, action="tcp", hostname="www.example.com"
        )
    with pytest.raises(EgressDenied):
        guard.authorize(
            "198.51.100.7", 443, level=Level.SAFE_ACTIVE, action="tcp", hostname="www.example.com"
        )
    with pytest.raises(EgressDenied, match="no longer resolves"):
        EgressGuard(run, resolver=lambda host: ["198.51.100.8"]).authorize(
            "198.51.100.7", 443, level=Level.SAFE_ACTIVE, action="http", hostname="www.example.com"
        )


def test_guard_enforces_window_protection_rate_and_stop(org_setup, settings):
    admin, org, scope, _ = org_setup
    sign(scope, admin, window_start=time(0, 0), window_end=time(0, 1))
    run = new_run(scope, admin)
    noon = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
    with pytest.raises(EgressDenied, match="window"):
        EgressGuard(run, now=noon).authorize("192.0.2.10", 22, level=1, action="tcp")
    sign(scope, admin)
    with pytest.raises(EgressDenied, match="protected"):
        EgressGuard(run).authorize("192.0.2.10", 502, level=1, action="tcp", protected=True)
    now = timezone.now()
    sign(
        scope,
        admin,
        protected_exception="Plant shutdown on Saturday with the operator on site.",
        maintenance_start=now - timedelta(hours=1),
        maintenance_end=now + timedelta(hours=1),
    )
    assert EgressGuard(run).authorize("192.0.2.10", 502, level=1, action="tcp", protected=True)

    sign(scope, admin, max_probes_per_minute=2)
    cache.clear()
    guard = EgressGuard(run)
    guard.authorize("192.0.2.10", 22, level=1, action="tcp")
    guard.authorize("192.0.2.10", 22, level=1, action="tcp")
    with pytest.raises(EgressDenied, match="rate"):
        guard.authorize("192.0.2.10", 22, level=1, action="tcp")

    TestingControl.objects.create(organization=org, stopped=True)
    with pytest.raises(TestingStopped):
        EgressGuard(run).authorize("192.0.2.10", 22, level=1, action="tcp")
    TestingControl.objects.filter(organization=org).update(stopped=False)
    settings.ACTIVE_TESTING_ENABLED = False
    with pytest.raises(TestingStopped):
        EgressGuard(run).authorize("192.0.2.10", 22, level=1, action="tcp")


# --- Runs --------------------------------------------------------------------------------------


def _service(org, scope, ip, port, **extra):
    now = timezone.now()
    return Asset.objects.create(
        organization=org, scope=scope, ip=ip, port=port, first_seen=now, last_seen=now, **extra
    )


def test_level2_run_confirms_issues_and_skips_protected_ports(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    _service(org, scope, "192.0.2.10", 502)
    services, connections = network
    services[("192.0.2.10", 6379)] = lambda: FakeSocket(b"+PONG\r\n")
    services[("192.0.2.10", 80)] = lambda: FakeSocket(
        http(body=b"<html><title>Index of /</title></html>")
    )
    services[("192.0.2.10", 22)] = lambda: FakeSocket(b"SSH-2.0-OpenSSH_9.6\r\n")
    run = engine.start_run(scope, user=admin)
    assert run.level == Level.NON_INTRUSIVE
    engine.execute_run(run, sleep=lambda _: None)
    run.refresh_from_db()
    assert run.status == TestRun.Status.COMPLETED
    assert ("192.0.2.10", 502) not in connections  # protected without an exception
    assert run.probes_denied >= 1
    assert run.issues_found >= 2
    fingerprints = set(
        Finding.objects.filter(organization=org).values_list("fingerprint_id", flat=True)
    )
    assert {"redis", "directory-listing"} <= fingerprints
    assert Probe.objects.filter(run=run, action="redis-ping", outcome="issue").exists()


def test_run_needs_signed_rules_and_stops_on_emergency_stop(org_setup, network):
    admin, org, scope, _ = org_setup
    with pytest.raises(engine.ValidationError):
        engine.start_run(scope, user=admin)
    sign(scope, admin, max_probes_per_minute=600)
    _service(org, scope, "192.0.2.10", 22)
    run = engine.start_run(scope, user=admin)
    TestingControl.objects.create(organization=org, stopped=True)
    engine.execute_run(run, sleep=lambda _: None)
    run.refresh_from_db()
    assert run.status == TestRun.Status.STOPPED
    assert network[1] == []


def test_domain_scope_runs_http_only(org_setup, network, monkeypatch):
    admin, org, _, domain = org_setup
    sign(domain, admin, max_probes_per_minute=600)
    now = timezone.now()
    Asset.objects.create(
        organization=org,
        scope=domain,
        kind=Asset.Kind.HOSTNAME,
        identifier="www.example.com",
        first_seen=now,
        last_seen=now,
    )
    monkeypatch.setattr(engine, "resolve", lambda host: ["198.51.100.7"])
    network[0][("198.51.100.7", 443)] = lambda: FakeSocket(http(headers=b"Server: nginx\r\n"))
    run = engine.start_run(domain, user=admin)
    engine.execute_run(run, sleep=lambda _: None, resolver=lambda host: ["198.51.100.7"])
    assert network[1] == [("198.51.100.7", 443)]
    run.refresh_from_db()
    assert run.summary.startswith("No open services")


# --- Retest -----------------------------------------------------------------------------------


def _finding(org, asset, fingerprint="redis", status=Finding.Status.OPEN):
    now = timezone.now()
    return Finding.objects.create(
        organization=org,
        asset=asset,
        fingerprint_id=fingerprint,
        title="Redis",
        status=status,
        first_seen=now,
        last_seen=now,
    )


def test_retest_verifies_a_fix(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 6379)
    finding = _finding(org, asset, status=Finding.Status.MITIGATED)
    network[0][("192.0.2.10", 6379)] = lambda: FakeSocket(b"+PONG\r\n")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.PRESENT
    assert finding.status == Finding.Status.OPEN
    assert finding.verification["port"] == "open"

    network[0][("192.0.2.10", 6379)] = lambda: FakeSocket(b"-NOAUTH Authentication required\r\n")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.FIXED
    assert finding.status == Finding.Status.RESOLVED
    assert finding.verified_fixed_at is not None
    assert finding.resolution == "Verified fixed by retest"
    assert AuditEvent.objects.filter(action="finding.retested").count() == 2


def test_retest_of_a_closed_port_and_refusals(org_setup, network):
    admin, org, scope, _ = org_setup
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(org, asset, fingerprint="rdp-remote-desktop")
    with pytest.raises(engine.ValidationError):
        engine.retest(finding, user=admin)  # level 0
    sign(scope, admin, max_probes_per_minute=600)
    remediation.report_fixed(finding, user=admin)
    _, result = engine.retest(finding, user=admin)
    assert result is RetestResult.FIXED
    plc = _service(org, scope, "192.0.2.11", 502, fingerprint_id="modbus-tcp")
    with pytest.raises(engine.ValidationError, match="refused"):
        engine.retest(_finding(org, plc, fingerprint="modbus-tcp"), user=admin)
    now = timezone.now()
    named = Asset.objects.create(
        organization=org,
        kind=Asset.Kind.DOMAIN,
        identifier="example.com",
        first_seen=now,
        last_seen=now,
    )
    snmp = _service(org, scope, "192.0.2.12", 161, transport="udp")
    with pytest.raises(engine.ValidationError, match="UDP"):
        engine.retest(_finding(org, snmp, fingerprint="snmp"), user=admin)
    with pytest.raises(engine.ValidationError, match="network services"):
        engine.retest(_finding(org, named, fingerprint="x"), user=admin)


def _silent():
    raise TimeoutError


def test_silence_never_verifies_a_fix(client, org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(
        org, asset, fingerprint="rdp-remote-desktop", status=Finding.Status.MITIGATED
    )
    network[0][("192.0.2.10", 3389)] = _silent
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.INCONCLUSIVE
    assert finding.status == Finding.Status.MITIGATED
    assert finding.verified_fixed_at is None
    assert finding.resolved_at is None
    assert network[1] == [("192.0.2.10", 3389)] * 2  # one lost packet decides nothing

    client.force_login(admin)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "No conclusion" in page
    assert "Still present" not in page
    response = client.post(reverse("validation:retest", args=[org.slug, finding.pk]), follow=True)
    assert "silence does not prove a fix" in response.content.decode()


def test_silence_counts_only_while_the_same_address_answers_elsewhere(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(
        org, asset, fingerprint="rdp-remote-desktop", status=Finding.Status.MITIGATED
    )
    _service(org, scope, "192.0.2.10", 443)
    _service(org, scope, "192.0.2.11", 443)  # another address proves nothing about this one
    network[0][("192.0.2.10", 3389)] = _silent
    network[0][("192.0.2.10", 443)] = _silent
    network[0][("192.0.2.11", 443)] = lambda: FakeSocket(b"")
    _, result = engine.retest(finding, user=admin)
    assert result is RetestResult.INCONCLUSIVE
    assert ("192.0.2.11", 443) not in network[1]

    network[0][("192.0.2.10", 443)] = lambda: FakeSocket(b"")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.FIXED
    assert "port 443" in finding.verification["witness"]


def test_a_stopped_service_is_not_a_verified_fix(client, org_setup, network):
    """A service stopped for maintenance refuses connections, exactly like one that was removed.
    A refusal used to verify a fix by itself. Now it confirms a fix somebody reported."""
    from remediation import lifecycle

    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(org, asset, fingerprint="rdp-remote-desktop")  # open: nobody fixed it
    _, result = engine.retest(finding, user=admin)  # nothing listens: the connection is refused
    finding.refresh_from_db()
    assert result is RetestResult.INCONCLUSIVE
    assert (finding.status, finding.verified_fixed_at) == (Finding.Status.OPEN, None)
    assert finding.verification["port"] == "closed"
    assert finding.verification["why"] == engine.NO_FIX_REPORTED

    client.force_login(admin)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "No conclusion</span>" in page
    assert "nobody has reported a fix" in page
    assert "Verified fixed" not in page

    # The retest the platform runs by itself, when a deadline passes, does not close it either.
    Finding.objects.filter(pk=finding.pk).update(retest_due_at=timezone.now())
    assert lifecycle.run_due_retests()["retested"] == 1
    finding.refresh_from_db()
    assert (finding.status, finding.verified_fixed_at) == (Finding.Status.OPEN, None)
    assert finding.retest_note == "Scheduled retest: no conclusion."

    remediation.report_fixed(finding, user=admin, note="Closed 3389 on the firewall.")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.FIXED
    assert finding.verified_fixed_at is not None
    assert "why" not in finding.verification


def test_a_service_too_busy_to_answer_is_not_a_verified_fix(org_setup, network):
    """A service that stops accepting connections is silent while the next port answers: the
    rule "silence with a witness" called that a fix. It needs a reported fix too, and a fix that
    rests on silence is tested again the next day instead of a month later."""
    from remediation import history

    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389, fingerprint_id="rdp-remote-desktop")
    finding = _finding(org, asset, fingerprint="rdp-remote-desktop")
    _service(org, scope, "192.0.2.10", 443)
    network[0][("192.0.2.10", 3389)] = _silent  # too busy: it accepts nothing
    network[0][("192.0.2.10", 443)] = lambda: FakeSocket(b"")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.INCONCLUSIVE
    assert finding.status == Finding.Status.OPEN
    assert finding.verification["why"] == engine.NO_FIX_REPORTED

    # Someone reported a fix and the port is silent, with a witness: that still verifies it,
    # which a busy service could fake for a while. So it is looked at again the next day.
    remediation.report_fixed(finding, user=admin)
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.FIXED
    fix = finding.fixes.get()
    assert fix.recheck_due_at == finding.resolved_at + timedelta(days=1)

    network[0][("192.0.2.10", 3389)] = lambda: FakeSocket(b"")  # it was only busy
    assert history.run_due_rechecks(now=timezone.now() + timedelta(days=1, minutes=1)) == {
        "rechecked": 0,
        "came_back": 1,
    }
    finding.refresh_from_db()
    assert (finding.status, finding.verified_fixed_at) == (Finding.Status.OPEN, None)


def test_the_witness_is_asked_before_and_after_the_silent_port(client, org_setup, network):
    """Asked once, after the silence, a witness could answer just as an outage ends."""
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(
        org, asset, fingerprint="rdp-remote-desktop", status=Finding.Status.MITIGATED
    )
    _service(org, scope, "192.0.2.10", 443)
    port, witness = ("192.0.2.10", 3389), ("192.0.2.10", 443)

    def answers_from(number, place):
        """A service that is silent until it has been asked ``number`` times: the outage ends."""

        def connect():
            if network[1].count(place) < number:
                raise TimeoutError
            return FakeSocket(b"")

        return connect

    # The outage ends after the two silent tries: the port answers when asked again.
    network[0][port] = answers_from(3, port)
    network[0][witness] = lambda: FakeSocket(b"")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.PRESENT
    assert network[1] == [port, port, witness, port]
    assert finding.status == Finding.Status.OPEN

    # The witness answers once and then no more: the address was not reachable after the silence.
    network[1].clear()
    remediation.report_fixed(finding, user=admin)
    network[0][port] = _silent

    def once():
        if network[1].count(witness) > 1:
            raise TimeoutError
        return FakeSocket(b"")

    network[0][witness] = once
    _, result = engine.retest(finding, user=admin)
    assert result is RetestResult.INCONCLUSIVE
    assert network[1] == [port, port, witness, port, witness]

    # Silent between two answers of the witness: only that counts.
    network[1].clear()
    network[0][witness] = lambda: FakeSocket(b"")
    _, result = engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert result is RetestResult.FIXED
    assert network[1] == [port, port, witness, port, witness]
    assert finding.verification["witness"] == (
        "port 443 of the same address answered before and after (open)"
    )
    client.force_login(admin)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "answered before and after (open). That shows the address can be reached" in page
    assert "not that the same machine answered" in page


def test_a_check_without_an_answer_cannot_vouch_for_a_fix(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    redis = _finding(org, _service(org, scope, "192.0.2.10", 6379))
    network[0][("192.0.2.10", 6379)] = lambda: FakeSocket(b"")
    assert engine.retest(redis, user=admin)[1] is RetestResult.INCONCLUSIVE
    search = _finding(org, _service(org, scope, "192.0.2.10", 9200), fingerprint="elasticsearch")
    network[0][("192.0.2.10", 9200)] = lambda: FakeSocket(http(503))
    assert engine.retest(search, user=admin)[1] is RetestResult.INCONCLUSIVE
    network[0][("192.0.2.10", 9200)] = lambda: FakeSocket(http(401))
    assert engine.retest(search, user=admin)[1] is RetestResult.FIXED


def test_a_problem_that_comes_back_loses_its_proof(org_setup, network):
    from inventory.models import Observation
    from remediation import services

    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389, fingerprint_id="rdp-remote-desktop")
    finding = _finding(org, asset, fingerprint="rdp-remote-desktop")

    def fix():
        network[0].pop(("192.0.2.10", 3389), None)
        remediation.report_fixed(finding, user=admin)
        engine.retest(finding, user=admin)
        finding.refresh_from_db()
        assert finding.verified_fixed_at is not None

    fix()
    network[0][("192.0.2.10", 3389)] = _silent
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED  # silence does not undo a proof either
    assert finding.verification["result"] == "fixed"

    network[0][("192.0.2.10", 3389)] = lambda: FakeSocket(b"")
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.verified_fixed_at is None
    assert finding.reopened_count == 1

    fix()
    services.record_observation(asset, Observation(observed_at=timezone.now(), cves=[]))
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.verified_fixed_at is None

    fix()
    services.reopen(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.verified_fixed_at is None


def test_training_retests_answer_from_the_scenario(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    type(org).objects.filter(pk=org.pk).update(is_training=True)
    finding = _finding(org, _service(org, scope, "192.0.2.10", 3389), fingerprint="rdp")
    finding = Finding.objects.get(pk=finding.pk)
    _, result = engine.retest(finding, user=admin)
    assert result is RetestResult.FIXED
    assert finding.verification["recorded"] is True
    assert network[1] == []  # nothing left the machine
    assert Probe.objects.get().detail == "recorded training answer"


def test_a_practice_retest_says_that_its_answer_is_recorded(client, org_setup, network):
    """Practice data: no connection is opened, and the label, the message, the resolution and
    the activity record all say so."""
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    type(org).objects.filter(pk=org.pk).update(is_training=True)
    finding = _finding(org, _service(org, scope, "192.0.2.10", 3389), fingerprint="rdp")
    client.force_login(admin)
    response = client.post(reverse("validation:retest", args=[org.slug, finding.pk]), follow=True)
    body = response.content.decode()
    finding.refresh_from_db()
    assert network[1] == []  # nothing left the machine
    assert finding.status == Finding.Status.RESOLVED
    assert finding.resolution == engine.RECORDED_RESOLUTION
    assert finding.verified_by == "the practice scenario's recorded answer"
    assert "Verified fixed (practice): the scenario&#x27;s recorded answer" in body  # the message
    assert "Verified fixed (practice)</span> by the practice scenario" in body  # the page
    assert "No connection was opened" in body
    assert "Verified fixed by a retest" not in body
    assert "Verified fixed: the retest no longer finds the issue" not in body
    event = AuditEvent.objects.get(action="finding.retested")
    assert event.details["recorded"] is True


def test_the_label_says_which_check_verified_the_fix():
    now = timezone.now()
    assert Finding().verified_by == ""
    assert Finding(verified_fixed_at=now, verification={"run": 1}).verified_by == "a retest"
    assert (
        Finding(verified_fixed_at=now, verification={"source": "cloud"}).verified_by
        == "a check of the cloud account"
    )
    assert (
        Finding(verified_fixed_at=now, verification={"source": "monitoring"}).verified_by
        == "the posture checks"
    )
    assert "recorded" in Finding(verified_fixed_at=now, verification={"recorded": True}).verified_by


# --- Simulation -------------------------------------------------------------------------------


def test_simulation_needs_level3_and_never_stores_the_password(org_setup, network, member):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.SIMULATION)
    kwargs = {
        "target": "192.0.2.10",
        "port": 80,
        "path": "/admin",
        "username": "admin",
        "password": "Vendor-Default-1",
    }
    with pytest.raises(engine.ValidationError, match="second administrator"):
        engine.simulate(scope, user=admin, **kwargs)
    other, _, _ = member(org=org)
    policy = TestingPolicy.objects.get(scope=scope)
    policy.approve_level3(other)
    policy.save()
    sockets = []

    def service():
        sockets.append(FakeSocket(http(200)))
        return sockets[-1]

    network[0][("192.0.2.10", 80)] = service
    _, outcome = engine.simulate(scope, user=admin, **kwargs)
    assert outcome.issue
    assert b"Authorization: Basic " in sockets[0].sent
    assert len(sockets) == 1  # exactly one attempt
    stored = " ".join(Probe.objects.values_list("detail", flat=True)) + str(
        list(AuditEvent.objects.values_list("details", flat=True))
    )
    assert "Vendor-Default-1" not in stored
    network[0][("192.0.2.10", 80)] = lambda: FakeSocket(http(401))
    _, outcome = engine.simulate(scope, user=admin, **kwargs)
    assert not outcome.issue


# --- External engine --------------------------------------------------------------------------


def test_external_engine_is_pinned_and_excludes_intrusive_templates(tmp_path, settings):
    assert not nuclei.configured()
    with pytest.raises(nuclei.EngineUnavailable):
        nuclei.verify_binary()
    binary = tmp_path / "engine"
    binary.write_bytes(b"pretend binary")
    settings.NUCLEI_BINARY, settings.NUCLEI_SHA256 = str(binary), "0" * 64
    settings.NUCLEI_VERSION = "v3.4.10"
    with pytest.raises(nuclei.EngineUnavailable, match="hash"):
        nuclei.run(["https://www.example.com"], rate_per_minute=60)
    import hashlib

    settings.NUCLEI_SHA256 = hashlib.sha256(b"pretend binary").hexdigest()
    seen = {}

    class Completed:
        stderr = ""
        stdout = (
            '{"template-id": "x", "info": {"name": "Exposed panel", "severity": "medium"},'
            ' "matched-at": "https://www.example.com/admin"}\nnot json\n'
        )

    class Version:
        stdout = ""
        stderr = "[INF] Nuclei Engine Version: v3.4.10"

    def runner(cmd, **kwargs):
        if cmd[1:] == ["-version"]:
            return Version()
        seen["cmd"], seen["kwargs"] = cmd, kwargs
        return Completed()

    found = nuclei.run(["https://www.example.com"], rate_per_minute=120, runner=runner)
    assert found[0]["name"] == "Exposed panel"
    tags = seen["cmd"][seen["cmd"].index("-exclude-tags") + 1]
    assert set(tags.split(",")) == {"intrusive", "dos", "fuzz", "bruteforce", "rce"}
    assert seen["kwargs"]["shell"] is False
    assert nuclei.run([], rate_per_minute=60) == []
    settings.NUCLEI_VERSION = "v3.5.0"
    with pytest.raises(nuclei.EngineUnavailable, match="version"):
        nuclei.run(["https://www.example.com"], rate_per_minute=120, runner=runner)
    settings.NUCLEI_VERSION = ""
    assert not nuclei.configured()


# --- Views ------------------------------------------------------------------------------------


def test_policy_views_sign_approve_start_and_stop(client, org_setup, member, network):
    admin, org, scope, _ = org_setup
    second, _, _ = member(org=org)
    client.force_login(admin)
    url = reverse("validation:policy", args=[org.slug, scope.pk])
    assert client.get(url).status_code == 200
    response = client.post(
        url,
        {
            "level": 3,
            "rules_of_engagement": "too short",
            "contact": "",
            "max_probes_per_minute": 60,
        },
    )
    assert response.status_code == 200
    assert not engine.policy_for(scope).is_signed
    client.post(
        url,
        {
            "level": 3,
            "contact": "it@example.com",
            "max_probes_per_minute": 600,
            "confirm": "on",
            "rules_of_engagement": "Weekday tests of the office network; call the IT lead to stop.",
        },
    )
    policy = engine.policy_for(scope)
    assert policy.is_signed
    assert policy.effective_level() == Level.NON_INTRUSIVE
    approve = reverse("validation:approve", args=[org.slug, scope.pk])
    client.post(approve)
    assert not engine.policy_for(scope).level3_approved
    client.force_login(second)
    client.post(approve)
    assert engine.policy_for(scope).effective_level() == Level.SIMULATION

    response = client.post(reverse("validation:start", args=[org.slug, scope.pk]))
    run = TestRun.objects.get()
    assert response.url == reverse("validation:run", args=[org.slug, run.pk])
    assert client.get(response.url).status_code == 200

    client.post(reverse("validation:stop", args=[org.slug]))
    assert TestingControl.objects.get(organization=org).stopped
    response = client.post(reverse("validation:start", args=[org.slug, scope.pk]))
    assert TestRun.objects.count() == 1
    client.post(reverse("validation:stop", args=[org.slug]), {"action": "resume"})
    assert not TestingControl.objects.get(organization=org).stopped
    assert (
        "Stop everything"
        in client.get(reverse("validation:overview", args=[org.slug])).content.decode()
    )


def test_views_enforce_roles_and_tenancy(client, org_setup, member, network):
    admin, org, scope, _ = org_setup
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    assert client.post(reverse("validation:start", args=[org.slug, scope.pk])).status_code in (
        403,
        404,
    )
    assert client.post(reverse("validation:stop", args=[org.slug])).status_code in (403, 404)
    url = reverse("validation:policy", args=[org.slug, scope.pk])
    assert client.post(url, {"level": 1}).status_code == 403
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(reverse("validation:overview", args=[org.slug])).status_code == 404

    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.10", 3389)
    finding = _finding(org, asset, fingerprint="rdp-remote-desktop")
    client.force_login(analyst)
    response = client.post(reverse("validation:retest", args=[org.slug, finding.pk]), follow=True)
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN  # the port refuses, and nobody reported a fix
    assert "nobody has reported a fix" in response.content.decode()
    remediation.report_fixed(finding, user=analyst)
    response = client.post(reverse("validation:retest", args=[org.slug, finding.pk]))
    assert response.status_code == 302
    finding.refresh_from_db()
    assert finding.status == Finding.Status.RESOLVED


def test_simulation_view(client, org_setup, member, network):
    admin, org, scope, _ = org_setup
    other, _, _ = member(org=org)
    sign(scope, admin, Level.SIMULATION, approved_by=other)
    network[0][("192.0.2.10", 80)] = lambda: FakeSocket(http(401))
    client.force_login(admin)
    page = client.get(reverse("validation:policy", args=[org.slug, scope.pk])).content.decode()
    assert "Controlled simulation" in page
    url = reverse("validation:simulate", args=[org.slug, scope.pk])
    response = client.post(
        url, {"target": "192.0.2.10", "port": 80, "path": "/", "username": "a", "password": "b"}
    )
    assert response.status_code == 302
    assert TestRun.objects.filter(status=TestRun.Status.COMPLETED).exists()
    response = client.post(url, {"target": "192.0.2.10", "port": 80, "path": "bad path"})
    assert response.status_code == 302


# --- Probes in detail -------------------------------------------------------------------------


def test_level2_checks_report_both_outcomes(org_setup, network):
    admin, _, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    services, _ = network
    run = new_run(scope, admin, Level.NON_INTRUSIVE)
    guard = EgressGuard(run)
    ip = "192.0.2.10"
    services[(ip, 9200)] = lambda: FakeSocket(http(body=b'{"cluster_name": "logs"}'))
    services[(ip, 2375)] = lambda: FakeSocket(http(body=b'{"ApiVersion": "1.45"}'))
    services[(ip, 80)] = lambda: FakeSocket(http(body=b"ref: refs/heads/main\n"))
    check_git_exposed = probes.CHECKS_BY_FINGERPRINT["published-secrets"][0]
    assert probes.check_elasticsearch_open(guard, ip, 9200).protocol == "elasticsearch"
    assert probes.check_docker_api_open(guard, ip, 2375).issue
    # The same answer to any address is a quirk of the site, not a published folder.
    assert "any address" in check_git_exposed(guard, ip, 80).detail
    assert not probes.check_directory_listing(guard, ip, 80).issue
    services[(ip, 9200)] = lambda: FakeSocket(http(401))
    services[(ip, 2375)] = lambda: FakeSocket(http(404))
    services[(ip, 80)] = lambda: FakeSocket(http(404))
    assert not probes.check_elasticsearch_open(guard, ip, 9200).issue
    assert not probes.check_docker_api_open(guard, ip, 2375).issue
    assert not check_git_exposed(guard, ip, 80).issue
    assert probes.check_redis_open(guard, ip, 6380) is None  # closed port
    del services[(ip, 80)]
    assert probes.check_directory_listing(guard, ip, 80) is None
    with pytest.raises(ValueError, match="unsafe path"):
        probes.http_request(guard, ip, 80, path="no-slash")


@pytest.mark.parametrize(
    ("port", "answer", "found"),
    [
        (6443, (200, b'{"major": "1", "gitVersion": "v1.38.0"}'), True),
        (6443, (401, b'{"kind": "Status", "apiVersion": "v1"}'), True),
        (6443, (401, b"<h1>Sign in</h1>"), False),
        (6443, (200, b"ok"), False),
        (10250, (200, b"ok"), True),
        (10250, (200, b"<html>ok</html>"), False),
    ],
)
def test_kubernetes_is_asked_one_harmless_question(
    org_setup, network, monkeypatch, port, answer, found
):
    admin, _, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    asked = []

    def request(guard, ip, port, **options):
        asked.append(options["path"])
        return probes.HttpResponse(answer[0], {}, answer[1], "", "", "")

    monkeypatch.setattr(probes, "http_request", request)
    guard = EgressGuard(new_run(scope, admin, Level.NON_INTRUSIVE))
    assert probes.check_kubernetes(guard, "192.0.2.10", port).issue is found
    assert asked == ["/healthz" if port == 10250 else "/version"]


def test_tcp_connect_handles_timeouts_and_silent_services(org_setup, monkeypatch):
    admin, _, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    run = new_run(scope, admin)
    guard = EgressGuard(run)

    def timeout(self, grant):
        raise TimeoutError

    monkeypatch.setattr(EgressGuard, "connect", timeout)
    assert probes.tcp_connect(guard, "192.0.2.10", 22) == (Probe.Outcome.FILTERED, "")

    class Silent(FakeSocket):
        def recv(self, n):
            raise TimeoutError

    monkeypatch.setattr(EgressGuard, "connect", lambda self, grant: Silent())
    assert probes.tcp_connect(guard, "192.0.2.10", 22) == (Probe.Outcome.OPEN, "")


def test_real_connect_goes_to_the_checked_address(org_setup, monkeypatch):
    admin, _, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    guard = EgressGuard(new_run(scope, admin))
    grant = guard.authorize("192.0.2.10", 9, level=1, action="tcp")
    seen = {}

    class Sock:
        def __init__(self, family, kind):
            seen["family"] = family

        def settimeout(self, value):
            seen["timeout"] = value

        def connect(self, address):
            seen["address"] = address
            raise ConnectionRefusedError

        def close(self):
            seen["closed"] = True

    monkeypatch.setattr("validation.egress.socket.socket", Sock)
    with pytest.raises(ConnectionRefusedError):
        guard.connect(grant)
    assert seen["address"] == ("192.0.2.10", 9)
    assert seen["closed"]


def test_level2_web_checks_on_verified_host_names(org_setup, network, monkeypatch):
    admin, org, _, domain = org_setup
    sign(domain, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    now = timezone.now()
    Asset.objects.create(
        organization=org,
        scope=domain,
        kind=Asset.Kind.HOSTNAME,
        identifier="files.example.com",
        first_seen=now,
        last_seen=now,
    )
    monkeypatch.setattr(engine, "resolve", lambda host: ["198.51.100.9"])
    network[0][("198.51.100.9", 443)] = lambda: FakeSocket(http(body=b"<title>Index of /</title>"))
    run = engine.start_run(domain, user=admin)
    engine.execute_run(run, sleep=lambda _: None, resolver=lambda host: ["198.51.100.9"])
    run.refresh_from_db()
    assert run.issues_found >= 1
    assert Finding.objects.filter(fingerprint_id="directory-listing").exists()


def test_policy_form_validation():
    from validation.forms import PolicyForm

    form = PolicyForm(
        {
            "level": 0,
            "max_probes_per_minute": 60,
            "confirm": "on",
            "maintenance_start": "2026-12-01T10:00",
        }
    )
    assert not form.is_valid()
    assert "maintenance_end" in form.errors
    assert "protected_exception" in form.errors


def test_only_the_egress_guard_opens_sockets_in_test_code():
    """Every test connection must go through EgressGuard.connect (ADR 0006)."""
    import re
    from pathlib import Path

    forbidden = re.compile(r"socket\.socket\(|create_connection\(|urllib3|requests\.|https_get\(")
    base = Path(__file__).resolve().parent.parent
    for path in [*(base / "validation").glob("*.py"), *(base / "drills").glob("*.py")]:
        if path.name == "egress.py":
            continue
        assert not forbidden.search(path.read_text(encoding="utf-8")), path.name


# --- Review follow-up: level 1 TLS and HTTP, level 3 admin panels, rules document -----------


def test_level1_reads_tls_and_http_of_open_web_ports(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.SAFE_ACTIVE, max_probes_per_minute=600)
    _service(org, scope, "192.0.2.10", 443)
    network[0][("192.0.2.10", 443)] = lambda: FakeSocket(
        http(
            body=b"<html><title>FortiGate SSL VPN</title></html>",
            headers=b"Server: xxxxxxxx-xxxxx\r\n",
        )
    )
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)
    identify = Probe.objects.get(run=run, action="http-identify")
    assert "TLSv1.3" in identify.detail
    asset = Asset.objects.get(organization=org, ip="192.0.2.10", port=443)
    assert "FortiGate" in asset.product
    assert asset.fingerprint_id == "ssl-vpn-gateway"
    assert Finding.objects.filter(asset=asset, fingerprint_id="ssl-vpn-gateway").exists()
    observation = asset.observations.first()
    assert "TLSv1.3" in observation.banner_excerpt


def test_protected_ports_get_no_http_even_with_an_exception(org_setup, network):
    admin, org, scope, _ = org_setup
    now = timezone.now()
    sign(
        scope,
        admin,
        Level.SAFE_ACTIVE,
        max_probes_per_minute=600,
        protected_exception="Shutdown window agreed with the plant operator.",
        maintenance_start=now - timedelta(hours=1),
        maintenance_end=now + timedelta(hours=1),
    )
    _service(org, scope, "192.0.2.11", 502, fingerprint_id="modbus-tcp")
    network[0][("192.0.2.11", 502)] = lambda: FakeSocket(b"")
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)
    assert Probe.objects.filter(run=run, port=502, action="tcp", outcome="open").exists()
    assert not Probe.objects.filter(run=run, port=502).exclude(action="tcp").exists()


def test_level3_finds_exposed_admin_panels(org_setup, network, member):
    admin, org, scope, _ = org_setup
    other, _, _ = member(org=org)
    sign(
        scope,
        admin,
        Level.SIMULATION,
        max_probes_per_minute=600,
        approved_by=other,
    )
    _service(org, scope, "192.0.2.12", 80)
    network[0][("192.0.2.12", 80)] = lambda: FakeSocket(
        http(body=b"<html><title>phpMyAdmin</title></html>")
    )
    run = engine.start_run(scope, user=admin)
    assert run.level == Level.SIMULATION
    engine.execute_run(run, sleep=lambda _: None)
    probes_sent = Probe.objects.filter(run=run, action="http-admin-panel")
    assert probes_sent.count() == len(probes.ADMIN_PANELS)
    assert Finding.objects.filter(organization=org, fingerprint_id="web-admin-panel").exists()

    outcome = probes.check_admin_panels(
        EgressGuard(new_run(scope, admin, Level.SIMULATION)), "192.0.2.13", 80
    )
    assert outcome.issue is False


def test_level2_does_not_look_for_admin_panels(org_setup, network):
    admin, org, scope, _ = org_setup
    sign(scope, admin, Level.NON_INTRUSIVE, max_probes_per_minute=600)
    _service(org, scope, "192.0.2.12", 80)
    network[0][("192.0.2.12", 80)] = lambda: FakeSocket(http(body=b"<title>phpMyAdmin</title>"))
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)
    assert not Probe.objects.filter(run=run, action="http-admin-panel").exists()


def test_rules_of_engagement_document(client, org_setup, member):
    admin, org, scope, _ = org_setup
    sign(
        scope,
        admin,
        Level.SIMULATION,
        contact="soc@example.com",
        window_start=time(22, 0),
        window_end=time(6, 0),
    )
    client.force_login(admin)
    url = reverse("validation:rules", args=[org.slug, scope.pk])
    page = client.get(url).content.decode()
    assert "Rules of engagement" in page
    assert "soc@example.com" in page
    assert "22:00" in page
    assert "Pending: level 3 is not allowed until approved" in page
    assert "Limits that no signature can change" in page
    assert (
        reverse("validation:rules", args=[org.slug, scope.pk])
        in client.get(reverse("validation:policy", args=[org.slug, scope.pk])).content.decode()
    )
    assert AuditEvent.objects.filter(action="testing.rules_viewed").exists()
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(url).status_code == 404


# --- A closed window and a guard that refuses everything (local mode review) ------------------


def _closed_window():
    """A daily window that does not contain the current time, whenever the test runs."""
    now = timezone.now()
    return (now + timedelta(hours=2)).time(), (now + timedelta(hours=3)).time()


def test_a_run_ends_at_once_when_the_window_is_closed(org_setup, network):
    admin, org, scope, _ = org_setup
    start, end = _closed_window()
    sign(scope, admin, window_start=start, window_end=end)
    _service(org, scope, "192.0.2.10", 22)
    _service(org, scope, "192.0.2.11", 443)
    run = engine.start_run(scope, user=admin)
    pauses = []
    engine.execute_run(run, sleep=pauses.append)
    run.refresh_from_db()
    assert run.status == TestRun.Status.REFUSED
    assert run.summary.startswith("The testing window closed")
    assert f"{start:%H:%M}" in run.summary
    # One refusal is logged and the run stops: it does not wait out every planned probe.
    assert (run.probes_sent, run.probes_denied) == (0, 1)
    assert len(pauses) == 1
    assert network[1] == []


def test_the_summary_says_when_the_guard_refused_every_connection(org_setup, network, settings):
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    _service(org, scope, "192.0.2.10", 22)
    settings.ALLOW_DOCUMENTATION_RANGES = False  # every training address is now non-public
    run = engine.start_run(scope, user=admin)
    engine.execute_run(run, sleep=lambda _: None)
    run.refresh_from_db()
    assert run.status == TestRun.Status.COMPLETED
    assert run.probes_sent == 0
    assert run.probes_denied > 0
    assert run.summary.startswith("Nothing was sent")


def test_start_view_refuses_outside_the_window_and_while_a_run_is_going(client, org_setup):
    admin, org, scope, _ = org_setup
    client.force_login(admin)
    start, end = _closed_window()
    sign(scope, admin, window_start=start, window_end=end)
    response = client.post(reverse("validation:start", args=[org.slug, scope.pk]), follow=True)
    assert TestRun.objects.count() == 0
    assert "Outside the testing window" in response.content.decode()
    assert "The testing window is closed now." in response.content.decode()

    sign(scope, admin)
    running = new_run(scope, admin)
    response = client.post(reverse("validation:start", args=[org.slug, scope.pk]))
    assert response["Location"] == reverse("validation:run", args=[org.slug, running.pk])
    assert TestRun.objects.count() == 1
    page = client.get(reverse("validation:run", args=[org.slug, running.pk])).content.decode()
    assert 'http-equiv="refresh"' in page  # the page follows the run by itself


def test_a_run_ended_by_the_emergency_stop_stays_ended_after_a_resume(client, org_setup):
    admin, org, scope, _ = org_setup
    sign(scope, admin)
    run = new_run(scope, admin)
    client.force_login(admin)
    client.post(reverse("validation:stop", args=[org.slug]), {"action": "stop"})
    client.post(reverse("validation:stop", args=[org.slug]), {"action": "resume"})
    with pytest.raises(TestingStopped):
        EgressGuard(run).authorize("192.0.2.10", 22, level=Level.SAFE_ACTIVE, action="tcp")
    # A new run after the resume is allowed.
    fresh = new_run(scope, admin)
    grant = EgressGuard(fresh).authorize("192.0.2.10", 22, level=Level.SAFE_ACTIVE, action="tcp")
    assert grant.ip == "192.0.2.10"
