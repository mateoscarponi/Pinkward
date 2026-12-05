"""Detection drills (iteration 10)."""

import hashlib
import hmac
import json
from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from drills import services
from drills.models import Drill
from inventory.models import Asset
from orgs.models import Membership
from tests.test_inventory_import import verified_scope
from tests.test_validation import FakeSocket, sign
from validation.egress import EgressGuard
from validation.models import Level, TestingControl

pytestmark = pytest.mark.django_db


@pytest.fixture
def setup(member):
    admin, org, _ = member()
    scope = verified_scope(org, "192.0.2.0/24")
    now = timezone.now()
    redis = Asset.objects.create(
        organization=org,
        scope=scope,
        ip="192.0.2.10",
        port=6379,
        fingerprint_id="redis",
        first_seen=now,
        last_seen=now,
    )
    plc = Asset.objects.create(
        organization=org,
        scope=scope,
        ip="192.0.2.11",
        port=502,
        fingerprint_id="modbus-tcp",
        first_seen=now,
        last_seen=now,
    )
    return admin, org, scope, redis, plc


@pytest.fixture
def sockets(monkeypatch):
    opened = []

    def connect(self, grant):
        opened.append(FakeSocket())
        return opened[-1]

    monkeypatch.setattr(EgressGuard, "connect", connect)
    return opened


def test_candidates_use_the_generated_rules(setup):
    _, org, _, redis, plc = setup
    found = {asset.pk: rule for asset, _, rule in services.candidates(org)}
    assert found[redis.pk] == "suricata:1018003"
    assert found[plc.pk].startswith("suricata:")


def test_network_drill_sends_one_marker_through_the_guard(setup, sockets):
    admin, _, scope, redis, plc = setup
    sign(scope, admin, Level.SAFE_ACTIVE, max_probes_per_minute=600)
    drill = services.launch(redis, mode=Drill.Mode.NETWORK, user=admin)
    assert drill.status == Drill.Status.LAUNCHED
    assert sockets[0].sent == f"BREAKWATER-DRILL {drill.token}\r\n".encode()
    assert drill.test_run.probes.filter(action="drill").exists()
    assert drill.techniques

    blocked = services.launch(plc, mode=Drill.Mode.NETWORK, user=admin)  # protected, no exception
    assert blocked.status == Drill.Status.FAILED
    assert "protected" in blocked.note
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
    allowed = services.launch(plc, mode=Drill.Mode.NETWORK, user=admin)
    assert allowed.status == Drill.Status.LAUNCHED
    assert sockets[-1].sent == b""  # nothing is sent to protected equipment


def test_network_drill_respects_levels_and_the_stop(setup, sockets):
    admin, org, scope, redis, _ = setup
    with pytest.raises(services.ValidationError):
        services.launch(redis, mode=Drill.Mode.NETWORK, user=admin)  # level 0
    sign(scope, admin, max_probes_per_minute=600)
    TestingControl.objects.create(organization=org, stopped=True)
    assert services.launch(redis, mode=Drill.Mode.NETWORK, user=admin).status == "failed"
    assert sockets == []


def test_event_drill_sends_nothing_and_matches_the_sigma_fields(setup, sockets):
    admin, _, scope, redis, _ = setup
    sign(scope, admin)
    drill = services.launch(redis, mode=Drill.Mode.EVENT, user=admin)
    event = json.loads(services.synthetic_event(drill))
    assert event["dst_port"] == 6379
    assert event["dst_ip"] == "192.0.2.10"
    assert drill.token in event["message"]
    assert sockets == []


def test_confirmation_coverage_and_expiry(setup):
    admin, org, scope, redis, plc = setup
    sign(scope, admin)
    detected = services.launch(redis, mode=Drill.Mode.EVENT, user=admin)
    services.confirm(
        detected,
        detected=True,
        source=Drill.Source.MANUAL,
        at=detected.launched_at + timedelta(seconds=42),
    )
    assert detected.seconds_to_detect == 42
    old = services.launch(plc, mode=Drill.Mode.EVENT, user=admin)
    Drill.objects.filter(pk=old.pk).update(launched_at=timezone.now() - timedelta(days=2))
    assert services.expire(org) == 1
    rows = {row["technique"]: row for row in services.coverage_by_technique(org)}
    redis_fp_techniques = set(detected.techniques)
    assert all(rows[t]["status"] == "covered" for t in redis_fp_techniques)
    assert any(row["status"] == "missed" for row in rows.values())
    summary = services.summary(org)
    assert summary["median_seconds_to_detect"] == 42
    assert 0 < summary["coverage_percent"] < 100
    done = services.confirm(detected, detected=False, source=Drill.Source.MANUAL)
    assert done.status == Drill.Status.DETECTED  # a detected drill stays detected


def _signed(secret, body):
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_webhook_confirms_with_a_valid_signature_only(client, setup):
    admin, org, scope, redis, _ = setup
    sign(scope, admin)
    drill = services.launch(redis, mode=Drill.Mode.EVENT, user=admin)
    secret = services.drill_settings(org).webhook_secret
    url = reverse("drill_webhook", args=[org.slug])
    body = f"<134>Nov 28 suricata: [1:1018003:1] BREAKWATER-DRILL {drill.token}".encode()
    assert (
        client.post(
            url, body, content_type="text/plain", HTTP_X_SIGNATURE_256="sha256=bad"
        ).status_code
        == 403
    )
    assert (
        client.post(
            reverse("drill_webhook", args=["nobody"]), body, content_type="text/plain"
        ).status_code
        == 403
    )
    response = client.post(
        url, body, content_type="text/plain", HTTP_X_SIGNATURE_256=_signed(secret, body)
    )
    assert response.json() == {"matched": 1}
    drill.refresh_from_db()
    assert drill.status == Drill.Status.DETECTED
    assert drill.detection_source == Drill.Source.SYSLOG

    other = services.launch(redis, mode=Drill.Mode.EVENT, user=admin)
    body = json.dumps({"token": other.token}).encode()
    response = client.post(
        url, body, content_type="application/json", HTTP_X_SIGNATURE_256=_signed(secret, body)
    )
    assert response.json() == {"matched": 1}
    other.refresh_from_db()
    assert other.detection_source == Drill.Source.WEBHOOK


def test_views(client, setup, member, sockets):
    admin, org, scope, redis, _ = setup
    sign(scope, admin)
    analyst, _, _ = member(role=Membership.Role.ANALYST, org=org)
    client.force_login(analyst)
    overview = reverse("drills:overview", args=[org.slug])
    page = client.get(overview).content.decode()
    assert "Which attack tricks your alarms catch" in page
    assert "Benign connection" not in page  # analysts cannot send traffic
    launch = reverse("drills:launch", args=[org.slug, redis.pk])
    client.post(launch, {"mode": "network"})
    assert not Drill.objects.exists()
    client.post(launch, {"mode": "event"})
    drill = Drill.objects.get()
    client.post(reverse("drills:confirm", args=[org.slug, drill.pk]), {"detected": "yes"})
    drill.refresh_from_db()
    assert drill.status == Drill.Status.DETECTED
    assert client.post(reverse("drills:rotate_secret", args=[org.slug])).status_code in (403, 404)

    client.force_login(admin)
    before = services.drill_settings(org).webhook_secret
    client.post(reverse("drills:rotate_secret", args=[org.slug]))
    assert services.drill_settings(org).webhook_secret != before
    sign(scope, admin, max_probes_per_minute=600)
    client.post(launch, {"mode": "network"})
    assert Drill.objects.filter(mode="network", status="launched").exists()
    assert "Secret:" in client.get(overview).content.decode()
    outsider, _, _ = member()
    client.force_login(outsider)
    assert client.get(overview).status_code == 404


def test_launch_refuses_unclassified_services(setup):
    admin, org, scope, _, _ = setup
    now = timezone.now()
    unknown = Asset.objects.create(
        organization=org, scope=scope, ip="192.0.2.12", port=65000, first_seen=now, last_seen=now
    )
    with pytest.raises(services.ValidationError):
        services.launch(unknown, mode=Drill.Mode.EVENT, user=admin)


def test_every_drill_needs_signed_rules_at_level_1(setup, sockets):
    admin, _, scope, redis, _ = setup
    for mode in (Drill.Mode.EVENT, Drill.Mode.NETWORK):
        with pytest.raises(services.ValidationError, match="level 1"):
            services.launch(redis, mode=mode, user=admin)
    assert not Drill.objects.exists()
    assert sockets == []
    sign(scope, admin)
    assert services.launch(redis, mode=Drill.Mode.EVENT, user=admin).status == Drill.Status.LAUNCHED
