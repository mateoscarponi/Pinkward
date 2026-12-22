"""The emergency steps of a gateway, and the question a patch does not answer."""

from datetime import date, timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from core.models import AuditEvent
from inventory.models import ImportBatch
from knowledge import playbooks
from knowledge.schema import SchemaError
from remediation import intrusion, services
from tests.test_validation import (  # noqa: F401
    _finding,
    _service,
    network,
    org_setup,
    sign,
)
from validation import engine

pytestmark = pytest.mark.django_db
FLAW = {"id": "CVE-2026-1", "own": True, "active": True, "kev": True}


@pytest.fixture
def gateway(org_setup, network):  # noqa: F811
    """A FortiGate with a flaw attackers use, whose port is now closed, as someone reported."""
    admin, org, scope, _ = org_setup
    sign(scope, admin, max_probes_per_minute=600)
    asset = _service(org, scope, "192.0.2.20", 10443)
    asset.vendor, asset.product = "Fortinet", "FortiGate SSL VPN"
    asset.save()
    finding = _finding(org, asset, fingerprint="ssl-vpn-gateway", status="mitigated")
    finding.cves, finding.opened_at = [FLAW], timezone.now() - timedelta(days=2)
    finding.save()
    return admin, finding


def look(client, admin, finding, outcome):
    client.force_login(admin)
    client.post(
        reverse("remediation:triage", args=[finding.organization.slug, finding.pk]),
        {"outcome": outcome, "note": "Accounts, logs and configuration since the 1st."},
    )
    finding.refresh_from_db()


def test_a_closed_door_waits_for_somebody_to_look(gateway, client):
    admin, finding = gateway
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert (finding.status, finding.status_note) == ("mitigated", intrusion.WAITING)
    assert finding.verified_fixed_at is None
    look(client, admin, finding, "suspected")
    assert finding.status == "mitigated"
    look(client, admin, finding, "clean")
    assert finding.status == "resolved"
    assert finding.verified_fixed_at
    assert finding.fixes.get().proven


def test_looking_first_lets_the_retest_close_it(gateway, client):
    admin, finding = gateway
    look(client, admin, finding, "clean")
    assert finding.status == "mitigated"  # nobody has seen the door closed yet
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == "resolved"


def test_somebody_inside_keeps_it_open_or_opens_it_again(gateway, client):
    admin, finding = gateway
    look(client, admin, finding, "confirmed")
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert (finding.status, finding.status_note) == ("open", intrusion.FOUND)
    look(client, admin, finding, "clean")
    engine.retest(finding, user=admin)
    look(client, admin, finding, "confirmed")
    assert (finding.status, finding.verified_fixed_at) == ("open", None)
    assert AuditEvent.objects.filter(action="finding.triage_recorded").count() == 3


def test_a_look_from_before_does_not_cover_a_new_period(gateway, client):
    admin, finding = gateway
    look(client, admin, finding, "clean")
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    finding.mark_reopened(timezone.now())
    finding.save()
    services.report_fixed(finding, user=admin)
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert (finding.status, finding.status_note) == ("mitigated", intrusion.WAITING)


def test_a_snapshot_without_it_does_not_skip_the_question(gateway):
    _, finding = gateway
    finding.asset.last_source = ImportBatch.Source.ACTIVE
    finding.asset.save()
    services.resolve_unseen(
        finding.organization,
        [finding.asset.scope],
        [],
        source=ImportBatch.Source.ACTIVE,
        as_of=timezone.now(),
    )
    finding.refresh_from_db()
    assert finding.status == "mitigated"


def test_other_problems_close_as_before(gateway):
    admin, finding = gateway
    finding.cves = [{**FLAW, "own": False}]  # a flaw of the product, not known to be of this one
    finding.save()
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.status == "resolved"


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        ("Fortinet", "FortiGate", "fortinet"),
        ("Citrix", "NetScaler", "netscaler"),
        ("Ivanti", "Connect Secure", "ivanti"),
        ("Cisco", "ASA Software", "cisco-firewall"),
        ("", "", "other-gateway"),
    ],
)
def test_each_maker_has_its_steps(gateway, client, vendor, product, expected):
    admin, finding = gateway
    finding.asset.vendor, finding.asset.product = vendor, product
    finding.asset.save()
    assert playbooks.for_finding(finding).id == expected
    client.force_login(admin)
    page = client.get(reverse("remediation:detail", args=[finding.organization.slug, finding.pk]))
    body = page.content.decode()
    for step in playbooks.for_finding(finding).steps:
        assert step.source in body
    assert ("kill aaa session -all" in body) == (expected == "netscaler")


def test_old_steps_say_so(gateway, client, monkeypatch):
    playbook = playbooks.get_playbooks()[0]
    assert not playbook.is_stale(playbook.reviewed)
    assert playbook.is_stale(playbook.reviewed + timedelta(days=121))
    assert playbook.reviewed <= date.today()


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("products: [netscaler]", "products: [fortios]"),
        ("products: [netscaler]", "products: [nothing]"),
        ("products: [netscaler]", "products: []"),
        ("phase: look", "phase: hack"),
        ("source: https://www.tenable", "source: http://www.tenable"),
        ("advisory: {title", "price: 1\n    advisory: {title"),
    ],
)
def test_a_broken_playbook_is_refused(tmp_path, old, new):
    path = tmp_path / "playbooks.yaml"
    text = playbooks.PATH.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(SchemaError):
        playbooks.load(path)


def test_a_held_retest_says_the_same_in_the_message_the_page_and_the_record(gateway, client):
    """The door is closed and nobody has looked for an intrusion yet: the message used to say
    "Verified fixed" while the page said "Still present"."""
    admin, finding = gateway
    org = finding.organization
    client.force_login(admin)
    response = client.post(reverse("validation:retest", args=[org.slug, finding.pk]), follow=True)
    body = response.content.decode()
    finding.refresh_from_db()
    assert (finding.status, finding.verified_fixed_at) == ("mitigated", None)
    assert finding.verification["held"] is True
    assert body.count("Closed from outside, not verified yet") == 2  # the message and the page
    assert "Verified fixed" not in body
    assert "Still present" not in body
    assert body.count(intrusion.WAITING) == 2
    event = AuditEvent.objects.filter(action="finding.retested").order_by("-sequence").first()
    assert event.details["result"] == "Closed from outside, not verified yet."

    look(client, admin, finding, "clean")
    assert finding.status == "resolved"
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Verified fixed by a retest</span>" in page
    assert "Closed from outside" not in page
    # The retest that was held is still the test behind the fix: a receipt can name it.
    from receipts.services import proof_for

    assert proof_for(finding).how == "The port refused the connection."


def test_a_fix_that_came_back_is_not_called_still_present_at_the_last_retest(gateway, client):
    admin, finding = gateway
    look(client, admin, finding, "clean")
    engine.retest(finding, user=admin)
    finding.refresh_from_db()
    assert finding.verified_fixed_at
    finding.mark_reopened(timezone.now())  # a later scan saw it again
    finding.save()
    page = client.get(
        reverse("remediation:detail", args=[finding.organization.slug, finding.pk])
    ).content.decode()
    assert "at the last retest" not in page  # the last retest said it was gone
