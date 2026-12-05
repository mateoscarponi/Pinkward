from datetime import UTC, datetime

import pytest
from django.urls import reverse

from inventory.importers import Row
from inventory.services import run_import
from orgs.models import Membership, Organization
from remediation.models import Finding
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)


@pytest.fixture
def finding_for(member):
    def _make(role=Membership.Role.ADMIN):
        user, org, _ = member(role=role, sector=Organization.Sector.WATER)
        verified_scope(org, "192.0.2.0/24")
        run_import(
            org,
            [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)],
            source="inventory",
        )
        return user, org, Finding.objects.get(organization=org)

    return _make


def test_finding_detail_explains_the_priority(client, finding_for):
    user, org, finding = finding_for(Membership.Role.VIEWER)
    client.force_login(user)
    page = client.get(reverse("remediation:detail", args=[org.slug, finding.pk])).content.decode()
    assert "Why it has this urgency" in page
    assert "Actively exploited" in page
    assert "Remove the device from the public internet" in page
    assert "T0883" in page
    assert "Mark as done" not in page  # viewers cannot edit


def test_list_orders_by_priority(client, finding_for):
    user, org, _ = finding_for()
    run_import(
        org,
        [Row(ip="192.0.2.30", port=47808, transport="udp", protocol="bacnet", observed_at=T1)],
        source="inventory",
    )
    client.force_login(user)
    page = client.get(reverse("remediation:list", args=[org.slug])).content.decode()
    assert page.index("Modbus/TCP controller") < page.index("BACnet building controller")


def test_steps_can_be_toggled_by_analysts(client, finding_for):
    user, org, finding = finding_for(Membership.Role.ANALYST)
    step = finding.steps.first()
    client.force_login(user)
    client.post(reverse("remediation:step_toggle", args=[org.slug, finding.pk, step.pk]))
    step.refresh_from_db()
    assert step.done
    assert step.done_by == user


def test_viewers_cannot_toggle_steps(client, finding_for):
    user, org, finding = finding_for(Membership.Role.VIEWER)
    client.force_login(user)
    step = finding.steps.first()
    response = client.post(reverse("remediation:step_toggle", args=[org.slug, finding.pk, step.pk]))
    assert response.status_code == 403


def test_report_fixed_and_one_person_can_no_longer_accept_a_risk(client, finding_for):
    user, org, finding = finding_for(Membership.Role.ANALYST)
    url = reverse("remediation:action", args=[org.slug, finding.pk])
    client.force_login(user)
    client.post(url, {"action": "report_fixed", "note": "Port forward removed."})
    finding.refresh_from_db()
    assert finding.status == Finding.Status.MITIGATED
    # The old one-step acceptance is gone: it takes a request and a second administrator now
    # (tests/test_remediation_lifecycle.py).
    client.post(url, {"action": "accept_risk", "note": "x" * 30})
    finding.refresh_from_db()
    assert finding.status == Finding.Status.MITIGATED
    assert client.post(url, {"action": "reopen"}).status_code == 403  # analysts cannot reopen


def test_admin_reopens_a_finding_with_a_fresh_deadline(client, finding_for):
    user, org, finding = finding_for()
    url = reverse("remediation:action", args=[org.slug, finding.pk])
    client.force_login(user)
    client.post(url, {"action": "report_fixed", "note": "Done."})
    client.post(url, {"action": "reopen"})
    finding.refresh_from_db()
    assert finding.status == Finding.Status.OPEN
    assert finding.due_at is not None


def test_dashboard_counts_by_priority(client, finding_for):
    user, org, _ = finding_for()
    client.force_login(user)
    page = client.get(reverse("orgs:dashboard", args=[org.slug])).content.decode()
    assert "See all 1 problem" in page


def test_reprioritize_after_kev_sync(finding_for):
    from remediation.services import reprioritize

    _, _, _finding = finding_for()
    assert reprioritize() == 1
