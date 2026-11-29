from datetime import UTC, datetime, time

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.urls import reverse

from core.models import AuditEvent
from inventory.importers import Row
from inventory.models import Asset
from inventory.services import run_import
from orgs.models import Membership, Organization
from remediation.models import Finding
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)
CSV = (
    b"timestamp,ip,port,tag\n"
    b"2026-11-01 06:00:00,192.0.2.10,502,modbus\n"
    b"2026-11-01 06:00:00,203.0.113.1,502,modbus\n"
)


@pytest.fixture
def setup(member):
    def _setup(role=Membership.Role.ADMIN):
        user, org, _ = member(role=role, sector=Organization.Sector.WATER)
        verified_scope(org, "192.0.2.0/24")
        return user, org

    return _setup


def upload(client, org, data=CSV, source="shadowserver"):
    return client.post(
        reverse("inventory:import_upload", args=[org.slug]),
        {"source": source, "file": SimpleUploadedFile("report.csv", data, "text/csv")},
    )


def test_viewers_cannot_import(client, setup):
    user, org = setup(Membership.Role.VIEWER)
    client.force_login(user)
    assert upload(client, org).status_code == 403
    assert not Asset.objects.exists()


def test_analyst_import_flow(client, setup):
    user, org = setup(Membership.Role.ANALYST)
    client.force_login(user)
    response = upload(client, org)
    assert response.status_code == 302
    page = client.get(response["Location"])
    assert b"Discarded (outside verified scopes, never stored)" in page.content
    assert Asset.objects.count() == 1
    assert AuditEvent.objects.filter(action="inventory.imported").exists()


def test_bad_files_are_reported(client, setup):
    user, org = setup()
    client.force_login(user)
    response = upload(client, org, data=b"nothing,useful\n1,2\n")
    assert response.status_code == 400
    assert b"missing required columns" in response.content


def test_other_organizations_assets_are_invisible(client, setup, member):
    user, _org = setup()
    _other_user, other_org = setup()
    run_import(other_org, [Row(ip="192.0.2.10", port=502, observed_at=T1)], source="inventory")
    asset = Asset.objects.get()
    client.force_login(user)
    assert (
        client.get(reverse("inventory:asset", args=[other_org.slug, asset.pk])).status_code == 404
    )
    assert client.get(reverse("inventory:asset", args=[_org.slug, asset.pk])).status_code == 404


def test_asset_detail_is_audited_and_escapes_banners(client, setup):
    user, org = setup()
    run_import(
        org,
        [
            Row(
                ip="192.0.2.10",
                port=502,
                protocol="modbus",
                banner="<script>alert(1)</script>",
                observed_at=T1,
            )
        ],
        source="inventory",
    )
    asset = Asset.objects.get()
    client.force_login(user)
    page = client.get(reverse("inventory:asset", args=[org.slug, asset.pk])).content.decode()
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert AuditEvent.objects.filter(action="asset.viewed").exists()


def test_marking_a_decoy_accepts_its_findings(client, setup):
    user, org = setup()
    run_import(
        org, [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)], source="inventory"
    )
    asset = Asset.objects.get()
    client.force_login(user)
    client.post(
        reverse("inventory:asset_update", args=[org.slug, asset.pk]),
        {"criticality": "unknown", "exposure_control": "", "is_decoy": "on"},
    )
    assert Finding.objects.get().status == Finding.Status.ACCEPTED
    client.post(
        reverse("inventory:asset_update", args=[org.slug, asset.pk]),
        {"criticality": "safety", "exposure_control": ""},
    )
    finding = Finding.objects.get()
    assert finding.status == Finding.Status.OPEN
    assert finding.decision["inputs"]["human_impact"] == "very_high"


def test_compensating_control_lowers_exposure(client, setup):
    user, org = setup()
    run_import(
        org, [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)], source="inventory"
    )
    asset = Asset.objects.get()
    client.force_login(user)
    client.post(
        reverse("inventory:asset_update", args=[org.slug, asset.pk]),
        {"criticality": "unknown", "exposure_control": "Firewall allowlist: vendor VPN only."},
    )
    assert Finding.objects.get().decision["inputs"]["exposure"] == "controlled"


def test_training_data_command(make_user):
    make_user(username="trainer")
    call_command("load_training_data", username="trainer", scenario="water")
    org = Organization.objects.get(slug="riverside-water-utility-training")
    assert org.findings.filter(status=Finding.Status.RESOLVED).count() == 4
    assert org.findings.filter(status=Finding.Status.OPEN).count() == 5
    assert not Asset.objects.filter(ip="203.0.113.9").exists()


def test_training_data_refused_when_documentation_ranges_are_off(make_user, settings):
    from django.core.management.base import CommandError

    make_user(username="trainer")
    settings.ALLOW_DOCUMENTATION_RANGES = False
    with pytest.raises(CommandError):
        call_command("load_training_data", username="trainer")


def test_logistics_training_matches_the_landing_demo(make_user, django_capture_on_commit_callbacks):
    from validation.models import TestingPolicy

    make_user(username="trainer")
    with django_capture_on_commit_callbacks(execute=True):
        call_command("load_training_data", username="trainer")
    org = Organization.objects.get(slug="saltmarsh-logistics-training")
    assert org.sector == Organization.Sector.TRANSPORTATION
    open_findings = {
        f.asset.ip + ":" + str(f.asset.port): f.priority
        for f in org.findings.filter(status=Finding.Status.OPEN).select_related("asset")
    }
    assert open_findings == {
        "192.0.2.10:443": "immediate",
        "192.0.2.21:6379": "urgent",
        "192.0.2.30:3389": "urgent",
        "198.51.100.7:443": "planned",
        "192.0.2.25:110": "planned",
        "198.51.100.8:443": "planned",
    }
    vpn = org.findings.get(asset__ip="192.0.2.10")
    assert vpn.fingerprint_id == "ssl-vpn-gateway"
    assert any(c["id"] == "CVE-2024-21762" for c in vpn.cves)
    assert Asset.objects.filter(organization=org, kind=Asset.Kind.HOSTNAME).count() == 5
    policy = TestingPolicy.objects.get(scope__organization=org, scope__value="192.0.2.0/24")
    assert policy.effective_level() == 2
    # The rules promise only what the policy enforces, and the landing's 14:02 UTC retest fits.
    assert (policy.window_start, policy.window_end) == (time(8, 0), time(18, 0))
    assert policy.in_window(datetime(2026, 11, 28, 14, 2, tzinfo=UTC))
    assert not policy.in_window(datetime(2026, 11, 28, 23, 0, tzinfo=UTC))
    assert "08:00 to 18:00 UTC" in policy.rules_of_engagement
    assert org.discovery_runs.count() == 1  # the recorded run: no discovery reached the internet
    call_command("load_training_data", username="trainer")  # running it again is harmless
    assert org.findings.count() == 6
