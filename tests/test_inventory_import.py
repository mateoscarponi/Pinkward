from datetime import UTC, datetime, timedelta

import pytest
from django.core.exceptions import ValidationError
from django.utils import timezone

from inventory.importers import Row, RowError
from inventory.models import Asset, Observation
from inventory.services import run_import
from orgs.models import Organization
from remediation.models import Finding
from scopes.models import OwnershipProof, Scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)
T2 = datetime(2026, 11, 15, 6, 0, tzinfo=UTC)


def verified_scope(org, value, kind=Scope.Kind.CIDR):
    scope = Scope.objects.create(organization=org, kind=kind, value=value)
    OwnershipProof.objects.create(
        scope=scope,
        method=OwnershipProof.Method.ATTESTATION,
        status=OwnershipProof.Status.VERIFIED,
        challenge_expires_at=timezone.now(),
        valid_until=timezone.now() + timedelta(days=30),
    )
    scope.refresh_verification()
    return scope


@pytest.fixture
def water_org(make_org):
    org = make_org(name="Lakeside Water", sector=Organization.Sector.WATER)
    verified_scope(org, "192.0.2.0/24")
    return org


def test_import_requires_a_verified_scope(make_org):
    org = make_org()
    Scope.objects.create(organization=org, kind=Scope.Kind.CIDR, value="192.0.2.0/24")
    with pytest.raises(ValidationError):
        run_import(org, [], source="inventory")


def test_out_of_scope_rows_are_never_stored(water_org):
    rows = [
        Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1),
        Row(ip="203.0.113.9", port=502, protocol="modbus", observed_at=T1),
        RowError(4, "invalid IP address"),
    ]
    batch = run_import(water_org, rows, source="shadowserver")
    assert (batch.rows_total, batch.rows_accepted, batch.rows_out_of_scope, batch.rows_invalid) == (
        3,
        1,
        1,
        1,
    )
    assert list(Asset.objects.values_list("ip", flat=True)) == ["192.0.2.10"]
    assert not Observation.objects.filter(asset__ip="203.0.113.9").exists()
    assert batch.errors == [{"line": 4, "reason": "invalid IP address"}]


def test_findings_get_priority_and_plan(water_org):
    run_import(
        water_org,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)],
        source="shadowserver",
    )
    finding = Finding.objects.get()
    assert finding.fingerprint_id == "modbus-tcp"
    assert finding.priority == Finding.Priority.IMMEDIATE  # active + open + high (water sector)
    assert finding.decision["inputs"]["human_impact"] == "high"
    assert finding.steps.count() >= 3
    assert finding.steps.first().title.startswith("Remove the device")


def test_kev_listed_cve_is_attached_for_matching_vendor(water_org):
    from vulns.models import EpssScore, KevEntry

    KevEntry.objects.create(cve_id="CVE-2021-36260", date_added=T1.date())
    EpssScore.objects.create(cve_id="CVE-2021-36260", epss=0.99, percentile=0.999)
    run_import(
        water_org,
        [Row(ip="192.0.2.50", port=554, protocol="rtsp", vendor="Hikvision", observed_at=T1)],
        source="shadowserver",
    )
    finding = Finding.objects.get()
    by_id = {cve["id"]: cve for cve in finding.cves}
    assert by_id["CVE-2021-36260"]["kev"] is True
    assert finding.epss_max == 0.99
    assert "KEV" in finding.decision["reasons"][0]


def test_unclassified_services_are_stored_without_findings(water_org):
    batch = run_import(
        water_org, [Row(ip="192.0.2.99", port=65000, observed_at=T1)], source="inventory"
    )
    assert batch.rows_unclassified == 1
    assert Asset.objects.count() == 1
    assert not Finding.objects.exists()


def test_complete_snapshot_resolves_missing_services_of_the_same_source(water_org):
    run_import(
        water_org,
        [
            Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1),
            Row(ip="192.0.2.20", port=10001, protocol="atg", observed_at=T1),
        ],
        source="shadowserver",
        complete_snapshot=True,
    )
    run_import(
        water_org,
        [Row(ip="192.0.2.30", port=23, protocol="telnet", observed_at=T1)],
        source="inventory",
    )
    batch = run_import(
        water_org,
        [Row(ip="192.0.2.20", port=10001, protocol="atg", observed_at=T2)],
        source="shadowserver",
        complete_snapshot=True,
    )
    assert batch.findings_resolved == 1
    modbus = Finding.objects.get(fingerprint_id="modbus-tcp")
    assert modbus.status == Finding.Status.RESOLVED
    assert modbus.time_to_remediation == T2 - T1
    assert Finding.objects.get(fingerprint_id="telnet").status == Finding.Status.OPEN
    assert Finding.objects.get(fingerprint_id="atg-tank-gauge").status == Finding.Status.OPEN


def test_reappearing_service_reopens_its_finding(water_org):
    row = Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1)
    run_import(water_org, [row], source="shadowserver", complete_snapshot=True)
    run_import(water_org, [], source="shadowserver", complete_snapshot=True)
    assert Finding.objects.get().status == Finding.Status.RESOLVED
    batch = run_import(
        water_org,
        [Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T2)],
        source="shadowserver",
    )
    finding = Finding.objects.get()
    assert batch.findings_reopened == 1
    assert finding.status == Finding.Status.OPEN
    assert finding.reopened_count == 1


def test_decoys_produce_no_findings(water_org):
    Asset.objects.create(
        organization=water_org,
        ip="192.0.2.77",
        port=502,
        transport="tcp",
        first_seen=T1,
        last_seen=T1,
        is_decoy=True,
    )
    run_import(
        water_org,
        [Row(ip="192.0.2.77", port=502, protocol="modbus", observed_at=T2)],
        source="shadowserver",
    )
    assert not Finding.objects.exists()


def test_domain_scopes_match_by_hostname(make_org):
    org = make_org()
    verified_scope(org, "plant.example.org", kind=Scope.Kind.DOMAIN)
    rows = [
        Row(ip="198.18.0.10", port=502, hostname="plc1.plant.example.org", observed_at=T1),
        Row(ip="198.18.0.11", port=502, hostname="other.example.net", observed_at=T1),
    ]
    batch = run_import(org, rows, source="inventory")
    assert (batch.rows_accepted, batch.rows_out_of_scope) == (1, 1)


def test_expired_scopes_do_not_accept_data(water_org):
    Scope.objects.filter(organization=water_org).update(
        verified_until=timezone.now() - timedelta(days=1)
    )
    with pytest.raises(ValidationError):
        run_import(water_org, [Row(ip="192.0.2.10", port=502, observed_at=T1)], source="inventory")


def test_row_limit(water_org, settings):
    settings.IMPORT_MAX_ROWS = 2
    rows = [Row(ip=f"192.0.2.{n}", port=502, observed_at=T1) for n in range(1, 5)]
    batch = run_import(water_org, rows, source="inventory")
    assert batch.rows_accepted == 2
    assert "row limit" in batch.errors[-1]["reason"]
