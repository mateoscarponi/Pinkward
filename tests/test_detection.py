import io
import zipfile
from datetime import UTC, datetime

import pytest
import yaml
from django.urls import reverse

from core.models import AuditEvent
from detection import generator
from inventory.importers import Row
from inventory.models import Asset
from inventory.services import run_import
from orgs.models import Membership
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
T1 = datetime(2026, 11, 1, 6, 0, tzinfo=UTC)


@pytest.fixture
def two_orgs(member):
    user, org, _ = member(role=Membership.Role.VIEWER)
    verified_scope(org, "192.0.2.0/24")
    run_import(
        org,
        [
            Row(ip="192.0.2.10", port=502, protocol="modbus", observed_at=T1),
            Row(ip="192.0.2.11", port=502, protocol="modbus", observed_at=T1),
            Row(ip="192.0.2.20", port=20000, protocol="dnp3", observed_at=T1),
            Row(ip="192.0.2.99", port=502, protocol="modbus", observed_at=T1),
        ],
        source="inventory",
    )
    Asset.objects.filter(ip="192.0.2.99").update(is_decoy=True)
    _, other, _ = member()
    verified_scope(other, "198.51.100.0/24")
    run_import(
        other,
        [Row(ip="198.51.100.5", port=23, protocol="telnet", observed_at=T1)],
        source="inventory",
    )
    return user, org


def test_coverage_lists_only_own_non_decoy_assets(two_orgs):
    _, org = two_orgs
    items = {item.fingerprint.id: item.addresses for item in generator.coverage(org)}
    assert items == {"dnp3": ("192.0.2.20",), "modbus-tcp": ("192.0.2.10", "192.0.2.11")}


def test_suricata_bundle_contents(two_orgs):
    _, org = two_orgs
    items = generator.coverage(org)
    rules = generator.suricata_rules(org, items)
    assert "sid:1001002;" in rules  # Modbus write rule
    assert "dnp3_func:cold_restart" in rules
    assert "telnet" not in rules.lower()  # the other organization's service
    groups = yaml.safe_load(generator.address_groups(items))["vars"]["address-groups"]
    assert groups["PROTECTED_ASSETS"] == "[192.0.2.10/32,192.0.2.11/32,192.0.2.20/32]"
    assert "198.51.100.5" not in groups["PROTECTED_ASSETS"]
    assert "192.0.2.99" not in groups["PROTECTED_ASSETS"]  # decoys are not production assets


def test_sigma_rules_are_valid(two_orgs):
    _, org = two_orgs
    rules = dict(generator.sigma_rules(generator.coverage(org)))
    modbus = yaml.safe_load(rules["modbus-tcp.yml"])
    for field in ("title", "logsource", "detection"):
        assert field in modbus
    assert "condition" in modbus["detection"]
    assert modbus["detection"]["selection"]["dst_port"] == [502]
    assert modbus["detection"]["selection"]["dst_ip|cidr"] == ["192.0.2.10/32", "192.0.2.11/32"]
    assert "attack.t0883" in modbus["tags"]
    assert modbus["level"] == "high"
    again = dict(generator.sigma_rules(generator.coverage(org)))
    assert yaml.safe_load(again["modbus-tcp.yml"])["id"] == modbus["id"]  # stable ids


def test_bundle_zip(two_orgs):
    _, org = two_orgs
    archive = zipfile.ZipFile(io.BytesIO(generator.bundle(org)))
    assert set(archive.namelist()) == {
        "README.txt",
        "suricata/exposure.rules",
        "suricata/address-groups.yaml",
        "sigma/dnp3.yml",
        "sigma/modbus-tcp.yml",
    }


def test_detection_views(client, two_orgs):
    user, org = two_orgs
    client.force_login(user)
    page = client.get(reverse("detection:overview", args=[org.slug]))
    assert b"Modbus/TCP controller" in page.content
    download = client.get(reverse("detection:download", args=[org.slug]))
    assert download["Content-Type"] == "application/zip"
    assert "attachment" in download["Content-Disposition"]
    assert AuditEvent.objects.filter(action="detection.bundle_downloaded").exists()
