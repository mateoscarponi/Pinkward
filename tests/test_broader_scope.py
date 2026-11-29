"""Knowledge packs and generalized assets (iteration 6, ADR 0006)."""

import copy

import pytest
import yaml
from django.core.management import call_command
from django.db import IntegrityError, connection, transaction
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from inventory.models import Asset
from knowledge.registry import FINGERPRINT_DIR, load_directory
from knowledge.schema import PACKS, PROTECTED_PACKS, SchemaError, parse_fingerprint

KB = load_directory()
SAMPLE = yaml.safe_load(
    (FINGERPRINT_DIR / "web" / "web-admin-panel.yaml").read_text(encoding="utf-8")
)


def test_every_pack_has_at_least_one_fingerprint():
    packs = KB.packs()
    assert set(packs) == set(PACKS)
    assert len(KB) >= 26


def test_fingerprints_live_in_the_folder_of_their_pack():
    for path in FINGERPRINT_DIR.rglob("*.yaml"):
        assert yaml.safe_load(path.read_text(encoding="utf-8"))["pack"] == path.parent.name


def test_folder_and_pack_must_agree(tmp_path):
    folder = tmp_path / "email"
    folder.mkdir()
    (folder / "web-admin-panel.yaml").write_text(yaml.safe_dump(SAMPLE), encoding="utf-8")
    with pytest.raises(SchemaError, match="pack must match the folder"):
        load_directory(tmp_path)


def test_protected_packs_are_industrial_and_medical():
    assert {"industrial-and-building", "medical"} == PROTECTED_PACKS
    assert KB.get("modbus-tcp").protected
    assert KB.get("dicom-pacs").protected
    assert not KB.get("mongodb").protected
    assert KB.get("mongodb").category == "data-stores"


def test_port_alone_never_classifies_shared_web_ports():
    """Port 443 is every web site; only a product or protocol identifies a VPN or admin panel."""
    assert KB.classify(port=443, transport="tcp") is None
    match = KB.classify(port=443, transport="tcp", product="FortiGate SSL VPN")
    assert match.fingerprint.id == "ssl-vpn-gateway"
    match = KB.classify(port=8080, transport="tcp", product="Jenkins")
    assert match.fingerprint.id == "web-admin-panel"


def test_port_only_false_requires_an_identifier():
    data = copy.deepcopy(SAMPLE)
    data["match"]["products"] = []
    data["match"]["protocols"] = []
    with pytest.raises(SchemaError, match="needs protocols or products"):
        parse_fingerprint(data)
    data = copy.deepcopy(SAMPLE)
    data["match"]["port_only"] = "no"
    with pytest.raises(SchemaError, match="port_only must be"):
        parse_fingerprint(data)


def test_known_exploited_gateway_flaws_are_vendor_scoped():
    vpn = KB.get("ssl-vpn-gateway")
    by_id = {cve.id: cve.vendors for cve in vpn.cves}
    assert "fortinet" in by_id["CVE-2024-21762"]
    assert "CVE-2019-0708" in {cve.id for cve in KB.get("rdp-remote-desktop").cves}


@pytest.mark.django_db
def test_named_assets_use_an_identifier(make_org):
    org = make_org()
    asset = Asset.objects.create(
        organization=org,
        kind=Asset.Kind.DOMAIN,
        identifier="shop.example.com",
        first_seen=timezone.now(),
        last_seen=timezone.now(),
    )
    assert str(asset) == "shop.example.com"
    assert not asset.is_service
    with pytest.raises(IntegrityError), transaction.atomic():
        Asset.objects.create(
            organization=org,
            kind=Asset.Kind.DOMAIN,
            identifier="shop.example.com",
            first_seen=timezone.now(),
            last_seen=timezone.now(),
        )


@pytest.mark.django_db
def test_each_kind_must_carry_its_identity(make_org):
    org = make_org()
    now = timezone.now()
    with pytest.raises(IntegrityError), transaction.atomic():
        Asset.objects.create(
            organization=org, kind=Asset.Kind.SERVICE, first_seen=now, last_seen=now
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        Asset.objects.create(
            organization=org,
            kind=Asset.Kind.CLOUD_STORAGE,
            first_seen=now,
            last_seen=now,
        )


@pytest.mark.django_db(transaction=True)
def test_asset_migration_is_reversible():
    executor = MigrationExecutor(connection)
    executor.migrate([("inventory", "0001_initial")])
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate([("inventory", "0002_asset_kinds")])
    call_command("migrate", verbosity=0)
