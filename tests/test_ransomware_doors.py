"""The page of the ways in that ransomware groups use."""

import pytest
from django.urls import reverse

from inventory.importers import Row
from inventory.models import ImportBatch
from inventory.services import run_import
from knowledge import doors
from knowledge.schema import SchemaError
from orgs.models import Membership
from remediation.combinations import apply
from remediation.models import Finding
from tests.test_inventory_import import verified_scope

pytestmark = pytest.mark.django_db
FLAW = {"id": "CVE-2026-1", "kev": True, "active": True, "own": True, "ransomware": True}


@pytest.fixture
def org(member):
    _, org, _ = member(role=Membership.Role.VIEWER)
    verified_scope(org, "203.0.113.0/24")
    rows = [
        Row(ip="203.0.113.10", port=3389, protocol="rdp"),
        Row(ip="203.0.113.11", port=445, protocol="smb"),
        Row(ip="203.0.113.12", port=6379, protocol="redis"),
    ]
    run_import(org, rows, source=ImportBatch.Source.ACTIVE)
    return org


def page(client, org, user=None):
    client.force_login(user or Membership.objects.filter(organization=org).first().user)
    response = client.get(reverse("attack_paths:doors", args=[org.slug]))
    return response.status_code, response


def test_each_open_door_is_in_its_place_and_the_rest_is_left_out(org, client):
    status, response = page(client, org)
    assert status == 200
    rows = {item["door"].id: item["rows"] for item in response.context["doors"]}
    assert [row["finding"].fingerprint_id for row in rows["remote-desktop"]] == [
        "rdp-remote-desktop"
    ]
    assert [row["finding"].fingerprint_id for row in rows["files"]] == ["smb-file-sharing"]
    assert (response.context["open"], response.context["used"], response.context["other"]) == (
        2,
        0,
        [],
    )
    body = response.content.decode()
    assert "What this page cannot see" in body
    assert "E-mails with a trap" in body


def test_a_flaw_these_groups_use_makes_any_service_a_door(org, client):
    redis = Finding.objects.get(fingerprint_id="redis")
    redis.cves = [FLAW, {**FLAW, "id": "CVE-2026-2", "active": False}]
    redis.save()
    _, response = page(client, org)
    (row,) = response.context["other"]
    assert row["flaws"] == ["CVE-2026-1"]
    assert response.context["used"] == 1


def test_no_door_is_never_called_safe(member, client):
    user, org, _ = member()
    _, response = page(client, org, user)
    body = response.content.decode()
    assert "does not mean that you are safe" in body
    assert body.count("None found in what we checked") == 6


def test_the_rules_raise_only_what_the_internet_reaches(org, monkeypatch):
    from remediation import combinations

    monkeypatch.setattr(combinations, "_public", lambda asset: asset.ip != "203.0.113.12")
    rdp = Finding.objects.get(fingerprint_id="rdp-remote-desktop")
    redis = Finding.objects.get(fingerprint_id="redis")
    for finding in (rdp, redis):
        finding.cves = [FLAW]
        finding.decision = {**finding.decision, "base_priority": "planned", "priority": "planned"}
        finding.save()
    apply(org)
    priorities = dict(Finding.objects.values_list("fingerprint_id", "priority"))
    assert priorities["rdp-remote-desktop"] == "immediate"
    assert priorities["redis"] == "planned"
    assert priorities["smb-file-sharing"] in ("urgent", "immediate")


def test_another_organization_sees_nothing(org, member, client):
    outsider, _, _ = member()
    assert page(client, org, outsider)[0] in (403, 404)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("fingerprints: [ssl-vpn-gateway,", "fingerprints: [nothing,"),
        ("fingerprints: [ssl-vpn-gateway,", "fingerprints: [rdp-remote-desktop,"),
        ("evidence: [R26.1]", "evidence: [a blog]"),
        ("not_seen:", "hidden:"),
        ("  - id: vpn", "  - id: vpn\n    price: 1"),
    ],
)
def test_a_broken_list_of_doors_is_refused(tmp_path, old, new):
    path = tmp_path / "doors.yaml"
    path.write_text(doors.PATH.read_text(encoding="utf-8").replace(old, new, 1), encoding="utf-8")
    with pytest.raises(SchemaError):
        doors.load(path)
