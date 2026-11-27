import json
from datetime import timedelta

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.urls import reverse
from django.utils import timezone

from intel.importers import DecoyRecord, LineError, parse_jsonl
from intel.models import DecoyEvent
from intel.services import import_decoy_events, purge_old_events
from intel.stix import TLP_MARKINGS, build_bundle
from orgs.models import Membership

pytestmark = pytest.mark.django_db
NOW = timezone.now().replace(microsecond=0).isoformat()
LOG = [
    json.dumps(
        {
            "event_time": NOW,
            "remote": ["203.0.113.5", 40000],
            "data_type": "modbus",
            "event_type": "NEW_CONNECTION",
            "sensorid": "plant-1",
        }
    ),
    json.dumps({"timestamp": NOW, "remote": "198.51.100.7:5555", "protocol": "s7comm"}),
    json.dumps({"timestamp": NOW, "src_ip": "10.1.2.3", "dst_port": 502, "protocol": "modbus"}),
    json.dumps({"timestamp": NOW, "src_ip": "2001:db8::5", "protocol": "enip"}),
    json.dumps(
        {
            "timestamp": NOW,
            "src_ip": "8.8.8.8",
            "protocol": "modbus",
            "payload": "should never be stored",
        }
    ),
    "not json",
    json.dumps(["a", "list"]),
    json.dumps({"timestamp": NOW}),
    "",
]


def test_parser_accepts_conpot_and_generic_fields():
    items = list(parse_jsonl(LOG))
    records = [i for i in items if isinstance(i, DecoyRecord)]
    errors = [i for i in items if isinstance(i, LineError)]
    assert [r.src_ip for r in records] == [
        "203.0.113.5",
        "198.51.100.7",
        "10.1.2.3",
        "2001:db8::5",
        "8.8.8.8",
    ]
    assert records[0].src_port == 40000
    assert records[0].protocol == "modbus"
    assert records[0].sensor == "plant-1"
    assert records[1].src_port == 5555
    assert records[2].dst_port == 502
    assert [e.line for e in errors] == [6, 7, 8]


def test_import_stores_metadata_only(member):
    user, org, _ = member()
    result = import_decoy_events(org, LOG, user=user)
    assert result == {
        "accepted": 5,
        "rejected": 3,
        "errors": result["errors"],
    }
    assert DecoyEvent.objects.count() == 5
    assert not any("should never be stored" in str(v) for v in DecoyEvent.objects.values())


def test_stix_bundle_exports_only_public_sources(member):
    user, org, _ = member()
    import_decoy_events(org, LOG, user=user)
    bundle = build_bundle(org, tlp="TLP:AMBER", days=30)
    assert bundle["type"] == "bundle"
    types = [obj["type"] for obj in bundle["objects"]]
    assert types[:2] == ["marking-definition", "identity"]
    indicators = [obj for obj in bundle["objects"] if obj["type"] == "indicator"]
    patterns = sorted(obj["pattern"] for obj in indicators)
    # Documentation and private ranges are not globally routable: only 8.8.8.8 is shared.
    assert patterns == ["[ipv4-addr:value = '8.8.8.8']"]
    marking_id = TLP_MARKINGS["TLP:AMBER"][0]
    assert all(obj["object_marking_refs"] == [marking_id] for obj in indicators)
    assert bundle["objects"][0]["id"] == marking_id
    for obj in indicators:
        for field in (
            "spec_version",
            "id",
            "created",
            "modified",
            "pattern",
            "pattern_type",
            "valid_from",
        ):
            assert field in obj
        assert obj["spec_version"] == "2.1"


def test_stix_rejects_unknown_tlp(member):
    _, org, _ = member()
    with pytest.raises(ValueError, match="TLP"):
        build_bundle(org, tlp="TLP:AMBER+STRICT")


def test_old_events_are_purged(member, settings):
    user, org, _ = member()
    import_decoy_events(org, LOG, user=user)
    DecoyEvent.objects.filter(src_ip="8.8.8.8").update(
        occurred_at=timezone.now() - timedelta(days=400)
    )
    assert purge_old_events() == 1


def test_intel_views(client, member):
    user, org, _ = member(role=Membership.Role.ANALYST)
    client.force_login(user)
    assert client.get(reverse("intel:overview", args=[org.slug])).status_code == 200
    upload = SimpleUploadedFile("conpot.json", "\n".join(LOG).encode(), "application/json")
    client.post(reverse("intel:upload", args=[org.slug]), {"file": upload})
    assert DecoyEvent.objects.filter(organization=org).count() == 5
    response = client.post(reverse("intel:stix", args=[org.slug]), {"tlp": "TLP:GREEN", "days": 30})
    assert response["Content-Type"] == "application/json"
    assert json.loads(response.content)["type"] == "bundle"


def test_viewers_cannot_import_or_export(client, member):
    user, org, _ = member(role=Membership.Role.VIEWER)
    client.force_login(user)
    upload = SimpleUploadedFile("conpot.json", b"{}", "application/json")
    assert (
        client.post(reverse("intel:upload", args=[org.slug]), {"file": upload}).status_code == 403
    )
    assert (
        client.post(
            reverse("intel:stix", args=[org.slug]), {"tlp": "TLP:GREEN", "days": 30}
        ).status_code
        == 403
    )


def test_purge_task_runs():
    from intel.tasks import purge_old_decoy_events

    assert purge_old_decoy_events() == 0
