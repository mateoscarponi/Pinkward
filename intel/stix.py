"""STIX 2.1 export of indicators observed by the organization's own decoys (D7.4).

Only sources with globally routable addresses are exported: internal addresses are the
organization's own hosts and are not shared. Exposure data are never exported.
Marking definitions use the official STIX 2.1 TLP identifiers (research R7.5);
TLP 2.0's CLEAR corresponds to STIX's WHITE marking.
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import UTC, datetime, timedelta

from django.utils import timezone

from .models import DecoyEvent

TLP_MARKINGS = {
    "TLP:CLEAR": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
    "TLP:GREEN": ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
    "TLP:AMBER": ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
    "TLP:RED": ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
}
TLP_CREATED = "2017-01-20T00:00:00.000Z"


def _timestamp(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _is_shareable(ip: str) -> bool:
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


def build_bundle(organization, *, tlp: str = "TLP:GREEN", days: int = 30) -> dict:
    if tlp not in TLP_MARKINGS:
        raise ValueError("unsupported TLP label for STIX export")
    marking_id, marking_name = TLP_MARKINGS[tlp]
    now = timezone.now()
    since = now - timedelta(days=days)
    identity_id = f"identity--{uuid.uuid4()}"
    identity = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": _timestamp(now),
        "modified": _timestamp(now),
        "name": organization.name,
        "identity_class": "organization",
        "object_marking_refs": [marking_id],
    }
    marking = {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": marking_id,
        "created": TLP_CREATED,
        "definition_type": "tlp",
        "name": f"TLP:{marking_name.upper()}",
        "definition": {"tlp": marking_name},
    }

    sources: dict[str, dict] = {}
    events = DecoyEvent.objects.filter(organization=organization, occurred_at__gte=since)
    for event in events.order_by("occurred_at"):
        if not _is_shareable(event.src_ip):
            continue
        entry = sources.setdefault(
            event.src_ip,
            {"first": event.occurred_at, "last": event.occurred_at, "count": 0, "protocols": set()},
        )
        entry["last"] = event.occurred_at
        entry["count"] += 1
        if event.protocol:
            entry["protocols"].add(event.protocol)

    indicators = []
    for ip, entry in sorted(sources.items()):
        family = "ipv6-addr" if ":" in ip else "ipv4-addr"
        protocols = ", ".join(sorted(entry["protocols"])) or "unknown"
        indicators.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": _timestamp(now),
                "modified": _timestamp(now),
                "created_by_ref": identity_id,
                "name": f"Source of {entry['count']} interaction(s) with an industrial decoy",
                "description": (
                    f"Interacted with a decoy ({protocols}) between {_timestamp(entry['first'])} "
                    f"and {_timestamp(entry['last'])}. Decoys have no legitimate users."
                ),
                "indicator_types": ["anomalous-activity"],
                "pattern": f"[{family}:value = '{ip}']",
                "pattern_type": "stix",
                "valid_from": _timestamp(entry["first"]),
                "object_marking_refs": [marking_id],
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [marking, identity, *indicators],
    }
