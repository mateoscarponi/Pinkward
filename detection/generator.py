"""Generate detection content for the services an organization actually exposes (D7.1, D7.3).

Suricata rules come from the knowledge base and use only documented keywords; Sigma rules
target firewall logs so that operators without a network sensor can still detect abuse.
Everything is rendered for the organization's own verified assets and nobody else's.
"""

from __future__ import annotations

import io
import uuid
import zipfile
from dataclasses import dataclass

import yaml
from django.utils import timezone

from inventory.models import Asset
from knowledge.registry import get_knowledge_base
from knowledge.schema import Fingerprint

# Stable namespace so a fingerprint's Sigma rule keeps the same id across exports.
SIGMA_NAMESPACE = uuid.UUID("6f5b7d3e-2c1a-4f0e-9a51-3e7c0d2b8a41")
PRIVATE_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
MANAGEMENT_PLACEHOLDER = "198.51.100.255/32"


@dataclass(frozen=True)
class Coverage:
    fingerprint: Fingerprint
    addresses: tuple[str, ...]


def coverage(organization) -> list[Coverage]:
    """Fingerprints present on the organization's visible, non-decoy assets."""
    knowledge = get_knowledge_base()
    by_fingerprint: dict[str, set[str]] = {}
    assets = Asset.objects.filter(
        organization=organization,
        is_decoy=False,
        scope__verified_until__gt=timezone.now(),
    ).exclude(fingerprint_id="")
    for fingerprint_id, ip in assets.values_list("fingerprint_id", "ip"):
        by_fingerprint.setdefault(fingerprint_id, set()).add(ip)
    result = []
    for fingerprint_id, ips in sorted(by_fingerprint.items()):
        fingerprint = knowledge.get(fingerprint_id)
        if fingerprint is not None:
            result.append(Coverage(fingerprint, tuple(sorted(ips))))
    return result


def _cidr(ip: str) -> str:
    return f"{ip}/128" if ":" in ip else f"{ip}/32"


def address_groups(items: list[Coverage]) -> str:
    assets = sorted({_cidr(ip) for item in items for ip in item.addresses})
    data = {
        "vars": {
            "address-groups": {
                "PROTECTED_ASSETS": "[" + ",".join(assets) + "]" if assets else "[]",
                "ADMIN_NETWORKS": f"[{MANAGEMENT_PLACEHOLDER}]",
            }
        }
    }
    header = (
        "# Merge into suricata.yaml. Replace ADMIN_NETWORKS with the engineering workstations,\n"
        "# HMIs and historians that are allowed to talk to these assets. Until you do, every\n"
        "# write from any host will alert (fail-safe).\n"
    )
    return header + yaml.safe_dump(data, sort_keys=False)


def suricata_rules(organization, items: list[Coverage]) -> str:
    lines = [
        f"# Exposure-specific Suricata rules for {organization.name}",
        f"# Generated {timezone.now():%Y-%m-%d %H:%M} UTC from the open knowledge base.",
        "# Requires the PROTECTED_ASSETS and ADMIN_NETWORKS address groups"
        " (see address-groups.yaml).",
        "# Rules using 'alert modbus', 'alert dnp3' or 'alert enip' need the matching",
        "# application-layer parser enabled in suricata.yaml.",
        "",
    ]
    for item in items:
        if not item.fingerprint.suricata:
            continue
        lines.append(f"# {item.fingerprint.name} ({len(item.addresses)} asset(s))")
        lines.extend(rule.rule for rule in item.fingerprint.suricata)
        lines.append("")
    return "\n".join(lines)


def sigma_rule(item: Coverage) -> dict:
    fp = item.fingerprint
    level = {"active": "high", "public": "medium", "none": "medium"}[fp.exploitation]
    return {
        "title": f"Inbound connection to {fp.name} from outside the organization",
        "id": str(uuid.uuid5(SIGMA_NAMESPACE, fp.id)),
        "status": "experimental",
        "description": (
            f"Detects firewall-permitted connections from non-private addresses to {fp.name} "
            "services that were observed exposed to the internet. Any hit means the exposure is "
            "still open and someone is using it."
        ),
        "references": [ref.url for ref in fp.references],
        "author": "Generated from the open exposure knowledge base",
        "date": timezone.now().strftime("%Y-%m-%d"),
        "tags": [f"attack.{technique.lower()}" for technique in fp.techniques],
        "logsource": {"category": "firewall"},
        "detection": {
            "selection": {
                "dst_port": list(fp.ports),
                "dst_ip|cidr": [_cidr(ip) for ip in item.addresses],
            },
            "filter_private_sources": {"src_ip|cidr": PRIVATE_RANGES},
            "condition": "selection and not filter_private_sources",
        },
        "falsepositives": [
            "Authorised vendor remote access that has not yet been moved behind a VPN"
        ],
        "level": level,
    }


def sigma_rules(items: list[Coverage]) -> list[tuple[str, str]]:
    return [
        (f"{item.fingerprint.id}.yml", yaml.safe_dump(sigma_rule(item), sort_keys=False))
        for item in items
    ]


README = """Detection bundle

suricata/exposure.rules        Rules for the services you expose (include from suricata.yaml).
suricata/address-groups.yaml   PROTECTED_ASSETS and ADMIN_NETWORKS address groups to merge.
sigma/*.yml                    Sigma rules for firewall logs; convert them for your SIEM.

These rules detect use of exposures that still exist. The real fix is in each finding's
remediation plan: remove the exposure first.
"""


def bundle(organization) -> bytes:
    items = coverage(organization)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("README.txt", README)
        archive.writestr("suricata/exposure.rules", suricata_rules(organization, items))
        archive.writestr("suricata/address-groups.yaml", address_groups(items))
        for name, text in sigma_rules(items):
            archive.writestr(f"sigma/{name}", text)
    return buffer.getvalue()
