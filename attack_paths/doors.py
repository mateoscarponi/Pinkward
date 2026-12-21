"""The open problems that are a way in ransomware groups use. It only reads: nothing is scanned."""

from __future__ import annotations

from knowledge.doors import get_doors
from remediation.combinations import facts

OTHER = "other"


def used_by_groups(finding) -> list[str]:
    """The flaws of this service that CISA marks as used in ransomware campaigns."""
    return [
        cve["id"]
        for cve in finding.cves or []
        if cve.get("ransomware") and cve.get("active", cve.get("kev"))
    ]


def build(findings) -> dict:
    """``findings`` keep their order (the most urgent first) inside each door."""
    catalogue = get_doors()
    owner = {key: door.id for door in catalogue.doors for key in door.fingerprints}
    rows: dict[str, list[dict]] = {door.id: [] for door in catalogue.doors}
    rows[OTHER] = []
    for finding in findings:
        flaws = used_by_groups(finding)
        door = owner.get(facts(finding)["fingerprint"], OTHER if flaws else "")
        if door:
            rows[door].append({"finding": finding, "flaws": flaws})
    return {
        "doors": [{"door": door, "rows": rows[door.id]} for door in catalogue.doors],
        "other": rows[OTHER],
        "open": sum(len(found) for found in rows.values()),
        "used": sum(1 for found in rows.values() for row in found if row["flaws"]),
        "not_seen": catalogue.not_seen,
    }
