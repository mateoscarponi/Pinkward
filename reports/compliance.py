"""The frameworks beyond NIST CSF 2.0 and CIS Controls v8 in the reports (ADR 0016).

Every piece of evidence the reports already collect (a finding, a verified fix, a posture check, a
drill, the signed rules of engagement, the inventory) gets the kinds of evidence it is, and each
framework file (``knowledge/compliance/``) says which controls those kinds count for. A control
then has open problems, is supported by fixes and passed checks, or has no evidence yet. The
platform never says a control is met: the report says so on every page that shows one.

Open problems are ordered by their priority from the explainable model (ADR 0003), so the
controls with the most urgent work come first.
"""

from __future__ import annotations

import re

from knowledge import controls
from remediation.prioritization import PRIORITY_RANK

from .frameworks import ACCESS_PACKS

# Knowledge packs whose services hold data.
DATA_PACKS = frozenset({"data-stores", "file-transfer"})
STATES = {
    "gap": "Open problems",
    "accepted": "Risk accepted",
    "supported": "Supported",
    "quiet": "No evidence yet",
}
ORDER = {state: position for position, state in enumerate(STATES)}
SIDES = ("gaps", "met", "accepted")


def finding_keys(finding, fingerprint=None) -> list[str]:
    """The kinds of evidence a finding is: a change type or a regressed check for a finding
    opened by surface monitoring (ADR 0007), otherwise an exposed service and what it adds."""
    if getattr(fingerprint, "is_change", False):
        if fingerprint.check:
            return [f"check:{fingerprint.check}"]
        return [f"change:{fingerprint.id}"]
    keys = ["service"]
    pack = getattr(fingerprint, "pack", "")
    if pack in ACCESS_PACKS:
        keys.append("access-service")
    if pack in DATA_PACKS:
        keys.append("data-store")
    if finding.cves:
        keys.append("known-vulnerability")
    return keys


def check_keys(check_id: str) -> list[str]:
    return [f"check:{check_id}"]


def empty() -> dict[str, dict[str, dict]]:
    """For each framework, each mapped control with no evidence yet."""
    return {
        framework.id: {
            control.id: {
                "id": control.id,
                "title": control.title,
                "note": control.note,
                "gaps": [],
                "met": [],
                "accepted": [],
            }
            for control in framework.controls
        }
        for framework in controls.frameworks()
    }


def add(found: dict, keys, item: dict, *, side: str) -> None:
    """Count ``item`` for (``met``) or against (``gaps``) every control its kinds of evidence
    count for, or list it apart (``accepted``) when it is a finding whose risk was accepted."""
    if side not in SIDES:
        raise ValueError(f"unknown side {side!r}")
    if not keys:
        return
    for framework in controls.frameworks():
        for control in framework.controls_for(keys):
            found[framework.id][control.id][side].append(item)


def mapping(keys) -> list[dict]:
    """The controls of each framework that evidence of these kinds counts for, for one item's
    page. Frameworks with no such control are left out."""
    shown = []
    for framework in controls.frameworks():
        matched = framework.controls_for(keys)
        if matched:
            shown.append(
                {
                    "id": framework.id,
                    "name": framework.name,
                    "controls": [{"id": c.id, "title": c.title} for c in matched],
                }
            )
    return shown


def codes(keys) -> dict[str, str]:
    """Each framework's control identifiers for these kinds of evidence, for the CSV exports:
    one column per framework (``hipaa``, ``pci_dss``, ``soc2``, ``iso_27001``, ``nis2``...)."""
    return {
        framework.id.replace("-", "_"): ";".join(c.id for c in framework.controls_for(keys))
        for framework in controls.frameworks()
    }


def _most_urgent(items) -> str:
    """The most urgent priority among open findings, or an empty string when none is a finding."""
    priorities = [item["priority"] for item in items if item.get("type") == "finding"]
    return max(priorities, key=lambda p: PRIORITY_RANK.get(p, 0), default="")


def view(found: dict) -> list[dict]:
    """Per framework: its controls with their counts and state, the ones with open problems first
    (most urgent first), then those whose only problems are accepted risks, then the supported
    ones, then those with no evidence yet. An accepted risk is never support: a control with one
    is not shown as supported."""
    kinds = controls.evidence_kinds()
    shown = []
    for framework in controls.frameworks():
        rows = []
        for position, control in enumerate(framework.controls):
            bucket = found[framework.id][control.id]
            gaps, met, accepted = bucket["gaps"], bucket["met"], bucket["accepted"]
            if gaps:
                state = "gap"
            elif accepted:
                state = "accepted"
            else:
                state = "supported" if met else "quiet"
            rows.append(
                {
                    "id": control.id,
                    "title": control.title,
                    "note": control.note,
                    "state": state,
                    "state_label": STATES[state],
                    "gaps": len(gaps),
                    "met": len(met),
                    "accepted": len(accepted),
                    "most_urgent": _most_urgent(gaps),
                    "counts": "; ".join(kinds[key] for key in control.evidence),
                    "position": position,
                }
            )
        rows.sort(
            key=lambda r: (
                ORDER[r["state"]],
                -PRIORITY_RANK.get(r["most_urgent"], 0),
                -r["gaps"],
                r["position"],
            )
        )
        shown.append(
            {
                "id": framework.id,
                "name": framework.name,
                "edition": framework.edition,
                "owner": framework.owner,
                "source": framework.source,
                "checked": framework.checked,
                "about": framework.about,
                "rows": rows,
                "gaps": sum(1 for r in rows if r["state"] == "gap"),
                "accepted": sum(1 for r in rows if r["state"] == "accepted"),
                "supported": sum(1 for r in rows if r["state"] == "supported"),
                "quiet": sum(1 for r in rows if r["state"] == "quiet"),
            }
        )
    return shown


def file_name(control_id: str) -> str:
    """A control identifier as a file name: ``164.312(a)(1)`` becomes ``164.312-a-1``."""
    return re.sub(r"[^A-Za-z0-9.]+", "-", control_id).strip("-")
