"""Was somebody already inside? The question a patch does not answer (R33).

A device with a flaw attackers use is not *verified fixed* only because the door is closed: a
person has to look, and write down what they found (``services.record_triage``). Nothing here
signs in to a device, runs a tool or looks for traces from outside.
"""

from __future__ import annotations

from datetime import datetime

from knowledge.playbooks import for_finding

from . import sla
from .models import Finding

WAITING = (
    "The door is closed. It counts as fixed once someone looks for signs of an intrusion and "
    "writes the result here."
)
FOUND = "Someone got in. Treat it as an incident before you close it."


def is_asked(finding: Finding, targets=None) -> bool:
    return for_finding(finding) is not None or sla.needs_triage(finding, targets)


def outcome(finding: Finding) -> str:
    """What people found since the problem was opened: an old look never covers a new period."""
    at = finding.triage.get("at")
    if not at or (finding.opened_at and datetime.fromisoformat(at) < finding.opened_at):
        return ""
    return finding.triage["outcome"]


def holds(finding: Finding) -> bool:
    """Keep the finding open (in place, not saved) although the problem is gone from outside."""
    found = outcome(finding)
    if found == "clean" or not is_asked(finding):
        return False
    confirmed = found == "confirmed"
    finding.status = Finding.Status.OPEN if confirmed else Finding.Status.MITIGATED
    finding.status_note = FOUND if confirmed else WAITING
    return True
