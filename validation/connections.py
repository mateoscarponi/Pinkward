"""One fingerprint of every connection of a run, kept in the activity record (ADR 0025).

The hash chain (ADR 0008) covers events, not the thousands of rows of the probe log. When a run
ends, the SHA-256 of all its rows, refusals included, goes into the chain as one event, so a row
changed, added or deleted later shows.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC

from django.db import models

from core import audit_chain
from core.audit import record
from core.models import AuditEvent

from .models import TestRun

ACTION = "testing.connections_sealed"
FIELDS = ("sent_at", "ip", "port", "hostname", "action", "level", "outcome", "detail")


class State(models.TextChoices):
    INTACT = "intact", "This list is the same as when the test ended."
    CHANGED = "changed", "This list was changed after the test ended: do not rely on it."
    UNKNOWN = (
        "unknown",
        "There is no fingerprint of this list, so nobody can tell if it was changed. That is "
        "normal for tests older than this check, or whose record is past its keeping time.",
    )


def digest(run: TestRun) -> tuple[int, str]:
    """How many rows the run has and the hash of them all, in the order they were written."""
    total, seen = 0, hashlib.sha256()
    for sent_at, *rest in run.probes.order_by("pk").values_list(*FIELDS).iterator():
        row = [sent_at.astimezone(UTC).isoformat(timespec="microseconds"), *rest]
        seen.update(json.dumps(row, separators=(",", ":"), ensure_ascii=False).encode() + b"\n")
        total += 1
    return total, seen.hexdigest()


def seal(run: TestRun) -> None:
    total, value = digest(run)
    record(ACTION, organization=run.organization, target=run, connections=total, sha256=value)


def event_for(run: TestRun) -> AuditEvent | None:
    """The first one counts: a second fingerprint can never replace it."""
    return (
        AuditEvent.objects.filter(
            chain=audit_chain.chain_for(run.organization_id),
            action=ACTION,
            target_type=run._meta.label_lower,
            target_id=str(run.pk),
        )
        .order_by("sequence")
        .first()
    )


def check(run: TestRun) -> State:
    event = event_for(run)
    if event is None:
        return State.UNKNOWN
    total, value = digest(run)
    same = event.details.get("sha256") == value and event.details.get("connections") == total
    return State.INTACT if same and audit_chain.digest(event) == event.hash else State.CHANGED
