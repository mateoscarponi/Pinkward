from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from core.audit import record

from .importers import LineError, parse_jsonl
from .models import DecoyEvent, TripwireTouch


@transaction.atomic
def import_decoy_events(organization, lines, *, user=None, request=None) -> dict:
    accepted, rejected, errors = 0, 0, []
    for item in parse_jsonl(lines):
        if isinstance(item, LineError):
            rejected += 1
            if len(errors) < 20:
                errors.append({"line": item.line, "reason": item.reason})
            continue
        if accepted >= settings.IMPORT_MAX_ROWS:
            errors.append({"line": 0, "reason": "row limit reached; rest ignored"})
            break
        DecoyEvent.objects.create(
            organization=organization,
            sensor=item.sensor,
            occurred_at=item.occurred_at,
            src_ip=item.src_ip,
            src_port=item.src_port,
            dst_port=item.dst_port,
            protocol=item.protocol,
            event_type=item.event_type,
            imported_by=user,
        )
        accepted += 1
    record(
        "intel.decoy_events_imported",
        request=request,
        actor=user,
        organization=organization,
        accepted=accepted,
        rejected=rejected,
    )
    return {"accepted": accepted, "rejected": rejected, "errors": errors}


def purge_old_events() -> int:
    """Delete decoy events and touches of tripwires older than the retention period; 0 or less
    keeps every one.

    The purge runs unattended every day, so a missing or mistyped setting must never become
    "delete all the evidence", the same rule as the audit log.
    """
    if settings.DECOY_EVENT_RETENTION_DAYS <= 0:
        return 0
    cutoff = timezone.now() - timedelta(days=settings.DECOY_EVENT_RETENTION_DAYS)
    deleted, _ = DecoyEvent.objects.filter(occurred_at__lt=cutoff).delete()
    touches, _ = TripwireTouch.objects.filter(last_at__lt=cutoff).delete()
    return deleted + touches
