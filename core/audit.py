"""Small API for writing audit events."""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from typing import Any

from django.conf import settings
from django.db import models, transaction
from django.http import HttpRequest
from django.utils import timezone

from .models import AuditEvent


def client_ip(request: HttpRequest | None) -> str | None:
    """Return the connecting address. Proxy headers are never trusted here."""
    if request is None:
        return None
    raw = request.META.get("REMOTE_ADDR", "")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, list | tuple | set):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return str(value)


def record(
    action: str,
    *,
    request: HttpRequest | None = None,
    actor=None,
    organization=None,
    target: models.Model | None = None,
    **details: Any,
) -> AuditEvent:
    """Persist an audit event. Callers pass only non-sensitive details."""
    if actor is None and request is not None:
        user = getattr(request, "user", None)
        if user is not None and user.is_authenticated:
            actor = user
    # Done by a consultant through a grant (ADR 0019): the organization sees it in its record.
    grant = getattr(getattr(request, "membership", None), "consultant_grant", None)
    if grant is not None and organization is not None and grant.organization_id == organization.pk:
        details.setdefault("consultant", True)
    from .audit_chain import append

    return append(
        action=action,
        actor=actor,
        organization_id=organization.pk if organization is not None else None,
        target_type=target._meta.label_lower if target is not None else "",
        target_id=str(target.pk) if target is not None else "",
        ip_address=client_ip(request),
        details=_jsonable(details),
    )


def purge_expired(days: int | None = None) -> int:
    """Delete audit events older than the retention period. Returns how many were deleted.

    Zero or a negative number keeps every event: an automatic job must never read a missing or
    mistyped setting as "delete everything". Each chain loses its oldest events only, up to the
    last one past the retention period, and gets an anchor event that records the last deleted
    position and its hash, so the events that remain still verify (ADR 0008).
    """
    from .audit_chain import ANCHOR, append

    days = settings.AUDIT_RETENTION_DAYS if days is None else days
    if days <= 0:
        return 0
    cutoff = timezone.now() - timedelta(days=days)
    deleted_total = 0
    old = AuditEvent.objects.filter(created_at__lt=cutoff)
    for chain in sorted(set(old.values_list("chain", flat=True))):
        with transaction.atomic():
            last = old.filter(chain=chain).order_by("-sequence").first()
            if last is None:
                continue
            organization_id = last.organization_id
            deleted, _ = AuditEvent.objects.filter(
                chain=chain, sequence__lte=last.sequence
            ).delete()
            append(
                action=ANCHOR,
                chain=chain,  # even if the organization itself was deleted
                organization_id=organization_id,
                details={
                    "purged_through": last.sequence,
                    "purged_hash": last.hash,
                    "purged_events": deleted,
                    "retention_days": days,
                },
            )
            deleted_total += deleted
    return deleted_total
