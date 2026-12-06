"""Tickets and chat in the background (ADR 0015, section 4): every minute, what each ticket needs,
then the messages whose time has come; and one integration at once, from its page."""

from __future__ import annotations

from celery import shared_task

from . import sync


def _text(counts: dict) -> str:
    return ", ".join(f"{key} {value}" for key, value in counts.items())


@shared_task(name="integrations.sync")
def sync_all() -> str:
    return _text(sync.run())


@shared_task(name="integrations.purge_events")
def purge_events() -> int:
    return sync.purge_events()


@shared_task(name="integrations.sync_one")
def sync_one(integration_id: int) -> str:
    from .models import Integration

    integration = Integration.objects.filter(pk=integration_id).first()
    if integration is None:
        return "missing"
    return _text(sync.run(integration=integration))
