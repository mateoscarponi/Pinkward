"""The daily check of consultant grants (ADR 0019)."""

from celery import shared_task

from . import services


@shared_task(name="consulting.close_lapsed_grants")
def close_lapsed_grants() -> str:
    totals = services.close_lapsed()
    return f"{totals['expired']} grants past their end date, {totals['closed']} of closed accounts"
