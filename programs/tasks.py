"""The daily check of help programs (ADR 0032)."""

from celery import shared_task

from . import services


@shared_task(name="programs.run_daily")
def run_daily() -> str:
    totals = services.run_daily()
    return f"{totals['expired']} past their end date, {totals['published']} months published"
