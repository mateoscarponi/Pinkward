"""The daily check of the vendor access register (ADR 0018)."""

from celery import shared_task

from . import services


@shared_task(name="vendors.check_accesses")
def check_accesses() -> str:
    """Findings for accesses past their end date or their review, and the reminders before."""
    totals = services.check_all()
    return (
        f"{totals['organizations']} organizations, {totals['opened']} opened, "
        f"{totals['reopened']} reopened, {totals['resolved']} closed, "
        f"{totals['reminders']} reminders"
    )
