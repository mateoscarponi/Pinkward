from celery import shared_task

from .workflow import refresh_outcomes


@shared_task(name="notices.refresh_outcomes")
def refresh_notice_outcomes() -> int:
    """Close notices whose findings were remediated, or that expired without a fix."""
    return refresh_outcomes()
