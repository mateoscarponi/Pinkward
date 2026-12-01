from celery import shared_task

from . import lifecycle


@shared_task(name="remediation.enforce_deadlines")
def enforce_deadlines() -> dict[str, int]:
    """Every hour: reopen findings whose risk acceptance ended, act on missed deadlines, and
    run the retests that are due."""
    return lifecycle.enforce()
