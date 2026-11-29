from celery import shared_task

from . import services


@shared_task(name="drills.expire_overdue")
def expire_overdue() -> int:
    """Hourly: drills without an alert after 24 hours become missed, so coverage and the
    detection score never depend on someone opening the drills page."""
    return services.expire()
