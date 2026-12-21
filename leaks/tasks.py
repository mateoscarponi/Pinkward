from celery import shared_task
from django.conf import settings

from . import services


@shared_task(name="leaks.refresh_breaches")
def refresh_breaches() -> str:
    """Daily: the whole public list. No domain and no address is ever sent."""
    return services.sync().error if settings.BREACH_LIST_URL else "off"
