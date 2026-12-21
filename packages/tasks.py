from datetime import timedelta

from celery import shared_task
from django.utils import timezone

from core import background

from . import services
from .models import PackageList

# npm's list is a download of about 30 MB: longer than other jobs may take on a slow line.
LONG = {"soft_time_limit": 25 * 60, "time_limit": 30 * 60}


@shared_task(name="packages.refresh_list", **LONG)
def refresh_list(ecosystem: str) -> int:
    return services.refresh(ecosystem).names


@shared_task(name="packages.refresh_lists")
def refresh_lists() -> list[str]:
    """Daily, and only the registries that somebody's files need: nothing before that. A local
    server runs its daily jobs at every start, so a list read today is left alone."""
    today = timezone.now() - timedelta(hours=20)
    fresh = set(PackageList.objects.filter(read_at__gt=today).values_list("ecosystem", flat=True))
    due = [ecosystem for ecosystem in services.used_ecosystems() if ecosystem not in fresh]
    for ecosystem in due:
        background.start(refresh_list, ecosystem)
    return due
