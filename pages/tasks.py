from celery import shared_task
from django.contrib.auth import get_user_model

from orgs.models import Organization

from . import services
from .models import WatchedPage

# Ten pages, four visits each, at the slowest pace the signed rules can set.
LONG = {"soft_time_limit": 55 * 60, "time_limit": 60 * 60}


@shared_task(name="pages.read_pages", **LONG)
def read_pages(
    organization_id: int, user_id: int | None = None, page_ids: list | None = None
) -> None:
    organization = Organization.objects.get(pk=organization_id)
    pages = WatchedPage.objects.filter(organization=organization)
    if page_ids is not None:
        pages = pages.filter(pk__in=page_ids)
    user = get_user_model().objects.filter(pk=user_id).first()
    services.read_all(organization, pages=pages, user=user)


@shared_task(name="pages.check_due_pages")
def check_due_pages() -> int:
    """Every hour: the pages not read since yesterday whose signed hours are open."""
    due = services.due()
    for organization, pages in due.items():
        read_pages.delay(organization.pk, None, [page.pk for page in pages])
    return len(due)
