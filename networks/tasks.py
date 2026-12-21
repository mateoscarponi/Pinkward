"""One organization's network search started from the page (the weekly one runs inside surface
monitoring, ``monitoring.services.run``), and the daily look at the routes of verified networks."""

import logging

from celery import shared_task

from orgs.models import Organization

from . import routes, services
from .models import NetworkSearch

logger = logging.getLogger(__name__)
SEARCH_TIME_LIMIT = 15 * 60


@shared_task(name="networks.check_routes", time_limit=SEARCH_TIME_LIMIT)
def check_routes() -> int:
    return routes.refresh()


@shared_task(
    name="networks.search_organization",
    time_limit=SEARCH_TIME_LIMIT,
    soft_time_limit=SEARCH_TIME_LIMIT - 60,
)
def search_organization(organization_id: int, search_id: int | None = None) -> str:
    organization = Organization.objects.filter(pk=organization_id).first()
    if organization is None:
        return "missing"
    search = (
        NetworkSearch.objects.filter(pk=search_id, organization=organization).first()
        if search_id
        else None
    )
    try:
        search = services.search_networks(
            organization,
            trigger=search.trigger if search else NetworkSearch.Trigger.SCHEDULE,
            user=search.started_by if search else None,
            search=search,
        )
    except Exception:  # search_networks already ended the search with its error
        logger.exception("Network search failed for organization %s", organization.pk)
        return "failed"
    return f"{search.candidates} networks, {search.new} new"
