import logging

from celery import shared_task

from orgs.models import Organization

from .services import purge_old_events

logger = logging.getLogger(__name__)


@shared_task(name="intel.purge_old_decoy_events")
def purge_old_decoy_events() -> int:
    """Data minimisation: remove decoy events older than the retention period."""
    return purge_old_events()


@shared_task(name="intel.search_organization")
def search_organization(organization_id: int, user_id: int | None = None) -> str:
    """One search-engine pass for one organization, started from the Imports page."""
    from django.contrib.auth import get_user_model

    from . import search
    from .models import SearchEngineRun

    organization = Organization.objects.filter(pk=organization_id).first()
    if organization is None:
        return "missing"
    user = get_user_model().objects.filter(pk=user_id).first() if user_id else None
    result = search.run(organization, trigger=SearchEngineRun.Trigger.MANUAL, user=user)
    return "off" if result is None else f"{result.lookups} lookups, {result.accepted} kept"


@shared_task(name="intel.refresh_search_engine")
def refresh_search_engine() -> dict[str, int]:
    """Every day: what a search engine sees of each organization's verified scopes."""
    from scopes.models import Scope

    from . import search

    ids = Scope.objects.active().values_list("organization_id", flat=True).distinct()
    summary = {"organizations": 0, "off": 0, "failed": 0}
    for organization in Organization.objects.filter(pk__in=ids).order_by("pk"):
        try:
            result = search.run(organization)
        except Exception:  # one organization's failure must not stop the others
            logger.exception("Search-engine pass failed for organization %s", organization.pk)
            summary["failed"] += 1
            continue
        summary["off" if result is None else "organizations"] += 1
    return summary
