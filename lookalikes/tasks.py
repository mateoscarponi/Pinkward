"""One organization's look-alike check started from the page. The weekly check runs inside
surface monitoring (``monitoring.services.run``)."""

import logging

from celery import shared_task

from orgs.models import Organization

from . import services
from .models import LookalikeCheck

logger = logging.getLogger(__name__)
CHECK_TIME_LIMIT = 30 * 60


@shared_task(
    name="lookalikes.check_organization",
    time_limit=CHECK_TIME_LIMIT,
    soft_time_limit=CHECK_TIME_LIMIT - 60,
)
def check_organization(organization_id: int, check_id: int | None = None) -> str:
    organization = Organization.objects.filter(pk=organization_id).first()
    if organization is None:
        return "missing"
    check = (
        LookalikeCheck.objects.filter(pk=check_id, organization=organization).first()
        if check_id
        else None
    )
    try:
        check = services.run_check(
            organization,
            check=check,
            user=check.started_by if check else None,
            trigger=check.trigger if check else LookalikeCheck.Trigger.SCHEDULE,
        )
    except Exception:  # run_check already ended the check with its error
        logger.exception("Look-alike check failed for organization %s", organization.pk)
        return "failed"
    return f"{check.found} look-alikes, {check.new} new"
