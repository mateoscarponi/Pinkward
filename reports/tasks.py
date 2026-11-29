from celery import shared_task

from orgs.models import Organization


@shared_task(name="reports.record_scores")
def record_scores() -> int:
    from .services import record_snapshot

    count = 0
    for organization in Organization.objects.all():
        record_snapshot(organization)
        count += 1
    return count
