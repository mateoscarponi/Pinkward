"""The weekly monitoring run, and one organization's run started from the page."""

from celery import shared_task

from orgs.models import Organization

from . import services
from .models import MonitoringRun

# Discovery of every verified domain and the posture checks take longer than one ordinary task.
RUN_TIME_LIMIT = 30 * 60


@shared_task(
    name="monitoring.monitor_organization",
    time_limit=RUN_TIME_LIMIT,
    soft_time_limit=RUN_TIME_LIMIT - 60,
)
def monitor_organization(organization_id: int, run_id: int | None = None) -> str:
    organization = Organization.objects.filter(pk=organization_id).first()
    if organization is None:
        return "missing"
    run = (
        MonitoringRun.objects.filter(pk=run_id, organization=organization).first()
        if run_id
        else None
    )
    if run is None:
        run = MonitoringRun.objects.create(
            organization=organization, trigger=MonitoringRun.Trigger.SCHEDULE
        )
    run = services.run(run)
    return f"{run.changes} changes, {run.important} important"


@shared_task(name="monitoring.run_scheduled_monitoring")
def run_scheduled_monitoring() -> int:
    """Every week: one monitoring run per organization with a verified domain."""
    count = 0
    for organization in services.organizations_to_monitor():
        if services.running(organization).exists():
            continue
        run = MonitoringRun.objects.create(
            organization=organization, trigger=MonitoringRun.Trigger.SCHEDULE
        )
        monitor_organization.delay(organization.pk, run.pk)
        count += 1
    return count
