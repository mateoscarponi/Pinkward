from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_POST

from core import background
from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership
from scopes.models import Scope

from . import services, tasks
from .models import MonitoringRun, SurfaceSnapshot

ANALYST = Membership.Role.ANALYST
PERIODS = (7, 30, 90)


def context_for(request, *, days: int = services.DEFAULT_WINDOW_DAYS) -> dict:
    """What the dashboard and the changes page both show."""
    organization = request.organization
    return {
        "monitoring": services.changes_since(organization, days=days),
        "monitoring_running": services.running(organization).exists(),
        "can_monitor": request.membership.has_role(ANALYST)
        and organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).exists(),
    }


@require_GET
@org_member_required()
def changes(request):
    try:
        days = int(request.GET.get("days", services.DEFAULT_WINDOW_DAYS))
    except ValueError:
        days = services.DEFAULT_WINDOW_DAYS
    if days not in PERIODS:
        days = services.DEFAULT_WINDOW_DAYS
    organization = request.organization
    runs = list(
        MonitoringRun.objects.filter(organization=organization).select_related("started_by")[:10]
    )
    unfinished = set(services.running(organization).values_list("pk", flat=True))
    for run in runs:
        run.is_running = run.pk in unfinished
    return render(
        request,
        "monitoring/changes.html",
        {
            "organization": organization,
            "days": days,
            "periods": PERIODS,
            "photos": SurfaceSnapshot.objects.filter(organization=organization).defer("data")[:12],
            "runs": runs,
            **context_for(request, days=days),
        },
    )


@require_POST
@org_member_required(ANALYST)
def run_now(request):
    organization = request.organization
    if not organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).exists():
        messages.error(
            request, "Verify a domain first: monitoring starts from your verified domains."
        )
        return redirect("monitoring:changes", organization.slug)
    if services.running(organization).exists():
        messages.info(request, "Monitoring is already running.")
        return redirect("monitoring:changes", organization.slug)
    run = MonitoringRun.objects.create(
        organization=organization, trigger=MonitoringRun.Trigger.MANUAL, started_by=request.user
    )
    record("monitoring.started", request=request, organization=organization, target=run)
    background.start(tasks.monitor_organization, organization.pk, run.pk)
    messages.success(
        request,
        "Monitoring started: discovery of your verified domains, then the posture checks. "
        "Changes appear here when it ends.",
    )
    return redirect("monitoring:changes", organization.slug)
