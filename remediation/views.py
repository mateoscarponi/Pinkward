from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.db.models import F
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from knowledge.registry import get_knowledge_base
from orgs.access import org_member_required
from orgs.models import Membership
from reports import frameworks
from vulns import freshness

from . import services
from .forms import FindingActionForm
from .models import Finding, PlanStep

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
STATUS_FILTERS = {
    "active": Finding.ACTIVE_STATUSES,
    "resolved": (Finding.Status.RESOLVED,),
    "accepted": (Finding.Status.ACCEPTED,),
}


def visible_findings(organization):
    return Finding.objects.filter(
        organization=organization, asset__scope__verified_until__gt=timezone.now()
    ).select_related("asset")


@require_GET
@org_member_required()
def finding_list(request):
    status = request.GET.get("status", "active")
    statuses = STATUS_FILTERS.get(status, Finding.ACTIVE_STATUSES)
    findings = (
        visible_findings(request.organization)
        .filter(status__in=statuses)
        .order_by("-priority_rank", F("epss_max").desc(nulls_last=True), "first_seen")
    )
    return render(
        request,
        "remediation/finding_list.html",
        {
            "organization": request.organization,
            "findings": findings,
            "status": status,
            "data_sources": freshness.sources(),
        },
    )


@require_GET
@org_member_required()
def finding_detail(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    record("finding.viewed", request=request, organization=request.organization, target=finding)
    return render(
        request,
        "remediation/finding_detail.html",
        {
            "organization": request.organization,
            "finding": finding,
            "fingerprint": get_knowledge_base().get(finding.fingerprint_id),
            "frameworks": frameworks.for_finding(finding),
            "steps": finding.steps.all(),
            "can_edit": request.membership.has_role(ANALYST),
            "can_admin": request.membership.has_role(ADMIN),
            "action_form": FindingActionForm(),
        },
    )


@require_POST
@org_member_required(ANALYST)
def step_toggle(request, finding_id, step_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    step = get_object_or_404(PlanStep, pk=step_id, finding=finding)
    services.set_step(step, done=not step.done, user=request.user, request=request)
    return redirect("remediation:detail", request.organization.slug, finding.pk)


@require_POST
@org_member_required(ANALYST)
def finding_action(request, finding_id):
    finding = get_object_or_404(visible_findings(request.organization), pk=finding_id)
    form = FindingActionForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Unknown action.")
        return redirect("remediation:detail", request.organization.slug, finding.pk)
    action, note = form.cleaned_data["action"], form.cleaned_data["note"]
    try:
        if action == "report_fixed":
            services.report_fixed(finding, user=request.user, note=note, request=request)
            messages.success(
                request, "Marked as fixed. It will be confirmed by the next complete snapshot."
            )
        else:
            if not request.membership.has_role(ADMIN):
                raise PermissionDenied
            if action == "accept_risk":
                services.accept_risk(
                    finding, user=request.user, justification=note, request=request
                )
                messages.success(request, "Risk accepted.")
            else:
                services.reopen(finding, user=request.user, request=request)
                messages.success(request, "Finding reopened.")
    except ValidationError as exc:
        messages.error(request, " ".join(exc.messages))
    return redirect("remediation:detail", request.organization.slug, finding.pk)
