"""Reports from outside: the texts to publish, whether they are published, and the record."""

from __future__ import annotations

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from core.audit import record
from inventory.models import Asset
from orgs.access import org_member_required
from orgs.models import Membership
from posture.services import visible_results
from scopes.models import Scope

from . import texts
from .forms import PolicyForm, ReportForm
from .models import ReportingPolicy, ResearchReport

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN
DEFAULT_DAYS = 3


def _hosts(organization) -> list[str]:
    """The confirmed names inside a domain proven today: the only ones the policy may cover."""
    return list(
        Asset.objects.filter(
            organization=organization,
            status=Asset.Status.CONFIRMED,
            is_decoy=False,
            kind__in=[Asset.Kind.DOMAIN, Asset.Kind.HOSTNAME],
            scope__verified_until__gt=timezone.now(),
        )
        .order_by("identifier")
        .values_list("identifier", flat=True)
    )


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    policy = ReportingPolicy.objects.filter(organization=organization).first()
    days = policy.answer_days if policy else DEFAULT_DAYS
    today = timezone.localdate()
    reports = list(
        ResearchReport.objects.filter(organization=organization).select_related("asset", "finding")
    )
    for report in reports:
        report.due = report.answer_by(days)
        report.late = report.state == report.State.NEW and report.due < today
    context = {
        "organization": organization,
        "policy": policy,
        "form": PolicyForm(instance=policy),
        "reports": reports,
        "waiting": sum(report.state == report.State.NEW for report in reports),
        "late": sum(report.late for report in reports),
        "open": sum(report.is_open for report in reports),
        "results": visible_results(organization)
        .filter(check_id="security_txt")
        .select_related("asset")
        .order_by("asset__identifier"),
        "can_edit": request.membership.has_role(ANALYST),
        "can_admin": request.membership.has_role(ADMIN),
    }
    if policy:
        now = timezone.now()
        domains = organization.scopes.active().filter(kind=Scope.Kind.DOMAIN).order_by("value")
        context["files"] = [
            {"host": scope.value, "text": texts.security_txt(policy, scope.value, now=now)}
            for scope in domains
        ]
        context["policy_text"] = texts.policy_text(policy, organization.name, _hosts(organization))
    return render(request, "disclosure/overview.html", context)


@require_POST
@org_member_required(ADMIN)
def policy_save(request):
    organization = request.organization
    policy = ReportingPolicy.objects.filter(organization=organization).first()
    form = PolicyForm(request.POST, instance=policy or ReportingPolicy(organization=organization))
    if form.is_valid():
        form.save()
        record(
            "disclosure.policy_saved",
            request=request,
            organization=organization,
            fields=sorted(form.changed_data),
        )
        messages.success(request, "Saved. Copy the two texts below to your web site.")
    else:
        problems = [error for errors in form.errors.values() for error in errors]
        messages.error(request, " ".join(problems))
    return redirect("disclosure:overview", organization.slug)


@require_http_methods(["GET", "POST"])
@org_member_required(ANALYST)
def report_edit(request, research_id=None):
    organization = request.organization
    report = (
        get_object_or_404(ResearchReport, organization=organization, pk=research_id)
        if research_id
        else ResearchReport(organization=organization, created_by=request.user)
    )
    form = ReportForm(request.POST or None, instance=report, organization=organization)
    if request.method == "POST" and form.is_valid():
        report = form.save(commit=False)
        if report.state != report.State.NEW and not report.answered_on:
            report.answered_on = timezone.localdate()
        report.save()
        record(
            "disclosure.report_saved",
            request=request,
            organization=organization,
            target=report,
            state=report.state,
        )
        messages.success(request, "Report saved.")
        return redirect("disclosure:overview", organization.slug)
    return render(
        request,
        "disclosure/report.html",
        {
            "organization": organization,
            "form": form,
            "report": report if report.pk else None,
            "can_admin": request.membership.has_role(ADMIN),
        },
    )


@require_POST
@org_member_required(ADMIN)
def report_delete(request, research_id):
    report = get_object_or_404(ResearchReport, organization=request.organization, pk=research_id)
    record(
        "disclosure.report_deleted",
        request=request,
        organization=request.organization,
        target=report,
    )
    report.delete()
    messages.success(request, "Report deleted.")
    return redirect("disclosure:overview", request.organization.slug)
