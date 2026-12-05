"""The remediation assistant: its page (settings and recent drafts), one draft with its sources,
checks and what was sent, and the requests and reviews from a finding's page (ADR 0013)."""

from django.contrib import messages
from django.db.models import Count
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_POST

from orgs.access import org_member_required
from orgs.models import Membership
from remediation.views import visible_findings

from . import providers, services
from .models import Draft, Provider

ANALYST = Membership.Role.ANALYST
ADMIN = Membership.Role.ADMIN


def _finding_url(organization, finding_id) -> str:
    return reverse("remediation:detail", args=[organization.slug, finding_id]) + "#assistant"


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    current = services.settings_for(organization)
    states = providers.availability()
    drafts = (
        Draft.objects.filter(organization=organization, finding__in=visible_findings(organization))
        .select_related("finding", "finding__asset", "requested_by", "reviewed_by")
        .order_by("-requested_at", "-pk")[:25]
    )
    counts = dict(
        Draft.objects.filter(organization=organization)
        .values_list("status")
        .annotate(n=Count("pk"))
        .values_list("status", "n")
    )
    return render(
        request,
        "assistant/overview.html",
        {
            "organization": organization,
            "settings": current,
            "providers": [
                {"value": value, "label": label, "state": states[value]}
                for value, label in Provider.choices
            ],
            "current_state": states[current.provider],
            "drafts": drafts,
            "counts": counts,
            "to_review": counts.get(Draft.Status.DRAFT, 0),
            "can_admin": request.membership.has_role(ADMIN),
        },
    )


@require_POST
@org_member_required(ADMIN)
def settings_update(request):
    organization = request.organization
    try:
        current = services.update_settings(
            organization,
            enabled=request.POST.get("enabled") == "on",
            provider=request.POST.get("provider", Provider.OFFLINE),
            confirm_external=request.POST.get("confirm_external") == "on",
            user=request.user,
            request=request,
        )
    except services.AssistantError as exc:
        messages.error(request, str(exc))
    else:
        if current.enabled:
            messages.success(
                request, f"The assistant is on, with the {current.get_provider_display()} provider."
            )
        else:
            messages.success(request, "The assistant is off. Its drafts stay readable.")
    return redirect("assistant:overview", organization.slug)


@require_POST
@org_member_required(ANALYST)
def request_draft(request, finding_id):
    organization = request.organization
    finding = get_object_or_404(visible_findings(organization), pk=finding_id)
    try:
        draft = services.request_draft(finding, user=request.user, request=request)
    except services.AssistantError as exc:
        messages.error(request, str(exc))
    else:
        if draft.status == Draft.Status.PENDING:
            messages.info(
                request, "The model is writing a draft. This page refreshes until it arrives."
            )
        elif draft.status == Draft.Status.DRAFT:
            messages.success(
                request, "Draft written. Read it, then mark it reviewed or discard it."
            )
        else:
            messages.error(request, "The draft failed a check, so it is not shown as advice.")
    return redirect(_finding_url(organization, finding.pk))


def _draft(request, draft_id) -> Draft:
    organization = request.organization
    return get_object_or_404(
        Draft.objects.select_related("finding", "finding__asset", "requested_by", "reviewed_by"),
        organization=organization,
        finding__in=visible_findings(organization),
        pk=draft_id,
    )


@require_GET
@org_member_required()
def draft_detail(request, draft_id):
    draft = _draft(request, draft_id)
    return render(
        request,
        "assistant/draft.html",
        {
            "organization": request.organization,
            "draft": draft,
            "finding": draft.finding,
            "system_prompt": providers.SYSTEM_PROMPT,
            "can_review": request.membership.has_role(ANALYST),
        },
    )


@require_POST
@org_member_required(ANALYST)
def review(request, draft_id):
    draft = _draft(request, draft_id)
    decision = request.POST.get("decision", "")
    try:
        services.review(draft, decision=decision, user=request.user, request=request)
    except services.AssistantError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(
            request,
            "Marked as reviewed." if decision == "reviewed" else "Draft discarded.",
        )
    if request.POST.get("back") == "draft":
        return redirect("assistant:draft", request.organization.slug, draft.pk)
    return redirect(_finding_url(request.organization, draft.finding_id))
