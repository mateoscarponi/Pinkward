from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_POST

from core.audit import record
from orgs.access import org_member_required
from orgs.models import Membership

from .compute import organization_summary, published_statistics


@require_GET
@org_member_required()
def organization_metrics(request):
    return render(
        request,
        "metrics/organization.html",
        {
            "organization": request.organization,
            "summary": organization_summary(request.organization),
            "is_admin": request.membership.has_role(Membership.Role.ADMIN),
        },
    )


@require_POST
@org_member_required(Membership.Role.ADMIN)
def toggle_public_contribution(request):
    organization = request.organization
    organization.contribute_to_public_statistics = request.POST.get("contribute") == "on"
    organization.save(update_fields=["contribute_to_public_statistics"])
    record(
        "org.public_statistics_changed",
        request=request,
        organization=organization,
        target=organization,
        contribute=organization.contribute_to_public_statistics,
    )
    messages.success(request, "Preference saved.")
    return redirect("metrics:organization", organization.slug)


@require_GET
def public_stats(request):
    return render(request, "metrics/public.html", {"stats": published_statistics()})


@require_GET
def public_stats_json(request):
    return JsonResponse(published_statistics())
