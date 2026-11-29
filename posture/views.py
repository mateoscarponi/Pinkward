from itertools import groupby

from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_POST

from orgs.access import org_member_required
from orgs.models import Membership
from reports import frameworks

from . import services
from .models import CheckResult

ORDER = {"fail": 0, "warn": 1, "error": 2, "info": 3, "pass": 4}


@require_GET
@org_member_required()
def overview(request):
    organization = request.organization
    results = list(CheckResult.objects.filter(organization=organization).select_related("asset"))
    results.sort(key=lambda r: (r.asset.identifier, ORDER[r.status], r.check_id))
    for result in results:
        result.frameworks = frameworks.for_check(result.check_id)
    groups = [(asset, list(items)) for asset, items in groupby(results, key=lambda r: r.asset)]
    counts = {status: sum(r.status == status for r in results) for status in ORDER}
    return render(
        request,
        "posture/overview.html",
        {
            "organization": organization,
            "groups": groups,
            "counts": counts,
            "score": services.score(organization),
            "can_run": request.membership.has_role(Membership.Role.ANALYST),
        },
    )


@require_POST
@org_member_required(Membership.Role.ANALYST)
def run_checks(request):
    counts = services.run(request.organization, user=request.user, request=request)
    messages.success(
        request,
        f"Checks finished: {counts['fail']} failing, {counts['warn']} need attention, "
        f"{counts['pass']} passing.",
    )
    return redirect("posture:overview", request.organization.slug)
