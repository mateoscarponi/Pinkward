from django.contrib.auth.decorators import login_required
from django.shortcuts import render
from django.views.decorators.http import require_GET

from .access import org_member_required


@require_GET
@login_required
def organization_list(request):
    memberships = request.user.memberships.select_related("organization").order_by(
        "organization__name"
    )
    return render(request, "orgs/list.html", {"memberships": memberships})


@require_GET
@org_member_required()
def dashboard(request):
    return render(
        request,
        "orgs/dashboard.html",
        {"organization": request.organization, "membership": request.membership},
    )
