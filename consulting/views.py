"""Consultants (ADR 0019): who outside the organization may see or work on it, and the consultant's
portfolio of the organizations that let them in.

Members of the organization read its list of grants; only its administrators grant, change or end
one. A consultant never sees that list, even for an organization that let them in. The portfolio
answers only to an active consultant account and shows only the organizations of its active
grants.
"""

from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from orgs.access import org_member_required
from orgs.models import Membership

from . import services
from .access import consultant_grant
from .forms import ChangeForm, EndForm, GrantForm
from .models import ENDING_SOON_DAYS, Grant, today

ADMIN = Membership.Role.ADMIN
PAST_SHOWN = 20

SORT_LABELS = {
    "attention": "Most to do first",
    "score": "Lowest score first",
    "late": "Most late first",
    "name": "By name",
}


def _members_only(request) -> None:
    """The list of grants is the organization's own business: never shown to a consultant."""
    if consultant_grant(request) is not None:
        raise Http404("Organization not found.")


def _open_grant(request, grant_id) -> Grant:
    return get_object_or_404(
        Grant.objects.open().select_related("consultant__user", "granted_by"),
        organization=request.organization,
        pk=grant_id,
    )


@require_http_methods(["GET", "POST"])
@org_member_required()
def grants(request):
    _members_only(request)
    organization = request.organization
    is_admin = request.membership.has_role(ADMIN)
    form = None
    if is_admin:
        form = GrantForm(request.POST or None, organization=organization)
        if request.method == "POST" and form.is_valid():
            data = form.cleaned_data
            grant = services.grant_access(
                organization,
                consultant=data["consultant"],
                level=data["level"],
                purpose=data["purpose"],
                ends_on=data["ends_on"],
                by=request.user,
                request=request,
            )
            messages.success(
                request,
                f"{grant.consultant.display_name} ({grant.consultant.firm}) can now "
                f"{'see' if grant.level == Grant.Level.VIEWER else 'see and work on'} "
                f"{organization.name} until {grant.ends_on:%Y-%m-%d}. It is in your activity "
                "record.",
            )
            return redirect("consulting:grants", organization.slug)
    elif request.method == "POST":
        raise PermissionDenied  # only administrators grant
    on = today()
    current = list(
        Grant.objects.open()
        .filter(organization=organization)
        .select_related("consultant__user", "granted_by")
        .order_by("ends_on")
    )
    for grant in current:
        grant.current_state = grant.state(on)
        grant.left = grant.days_left(on)
    past = (
        Grant.objects.filter(organization=organization, ended_at__isnull=False)
        .select_related("consultant__user", "ended_by")
        .order_by("-ended_at")[:PAST_SHOWN]
    )
    status = 400 if request.method == "POST" else 200
    return render(
        request,
        "consulting/grants.html",
        {
            "organization": organization,
            "current": current,
            "past": past,
            "form": form,
            "is_admin": is_admin,
            "max_days": services.max_days(),
            "ending_days": ENDING_SOON_DAYS,
        },
        status=status,
    )


@require_http_methods(["GET", "POST"])
@org_member_required(ADMIN)
def grant_edit(request, grant_id):
    organization = request.organization
    grant = _open_grant(request, grant_id)
    form = ChangeForm(request.POST or None, instance=grant)
    if request.method == "POST" and form.is_valid():
        data = form.cleaned_data
        grant.refresh_from_db()  # the form wrote its values on the instance; compare with stored
        changes = services.change_access(
            grant,
            level=data["level"],
            purpose=data["purpose"],
            ends_on=data["ends_on"],
            by=request.user,
            request=request,
        )
        messages.success(
            request,
            "The grant is changed and the change is in your activity record."
            if changes
            else "Nothing changed.",
        )
        return redirect("consulting:grants", organization.slug)
    return render(
        request,
        "consulting/grant_edit.html",
        {
            "organization": organization,
            "grant": grant,
            "form": form,
            "end_form": EndForm(),
            "max_days": services.max_days(),
        },
        status=400 if request.method == "POST" else 200,
    )


@require_POST
@org_member_required(ADMIN)
def grant_end(request, grant_id):
    organization = request.organization
    grant = _open_grant(request, grant_id)
    form = EndForm(request.POST)
    if not form.is_valid():
        messages.error(request, "The note is too long.")
        return redirect("consulting:grant_edit", organization.slug, grant.pk)
    services.end_access(
        grant,
        reason=Grant.EndReason.REVOKED,
        by=request.user,
        note=form.cleaned_data["note"],
        request=request,
    )
    messages.success(
        request,
        f"{grant.consultant.display_name} no longer sees {organization.name}, from their next "
        "page on. It is in your activity record.",
    )
    return redirect("consulting:grants", organization.slug)


@require_GET
@login_required
def portfolio(request):
    consultant = services.consultant_for(request.user)
    if consultant is None:
        raise Http404("No portfolio.")
    sort = request.GET.get("sort", "attention")
    if sort not in SORT_LABELS:
        sort = "attention"
    rows = services.portfolio(request.user, sort=sort)
    return render(
        request,
        "consulting/portfolio.html",
        {
            "consultant": consultant,
            "rows": rows,
            "sort": sort,
            "sorts": SORT_LABELS.items(),
            "portfolio_days": services.PORTFOLIO_DAYS,
            "trend_days": services.TREND_DAYS,
            "ending_soon": [row for row in rows if row["ending_soon"]],
        },
    )
