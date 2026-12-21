"""A person's own second step at sign-in, and whether an organization asks for it (ADR 0023)."""

from __future__ import annotations

from allauth.account.internal.flows.reauthentication import raise_if_reauthentication_required
from allauth.mfa.base.views import IndexView
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from consulting.models import Grant
from orgs.access import org_member_required
from orgs.models import Membership

from . import second_step

ADMIN = Membership.Role.ADMIN


class MySignIn(IndexView):
    def get_context_data(self, **kwargs):
        asking = second_step.organizations_asking(self.request.user)
        return super().get_context_data(**kwargs) | {"asking": asking}


@require_http_methods(["GET", "POST"])
@org_member_required()
def organization_sign_in(request):
    organization = request.organization
    is_admin = request.membership.has_role(ADMIN)
    if request.method == "POST":
        if not is_admin:
            raise PermissionDenied
        return _change(request, organization)
    people = []
    if is_admin:
        people = [
            {"name": user.get_username(), "role": role, "ready": second_step.has_second_step(user)}
            for user, role in _people(organization)
        ]
    return render(
        request,
        "accounts/organization.html",
        {
            "organization": organization,
            "is_admin": is_admin,
            "people": people,
            "waiting": sum(not person["ready"] for person in people),
            "grace_days": second_step.GRACE_DAYS,
            "mine": second_step.has_second_step(request.user),
        },
    )


def _people(organization):
    for membership in organization.memberships.select_related("user").order_by("user__username"):
        yield membership.user, membership.get_role_display()
    grants = Grant.objects.active().filter(organization=organization)
    for grant in grants.select_related("consultant__user"):
        yield grant.consultant.user, "Consultant"


def _change(request, organization):
    back = redirect("signin:overview", organization.slug)
    if settings.LOCAL_MODE:
        messages.error(request, "Nobody signs in on this computer, so there is nothing to change.")
        return back
    raise_if_reauthentication_required(request, app="accounts")
    if request.POST.get("action") == "stop":
        second_step.stop_asking(organization, request=request)
        messages.success(request, f"{organization.name} no longer asks for a second step.")
        return back
    days = request.POST.get("days", "")
    if days not in {str(value) for value in second_step.GRACE_DAYS}:
        messages.error(request, "Choose how many days people have to get ready.")
        return back
    if not second_step.has_second_step(request.user):
        messages.error(request, "Set up your own second step first, then ask everyone else.")
        return back
    second_step.ask_members(organization, int(days), request=request)
    messages.success(
        request,
        f"From {organization.second_step_due:%Y-%m-%d}, {organization.name} opens only to people "
        "with a second step. Tell them today.",
    )
    return back
