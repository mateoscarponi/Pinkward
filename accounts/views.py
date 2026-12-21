"""A person's own second step at sign-in, and whether an organization asks for it (ADR 0023)."""

from __future__ import annotations

import functools

from allauth.account.internal.flows.reauthentication import raise_if_reauthentication_required
from allauth.account.utils import get_next_redirect_url
from allauth.mfa.base.views import IndexView
from allauth.socialaccount.adapter import get_adapter
from allauth.socialaccount.providers.base import AuthProcess
from allauth.socialaccount.providers.openid_connect.views import callback
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from consulting.models import Grant
from core import ratelimit
from core.audit import client_ip, record
from orgs.access import org_member_required
from orgs.models import Membership

from . import second_step, sso

ADMIN = Membership.Role.ADMIN


class MySignIn(IndexView):
    def get_context_data(self, **kwargs):
        asking = second_step.organizations_asking(self.request.user)
        return super().get_context_data(**kwargs) | {
            "asking": asking,
            "sso_name": sso.name(),
            "sso_link": sso.link_of(self.request.user),
        }


def _sso_only(view):
    """The pages of single sign-on do not exist until the operator sets it up."""

    @functools.wraps(view)
    def wrapped(request, *args, **kwargs):
        if not sso.is_on():
            raise Http404
        return view(request, *args, **kwargs)

    return wrapped


@_sso_only
@require_POST
def start_sso(request):
    """Send the browser to the provider: to sign in, to link an account or to confirm it is you."""
    action = request.POST.get("action")
    process, params = AuthProcess.LOGIN, {}
    if action == "link":
        raise_if_reauthentication_required(request, app="accounts")
        process = AuthProcess.CONNECT
    elif action == "confirm":
        params = {"prompt": "login", "max_age": "0"}
    if not ratelimit.hit(
        f"sso:ip:{client_ip(request)}",
        limit=settings.LOGIN_RATE_LIMIT,
        window_seconds=settings.LOGIN_RATE_WINDOW_SECONDS,
    ):
        return render(request, "429.html", status=429)
    provider = get_adapter().get_provider(request, sso.PROVIDER_ID)
    try:
        answer = provider.redirect(
            request, process, next_url=get_next_redirect_url(request), auth_params=params
        )
    except sso.BAD_ANSWERS as exc:
        return sso.refuse(request, "provider_error", sso.NOT_WORKING, exc)
    if not answer.url.startswith("https://"):
        return sso.refuse(request, "provider_error", sso.NOT_WORKING)
    # A page that moves on by itself: the CSP lets no form end outside this site.
    return render(request, "accounts/sso_leave.html", {"url": answer.url, "sso_name": sso.name()})


@_sso_only
@require_GET
def finish_sso(request, provider_id):
    try:
        return callback(request, provider_id)
    except sso.BAD_ANSWERS as exc:
        return sso.refuse(request, "provider_error", sso.NOT_WORKING, exc)


@_sso_only
@login_required
@require_GET
def confirm_with_sso(request):
    return render(
        request,
        "accounts/sso_confirm.html",
        {"sso_name": sso.name(), "next": get_next_redirect_url(request) or reverse("mfa_index")},
    )


@_sso_only
@login_required
@require_POST
def unlink_sso(request):
    raise_if_reauthentication_required(request, app="accounts")
    link = sso.link_of(request.user)
    if link and not request.user.has_usable_password():
        messages.error(request, "You have no password here, so this is your only way in.")
    elif link:
        link.delete()
        record("auth.sso_unlinked", request=request)
        messages.success(request, "Done. Sign in with your password from now on.")
    return redirect("mfa_index")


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
