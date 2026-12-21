"""Tenant isolation: every organization-scoped view goes through these helpers.

Broken access control is the top risk for this kind of tool (OWASP Top 10:2025 A01): a
leak across tenants would hand one organization's exposure data to another. Non-members get
404 rather than 403 so the existence of an organization is not disclosed.

A consultant reaches an organization only through a grant that one of its administrators gave,
still open and within its dates (ADR 0019). The grant acts as a membership with the role it
names, never administrator, and only for that organization.

An organization can ask for a second step at sign-in (ADR 0023). Once the days to get ready are
over, whoever has none is sent to set one up instead of reaching any of its pages.
"""

from functools import wraps

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import redirect

from accounts import second_step

from .models import Membership


def get_membership(user, org_slug: str, minimum: str = Membership.Role.VIEWER) -> Membership:
    membership = (
        Membership.objects.select_related("organization")
        .filter(user=user, organization__slug=org_slug)
        .first()
    )
    if membership is None:
        from consulting.access import membership_from_grant

        membership = membership_from_grant(user, org_slug)
    if membership is None:
        raise Http404("Organization not found.")
    if not membership.has_role(minimum):
        raise PermissionDenied
    return membership


def org_member_required(minimum: str = Membership.Role.VIEWER):
    """Resolve ``org_slug`` from the URL and attach ``request.organization``/``membership``."""

    def decorator(view):
        @login_required
        @wraps(view)
        def wrapper(request, org_slug, *args, **kwargs):
            membership = get_membership(request.user, org_slug, minimum)
            if second_step.is_blocked(request.user, membership.organization):
                messages.warning(
                    request,
                    f"{membership.organization.name} opens only to people with a second step at "
                    "sign-in. Set yours up here: it takes two minutes.",
                )
                return redirect("mfa_index")
            request.membership = membership
            request.organization = membership.organization
            return view(request, *args, **kwargs)

        # Marks the view as checked for the tenant: a test walks every organization URL and
        # fails on any that lacks it (ADR 0019).
        wrapper.tenant_minimum_role = minimum
        return wrapper

    return decorator
