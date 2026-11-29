"""Tenant isolation: every organization-scoped view goes through these helpers.

Broken access control is the top risk for this kind of tool (OWASP Top 10:2025 A01): a
leak across tenants would hand one organization's exposure data to another. Non-members get
404 rather than 403 so the existence of an organization is not disclosed.
"""

from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404

from .models import Membership


def get_membership(user, org_slug: str, minimum: str = Membership.Role.VIEWER) -> Membership:
    membership = (
        Membership.objects.select_related("organization")
        .filter(user=user, organization__slug=org_slug)
        .first()
    )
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
            request.membership = membership
            request.organization = membership.organization
            return view(request, *args, **kwargs)

        return wrapper

    return decorator
