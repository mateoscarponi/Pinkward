"""How a grant opens one organization to a consultant (ADR 0019).

``orgs.access.get_membership`` asks here only when the person is not a member. The answer is a
membership that exists for this request only: its role is the grant's level, and it carries the
grant, so pages and the activity record can tell a consultant from a member.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from orgs.models import Membership

from .models import Grant

# "Last used" on the grants page: written at most this often, not on every page view.
TOUCH_EVERY = timedelta(minutes=15)


def membership_from_grant(user, org_slug: str, *, now=None) -> Membership | None:
    if user is None or not user.is_authenticated:
        return None
    now = now or timezone.now()
    grant = (
        Grant.objects.active(timezone.localdate(now))
        .select_related("organization", "consultant__user")
        .filter(consultant__user=user, organization__slug=org_slug)
        .first()
    )
    if grant is None:
        return None
    if grant.last_used_at is None or now - grant.last_used_at >= TOUCH_EVERY:
        Grant.objects.filter(pk=grant.pk).update(last_used_at=now)
        grant.last_used_at = now
    membership = Membership(user=user, organization=grant.organization, role=grant.level)
    membership.consultant_grant = grant
    return membership


def consultant_grant(request) -> Grant | None:
    """The grant behind this request's access, or None for a member (or no organization)."""
    return getattr(getattr(request, "membership", None), "consultant_grant", None)
