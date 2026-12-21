"""Who has a second step at sign-in, and which organizations ask for one (ADR 0023)."""

from __future__ import annotations

import contextlib
from datetime import date, timedelta

from allauth.account.internal.flows.login import get_authentication_records, record_authentication
from allauth.mfa.models import Authenticator
from django.conf import settings
from django.contrib.sessions.models import Session
from django.db import transaction
from django.utils import timezone

from core.audit import record

from . import crypto

# Recovery codes only replace one of these; alone they are not a second step.
SECOND_STEPS = (Authenticator.Type.TOTP, Authenticator.Type.WEBAUTHN)
# Days an administrator can give the members to get ready.
GRACE_DAYS = (7, 14, 30)


def has_second_step(user) -> bool:
    return Authenticator.objects.filter(user_id=user.pk, type__in=SECOND_STEPS).exists()


def passed(request) -> bool:
    """Whether this session gave a second step, at sign-in or when it was set up."""
    return any(
        entry.get("method") == "mfa" for entry in get_authentication_records(request, request.user)
    )


def mark_passed(request, user, kind: str) -> None:
    record_authentication(request, user, "mfa", type=kind)


def due_for(user, organization) -> date | None:
    """The day ``user`` needs a second step to open the organization, or None if nothing is
    missing. Local mode has no sign-in, so there is nothing to add a step to."""
    due = organization.second_step_due
    if due is None or settings.LOCAL_MODE or has_second_step(user):
        return None
    return due


def is_blocked(user, organization) -> bool:
    """The days to get ready are over and ``user`` still has no second step."""
    due = due_for(user, organization)
    return due is not None and timezone.localdate() >= due


def organizations_asking(user) -> list:
    """Every organization ``user`` can open that asks for a second step, the soonest first."""
    from consulting.services import active_grants

    organizations = {m.organization for m in user.memberships.select_related("organization")}
    organizations |= {grant.organization for grant in active_grants(user)}
    asking = [org for org in organizations if org.second_step_due is not None]
    return sorted(asking, key=lambda org: (org.second_step_due, org.name))


def ask_members(organization, days: int, *, request) -> None:
    organization.second_step_due = timezone.localdate() + timedelta(days=days)
    organization.save(update_fields=["second_step_due"])
    record(
        "auth.second_step_required",
        request=request,
        organization=organization,
        due=organization.second_step_due,
    )


def stop_asking(organization, *, request) -> None:
    organization.second_step_due = None
    organization.save(update_fields=["second_step_due"])
    record("auth.second_step_optional", request=request, organization=organization)


def renew_encryption(user) -> None:
    """After a key change, close the person's secrets again with the newest key."""
    if not settings.SECRET_KEY_FALLBACKS:
        return
    with transaction.atomic():
        for authenticator in Authenticator.objects.select_for_update().filter(user_id=user.pk):
            for name in {"secret", "seed"} & authenticator.data.keys():
                # One that no key opens stays as it is, until the operator puts its key back.
                with contextlib.suppress(crypto.UnreadableSecret):
                    authenticator.data[name] = crypto.renew(authenticator.data[name])
                    authenticator.save(update_fields=["data"])


def reset(user) -> tuple[list[str], int]:
    """Remove every second step of ``user`` and end their sessions, for the operator's command.

    Whoever holds the lost phone may also hold an open session, so none survives.
    """
    with transaction.atomic():
        authenticators = Authenticator.objects.filter(user_id=user.pk)
        kinds = sorted(authenticators.values_list("type", flat=True))
        authenticators.delete()
        ended = end_sessions(user)
        record("auth.second_step_reset", target=user, removed=kinds, sessions_ended=ended)
    return kinds, ended


def end_sessions(user) -> int:
    open_sessions = Session.objects.filter(expire_date__gt=timezone.now())
    keys = [
        session.pk
        for session in open_sessions.iterator()
        if session.get_decoded().get("_auth_user_id") == str(user.pk)
    ]
    return Session.objects.filter(pk__in=keys).delete()[0]
