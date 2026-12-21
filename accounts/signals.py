"""Audit receivers for the second step: what was set up, removed, used up or guessed wrong."""

from allauth.account.signals import user_logged_in
from allauth.mfa.models import Authenticator
from allauth.mfa.signals import (
    authentication_failed,
    authenticator_added,
    authenticator_removed,
    authenticator_reset,
    authenticator_used,
)
from allauth.socialaccount.signals import social_account_added
from django.dispatch import receiver

from core.audit import record

from . import second_step, sso

CODES = Authenticator.Type.RECOVERY_CODES


@receiver(authenticator_added)
def _on_added(sender, request, user, authenticator, **kwargs):
    if authenticator.type == CODES:
        record("auth.recovery_codes_created", request=request, actor=user)
        return
    record("auth.second_step_added", request=request, actor=user, type=authenticator.type)
    if authenticator.type == Authenticator.Type.TOTP:
        # Checking the code that set it up uses it up: nobody who saw it can sign in with it.
        authenticator.wrap().validate_code(request.POST.get("code", ""))
    # Setting it up proves it, so this session goes on; every older one must sign in again.
    second_step.mark_passed(request, user, authenticator.type)


@receiver(authenticator_removed)
def _on_removed(sender, request, user, authenticator, **kwargs):
    record("auth.second_step_removed", request=request, actor=user, type=authenticator.type)


@receiver(authenticator_reset)
def _on_reset(sender, request, user, **kwargs):
    record("auth.recovery_codes_created", request=request, actor=user, replaced=True)


@receiver(authenticator_used)
def _on_used(sender, request, user, authenticator, **kwargs):
    if authenticator.type == CODES:
        authenticator.refresh_from_db()
        left = len(authenticator.wrap().get_unused_codes())
        record("auth.recovery_code_used", request=request, actor=user, left=left)
    second_step.renew_encryption(user)


@receiver(authentication_failed)
def _on_failed(sender, request, user, authenticator, **kwargs):
    # Whoever typed it is not known to be them, so they are the target, not the actor.
    record("auth.second_step_failed", request=request, target=user, type=authenticator.type)


@receiver(social_account_added)
def _on_linked(sender, request, sociallogin, **kwargs):
    record("auth.sso_linked", request=request, actor=sociallogin.user)


@receiver(user_logged_in)
def _on_signed_in(sender, request, user, **kwargs):
    if sociallogin := kwargs.get("sociallogin"):
        record("auth.sso_login", request=request, actor=user)
        sso.remember_when(request, sociallogin)
