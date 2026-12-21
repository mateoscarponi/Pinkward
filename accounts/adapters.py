"""How django-allauth's sign-in steps behave on this platform (ADR 0023)."""

from __future__ import annotations

import logging

from allauth.account.adapter import DefaultAccountAdapter
from allauth.core import context
from allauth.mfa.adapter import DefaultMFAAdapter
from allauth.mfa.models import Authenticator
from django.conf import settings
from django.core.exceptions import ValidationError
from django.urls import reverse

from core.audit import client_ip

from . import crypto, second_step, sso

logger = logging.getLogger(__name__)


class AccountAdapter(DefaultAccountAdapter):
    def is_open_for_signup(self, request) -> bool:
        return False  # the operator creates the accounts

    def get_client_ip(self, request) -> str:
        return client_ip(request) or ""  # proxy headers are never trusted (core.audit)

    def is_reauthentication_required(self, *, app: str, **kwargs) -> bool:
        if sso.confirmed_recently(context.request):
            return False
        return super().is_reauthentication_required(app=app, **kwargs)

    def get_reauthentication_methods(self, user) -> list[dict]:
        """Someone with a second step confirms with it: a stolen password must not remove it."""
        methods = super().get_reauthentication_methods(user)
        if user.is_authenticated and second_step.has_second_step(user):
            methods = [method for method in methods if method["id"] != "reauthenticate"]
        if not methods and sso.confirms(user):
            description = f"Sign in again with {settings.OIDC_NAME}"
            url = reverse("sso_confirm")
            return [{"id": "sso", "description": description, "url": url}]
        # The first one is offered first: a passkey, for whoever has one.
        return sorted(methods, key=lambda method: method["id"] != "mfa_reauthenticate:webauthn")


class SecondStepAdapter(DefaultMFAAdapter):
    error_messages = DefaultMFAAdapter.error_messages | {
        "incorrect_code": "That code is not right, or it was already used. Wait for the next one "
        "and check that your phone's clock is right.",
    }

    def encrypt(self, text: str) -> str:
        return crypto.encrypt(text)

    def decrypt(self, encrypted_text: str) -> str:
        try:
            return crypto.decrypt(encrypted_text)
        except crypto.UnreadableSecret:
            logger.error(
                "A second step cannot be read with DJANGO_SECRET_KEY or its fallbacks. Put the "
                "old key back in DJANGO_SECRET_KEY_FALLBACKS or run reset_second_step."
            )
            raise ValidationError(
                "This platform can no longer check your codes. Ask its operator for help."
            ) from None

    def generate_authenticator_name(self, user, type) -> str:
        return f"Passkey {Authenticator.objects.filter(user_id=user.pk, type=type).count() + 1}"

    def _get_user_identifier(self, user) -> str:
        return user.get_username()  # what they type to sign in; the e-mail stays out of the app

    def _get_site_name(self) -> str:
        return settings.PLATFORM_NAME
