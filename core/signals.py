"""Audit receivers for authentication events (covers the admin site too)."""

import hashlib

from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from .audit import record


def _username_fingerprint(username: str) -> str:
    # Failed logins may contain typos of passwords; store only a short hash of the username.
    return hashlib.sha256(username.strip().lower().encode()).hexdigest()[:16]


@receiver(user_logged_in)
def _on_login(sender, request, user, **kwargs):
    record("auth.login", request=request, actor=user)


@receiver(user_logged_out)
def _on_logout(sender, request, user, **kwargs):
    record("auth.logout", request=request, actor=user)


@receiver(user_login_failed)
def _on_login_failed(sender, credentials, request=None, **kwargs):
    record(
        "auth.login_failed",
        request=request,
        username_sha256=_username_fingerprint(credentials.get("username", "")),
    )
