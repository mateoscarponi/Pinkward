"""Single sign-on with the OpenID Connect provider the operator names, if any (ADR 0023).

django-allauth runs the protocol. This module decides what it may reach and whom it lets in:

* every call leaves through ``core.netsafe``, only to the hosts the operator named;
* a person is the issuer and its ``sub``, never an e-mail address, which can change hands;
* it opens accounts that already exist and never creates one;
* it never opens an operator's account: whoever runs the provider would run this platform too.
"""

from __future__ import annotations

import hashlib
import io
import logging
import time
import urllib.parse

import requests
from allauth.account import app_settings as account_settings
from allauth.account.models import EmailAddress
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from allauth.socialaccount.providers.base import AuthError, AuthProcess
from allauth.socialaccount.providers.oauth2.client import OAuth2Error
from allauth.socialaccount.providers.openid_connect.provider import OpenIDConnectProvider
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import SuspiciousOperation
from django.shortcuts import redirect
from django.urls import reverse

from core import netsafe
from core.audit import record

from . import second_step

logger = logging.getLogger(__name__)

API_NAME = "oidc"
PROVIDER_ID = "sso"
SIGNED_IN_AT = "sso_signed_in_at"  # when the provider last saw the person prove who they are
CLOCK_SKEW = 60
# What an answer that does not follow the standard can raise inside the library.
BAD_ANSWERS = (
    requests.RequestException,
    OAuth2Error,
    AttributeError,
    KeyError,
    SuspiciousOperation,  # an address of the provider that is not a web address
    TypeError,
    ValueError,
)

NOT_WORKING = "Single sign-on is not working now. Try again, or use your password."
NO_ACCOUNT = (
    "That worked, but it opens no account here yet. Sign in with your password and link it under "
    "My sign-in, or ask the administrators of this platform."
)


def is_on() -> bool:
    return bool(settings.OIDC_ISSUER) and not settings.LOCAL_MODE


def name() -> str:
    """The words on the button, or nothing when there is no button."""
    return settings.OIDC_NAME if is_on() else ""


def hosts() -> list[str]:
    if not is_on():
        return []
    issuer = urllib.parse.urlsplit(settings.OIDC_ISSUER).hostname or ""
    return [issuer, *settings.OIDC_EXTRA_HOSTS]


def link_of(user):
    from allauth.socialaccount.models import SocialAccount

    return SocialAccount.objects.filter(user_id=user.pk, provider=PROVIDER_ID).first()


# --- Confirming it is you, for someone without a password ---------------------------------------


def confirms(user) -> bool:
    """Whether signing in again at the provider is the only way ``user`` can confirm it is them."""
    return (
        is_on()
        and not user.has_usable_password()
        and not second_step.has_second_step(user)
        and link_of(user) is not None
    )


def remember_when(request, sociallogin) -> None:
    signed_in_at = sociallogin.account.extra_data.get("auth_time")
    if isinstance(signed_in_at, int):
        request.session[SIGNED_IN_AT] = signed_in_at


def confirmed_recently(request) -> bool:
    """The provider asked this person who they are in the last minutes, by its own clock.

    Only ``auth_time`` counts: a provider can send someone back without asking them anything.
    """
    signed_in_at = request.session.get(SIGNED_IN_AT)
    if signed_in_at is None:
        return False
    age = time.time() - signed_in_at
    return -CLOCK_SKEW <= age < account_settings.REAUTHENTICATION_TIMEOUT and confirms(request.user)


# --- Calls to the provider ------------------------------------------------------------------------


class _GuardedTransport(requests.adapters.BaseAdapter):
    """Sends what django-allauth asks for through the platform's guard for outside calls."""

    def send(self, request, timeout=None, **kwargs):
        body = request.body.encode() if isinstance(request.body, str) else request.body
        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() in ("accept", "authorization", "content-type")
        }
        try:
            result = netsafe.api_request(
                API_NAME, request.method, request.url, body=body, headers=headers, timeout=10.0
            )
        except (netsafe.UnsafeDestinationError, netsafe.FetchError, ValueError) as exc:
            raise requests.ConnectionError(str(exc), request=request) from exc
        if result.truncated:
            raise requests.ConnectionError("The answer is too long.", request=request)
        response = requests.Response()
        response.status_code = result.status
        response.headers.update(result.headers)
        response.raw = io.BytesIO(result.body)
        response.url = request.url
        response.request = request
        return response

    def close(self):
        """Nothing stays open between calls."""


def _session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False  # no proxy or saved password from the machine's own settings
    session.max_redirects = 0  # a redirect could carry the client secret elsewhere
    session.adapters.clear()  # plain http:// has no transport at all
    session.mount("https://", _GuardedTransport())
    return session


# --- Who the provider says it is ------------------------------------------------------------------


class SingleSignOnProvider(OpenIDConnectProvider):
    def extract_uid(self, data) -> str:
        """The issuer and its ``sub``, so another provider never inherits the links of this one."""
        id_token, userinfo = data.get("id_token"), data.get("userinfo")
        if not isinstance(id_token, dict) or not isinstance(userinfo, dict):
            raise OAuth2Error("The answer holds no ID token or no user information.")
        issuer, subject = id_token["iss"], id_token["sub"]
        if issuer.rstrip("/") != settings.OIDC_ISSUER.rstrip("/"):
            raise OAuth2Error("The ID token comes from another issuer.")
        if not isinstance(subject, str) or not subject or userinfo.get("sub") != subject:
            raise OAuth2Error("The user information is about another person.")
        return hashlib.sha256(f"{issuer.rstrip('/')}\n{subject}".encode()).hexdigest()

    def extract_extra_data(self, data) -> dict:
        """Nothing about the person is kept, only when they last proved who they are."""
        return {"auth_time": data["id_token"].get("auth_time")}

    def extract_common_fields(self, data) -> dict:
        return {}  # it creates no accounts, so it needs no names

    def extract_email_addresses(self, data) -> list:
        claims = data["userinfo"] if "email" in data["userinfo"] else data["id_token"]
        email = claims.get("email")
        if not isinstance(email, str) or not email:
            return []
        # Only the JSON value true. The text "false" is not empty, and once passed for a yes.
        return [EmailAddress(email=email, verified=claims.get("email_verified") is True)]


# --- Whom it lets in ------------------------------------------------------------------------------


class SingleSignOnAdapter(DefaultSocialAccountAdapter):
    def get_requests_session(self):
        return _session()

    def is_open_for_signup(self, request, sociallogin) -> bool:
        return False

    def is_email_verified(self, provider, email) -> bool:
        return False  # only the provider's own word, in ``extract_email_addresses``

    def get_connect_redirect_url(self, request, socialaccount) -> str:
        return reverse("mfa_index")

    def list_apps(self, request, provider=None, client_id=None) -> list:
        """The provider of the settings. Rows in the database count for nothing."""
        from allauth.socialaccount.models import SocialApp

        if not is_on():
            return []
        return [
            SocialApp(
                provider=SingleSignOnProvider.id,
                provider_id=PROVIDER_ID,
                name=settings.OIDC_NAME,
                client_id=settings.OIDC_CLIENT_ID,
                secret=settings.OIDC_CLIENT_SECRET,
                settings={
                    "server_url": settings.OIDC_ISSUER.rstrip("/"),
                    "oauth_pkce_enabled": True,
                    "fetch_userinfo": True,
                },
            )
        ]

    def get_provider(self, request, provider, client_id=None):
        return SingleSignOnProvider(request, app=self.get_app(request, provider))

    def on_authentication_error(
        self, request, provider, error=None, exception=None, extra_context=None
    ) -> None:
        if error == AuthError.CANCELLED:
            answer = refuse(request, "cancelled", "You did not finish signing in. Try again.")
        else:
            answer = refuse(request, "provider_error", NOT_WORKING, exception)
        raise ImmediateHttpResponse(answer)

    def pre_social_login(self, request, sociallogin) -> None:
        """Every sign-in passes here before any session opens."""
        sociallogin.token = None  # they are not needed again, so they are kept nowhere
        sociallogin.state.pop("id_token", None)
        if sociallogin.state.get("process") == AuthProcess.CONNECT:
            reason = _why_not_link(request.user, sociallogin)
        else:
            reason = _find_account(request, sociallogin)
        if reason:
            text = _SENTENCES.get(reason, NO_ACCOUNT)
            raise ImmediateHttpResponse(refuse(request, reason, text))


_SENTENCES = {
    "operator_account": "The operators of this platform sign in with their password.",
    "already_linked": "Your account is already linked to another one there. Unlink that one first.",
}


def _why_not_link(user, sociallogin) -> str:
    """Why someone signed in here cannot link what the provider answered, or nothing."""
    if not user.is_authenticated:
        return "signed_out"
    if user.is_staff or user.is_superuser:
        return "operator_account"
    if sociallogin.is_existing:
        return ""  # django-allauth refuses one that belongs to somebody else
    return "already_linked" if link_of(user) else ""


def _find_account(request, sociallogin) -> str:
    """Point ``sociallogin`` at an account that exists, or say why there is none."""
    if not sociallogin.is_existing:
        verified = [address.email for address in sociallogin.email_addresses if address.verified]
        if not verified:
            return "email_not_verified"
        people = list(get_user_model().objects.filter(email__iexact=verified[0])[:2])
        if len(people) != 1:
            return "no_single_account"
        user = people[0]
        if reason := _why_closed(user):
            return reason
        if link_of(user):
            return "already_linked"  # the address was given to someone new, or this is not them
        sociallogin.connect(request, user)
        return ""
    return _why_closed(sociallogin.user)


def _why_closed(user) -> str:
    if user.is_staff or user.is_superuser:
        return "operator_account"
    return "" if user.is_active else "inactive"


def refuse(request, reason: str, text: str, exception: Exception | None = None):
    if exception is not None:
        # The answer itself may hold a token, so only the kind of error is written down.
        logger.warning("Single sign-on failed: %s", exception.__class__.__name__)
    record("auth.sso_refused", request=request, reason=reason)
    messages.error(request, text)
    return redirect("mfa_index" if request.user.is_authenticated else "login")
