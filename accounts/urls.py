"""Only the pages of django-allauth the platform uses: no sign-up, no password reset by e-mail."""

from allauth.account.views import reauthenticate
from django.urls import include, path
from django.views.generic import RedirectView

from core.views import RateLimitedLoginView

from . import sso, views

urlpatterns = [
    # The names django-allauth looks for.
    path("login/", RateLimitedLoginView.as_view(), name="account_login"),
    path("confirm/", reauthenticate, name="account_reauthenticate"),
    path("second-step/", views.MySignIn.as_view(), name="mfa_index"),
    path("single-sign-on/", views.start_sso, name="sso_start"),
    path("single-sign-on/confirm/", views.confirm_with_sso, name="sso_confirm"),
    path("single-sign-on/unlink/", views.unlink_sso, name="sso_unlink"),
    # The address to register with the provider.
    path(
        "single-sign-on/callback/",
        views.finish_sso,
        {"provider_id": sso.PROVIDER_ID},
        name="openid_connect_callback",
    ),
    # The passkeys are listed there too.
    path(
        "second-step/webauthn/",
        RedirectView.as_view(pattern_name="mfa_index"),
        name="mfa_list_webauthn",
    ),
    path("second-step/", include("allauth.mfa.urls")),
]
