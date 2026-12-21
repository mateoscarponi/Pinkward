"""Only the pages of django-allauth the platform uses: no sign-up, no password reset by e-mail."""

from allauth.account.views import reauthenticate
from django.urls import include, path
from django.views.generic import RedirectView

from core.views import RateLimitedLoginView

from . import views

urlpatterns = [
    # The names django-allauth looks for.
    path("login/", RateLimitedLoginView.as_view(), name="account_login"),
    path("confirm/", reauthenticate, name="account_reauthenticate"),
    path("second-step/", views.MySignIn.as_view(), name="mfa_index"),
    # The passkeys are listed there too.
    path(
        "second-step/webauthn/",
        RedirectView.as_view(pattern_name="mfa_index"),
        name="mfa_list_webauthn",
    ),
    path("second-step/", include("allauth.mfa.urls")),
]
