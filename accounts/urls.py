"""Only the pages of django-allauth the platform uses: no sign-up, no password reset by e-mail."""

from allauth.account.views import reauthenticate
from django.urls import include, path

from core.views import RateLimitedLoginView

from . import views

urlpatterns = [
    # The names django-allauth looks for.
    path("login/", RateLimitedLoginView.as_view(), name="account_login"),
    path("confirm/", reauthenticate, name="account_reauthenticate"),
    path("second-step/", views.MySignIn.as_view(), name="mfa_index"),
    path("second-step/", include("allauth.mfa.urls")),
]
