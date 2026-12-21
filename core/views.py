from pathlib import Path

from allauth.account.internal.flows.login import perform_password_login
from allauth.account.models import Login
from django.conf import settings
from django.contrib.auth import views as auth_views
from django.http import HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET

from accounts import sso

from . import ratelimit
from .audit import client_ip, record


@require_GET
def home(request):
    if request.user.is_authenticated:
        return redirect("orgs:list")
    return render(request, "core/home.html")


@require_GET
def health(request):
    return JsonResponse({"status": "ok"})


def permission_denied(request, exception=None):
    return render(request, "403.html", status=403)


def page_not_found(request, exception=None):
    return render(request, "404.html", status=404)


class RateLimitedLoginView(auth_views.LoginView):
    """Login view that throttles attempts per client IP and per username."""

    template_name = "registration/login.html"
    redirect_authenticated_user = True

    def post(self, request, *args, **kwargs):
        username = request.POST.get("username", "")[:150].strip().lower()
        limit = settings.LOGIN_RATE_LIMIT
        window = settings.LOGIN_RATE_WINDOW_SECONDS
        ip_ok = ratelimit.hit(f"login:ip:{client_ip(request)}", limit=limit, window_seconds=window)
        user_ok = ratelimit.hit(f"login:user:{username}", limit=limit, window_seconds=window)
        if not (ip_ok and user_ok):
            record("auth.login_rate_limited", request=request)
            return render(request, "429.html", status=429)
        return super().post(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        return super().get_context_data(**kwargs) | {"sso_name": sso.name()}

    def form_valid(self, form):
        """The password was right. This opens the session, or asks for the second step first."""
        user = form.get_user()
        login = Login(user=user, redirect_url=self.get_success_url())
        return perform_password_login(self.request, {"username": user.get_username()}, login)


def source_file(module) -> HttpResponse:
    """One of our small programs, to download: exactly the file this platform has."""
    path = Path(module.__file__)
    response = HttpResponse(
        path.read_text(encoding="utf-8"), content_type="text/plain; charset=utf-8"
    )
    response["Content-Disposition"] = f'attachment; filename="{path.name}"'
    return response
