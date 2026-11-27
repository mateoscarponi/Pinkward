from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from core import views as core_views

urlpatterns = [
    path("", core_views.home, name="home"),
    path("healthz", core_views.health, name="health"),
    path("accounts/login/", core_views.RateLimitedLoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("orgs/", include("orgs.urls")),
    path("orgs/<slug:org_slug>/scopes/", include("scopes.urls")),
    path("orgs/<slug:org_slug>/inventory/", include("inventory.urls")),
    path("orgs/<slug:org_slug>/findings/", include("remediation.urls")),
    path("staff/", include("scopes.staff_urls")),
    path(settings.ADMIN_URL, admin.site.urls),
]

handler403 = "core.views.permission_denied"
handler404 = "core.views.page_not_found"
