from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path, re_path

from api import views as api_views
from consulting import views as consulting_views
from core import local_mode
from core import views as core_views
from drills import views as drill_views
from gate import views as gate_views
from integrations import views as integration_views
from intel import views as intel_views
from metrics import views as metrics_views
from receipts import views as receipt_views

urlpatterns = [
    path("", core_views.home, name="home"),
    path("healthz", core_views.health, name="health"),
    path("stats/", metrics_views.public_stats, name="public_stats"),
    path("stats.json", metrics_views.public_stats_json, name="public_stats_json"),
    path("accounts/login/", core_views.RateLimitedLoginView.as_view(), name="login"),
    path("accounts/", include("accounts.urls")),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("orgs/", include("orgs.urls")),
    path("portfolio/", consulting_views.portfolio, name="portfolio"),
    path("orgs/<slug:org_slug>/scopes/", include("scopes.urls")),
    path("orgs/<slug:org_slug>/inventory/", include("inventory.urls")),
    path("orgs/<slug:org_slug>/changes/", include("monitoring.urls")),
    path("orgs/<slug:org_slug>/lookalikes/", include("lookalikes.urls")),
    path("orgs/<slug:org_slug>/ai-answers/", include("brandaudit.urls")),
    path("orgs/<slug:org_slug>/leaked-passwords/", include("leaks.urls")),
    path("orgs/<slug:org_slug>/keys-in-code/", include("reposecrets.urls")),
    path("orgs/<slug:org_slug>/reports-from-outside/", include("disclosure.urls")),
    path("orgs/<slug:org_slug>/web-pages/", include("pages.urls")),
    path("orgs/<slug:org_slug>/package-names/", include("packages.urls")),
    path("orgs/<slug:org_slug>/networks/", include("networks.urls")),
    path("orgs/<slug:org_slug>/mail/", include("dmarc.urls")),
    path("orgs/<slug:org_slug>/cloud/", include("cloud.urls")),
    path("orgs/<slug:org_slug>/vendors/", include("vendors.urls")),
    path("orgs/<slug:org_slug>/findings/", include("remediation.urls")),
    path("orgs/<slug:org_slug>/attack-paths/", include("attack_paths.urls")),
    path("orgs/<slug:org_slug>/assistant/", include("assistant.urls")),
    path("orgs/<slug:org_slug>/tickets/", include("integrations.urls")),
    path("orgs/<slug:org_slug>/notices/", include("notices.urls")),
    path("orgs/<slug:org_slug>/metrics/", include("metrics.urls")),
    path("orgs/<slug:org_slug>/detection/", include("detection.urls")),
    path("orgs/<slug:org_slug>/decoys/", include("intel.urls")),
    path("orgs/<slug:org_slug>/posture/", include("posture.urls")),
    path("orgs/<slug:org_slug>/testing/", include("validation.urls")),
    path("orgs/<slug:org_slug>/drills/", include("drills.urls")),
    path("orgs/<slug:org_slug>/reports/", include("reports.urls")),
    path("orgs/<slug:org_slug>/receipts/", include("receipts.urls")),
    path("orgs/<slug:org_slug>/call-back/", include("callbacks.urls")),
    path("orgs/<slug:org_slug>/insurance/", include("insurance.urls")),
    path("orgs/<slug:org_slug>/sign-in/", include("accounts.org_urls")),
    path("orgs/<slug:org_slug>/consultants/", include("consulting.urls")),
    path("orgs/<slug:org_slug>/programs/", include("programs.urls")),
    path("programs/", include("programs.program_urls")),
    path("orgs/<slug:org_slug>/passes/", include("api.urls")),
    path("orgs/<slug:org_slug>/gate/", include("gate.urls")),
    path("api/v1/", include("api.v1_urls")),
    path("passes/pinkward_mcp.py", api_views.mcp_script, name="mcp_script"),
    path("passes/check_scope.py", gate_views.script, name="scope_script"),
    path("hooks/drills/<slug:org_slug>", drill_views.webhook, name="drill_webhook"),
    path(
        "hooks/integrations/<str:reference>",
        integration_views.inbound,
        name="integration_hook",
    ),
    # Where tripwires lead (ADR 0031): one fixed refusal for everybody, whatever comes after.
    re_path(r"^t/(?P<token>[^/]{1,64})(?:/.*)?$", intel_views.listen, name="tripwire"),
    # For anyone who was given a receipt: no sign-in, and no organization's data.
    path("receipts/check", receipt_views.check, name="receipt_check"),
    path("receipts/keys", receipt_views.keys, name="receipt_keys"),
    path("receipts/keys.json", receipt_views.keys_json, name="receipt_keys_json"),
    path("receipts/check_receipt.py", receipt_views.script, name="receipt_script"),
    path("staff/", include("scopes.staff_urls")),
    # Answers only in local mode (core/local_mode.py); 404 everywhere else.
    path("local/switch", local_mode.switch_user, name="local_switch"),
    path(settings.ADMIN_URL, admin.site.urls),
]

handler403 = "core.views.permission_denied"
handler404 = "core.views.page_not_found"
