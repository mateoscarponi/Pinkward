"""The API itself. Every address but the description needs a pass (``access.token_required``)."""

from django.urls import path

from gate.endpoints import check

from . import endpoints

app_name = "v1"

urlpatterns = [
    path("openapi.json", endpoints.description, name="description"),
    path("summary", endpoints.summary, name="summary"),
    path("findings", endpoints.findings, name="findings"),
    path("findings/<int:finding_id>", endpoints.finding, name="finding"),
    path("assets", endpoints.assets, name="assets"),
    path("changes", endpoints.changes, name="changes"),
    path("check", check, name="check"),
]
