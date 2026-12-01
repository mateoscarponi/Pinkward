from django.urls import path

from . import views

app_name = "reports"

urlpatterns = [
    path("", views.executive, name="executive"),
    path("findings.csv", views.export_findings_csv, name="findings_csv"),
    path("checks.csv", views.export_checks_csv, name="checks_csv"),
    path("report.json", views.export_json, name="json"),
    path("evidence.zip", views.evidence_pack, name="evidence"),
    path("audit", views.audit_log, name="audit"),
]
