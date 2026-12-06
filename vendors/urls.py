from django.urls import path

from . import views

app_name = "vendors"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("new", views.vendor_new, name="vendor_new"),
    path("<int:vendor_id>/", views.vendor_detail, name="vendor"),
    path("<int:vendor_id>/edit", views.vendor_edit, name="vendor_edit"),
    path("<int:vendor_id>/evidence", views.evidence_upload, name="evidence_upload"),
    path("evidence/<int:evidence_id>/download", views.evidence_download, name="evidence_download"),
    path("evidence/<int:evidence_id>/delete", views.evidence_delete, name="evidence_delete"),
    path("access/new", views.access_new, name="access_new"),
    path("access/<int:access_id>/", views.access_detail, name="access"),
    path("access/<int:access_id>/edit", views.access_edit, name="access_edit"),
    path("access/<int:access_id>/review", views.access_review, name="access_review"),
    path("access/<int:access_id>/end", views.access_end, name="access_end"),
]
