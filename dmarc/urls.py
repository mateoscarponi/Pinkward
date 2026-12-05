from django.urls import path

from . import views

app_name = "dmarc"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("upload", views.upload, name="upload"),
    path("domains/<int:domain_id>/", views.domain_detail, name="domain"),
    path("domains/<int:domain_id>/decide", views.decide, name="decide"),
    path("reports/<int:report_id>/", views.report_detail, name="report"),
]
