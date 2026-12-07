from django.urls import path

from . import views

app_name = "intel"

urlpatterns = [
    path("", views.decoy_overview, name="overview"),
    path("upload", views.decoy_upload, name="upload"),
    path("stix", views.stix_export, name="stix"),
]
