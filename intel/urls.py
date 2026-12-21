from django.urls import path

from . import views

app_name = "intel"

urlpatterns = [
    path("", views.decoy_overview, name="overview"),
    path("upload", views.decoy_upload, name="upload"),
    path("stix", views.stix_export, name="stix"),
    path("tripwires/", views.tripwire_list, name="tripwires"),
    path("tripwires/add", views.tripwire_add, name="tripwire_add"),
    path("tripwires/<int:tripwire_id>/", views.tripwire_detail, name="tripwire"),
    path("tripwires/<int:tripwire_id>/change", views.tripwire_change, name="tripwire_change"),
]
