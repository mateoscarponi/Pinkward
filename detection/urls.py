from django.urls import path

from . import views

app_name = "detection"

urlpatterns = [
    path("", views.detection_overview, name="overview"),
    path("bundle.zip", views.detection_download, name="download"),
]
