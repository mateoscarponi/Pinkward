from django.urls import path

from . import views

app_name = "posture"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("certificates", views.certificate_list, name="certificates"),
    path("run", views.run_checks, name="run"),
]
