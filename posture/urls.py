from django.urls import path

from . import views

app_name = "posture"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("run", views.run_checks, name="run"),
]
