from django.urls import path

from . import views

app_name = "metrics"

urlpatterns = [
    path("", views.organization_metrics, name="organization"),
    path("public-contribution", views.toggle_public_contribution, name="toggle_public"),
]
