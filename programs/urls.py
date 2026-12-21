"""The organization's side, under ``/orgs/<slug>/programs/``."""

from django.urls import path

from . import views

app_name = "programs"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("look", views.look, name="look"),
    path("join", views.join, name="join"),
    path("<int:participation_id>/", views.edit, name="edit"),
    path("<int:participation_id>/leave", views.leave, name="leave"),
]
