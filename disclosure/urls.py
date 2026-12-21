from django.urls import path

from . import views

app_name = "disclosure"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("policy", views.policy_save, name="policy_save"),
    path("new", views.report_edit, name="report_new"),
    path("<int:research_id>/", views.report_edit, name="report"),
    path("<int:research_id>/delete", views.report_delete, name="report_delete"),
]
