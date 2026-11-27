from django.urls import path

from . import views

app_name = "orgs"

urlpatterns = [
    path("", views.organization_list, name="list"),
    path("<slug:org_slug>/", views.dashboard, name="dashboard"),
]
