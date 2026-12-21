from django.urls import path

from . import views

app_name = "reposecrets"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("add", views.report_add, name="report_add"),
    path("found/<int:secret_id>", views.secret_move, name="secret_move"),
    path("repositories/<int:repository_id>/remove", views.repository_delete, name="delete"),
]
