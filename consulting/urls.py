from django.urls import path

from . import views

app_name = "consulting"

urlpatterns = [
    path("", views.grants, name="grants"),
    path("<int:grant_id>/", views.grant_edit, name="grant_edit"),
    path("<int:grant_id>/end", views.grant_end, name="grant_end"),
]
