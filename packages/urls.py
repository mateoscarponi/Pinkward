from django.urls import path

from . import views

app_name = "packages"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("files", views.file_add, name="file_add"),
    path("files/<int:file_id>/delete", views.file_delete, name="file_delete"),
    path("names/<int:name_id>/confirm", views.name_confirm, name="name_confirm"),
    path("confirmed/<int:choice_id>/delete", views.choice_delete, name="choice_delete"),
]
