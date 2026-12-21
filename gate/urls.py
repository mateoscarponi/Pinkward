from django.urls import path

from . import views

app_name = "gate"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("never", views.never, name="never"),
    path("file", views.scope_file, name="file"),
]
