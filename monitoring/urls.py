from django.urls import path

from . import views

app_name = "monitoring"

urlpatterns = [
    path("", views.changes, name="changes"),
    path("run", views.run_now, name="run"),
]
