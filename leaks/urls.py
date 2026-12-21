from django.urls import path

from . import views

app_name = "leaks"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("write-down", views.write_down, name="write_down"),
    path("<int:leak_id>/handled", views.handled, name="handled"),
]
