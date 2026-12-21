from django.urls import path

from . import views

app_name = "api"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("new", views.new, name="new"),
    path("<int:token_id>/end", views.end, name="end"),
]
