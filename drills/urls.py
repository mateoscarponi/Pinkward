from django.urls import path

from . import views

app_name = "drills"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("launch/<int:asset_id>", views.launch, name="launch"),
    path("<int:drill_id>/confirm", views.confirm, name="confirm"),
    path("secret", views.rotate_secret, name="rotate_secret"),
]
