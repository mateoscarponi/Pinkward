from django.urls import path

from . import views

app_name = "attack_paths"

urlpatterns = [
    path("", views.attack_map, name="map"),
    path("node/<str:key>/", views.node_details, name="node"),
]
