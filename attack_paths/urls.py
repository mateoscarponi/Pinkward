from django.urls import path

from . import views

app_name = "attack_paths"

urlpatterns = [
    path("", views.attack_map, name="map"),
    path("doors", views.ransomware_doors, name="doors"),
    path("node/<str:key>/", views.node_details, name="node"),
]
