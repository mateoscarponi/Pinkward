from django.urls import path

from . import views

app_name = "networks"

urlpatterns = [
    path("", views.network_list, name="list"),
    path("search", views.search_now, name="search"),
    path("<int:candidate_id>/", views.network_detail, name="detail"),
    path("<int:candidate_id>/verify", views.verify, name="verify"),
]
