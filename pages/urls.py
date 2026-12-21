from django.urls import path

from . import views

app_name = "pages"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("add", views.add, name="add"),
    path("read", views.read, name="read"),
    path("<int:page_id>/decide", views.decide, name="decide"),
    path("<int:page_id>/remove", views.remove, name="remove"),
]
