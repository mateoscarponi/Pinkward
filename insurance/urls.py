from django.urls import path

from . import views

app_name = "insurance"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("answer", views.answer, name="answer"),
]
