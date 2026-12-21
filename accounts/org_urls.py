from django.urls import path

from . import views

app_name = "signin"

urlpatterns = [
    path("", views.organization_sign_in, name="overview"),
]
