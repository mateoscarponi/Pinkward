from django.urls import path

from . import views

app_name = "cloud"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("connect", views.connect, name="connect"),
    path("<int:account_id>/", views.account_detail, name="account"),
    path("<int:account_id>/check", views.check_now, name="check"),
    path("<int:account_id>/test", views.test, name="test"),
    path("<int:account_id>/update", views.update, name="update"),
    path("<int:account_id>/remove", views.remove, name="remove"),
]
