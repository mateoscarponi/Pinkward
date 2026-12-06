from django.urls import path

from . import views

app_name = "integrations"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("add", views.add, name="add"),
    path("<int:integration_id>/", views.detail, name="detail"),
    path("<int:integration_id>/test", views.test, name="test"),
    path("<int:integration_id>/send", views.send_now, name="send"),
    path("<int:integration_id>/resume", views.resume, name="resume"),
    path("<int:integration_id>/update", views.update, name="update"),
    path("<int:integration_id>/remove", views.remove, name="remove"),
    path("<int:integration_id>/simulate", views.simulate, name="simulate"),
    path(
        "<int:integration_id>/findings/<int:finding_id>/send",
        views.send_finding,
        name="send_finding",
    ),
]
