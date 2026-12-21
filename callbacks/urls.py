from django.urls import path

from . import views

app_name = "callbacks"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("procedure", views.procedure, name="procedure"),
    path("drills/start", views.start, name="start"),
    path("drills/<int:callback_id>/", views.drill, name="drill"),
    path("drills/<int:callback_id>/cancel", views.cancel, name="cancel"),
]
