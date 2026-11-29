from django.urls import path

from . import views

app_name = "inventory"

urlpatterns = [
    path("imports/", views.import_list, name="imports"),
    path("imports/new", views.import_upload, name="import_upload"),
    path("imports/<int:batch_id>/", views.batch_detail, name="batch"),
    path("surface/", views.surface, name="surface"),
    path("surface/discover", views.discover, name="discover"),
    path("assets/", views.asset_list, name="assets"),
    path("assets/<int:asset_id>/", views.asset_detail, name="asset"),
    path("assets/<int:asset_id>/context", views.asset_update, name="asset_update"),
]
