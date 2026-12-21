from django.urls import path

from . import views

app_name = "receipts"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("new/<int:finding_id>/", views.new, name="new"),
    path("<int:receipt_id>/", views.detail, name="detail"),
    path("<int:receipt_id>/file", views.download, name="download"),
]
