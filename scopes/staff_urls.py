from django.urls import path

from . import views

app_name = "staff"

urlpatterns = [
    path("attestations/", views.attestation_queue, name="attestations"),
    path("attestations/<int:proof_id>/decide", views.attestation_decide, name="attestation_decide"),
]
