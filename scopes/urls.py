from django.urls import path

from . import views

app_name = "scopes"

urlpatterns = [
    path("", views.scope_list, name="list"),
    path("new", views.scope_create, name="create"),
    path("<int:scope_id>/", views.scope_detail, name="detail"),
    path("<int:scope_id>/proofs/new", views.proof_start, name="proof_start"),
    path("<int:scope_id>/proofs/<int:proof_id>/check", views.proof_check, name="proof_check"),
    path("<int:scope_id>/proofs/<int:proof_id>/revoke", views.proof_revoke, name="proof_revoke"),
]
