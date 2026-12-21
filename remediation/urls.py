from django.urls import path

from . import views

app_name = "remediation"

urlpatterns = [
    path("", views.finding_list, name="list"),
    path("alerts/seen", views.alerts_seen, name="alerts_seen"),
    path("targets", views.response_targets, name="targets"),
    path("<int:finding_id>/", views.finding_detail, name="detail"),
    path("<int:finding_id>/steps/<int:step_id>/toggle", views.step_toggle, name="step_toggle"),
    path("<int:finding_id>/action", views.finding_action, name="action"),
    path("<int:finding_id>/triage", views.triage, name="triage"),
    path("<int:finding_id>/acceptance", views.acceptance_request, name="accept"),
    path(
        "<int:finding_id>/acceptance/<int:acceptance_id>/decide",
        views.acceptance_decide,
        name="accept_decide",
    ),
    path(
        "<int:finding_id>/acceptance/<int:acceptance_id>/withdraw",
        views.acceptance_withdraw,
        name="accept_withdraw",
    ),
]
