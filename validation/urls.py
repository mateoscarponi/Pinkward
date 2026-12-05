from django.urls import path

from . import views

app_name = "validation"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("stop", views.emergency_stop, name="stop"),
    path("scopes/<int:scope_id>/", views.policy, name="policy"),
    path("scopes/<int:scope_id>/rules", views.rules_document, name="rules"),
    path("scopes/<int:scope_id>/approve", views.approve_level3, name="approve"),
    path("scopes/<int:scope_id>/start", views.start, name="start"),
    path("scopes/<int:scope_id>/sweep", views.sweep, name="sweep"),
    path("scopes/<int:scope_id>/simulate", views.simulate, name="simulate"),
    path("runs/<int:run_id>/", views.run_detail, name="run"),
    path("findings/<int:finding_id>/retest", views.retest, name="retest"),
]
