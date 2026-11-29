from django.urls import path

from . import views

app_name = "remediation"

urlpatterns = [
    path("", views.finding_list, name="list"),
    path("<int:finding_id>/", views.finding_detail, name="detail"),
    path("<int:finding_id>/steps/<int:step_id>/toggle", views.step_toggle, name="step_toggle"),
    path("<int:finding_id>/action", views.finding_action, name="action"),
]
