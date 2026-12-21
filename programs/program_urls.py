"""The side of the people who run a program, under ``/programs/``."""

from django.urls import path

from . import views

app_name = "program_staff"

urlpatterns = [
    path("", views.mine, name="mine"),
    path("<int:program_id>/", views.program_page, name="page"),
    path("<int:program_id>/totals.csv", views.program_csv, name="csv"),
    path("<int:program_id>/new-code", views.program_code, name="new_code"),
]
