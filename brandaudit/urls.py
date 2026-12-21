from django.urls import path

from . import views

app_name = "brandaudit"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("answers", views.answer_add, name="answer_add"),
    path("answers/<int:answer_id>/delete", views.answer_delete, name="answer_delete"),
    path("facts", views.fact_add, name="fact_add"),
    path("facts/<int:fact_id>/delete", views.fact_delete, name="fact_delete"),
    path("watch", views.watch, name="watch"),
]
