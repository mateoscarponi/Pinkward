from django.urls import path

from . import views

app_name = "lookalikes"

urlpatterns = [
    path("", views.lookalike_list, name="list"),
    path("check", views.check_now, name="check"),
    path("<int:lookalike_id>/", views.lookalike_detail, name="detail"),
    path("<int:lookalike_id>/decide", views.decide, name="decide"),
    path("<int:lookalike_id>/watch", views.watch_again, name="watch"),
    path("<int:lookalike_id>/takedown", views.takedown, name="takedown"),
]
