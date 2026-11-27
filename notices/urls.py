from django.urls import path

from . import views

app_name = "notices"

urlpatterns = [
    path("", views.notice_list, name="list"),
    path("new", views.notice_new, name="new"),
    path("contacts/<int:finding_id>/", views.contact_lookup, name="contacts"),
    path("<int:notice_id>/", views.notice_detail, name="detail"),
    path("<int:notice_id>/action", views.notice_action, name="action"),
]
