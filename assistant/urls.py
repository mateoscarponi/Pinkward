from django.urls import path

from . import views

app_name = "assistant"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("settings", views.settings_update, name="settings"),
    path("findings/<int:finding_id>/draft", views.request_draft, name="request"),
    path("drafts/<int:draft_id>/", views.draft_detail, name="draft"),
    path("drafts/<int:draft_id>/review", views.review, name="review"),
]
