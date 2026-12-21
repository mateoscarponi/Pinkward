from django.urls import path

from . import views

app_name = "pages"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("add", views.add, name="add"),
    path("read", views.read, name="read"),
    path("<int:page_id>/decide", views.decide, name="decide"),
    path("<int:page_id>/remove", views.remove, name="remove"),
    path("chatbots/", views.chatbot_list, name="chatbots"),
    path("chatbots/add", views.chatbot_add, name="chatbot_add"),
    path("chatbots/<int:chatbot_id>/", views.chatbot_check, name="chatbot"),
    path("chatbots/<int:chatbot_id>/remove", views.chatbot_remove, name="chatbot_remove"),
]
