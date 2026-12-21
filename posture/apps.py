from django.apps import AppConfig


class PostureConfig(AppConfig):
    name = "posture"
    verbose_name = "Posture checks"

    def ready(self):
        from . import certificates  # noqa: F401 - its receivers
