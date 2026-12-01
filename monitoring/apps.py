from django.apps import AppConfig


class MonitoringConfig(AppConfig):
    name = "monitoring"
    verbose_name = "Surface monitoring"

    def ready(self):
        from . import receivers  # noqa: F401
