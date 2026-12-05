from django.apps import AppConfig


class DmarcConfig(AppConfig):
    name = "dmarc"
    verbose_name = "DMARC reports"

    def ready(self):
        from . import receivers  # noqa: F401
