from django.apps import AppConfig


class CloudConfig(AppConfig):
    name = "cloud"
    verbose_name = "Cloud accounts"

    def ready(self):
        from core import netsafe

        from .providers import aws

        # The AWS endpoints are the only outside hosts this app may reach, and only while the
        # connector is configured (ADR 0014).
        netsafe.register_api(aws.API_NAME, aws.endpoint_hosts)
