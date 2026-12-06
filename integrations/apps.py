from django.apps import AppConfig


class IntegrationsConfig(AppConfig):
    name = "integrations"
    verbose_name = "Tickets and chat"

    def ready(self):
        from core import netsafe

        from . import services

        # Trackers, channels and webhooks are reached only through the outbound guard, and only
        # at the hosts of integrations that are turned on and configured (ADR 0015, section 3).
        netsafe.register_api("integrations", services.allowed_hosts)
