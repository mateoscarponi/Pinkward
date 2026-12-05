from django.apps import AppConfig


class AssistantConfig(AppConfig):
    name = "assistant"
    verbose_name = "Remediation assistant"

    def ready(self):
        from core import netsafe

        from . import providers

        # The hosted provider's endpoint is the only outside host this app may reach, and only
        # while the provider is configured (ADR 0013).
        netsafe.register_api(providers.API_NAME, providers.hosted_hosts)
