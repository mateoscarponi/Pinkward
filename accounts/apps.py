from django.apps import AppConfig


class AccountsConfig(AppConfig):
    name = "accounts"
    verbose_name = "Sign-in"

    def ready(self) -> None:
        from django.conf import settings

        from core import netsafe

        from . import (
            signals,  # noqa: F401  (registers the audit receivers)
            sso,
        )

        netsafe.register_api(
            sso.API_NAME, sso.hosts, own_network=lambda: settings.OIDC_PRIVATE_NETWORK
        )
