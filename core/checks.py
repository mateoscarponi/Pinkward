from django.conf import settings
from django.core.checks import Error, Tags, register


@register(Tags.security, deploy=True)
def local_mode_is_off(app_configs, **kwargs):
    if settings.LOCAL_MODE:
        return [
            Error(
                "LOCAL_MODE serves every request without signing in.",
                hint="Use it on your own computer only; unset LOCAL_MODE anywhere else.",
                id="core.E001",
            )
        ]
    return []
