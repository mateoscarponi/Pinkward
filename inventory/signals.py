from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver

from scopes.models import Scope


@receiver(post_save, sender=Scope)
@receiver(post_delete, sender=Scope)
def reconcile_named_assets(sender, instance, **kwargs):
    """A scope was verified, expired or removed: promote or demote discovered assets."""
    from .discovery import reconcile

    reconcile(instance.organization)
