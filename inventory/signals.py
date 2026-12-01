from django.core.cache import cache
from django.db import transaction
from django.db.models.signals import post_delete, post_save
from django.dispatch import Signal, receiver

from scopes.models import Scope

# Sent after a discovery run is stored, with ``run`` and what it ``found`` (surface monitoring
# takes its photo from it).
discovery_finished = Signal()


@receiver(post_save, sender=Scope)
@receiver(post_delete, sender=Scope)
def reconcile_named_assets(sender, instance, **kwargs):
    """A scope was verified, expired or removed: promote or demote discovered assets."""
    from .discovery import reconcile

    reconcile(instance.organization)


@receiver(post_save, sender=Scope)
def discover_new_domain(sender, instance, **kwargs):
    """The first time a domain is verified, map its surface without waiting for a click."""
    if instance.kind != Scope.Kind.DOMAIN or not instance.is_active:
        return
    if instance.discovery_runs.exists():
        return
    if not cache.add(f"discovery-queued:{instance.pk}", 1, timeout=600):
        return
    from .tasks import discover_scope

    # Checked again when the task runs: a discovery may have been recorded before the commit.
    transaction.on_commit(lambda: discover_scope.delay(instance.pk, True))
